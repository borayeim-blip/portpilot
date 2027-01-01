"""No remote scans, no process termination, no elevated privileges required."""
from __future__ import annotations

import argparse
import csv
import errno
import json
import re
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Probe:
    port: int
    family: str
    address: str
    status: str
    detail: str = ""


@dataclass(frozen=True)
class Listener:
    address: str
    port: int
    pid: int | None = None
    process: str | None = None


def check_port(port: int, family: str) -> Probe:
    """Bind a local loopback TCP socket, then immediately release it.

    A successful bind is a snapshot, not a reservation or a wildcard bind check.
    """
    ipv6 = family == "ipv6"
    af = socket.AF_INET6 if ipv6 else socket.AF_INET
    address = "::1" if ipv6 else "127.0.0.1"
    try:
        with socket.socket(af, socket.SOCK_STREAM) as sock:
            if ipv6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            # Windows defaults allow shared binds; exclusive mode tests availability.
            if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind((address, port))
            return Probe(port, family, address, "available")
    except OSError as exc:
        number = exc.errno
        win = getattr(exc, "winerror", None)
        if number == errno.EADDRINUSE or win == 10048:
            status = "in-use"
        elif number in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL) or win in (10047, 10043, 10049):
            status = "unavailable"
        else:
            # Includes privilege failures, reservations and other OS-specific failures.
            status = "unknown"
        return Probe(port, family, address, status, str(exc))


def _endpoint(value: str) -> tuple[str, int] | None:
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal():
        return None
    n = int(port)
    if not 1 <= n <= 65535:
        return None
    return host.strip("[]"), n


def parse_netstat(output: str, names: dict[int, str] | None = None) -> list[Listener]:
    result = []
    for line in output.splitlines():
        columns = line.split()
        if len(columns) < 5 or columns[0].upper() != "TCP" or columns[3].upper() != "LISTENING":
            continue
        endpoint = _endpoint(columns[1])
        if endpoint and columns[-1].isdecimal():
            pid = int(columns[-1])
            result.append(Listener(*endpoint, pid, (names or {}).get(pid)))
    return result


def parse_tasklist(output: str) -> dict[int, str]:
    result = {}
    for row in csv.reader(output.splitlines()):
        if len(row) >= 2 and row[1].isdecimal():
            result[int(row[1])] = row[0]
    return result


def parse_ss(output: str) -> list[Listener]:
    result = []
    for line in output.splitlines():
        columns = line.split(maxsplit=5)
        if len(columns) < 5 or columns[0].upper() != "LISTEN":
            continue
        endpoint = _endpoint(columns[3])
        if not endpoint:
            continue
        processes = re.findall(r'\("([^"]+)",pid=(\d+)', columns[5] if len(columns) > 5 else "")
        if processes:
            result.extend(Listener(*endpoint, int(pid), name) for name, pid in processes)
        else:
            result.append(Listener(*endpoint))
    return result


def parse_lsof(output: str) -> list[Listener]:
    result = []
    pid = None
    name = None
    for line in output.splitlines():
        if not line:
            continue
        key, value = line[0], line[1:]
        if key == "p":
            pid = int(value) if value.isdecimal() else None
            name = None
        elif key == "c":
            name = value
        elif key == "n":
            endpoint = _endpoint(value.removesuffix(" (LISTEN)"))
            if endpoint:
                result.append(Listener(*endpoint, pid, name))
    return result


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=10, check=False)


def listeners(platform: str | None = None) -> tuple[list[Listener], list[str], bool]:
    """Return listeners, warnings, and whether enumeration succeeded."""
    platform = platform or sys.platform
    warnings: list[str] = []
    try:
        if platform == "win32":
            net = _run(["netstat", "-ano", "-p", "tcp"])
            # Windows netstat protocol filtering may omit TCPv6; query it separately.
            net6 = _run(["netstat", "-ano", "-p", "tcpv6"])
            if net.returncode != 0 or net6.returncode != 0:
                return [], ["netstat could not enumerate both TCP families."], False
            names: dict[int, str] = {}
            try:
                tasks = _run(["tasklist", "/FO", "CSV", "/NH"])
                if tasks.returncode == 0:
                    names = parse_tasklist(tasks.stdout)
                else:
                    warnings.append("tasklist could not resolve process names.")
            except (OSError, subprocess.TimeoutExpired):
                warnings.append("tasklist is unavailable; showing available PIDs.")
            rows = parse_netstat(net.stdout + "\n" + net6.stdout, names)
            warnings.append("Windows state labels may vary by system language; only LISTENING rows are recognized.")
        elif platform.startswith("linux"):
            data = _run(["ss", "-ltnpH"])
            if data.returncode != 0:
                return [], ["ss failed to enumerate listeners."], False
            rows = parse_ss(data.stdout)
        elif platform == "darwin":
            data = _run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn"])
            if data.returncode != 0 and not (data.returncode == 1 and not data.stderr):
                return [], ["lsof failed to enumerate listeners."], False
            rows = parse_lsof(data.stdout)
        else:
            return [], ["Listener enumeration is not supported on this OS."], False
    except FileNotFoundError:
        return [], ["The required native listener utility is not installed or not on PATH."], False
    except (OSError, subprocess.TimeoutExpired):
        return [], ["Native listener enumeration failed or timed out."], False
    if any(row.pid is None or row.process is None for row in rows):
        warnings.append("Some process details are not visible with current permissions.")
    rows = sorted(set(rows), key=lambda x: (x.port, x.address, x.pid or 0, x.process or ""))
    return rows, warnings, True


def port_number(raw: str) -> int:
    try:
        n = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535") from exc
    if not 1 <= n <= 65535:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535")
    return n


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="portpilot", description="Inspect local TCP ports (no remote scans).")
    from . import __version__
    parser.add_argument("--version", action="version", version=f"portpilot {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="Check local loopback TCP bind availability")
    check.add_argument("ports", type=port_number, nargs="+")
    check.add_argument("--family", choices=("ipv4", "ipv6", "both"), default="both")
    check.add_argument("--json", action="store_true")
    listing = sub.add_parser("list", help="List local TCP listeners using native OS tools")
    listing.add_argument("ports", type=port_number, nargs="*", help="Optional local port filter")
    listing.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "check":
        families = ("ipv4", "ipv6") if args.family == "both" else (args.family,)
        rows = [check_port(port, family) for port in dict.fromkeys(args.ports) for family in families]
        if args.json:
            print(json.dumps({"checks": [asdict(x) for x in rows]}, indent=2))
        else:
            print(f"{'PORT':>5}  {'ADDRESS':<13}  STATUS")
            for row in rows:
                print(f"{row.port:>5}  {row.address:<13}  {row.status}" + (f" ({row.detail})" if row.detail else ""))
            print("Snapshot only; not a reservation or a check of wildcard/non-loopback binds.")
        if any(row.status == "in-use" for row in rows):
            return 1
        if any(row.status != "available" for row in rows):
            return 2
        return 0
    rows, warnings, ok = listeners()
    if args.ports:
        rows = [row for row in rows if row.port in args.ports]
    if args.json:
        print(json.dumps({"listeners": [asdict(x) for x in rows], "warnings": warnings, "enumeration_succeeded": ok}, indent=2))
    else:
        if rows:
            print(f"{'PORT':>5}  {'LOCAL ADDRESS':<24} {'PID':>8}  PROCESS")
            for row in rows:
                print(f"{row.port:>5}  {row.address:<24} {str(row.pid or '?'):>8}  {row.process or '?'}")
        elif ok:
            print("No matching TCP listeners visible.")
        for warning in warnings:
            print(f"Warning: {warning}", file=sys.stderr)
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
