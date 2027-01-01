# PortPilot

**Inspect local TCP ports before starting your development server.**

PortPilot is a lightweight Python 3.10+ CLI by YEIM BORA, with no runtime dependencies. It checks whether a local TCP loopback address can bind, and uses native OS utilities to show visible listening processes. It never scans remote hosts, changes configuration, asks for elevated privileges, or terminates processes.

## Install

Install from the repository (once published):

```bash
python -m pip install git+https://github.com/borayeim-blip/portpilot.git
portpilot --version
```

For a local checkout, run `python -m pip install .`. You can also use `python -m portpilot`.

## Quick start

```bash
portpilot check 3000 5173 8080
portpilot check 3000 --family ipv4
portpilot check 3000 --family ipv6 --json
portpilot list
portpilot list 3000 5173 --json
```

### Check

The default checks both IPv4 (127.0.0.1) and IPv6 (::1) independently. Each probe attempts a TCP socket bind and releases it immediately. The IPv6 socket is explicitly IPv6-only. On Windows an exclusive-address option is used where available. No packets are sent to a host.

- `available`: the specific loopback bind succeeded at that moment.
- `in-use`: the OS explicitly reported address already in use.
- `unavailable`: that local address or protocol family is unsupported/unavailable.
- `unknown`: another OS error, including permissions or an exclusive/reserved port. It is **not** evidence a listener exists.

A successful probe is not a reservation, future guarantee, or wildcard/interface bind test; for example, the port may be bound exclusively on another local IP. IPv4 and IPv6 can have different results. A loopback bind can also fail when no active listener is visible.

### Listener listing

| OS | Native tools |
| --- | --- |
| Windows | `netstat -ano -p tcp` and `netstat -ano -p tcpv6`, optionally `tasklist /FO CSV /NH` |
| Linux (including Kali) | `ss -ltnpH` (iproute2) |
| macOS | `lsof -nP -iTCP -sTCP:LISTEN -Fpcn` |

The list is a local snapshot of TCP listening sockets, not a scan. Address `*`, `0.0.0.0` or `::` can denote wildcard listening. OS utilities may be missing, restricted by permissions, hide other users' processes, or show localized labels (Windows recognizes English LISTENING). Process names and PIDs can be absent, race with process exits, or be inaccessible; absence in this list does not establish port availability. UDP is not supported.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | All requested binds succeeded, or listener enumeration succeeded (even when no visible listeners match) |
| 1 | At least one requested bind reported address in use (takes precedence over unknown/unavailable) |
| 2 | Invalid CLI arguments, unavailable/unknown bind status without a known in-use result, or failed/unsupported listener enumeration |

JSON output contains structured check or listener records and, for listing, warnings and an enumeration success flag. Output is printed to stdout; human warnings go to stderr.

## Development

```bash
python -m pip install .
python -m unittest discover -s tests -v
```

The CI matrix covers Windows, Ubuntu and macOS with Python 3.10 and 3.13. Native listener parsing is fixture-tested; permissions and OS variations can affect real results.

## License

MIT — YEIM BORA.
