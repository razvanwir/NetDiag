<p align="center"><img src="docs/banner.svg" alt="NetDiag" width="100%"></p>

# NetDiag

> One command, one network diagnostic report you can paste into a ticket.

![stack](https://img.shields.io/badge/python-3.12%2B-0a0f0d?style=flat-square&logo=python&logoColor=4dd0e1) ![license](https://img.shields.io/badge/license-MIT-0a0f0d?style=flat-square) ![tests](https://github.com/razvanwir/NetDiag/actions/workflows/tests.yml/badge.svg?style=flat-square)

NetDiag checks a target host the way an L1 support tech would:
DNS resolution, ping, TCP ports, HTTP/HTTPS, TLS certificate and
local machine context. Every check reports `ok`, `warn`, `fail` or
`skip` with a plain-language detail line, and the report ends with a
single verdict. It is built for the first five minutes of a
"the internet is broken" ticket, and for clean escalations when the
problem is not yours to fix.

Standard library only, no dependencies. Python 3.12+.

## Install

```bash
pipx install git+https://github.com/razvanwir/NetDiag.git
netdiag example.com
```

Or from a clone:

```bash
git clone https://github.com/razvanwir/NetDiag.git
cd NetDiag
python netdiag.py example.com
```

## Usage

```bash
netdiag example.com                     # DNS, ping, TCP 80/443, HTTP, TLS
netdiag 192.168.1.1 --ports 22,80,443   # custom ports
netdiag server.local --ports 8000-8010  # port ranges work too (max 1024 ports)
netdiag ::1 --ports 22,80               # IPv6 targets work too ([::1] also accepted)
netdiag example.com --format json       # machine-readable report
netdiag example.com --no-ping           # skip ICMP (e.g. blocked network)
netdiag example.com --insecure          # inspect a bad/self-signed cert
netdiag example.com --timeout 5         # slower links
netdiag example.com --no-banner         # hide the ASCII banner
```

On an interactive terminal NetDiag shows a small ASCII banner and
colours the status symbols. Both disappear automatically when the
output is piped or redirected, with `--format json`, or when the
`NO_COLOR` environment variable is set, so reports pasted into
tickets stay clean. On terminals whose encoding cannot represent
`✓`/`✗`/box-drawing characters, plain ASCII symbols (`+`/`x`/`!`/`-`)
are used instead.

### Sample report

```
  _  __      __   ___   _
 / |/ / ___ / /_ / _ \ (_)  ____  ____
/    / / -_)/ __/ // // / / _ `/ / _ `/
/_/|_/ \___//__//___//_/   \__,_/ \__, /
                                  /___/
  network diagnostics for L1 tickets - v0.1.2

NetDiag report for example.com (2026-12-20T08:40:00+00:00)
────────────────────────────────────────────────────────────
 ✓  LOCAL  ok    host DESKTOP-01, local IP 192.168.1.50, gateway 192.168.1.1
 ✓  DNS    ok    Resolved to 93.184.215.14 in 12.4 ms
 ✓  PING   ok    0% packet loss, avg RTT 18 ms
 ✓  TCP    ok    80/open (19.2 ms), 443/open (18.7 ms)
 ✓  HTTP   ok    HTTP 200 in 142.0 ms, Server: ECS (dcb/7F84)
 ✓  TLS    ok    Certificate valid for 210 more day(s), expires Jun 18 23:59:59 2027 GMT
────────────────────────────────────────────────────────────
Verdict: OK — all checks passed
```

## What each check does

| Check | What it tells you |
|-------|-------------------|
| `local` | Your hostname, local IP and default gateway, so the ticket shows where you tested from |
| `dns` | A/AAAA records and resolution time; a failure here points at DNS, not the server |
| `ping` | Packet loss and average RTT via the system `ping`; 100% loss means down or ICMP blocked |
| `tcp` | Per-port state: `open`, `closed` (refused) or `filtered` (timeout), with connect time |
| `http` | Status code, redirect chain, `Server` header and response time for HTTP/HTTPS |
| `tls` | Certificate issuer, subject, expiry and days remaining; warns under 30 days, fails if expired |

Notes on behavior:

- The HTTP check runs when port 80 or 443 is open, or when you pass
  `--http`. HTTPS is preferred when 443 is open.
- TLS verification is on by default in the HTTP check; `--insecure`
  skips it so you can still inspect a broken certificate. The `tls`
  check itself always inspects the presented certificate, including
  expired or self-signed ones.
- TCP checks connect to the first resolved address, so a DNS problem
  shows up once, in the `dns` line, instead of polluting every check.
  The TLS check still sends the hostname as SNI, so virtual hosts
  present the right certificate.
- The target must be a plain hostname or IP: `host:port`, URLs and
  `user@host` are usage errors (exit 2), not DNS failures. Use
  `--ports` for ports.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | No check failed (warnings and skips are allowed) |
| `1` | At least one check failed |
| `2` | Usage error (bad target, bad ports, bad timeout) |

That makes NetDiag usable in scripts and monitoring checks, not just
by eye.

## JSON output

`--format json` prints the full structured report: target, timestamp,
per-check status/detail/data, verdict and exit code. Handy for
attaching to a ticket or feeding into another tool.

## Development

Run the test suite (standard library `unittest`, localhost only, no
external network needed):

```bash
python -m unittest discover -s tests -v
```

Tests cover port parsing (including the 1024-port cap), target
validation, ping output parsing (Linux/macOS/Windows formats), DNS
skip/failure paths, TCP open/closed against a local server, HTTP
status/redirects/redirect-loops/malformed-redirect handling,
certificate DER decoding and expiry math, verdict/exit-code logic,
the JSON report shape, and banner/colour suppression (piped output,
JSON, `--no-banner`, `NO_COLOR`) with the ASCII symbol fallback.

## License

MIT — see [LICENSE](LICENSE)
