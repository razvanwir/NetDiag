<p align="center"><img src="docs/banner.svg" alt="NetDiag" width="100%"></p>

# NetDiag

> One command, one network diagnostic report you can paste into a ticket.

![stack](https://img.shields.io/badge/python-3.12%2B-0a0f0d?style=flat-square&logo=python&logoColor=4dd0e1) ![license](https://img.shields.io/badge/license-MIT-0a0f0d?style=flat-square)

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
netdiag 192.0.2.1 --ports 22,80,443     # custom ports
netdiag lab.example --ports 8000-8010   # port ranges work too (max 1024 ports)
netdiag ::1 --ports 22,80               # IPv6 targets work too ([::1] also accepted)
netdiag example.com --only dns,tcp      # run only the named checks
netdiag lab.example --only http --ports 8080  # single port = HTTP port to probe
netdiag lab.example --only tls --ports 8443   # single port = TLS port to probe
netdiag example.com --format json       # machine-readable report
netdiag example.com --no-ping           # skip ICMP (e.g. blocked network)
netdiag example.com --insecure          # inspect a bad/self-signed cert
netdiag example.com --timeout 5         # slower links
netdiag example.com --no-banner         # hide the ASCII banner
netdiag example.com --quiet             # only warn/fail lines + verdict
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
  network diagnostics for L1 tickets - v0.2.1

NetDiag report for example.com (2026-12-20T08:40:00+00:00)
────────────────────────────────────────────────────────────
 ✓  LOCAL  ok    host DESKTOP-01, local IP 192.0.2.50, gateway 192.0.2.1
 ✓  DNS    ok    Resolved to 192.0.2.10 in 12.4 ms
 ✓  PING   ok    0% packet loss, avg RTT 18 ms
 ✓  TCP    ok    80/open (19.2 ms), 443/open (18.7 ms)
 ✓  HTTP   ok    HTTP 200 in 142.0 ms, Server: nginx
 ✓  TLS    ok    Certificate valid for 180 more day(s), expires Jun 18 23:59:59 2027 GMT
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

- `--only dns,ping,tcp,http,tls,local` runs just the named checks
  (any subset, in any order; the report keeps its usual order).
  The verdict and exit code are computed from the selected checks
  alone, and a passing subset says `selected checks passed (...)`
  instead of claiming everything passed. An unknown name is a
  usage error that lists the valid checks. A named `http`/`tls`
  check is attempted even when `tcp` was not selected or 80/443
  were not open: with a single `--ports` value that port is probed
  (`--only http --ports 8080`, `--only tls --ports 8443`),
  otherwise HTTPS on 443 is preferred, then HTTP on 80.
  `--no-ping` still turns a named `ping` into a skip, and `--http`
  cannot add the HTTP check back when `--only` leaves it out.
- The HTTP check runs when port 80 or 443 is open, or when you pass
  `--http`. HTTPS is preferred when 443 is open.
- TLS verification is on by default in the HTTP check; `--insecure`
  skips it so you can still inspect a broken certificate. The `tls`
  check itself always inspects the presented certificate, including
  expired or self-signed ones.
- `--quiet` prints only the `warn`/`fail` check lines and the verdict
  (a clean run is a single line), with no banner — handy in scripts and
  monitoring checks. JSON output is unaffected; the exit code still
  says whether anything failed.
- TCP ports are connect-checked concurrently (bounded), so a list of
  filtered ports costs about one timeout per batch instead of one
  timeout per port. Results keep the order you gave them.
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
| `2` | Usage error (bad target, bad ports, bad timeout, unknown `--only` check) |

That makes NetDiag usable in scripts and monitoring checks, not just
by eye.

## JSON output

`--format json` prints the full structured report: target, timestamp,
per-check status/detail/data, verdict and exit code. With `--only`,
`checks` holds just the selected checks and the `only` field lists
them (`null` on a full run), so a filtered report cannot be mistaken
for a complete one. Handy for attaching to a ticket or feeding into
another tool.

## Development

Run the test suite (standard library `unittest`, localhost only, no
external network needed):

```bash
python -m unittest discover -s tests -v
```

Tests cover port parsing (including the 1024-port cap), `--only`
selection/validation and its verdict/exit-code/JSON behavior, target
validation, ping output parsing (Linux/macOS/Windows formats), DNS
skip/failure paths, TCP open/closed against a local server, HTTP
status/redirects/redirect-loops/malformed-redirect handling,
certificate DER decoding and expiry math, verdict/exit-code logic,
the JSON report shape, and banner/colour suppression (piped output,
JSON, `--no-banner`, `NO_COLOR`) with the ASCII symbol fallback.

## Limits

- TCP/TLS connect to the first resolved address, so a broken first
  AAAA record can fail checks that a later address would pass; the
  `dns` line lists every address so the ticket shows it.
- Ping uses the system `ping` binary and parses its output;
  localized output may leave loss/RTT unparsed, and ICMP-blocked
  networks report ping failure even when the host is up.
- The local gateway on Windows is read from `ipconfig` output and
  can be missing on localized Windows; the local IP is the route
  source address (a UDP `connect`, no packet is sent).
- The HTTP check sends a real `GET` (not `HEAD`) and follows up to
  5 redirects; the final URL, including its query string, is part
  of the report.
- Verified on Linux; Windows paths (ping flags, gateway parsing,
  ANSI console) are unit-tested but not yet run on a live Windows
  host.

## License

MIT — see [LICENSE](LICENSE)
