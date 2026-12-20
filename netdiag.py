#!/usr/bin/env python3
"""
NetDiag - Network diagnostic report for L1 support tickets.

Given a target host, NetDiag runs a structured set of checks (DNS,
ping, TCP ports, HTTP/HTTPS, TLS certificate, local context) and
prints a clear report you can paste into a ticket or an escalation.

Standard library only. Run `netdiag --help` to get started.
"""

import argparse
import http.client
import ipaddress
import json
import platform
import re
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

__version__ = "0.1.0"

# Certificate is flagged as expiring soon below this many days.
CERT_WARN_DAYS = 30
MAX_REDIRECTS = 5


def result(name: str, status: str, detail: str, **data) -> dict:
    """One check result. status is ok | warn | fail | skip."""
    return {"check": name, "status": status, "detail": detail, "data": data}


def parse_ports(value: str) -> list[int]:
    """Parse '22,80,443' or ranges like '8000-8010' into a port list."""
    ports: list[int] = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            try:
                start, end = int(bounds[0]), int(bounds[1])
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"Invalid port range {part!r}. Use e.g. 8000-8010")
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise argparse.ArgumentTypeError(
                    f"Port range out of range (1-65535): {part}")
            if start > end:
                raise argparse.ArgumentTypeError(
                    f"Port range start is after its end: {part}")
            candidates = range(start, end + 1)
        else:
            try:
                candidates = [int(part)]
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"Invalid port {part!r}. Use e.g. 22,80,443 or 8000-8010")
            if not 1 <= candidates[0] <= 65535:
                raise argparse.ArgumentTypeError(
                    f"Port out of range (1-65535): {candidates[0]}")
        for port in candidates:
            if port not in ports:
                ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError("No ports given")
    return ports


def is_ip_address(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- DNS

def check_dns(target: str) -> dict:
    """Resolve A/AAAA records and time the lookup."""
    if is_ip_address(target):
        return result("dns", "skip",
                      "Target is an IP address, no DNS lookup needed",
                      addresses=[target])
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror as e:
        return result("dns", "fail",
                      f"DNS resolution failed: {e.strerror or e}",
                      addresses=[])
    elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        return result("dns", "fail", "DNS returned no addresses",
                      addresses=[], resolution_ms=elapsed_ms)
    return result("dns", "ok",
                  f"Resolved to {', '.join(addresses)} in {elapsed_ms} ms",
                  addresses=addresses, resolution_ms=elapsed_ms)


# ---------------------------------------------------------------- ping

def parse_ping_output(output: str) -> dict:
    """Extract packet loss % and average RTT ms from ping output.

    Handles Linux/macOS iputils/BSD formats and Windows format.
    Missing values come back as None.
    """
    loss = None
    match = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss", output)
    if match:
        loss = float(match.group(1))
    avg = None
    match = re.search(
        r"(?:rtt|round-trip)[^=]*=\s*[\d.]+/([\d.]+)/", output)
    if match:
        avg = float(match.group(1))
    else:
        match = re.search(r"Average\s*=\s*(\d+)ms", output)
        if match:
            avg = float(match.group(1))
    return {"packet_loss_percent": loss, "avg_rtt_ms": avg}


def check_ping(target: str, timeout: float = 2.0, count: int = 3) -> dict:
    """ICMP ping via the system ping binary, parsed for loss and RTT."""
    if platform.system() == "Windows":
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)),
               target]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(max(1, int(timeout))),
               target]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout * count + 5)
    except FileNotFoundError:
        return result("ping", "skip",
                      "ping command not found on this system")
    except subprocess.TimeoutExpired:
        return result("ping", "fail",
                      f"Ping timed out after {timeout * count + 5:.0f}s "
                      "(host unreachable or ICMP blocked)")
    stats = parse_ping_output(proc.stdout + proc.stderr)
    loss, avg = stats["packet_loss_percent"], stats["avg_rtt_ms"]
    if loss is None and avg is None:
        return result("ping", "fail",
                      "Ping failed (host unreachable or ICMP blocked)",
                      **stats)
    if loss == 100:
        return result("ping", "fail",
                      "100% packet loss (host down or ICMP blocked)",
                      **stats)
    detail = f"{loss:g}% packet loss"
    if avg is not None:
        detail += f", avg RTT {avg:g} ms"
    status = "warn" if (loss and loss > 0) or (avg and avg > 200) else "ok"
    return result("ping", status, detail, **stats)


# ---------------------------------------------------------------- TCP

def check_tcp_port(host: str, port: int, timeout: float = 2.0) -> dict:
    """One TCP connect attempt: open, closed (refused) or filtered."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        return {"port": port, "state": "open", "connect_ms": elapsed_ms}
    except ConnectionRefusedError:
        return {"port": port, "state": "closed", "connect_ms": None}
    except (socket.timeout, TimeoutError):
        return {"port": port, "state": "filtered", "connect_ms": None}
    except OSError as e:
        return {"port": port, "state": "error", "connect_ms": None,
                "error": str(e)}


def check_tcp(host: str, ports: list[int], timeout: float = 2.0) -> dict:
    entries = [check_tcp_port(host, port, timeout) for port in ports]
    open_ports = [e["port"] for e in entries if e["state"] == "open"]
    summary = ", ".join(
        f"{e['port']}/{e['state']}"
        + (f" ({e['connect_ms']} ms)" if e["connect_ms"] is not None
           else "")
        for e in entries)
    if open_ports:
        status = "ok" if len(open_ports) == len(entries) else "warn"
    else:
        status = "fail"
    return result("tcp", status, summary, ports=entries,
                  open_ports=open_ports)


# ---------------------------------------------------------------- HTTP

def check_http(url: str, timeout: float = 5.0,
               insecure: bool = False) -> dict:
    """GET a URL, following up to MAX_REDIRECTS redirects manually so
    the chain can be reported."""
    chain: list[dict] = []
    current = url
    start = time.perf_counter()
    for _ in range(MAX_REDIRECTS + 1):
        parsed = urlparse(current)
        scheme = parsed.scheme or "http"
        host = parsed.hostname
        if not host:
            return result("http", "fail", f"Invalid URL: {url}",
                          url=url, chain=chain)
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        if scheme == "https":
            context = ssl.create_default_context()
            if insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request("GET", path,
                         headers={"User-Agent": f"netdiag/{__version__}",
                                  "Accept": "*/*"})
            response = conn.getresponse()
            response.read(4096)  # drain a little; body content unused
            status_code = response.status
            server = response.getheader("Server") or ""
            location = response.getheader("Location") or ""
        except ssl.SSLCertVerificationError as e:
            return result("http", "fail",
                          f"TLS certificate verification failed: {e}. "
                          "Re-run with --insecure to inspect anyway.",
                          url=url, chain=chain)
        except (OSError, http.client.HTTPException) as e:
            return result("http", "fail", f"HTTP request failed: {e}",
                          url=url, chain=chain)
        finally:
            conn.close()
        chain.append({"url": current, "status": status_code})
        if status_code in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            continue
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        redirects = len(chain) - 1
        detail = f"HTTP {status_code} in {elapsed_ms} ms"
        if server:
            detail += f", Server: {server}"
        if redirects:
            detail += f", {redirects} redirect(s) to {current}"
        status = "ok" if status_code < 400 else "warn"
        return result("http", status, detail, url=url,
                      final_url=current, status_code=status_code,
                      server=server, response_ms=elapsed_ms, chain=chain)
    return result("http", "warn",
                  f"Too many redirects (>{MAX_REDIRECTS})",
                  url=url, chain=chain)


# ---------------------------------------------------------------- TLS

def cert_days_remaining(not_after: str,
                        now: datetime | None = None) -> int | None:
    """Days until expiry from an OpenSSL notAfter string.

    Format example: 'Dec 20 10:00:00 2027 GMT'. Returns None if the
    date cannot be parsed.
    """
    try:
        expiry = datetime.strptime(
            " ".join(not_after.split()), "%b %d %H:%M:%S %Y %Z")
    except (ValueError, AttributeError):
        return None
    expiry = expiry.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return (expiry - now).days


def _name_to_string(name) -> str:
    parts = []
    for rdn in name or []:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def check_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Fetch the TLS certificate (verification off: the point is to
    inspect the cert, including expired or self-signed ones)."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except (OSError, ssl.SSLError) as e:
        return result("tls", "fail", f"TLS handshake failed: {e}")
    if not cert:
        return result("tls", "warn",
                      "Connected, but the server presented no "
                      "certificate details")
    issuer = _name_to_string(cert.get("issuer"))
    subject = _name_to_string(cert.get("subject"))
    not_after = cert.get("notAfter", "")
    days = cert_days_remaining(not_after)
    data = {"issuer": issuer, "subject": subject,
            "expires": not_after, "days_remaining": days,
            "tls_version": version}
    if days is None:
        return result("tls", "warn",
                      f"Certificate expiry could not be parsed "
                      f"({not_after!r})", **data)
    if days < 0:
        return result("tls", "fail",
                      f"Certificate EXPIRED {-days} day(s) ago "
                      f"({not_after})", **data)
    if days < CERT_WARN_DAYS:
        return result("tls", "warn",
                      f"Certificate expires in {days} day(s) "
                      f"({not_after})", **data)
    return result("tls", "ok",
                  f"Certificate valid for {days} more day(s), "
                  f"expires {not_after}", **data)


# ---------------------------------------------------------------- local

def local_context() -> dict:
    """Best-effort local machine context; never raises."""
    info: dict = {"hostname": socket.gethostname()}
    # Local IP: the address the OS would use to reach the internet.
    # UDP connect sends no packets, it only picks a route.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            info["local_ip"] = sock.getsockname()[0]
    except OSError:
        info["local_ip"] = None
    info["default_gateway"] = _default_gateway()
    return info


def _default_gateway() -> str | None:
    try:
        if platform.system() == "Linux":
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    fields = line.split()
                    if fields[1] == "00000000" and fields[7] == "00000000":
                        gateway_hex = fields[2]
                        return socket.inet_ntoa(
                            bytes.fromhex(gateway_hex)[::-1])
        elif platform.system() in ("Darwin", "Windows"):
            cmd = (["route", "-n", "get", "default"]
                   if platform.system() == "Darwin"
                   else ["ipconfig"])
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=5)
            match = re.search(
                r"(?:gateway|Default Gateway)[.: ]+(\d+\.\d+\.\d+\.\d+)",
                proc.stdout, re.IGNORECASE)
            if match:
                return match.group(1)
    except (OSError, subprocess.TimeoutExpired, IndexError, ValueError):
        pass
    return None


def check_local() -> dict:
    info = local_context()
    parts = [f"host {info['hostname']}"]
    if info.get("local_ip"):
        parts.append(f"local IP {info['local_ip']}")
    if info.get("default_gateway"):
        parts.append(f"gateway {info['default_gateway']}")
    return result("local", "ok", ", ".join(parts), **info)


# ---------------------------------------------------------------- report

def verdict(checks: list[dict]) -> tuple[str, int]:
    """Overall verdict text and process exit code.

    Any fail -> exit 1. Warnings and skips do not fail the run.
    """
    failed = [c["check"] for c in checks if c["status"] == "fail"]
    warned = [c["check"] for c in checks if c["status"] == "warn"]
    if failed:
        return (f"FAIL — problem in: {', '.join(failed)}", 1)
    if warned:
        return (f"OK with warnings — check: {', '.join(warned)}", 0)
    return ("OK — all checks passed", 0)


_ICONS = {"ok": "✅", "warn": "⚠️", "fail": "❌", "skip": "⏭️"}


def format_text(report: dict) -> str:
    lines = [
        f"NetDiag report for {report['target']} "
        f"({report['timestamp']})",
        "-" * 60,
    ]
    for check in report["checks"]:
        icon = _ICONS.get(check["status"], "?")
        lines.append(f"{icon} {check['check'].upper():<6} "
                     f"{check['detail']}")
    lines.append("-" * 60)
    lines.append(f"Verdict: {report['verdict']}")
    return "\n".join(lines)


def run_diagnostics(target: str, ports: list[int], timeout: float,
                    insecure: bool = False, do_ping: bool = True,
                    force_http: bool = False) -> dict:
    checks: list[dict] = []
    checks.append(check_local())

    dns = check_dns(target)
    checks.append(dns)
    # Connect to the first resolved address when we have one, so TCP
    # results are not polluted by a second, hidden DNS lookup.
    connect_host = (dns["data"]["addresses"][0]
                    if dns["data"].get("addresses") else target)

    if do_ping:
        checks.append(check_ping(connect_host, timeout=timeout))
    else:
        checks.append(result("ping", "skip", "Skipped (--no-ping)"))

    tcp = check_tcp(connect_host, ports, timeout=timeout)
    checks.append(tcp)
    open_ports = tcp["data"]["open_ports"]

    http_port = 80 if 80 in open_ports else None
    https_port = 443 if 443 in open_ports else None
    if force_http or http_port or https_port:
        if https_port:
            url = f"https://{target}"
        elif http_port:
            url = f"http://{target}"
        elif open_ports:
            # --http with only non-standard ports open: probe the
            # first open port over plain HTTP.
            url = f"http://{target}:{open_ports[0]}"
        else:
            url = f"https://{target}"
        checks.append(check_http(url, timeout=max(timeout, 5.0),
                                 insecure=insecure))
    else:
        checks.append(result("http", "skip",
                             "Ports 80/443 not open; use --http to force"))

    if https_port:
        checks.append(check_tls(connect_host, 443,
                                timeout=max(timeout, 5.0)))
    else:
        checks.append(result("tls", "skip", "Port 443 not open"))

    verdict_text, exit_code = verdict(checks)
    return {
        "tool": "netdiag",
        "version": __version__,
        "target": target,
        "timestamp": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "checks": checks,
        "verdict": verdict_text,
        "exit_code": exit_code,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netdiag",
        description="🩺 Network diagnostic report for L1 support "
                    "tickets: DNS, ping, TCP, HTTP, TLS, local context.",
    )
    parser.add_argument("target", help="Hostname or IP address to check")
    parser.add_argument("--ports", type=parse_ports, default=[80, 443],
                        help="TCP ports, e.g. 22,80,443 or 8000-8010 "
                             "(default: 80,443)")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="Per-check timeout in seconds (0.1-60, "
                             "default 2)")
    parser.add_argument("--format", choices=["text", "json"],
                        default="text", help="Output format")
    parser.add_argument("--http", action="store_true",
                        help="Run the HTTP/HTTPS check even if "
                             "80/443 are not in --ports or not open")
    parser.add_argument("--insecure", action="store_true",
                        help="Skip TLS certificate verification in the "
                             "HTTP check")
    parser.add_argument("--no-ping", action="store_true",
                        help="Skip the ICMP ping check")
    parser.add_argument("--version", action="version",
                        version=f"netdiag {__version__}")
    args = parser.parse_args(argv)

    if not 0.1 <= args.timeout <= 60:
        parser.error("--timeout must be between 0.1 and 60 seconds")
    target = args.target.strip()
    if not target or target.startswith("-") or " " in target \
            or "/" in target:
        parser.error("Target must be a hostname or IP address")

    report = run_diagnostics(
        target, args.ports, args.timeout,
        insecure=args.insecure, do_ping=not args.no_ping,
        force_http=args.http)
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return report["exit_code"]


def run() -> None:
    """Synchronous entry point for the `netdiag` console script."""
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    run()
