#!/usr/bin/env python3
"""
NetDiag - Network diagnostic report for L1 support tickets.

Given a target host, NetDiag runs a structured set of checks (DNS,
ping, TCP ports, HTTP/HTTPS, TLS certificate, local context) and
prints a clear report you can paste into a ticket or an escalation.

Standard library only. Run `netdiag --help` to get started.
"""

import argparse
import concurrent.futures
import http.client
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse, urlunparse

__version__ = "0.2.1"

# Certificate is flagged as expiring soon below this many days.
CERT_WARN_DAYS = 30
MAX_REDIRECTS = 5
# Connect checks run concurrently (bounded, see check_tcp), but more
# ports than this is still a usage error, not a diagnostic.
MAX_PORTS = 1024


def result(name: str, status: str, detail: str, **data) -> dict:
    """One check result. status is ok | warn | fail | skip."""
    return {"check": name, "status": status, "detail": detail, "data": data}


def parse_ports(value: str) -> list[int]:
    """Parse '22,80,443' or ranges like '8000-8010' into a port list."""
    ports: list[int] = []
    seen: set[int] = set()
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
            if end - start + 1 > MAX_PORTS:
                raise argparse.ArgumentTypeError(
                    f"Too many ports (max {MAX_PORTS}): {part}")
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
            if port not in seen:
                seen.add(port)
                ports.append(port)
                if len(ports) > MAX_PORTS:
                    raise argparse.ArgumentTypeError(
                        f"Too many ports (max {MAX_PORTS})")
    if not ports:
        raise argparse.ArgumentTypeError("No ports given")
    return ports


# All checks, in report order. --only selects a subset of these;
# the report always keeps this order, whatever order the user typed.
CHECK_NAMES = ("local", "dns", "ping", "tcp", "http", "tls")


def _validate_only(only) -> list[str] | None:
    """Normalize an --only selection to canonical report order.

    None means "all checks". Names are case-insensitive and
    duplicates collapse. Unknown or empty selections raise
    ValueError naming the valid checks.
    """
    if only is None:
        return None
    if isinstance(only, str):
        only = only.split(",")
    names = [str(name).strip().lower() for name in only]
    names = [name for name in names if name]
    valid = ", ".join(CHECK_NAMES)
    if not names:
        raise ValueError(
            f"No checks given for --only. Valid checks: {valid}")
    unknown = [name for name in names if name not in CHECK_NAMES]
    if unknown:
        raise ValueError(
            f"Unknown check {unknown[0]!r} for --only. "
            f"Valid checks: {valid}")
    return [name for name in CHECK_NAMES if name in names]


def parse_only(value: str) -> list[str]:
    """Parse '--only dns,tcp' into a validated check list."""
    try:
        return _validate_only(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def is_ip_address(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False


def validate_target(target: str) -> str | None:
    """Normalize a CLI target, or return None if it is not a plain
    hostname or IP address.

    Accepts bracketed IPv6 ('[::1]' -> '::1'), trailing-dot and
    underscore hostnames and Unicode (IDN) names. Rejects schemes,
    host:port, userinfo, paths, whitespace and control characters,
    which otherwise surface as confusing DNS failures (or, for ANSI
    escapes, as terminal injection in the report).
    """
    target = target.strip()
    if target.startswith("[") and target.endswith("]"):
        inner = target[1:-1]
        return inner if ":" in inner and is_ip_address(inner) else None
    if is_ip_address(target):
        return target
    if not target or len(target) > 254:
        return None
    labels = target.rstrip(".").split(".")
    encoded_len = len(labels) - 1  # dots
    for label in labels:
        if not label or label.startswith("-") or label.endswith("-"):
            return None
        if any(not (ch.isalnum() or ch in "-_") for ch in label):
            return None
        try:
            encoded_len += len(label.encode("idna"))
        except UnicodeError:
            return None
        if len(label.encode("idna")) > 63:
            return None
    if encoded_len > 253:
        return None
    return target


def _url_host(target: str) -> str:
    """Host part for building a URL: bracket IPv6, escape zone id."""
    if ":" in target:
        return f"[{target.replace('%', '%25')}]"
    return target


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
    except (socket.gaierror, UnicodeError, ValueError) as e:
        # UnicodeError: label too long / empty label fails IDNA
        # encoding inside getaddrinfo, before any DNS query.
        return result("dns", "fail",
                      f"DNS resolution failed: "
                      f"{getattr(e, 'strerror', None) or e}",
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
    elif platform.system() == "Darwin":
        # macOS ping -W is milliseconds, unlike iputils seconds.
        cmd = ["ping", "-c", str(count), "-W",
               str(max(1, int(timeout * 1000))), target]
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
    output = proc.stdout + proc.stderr
    stats = parse_ping_output(output)
    loss, avg = stats["packet_loss_percent"], stats["avg_rtt_ms"]
    if loss is None and avg is None:
        if re.search(r"operation not permitted|permission denied|"
                     r"access is denied", output, re.IGNORECASE):
            return result("ping", "skip",
                          "ping not permitted on this system "
                          "(ICMP needs privileges here)")
        return result("ping", "fail",
                      "Ping failed (host unreachable or ICMP blocked)",
                      **stats)
    if loss == 100:
        return result("ping", "fail",
                      "100% packet loss (host down or ICMP blocked)",
                      **stats)
    # Either value may be missing on its own (e.g. localized ping
    # output where only the RTT line matches).
    parts = []
    if loss is not None:
        parts.append(f"{loss:g}% packet loss")
    if avg is not None:
        parts.append(f"avg RTT {avg:g} ms")
    detail = ", ".join(parts)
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
    except (OSError, ValueError, OverflowError) as e:
        # ValueError/OverflowError: invalid timeout (negative, NaN, inf)
        return {"port": port, "state": "error", "connect_ms": None,
                "error": str(e)}


# Bounded so a 1024-port range cannot open 1024 sockets at once,
# wide enough that filtered ports (full timeout each) overlap.
TCP_WORKERS = 32


def check_tcp(host: str, ports: list[int], timeout: float = 2.0) -> dict:
    """Connect-check every port concurrently, results in port order.

    Sequentially, N filtered ports cost N x timeout; in parallel the
    whole list costs about one timeout per TCP_WORKERS batch.
    """
    if len(ports) <= 1:
        entries = [check_tcp_port(host, port, timeout) for port in ports]
    else:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(TCP_WORKERS, len(ports))) as pool:
            # map preserves input order, whatever finishes first.
            entries = list(pool.map(
                lambda port: check_tcp_port(host, port, timeout), ports))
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

def _strip_userinfo(url: str) -> str:
    """Remove user:password@ from a URL so credentials a server puts
    in a redirect never land in the report (meant for tickets)."""
    try:
        parsed = urlparse(url)
        if parsed.username is None and parsed.password is None:
            return url
        netloc = _url_host(parsed.hostname or "")
        if parsed.port is not None:
            netloc += f":{parsed.port}"
        return urlunparse(parsed._replace(netloc=netloc))
    except ValueError:
        return url


def check_http(url: str, timeout: float = 5.0,
               insecure: bool = False) -> dict:
    """GET a URL, following up to MAX_REDIRECTS redirects manually so
    the chain can be reported."""
    url = _strip_userinfo(url)
    chain: list[dict] = []
    current = url
    start = time.perf_counter()
    for _ in range(MAX_REDIRECTS + 1):
        try:
            parsed = urlparse(current)
            host = parsed.hostname
            explicit_port = parsed.port
        except ValueError:
            # e.g. a redirect to http://host:99999/ or http://[::1
            return result("http", "fail", f"Invalid URL: {current}",
                          url=url, chain=chain)
        scheme = (parsed.scheme or "http").lower()
        if scheme not in ("http", "https"):
            return result("http", "fail",
                          f"Unsupported URL scheme: {scheme}://",
                          url=url, chain=chain)
        if not host:
            return result("http", "fail", f"Invalid URL: {url}",
                          url=url, chain=chain)
        if explicit_port is not None \
                and not 1 <= explicit_port <= 65535:
            return result("http", "fail",
                          f"Invalid URL port: {explicit_port}",
                          url=url, chain=chain)
        port = explicit_port if explicit_port is not None else (
            443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        if is_ip_address(host):
            conn_host = host.replace("%25", "%")  # IPv6 zone id
        else:
            try:
                # IDN: connection, Host header and SNI need punycode.
                conn_host = host.encode("idna").decode("ascii")
            except UnicodeError:
                return result("http", "fail",
                              f"Invalid hostname in URL: {host}",
                              url=url, chain=chain)
        conn = None
        try:
            if scheme == "https":
                context = ssl.create_default_context()
                if insecure:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(
                    conn_host, port, timeout=timeout, context=context)
            else:
                conn = http.client.HTTPConnection(
                    conn_host, port, timeout=timeout)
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
        except (OSError, http.client.HTTPException,
                UnicodeError, ValueError) as e:
            return result("http", "fail", f"HTTP request failed: {e}",
                          url=url, chain=chain)
        finally:
            if conn is not None:
                conn.close()
        chain.append({"url": current, "status": status_code})
        if status_code in (301, 302, 303, 307, 308) and location:
            current = _strip_userinfo(urljoin(current, location))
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

def _parse_cert_time(value: str) -> datetime | None:
    """OpenSSL cert time ('Dec 20 10:00:00 2027 GMT') -> aware UTC."""
    try:
        moment = datetime.strptime(
            " ".join(value.split()), "%b %d %H:%M:%S %Y %Z")
    except (ValueError, AttributeError):
        return None
    return moment.replace(tzinfo=timezone.utc)


def cert_days_remaining(not_after: str,
                        now: datetime | None = None) -> int | None:
    """Days until expiry from an OpenSSL notAfter string.

    Format example: 'Dec 20 10:00:00 2027 GMT'. Returns None if the
    date cannot be parsed.
    """
    expiry = _parse_cert_time(not_after)
    if expiry is None:
        return None
    now = now or datetime.now(timezone.utc)
    return (expiry - now).days


def _name_to_string(name) -> str:
    parts = []
    for rdn in name or []:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


_OID_NAMES = {
    "2.5.4.3": "commonName", "2.5.4.5": "serialNumber",
    "2.5.4.6": "countryName", "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName", "2.5.4.9": "streetAddress",
    "2.5.4.10": "organizationName", "2.5.4.11": "organizationalUnitName",
    "2.5.4.17": "postalCode", "2.5.4.97": "organizationIdentifier",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "domainComponent",
    "0.9.2342.19200300.100.1.1": "userId",
}
_STRING_CODECS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii",
                  0x14: "latin-1", 0x1A: "ascii", 0x1E: "utf-16-be",
                  0x1C: "utf-32-be"}


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """One DER tag-length-value. Returns (tag, content, next_offset)."""
    if offset >= len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag number
        while data[offset] & 0x80:
            offset += 1
        offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER")
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER")
    return tag, data[offset:end], end


def _der_children(content: bytes) -> list[tuple[int, bytes]]:
    children, offset = [], 0
    while offset < len(content):
        tag, value, offset = _read_tlv(content, offset)
        children.append((tag, value))
    return children


def _decode_oid(content: bytes) -> str:
    if not content:
        raise ValueError("empty OID")
    arcs = [min(content[0] // 40, 2)]
    arcs.append(content[0] - arcs[0] * 40)
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return ".".join(str(arc) for arc in arcs)


def _parse_der_name(content: bytes) -> tuple:
    """X.501 Name -> getpeercert()-style tuple of RDN tuples."""
    rdns = []
    for _set_tag, set_content in _der_children(content):
        attrs = []
        for _seq_tag, seq_content in _der_children(set_content):
            oid_part, value_part = _der_children(seq_content)[:2]
            oid = _decode_oid(oid_part[1])
            codec = _STRING_CODECS.get(value_part[0], "utf-8")
            attrs.append((_OID_NAMES.get(oid, oid),
                          value_part[1].decode(codec, "replace")))
        rdns.append(tuple(attrs))
    return tuple(rdns)


def _parse_der_time(tag: int, content: bytes) -> str:
    """UTCTime/GeneralizedTime -> 'Dec 20 10:00:00 2027 GMT'."""
    text = content.decode("ascii")
    match = re.fullmatch(
        r"(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?"
        r"(?:[.,]\d+)?(Z|[+-]\d{4})?", text)
    if not match:
        raise ValueError(f"bad certificate time {text!r}")
    year = int(match.group(1))
    if tag == 0x17:  # UTCTime: two-digit year, RFC 5280 window
        year += 2000 if year < 50 else 1900
    moment = datetime(year, int(match.group(2)), int(match.group(3)),
                      int(match.group(4)), int(match.group(5)),
                      int(match.group(6) or 0), tzinfo=timezone.utc)
    offset = match.group(7)
    if offset and offset != "Z":
        sign = 1 if offset[0] == "+" else -1
        moment -= sign * timedelta(hours=int(offset[1:3]),
                                   minutes=int(offset[3:5]))
    return moment.strftime("%b %d %H:%M:%S %Y GMT")


def _decode_cert_der(der: bytes) -> dict:
    """Issuer/subject/validity from a DER certificate, in the same
    shape as SSLSocket.getpeercert().

    Needed because getpeercert() returns {} when verification is off
    (CERT_NONE), which is exactly the mode used to inspect expired
    or self-signed certificates. Returns {} on any parse problem.
    """
    try:
        tag, cert, _ = _read_tlv(der, 0)
        if tag != 0x30:
            return {}
        _tbs_tag, tbs, _ = _read_tlv(cert, 0)
        fields = _der_children(tbs)
        index = 1 if fields and fields[0][0] == 0xA0 else 0  # version
        # serial, signature, issuer, validity, subject, ...
        issuer = _parse_der_name(fields[index + 2][1])
        validity = _der_children(fields[index + 3][1])
        subject = _parse_der_name(fields[index + 4][1])
        return {"issuer": issuer, "subject": subject,
                "notBefore": _parse_der_time(*validity[0]),
                "notAfter": _parse_der_time(*validity[1])}
    except (ValueError, IndexError, OverflowError):
        return {}


def check_tls(host: str, port: int = 443, timeout: float = 5.0,
              server_hostname: str | None = "") -> dict:
    """Fetch the TLS certificate (verification off: the point is to
    inspect the cert, including expired or self-signed ones).

    server_hostname is the SNI name: "" derives it from host (none
    for IP literals), None sends no SNI. Pass the original hostname
    when connecting to a resolved IP, or a vhost may serve its
    default certificate instead of the site's.
    """
    if server_hostname == "":
        sni = None if is_ip_address(host) else host
    else:
        sni = server_hostname
    if sni and not is_ip_address(sni):
        try:
            sni = sni.encode("idna").decode("ascii")
        except UnicodeError:
            return result("tls", "fail", f"Invalid hostname: {sni}")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=sni) as tls:
                cert = tls.getpeercert()
                if not cert:
                    der = tls.getpeercert(binary_form=True)
                    cert = _decode_cert_der(der) if der else {}
                version = tls.version()
    except (OSError, ssl.SSLError, ValueError) as e:
        return result("tls", "fail", f"TLS handshake failed: {e}")
    if not cert:
        return result("tls", "warn",
                      "Connected, but the server presented no "
                      "certificate details")
    issuer = _name_to_string(cert.get("issuer"))
    subject = _name_to_string(cert.get("subject"))
    not_before = cert.get("notBefore", "")
    not_after = cert.get("notAfter", "")
    days = cert_days_remaining(not_after)
    data = {"issuer": issuer, "subject": subject,
            "valid_from": not_before,
            "expires": not_after, "days_remaining": days,
            "tls_version": version}
    starts = _parse_cert_time(not_before)
    if starts is not None and starts > datetime.now(timezone.utc):
        # A cert that is not valid yet fails verification just like
        # an expired one; reporting only days-to-expiry hid that.
        return result("tls", "fail",
                      f"Certificate is not valid until {not_before}",
                      **data)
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

def verdict(checks: list[dict],
            only: list[str] | None = None) -> tuple[str, int]:
    """Overall verdict text and process exit code.

    Any fail -> exit 1. Warnings and skips do not fail the run.
    Only the checks in `checks` count; with an --only subset the
    passing text says so, instead of claiming all checks passed.
    """
    failed = [c["check"] for c in checks if c["status"] == "fail"]
    warned = [c["check"] for c in checks if c["status"] == "warn"]
    if failed:
        return (f"FAIL — problem in: {', '.join(failed)}", 1)
    if warned:
        return (f"OK with warnings — check: {', '.join(warned)}", 0)
    selected = _validate_only(only)
    if selected is not None and len(selected) < len(CHECK_NAMES):
        return (f"OK — selected checks passed "
                f"({', '.join(selected)})", 0)
    return ("OK — all checks passed", 0)


# ------------------------------------------------------------- terminal UI
#
# The banner is decoration for a human at a terminal, nothing more:
# it never appears in piped/redirected output, JSON, --no-banner or
# NO_COLOR runs, so reports pasted into tickets stay clean. Colour
# follows the same rule (TTY only, NO_COLOR unset), and the status
# symbols fall back to plain ASCII when the stream encoding cannot
# represent them (e.g. a legacy Windows code page).

_BANNER_LINES = (
    r"  _  __      __   ___   _",
    r" / |/ / ___ / /_ / _ \ (_)  ____  ____",
    r"/    / / -_)/ __/ // // / / _ `/ / _ `/",
    r"/_/|_/ \___//__//___//_/   \__,_/ \__, /",
    r"                                  /___/",
)

# status -> (unicode symbol, ASCII fallback, ANSI colour)
_STATUS_STYLE = {
    "ok": ("✓", "+", "32"),      # green
    "warn": ("!", "!", "33"),    # yellow
    "fail": ("✗", "x", "31"),    # red
    "skip": ("–", "-", "90"),    # grey
}
_RESET = "\x1b[0m"


def _is_tty(stream) -> bool:
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty and isatty())
    except (OSError, ValueError):
        return False


def should_show_banner(stream=None, *, output_format: str = "text",
                       no_banner: bool = False, quiet: bool = False,
                       environ=None) -> bool:
    """Banner only on interactive text runs.

    Suppressed when stdout is piped/redirected, the format is not
    text (JSON), --no-banner/quiet is set, or NO_COLOR is present in
    the environment (any value, including empty, per no-color.org).
    --quiet suppresses the banner along with the full report.
    """
    if no_banner or quiet or output_format != "text":
        return False
    env = os.environ if environ is None else environ
    if "NO_COLOR" in env:
        return False
    return _is_tty(sys.stdout if stream is None else stream)


def _use_color(stream=None, environ=None) -> bool:
    """Colour only on a TTY with NO_COLOR unset (and TERM != dumb)."""
    env = os.environ if environ is None else environ
    if "NO_COLOR" in env or env.get("TERM") == "dumb":
        return False
    return _is_tty(sys.stdout if stream is None else stream)


def _enable_windows_ansi() -> bool:
    """Turn on VT escape processing on the Windows console.

    Returns False off Windows or if the console refuses, in which
    case the caller drops colour instead of printing raw escapes.
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _stream_supports_unicode(stream=None) -> bool:
    """Can this stream encode the report's symbols/separators?"""
    encoding = getattr(
        sys.stdout if stream is None else stream, "encoding", None)
    if not encoding:
        return True  # e.g. StringIO: assume a modern terminal
    try:
        "✓✗–─—".encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def render_banner(*, color: bool = False) -> str:
    """The ASCII banner plus tagline: 6 lines, pure ASCII."""
    tagline = (f"  network diagnostics for L1 tickets "
               f"- v{__version__}")
    if not color:
        return "\n".join([*_BANNER_LINES, tagline])
    art = "\n".join(_BANNER_LINES)
    return (f"\x1b[1;36m{art}{_RESET}\n"
            f"\x1b[2m{tagline}{_RESET}")


def format_text(report: dict, *, color: bool = False,
                ascii_only: bool = False, quiet: bool = False) -> str:
    """Plain-text report: aligned check table, paste-safe by default.

    Colour and box-drawing are opt-in via the caller (main decides
    from the actual stream); the default output has no escapes.
    With ascii_only, symbols/separators use ASCII fallbacks and any
    other non-ASCII characters are replaced, so the result always
    encodes on a legacy code page. With quiet (--quiet), only the
    warn/fail lines and the verdict print: the part a script or a
    monitoring check actually reads. A clean run is one line.
    """
    separator = ("-" if ascii_only else "─") * 60
    header = (f"NetDiag report for {report['target']} "
              f"({report['timestamp']})")
    if color:
        header = f"\x1b[1m{header}{_RESET}"
    lines = [] if quiet else [header, separator]
    shown = ([c for c in report["checks"]
              if c["status"] in ("warn", "fail")] if quiet
             else report["checks"])
    for check in shown:
        symbol, fallback, colour = _STATUS_STYLE.get(
            check["status"], ("?", "?", "0"))
        if ascii_only:
            symbol = fallback
        status = check["status"]
        if color:
            symbol = f"\x1b[{colour}m{symbol}{_RESET}"
            status = f"\x1b[{colour}m{status:<4}{_RESET}"
        else:
            status = f"{status:<4}"
        lines.append(f" {symbol}  {check['check'].upper():<6} "
                     f"{status}  {check['detail']}")
    if not quiet:
        lines.append(separator)
    verdict_line = f"Verdict: {report['verdict']}"
    if color:
        statuses = {c["status"] for c in report["checks"]}
        colour = ("31" if "fail" in statuses else
                  "33" if "warn" in statuses else "32")
        verdict_line = f"\x1b[1;{colour}m{verdict_line}{_RESET}"
    lines.append(verdict_line)
    text = "\n".join(lines)
    if ascii_only:
        # Common punctuation gets a readable fallback (the verdict's
        # em dash especially); anything else becomes '?'.
        for unicode_char, ascii_char in (
                ("—", "-"), ("–", "-"), ("‘", "'"), ("’", "'"),
                ("“", '"'), ("”", '"'), ("…", "...")):
            text = text.replace(unicode_char, ascii_char)
        text = text.encode("ascii", "replace").decode("ascii")
    return text


def _http_url(target: str, ports: list[int], open_ports: list[int],
              only_mode: bool) -> str:
    """URL for the HTTP check, from what is known to be open.

    HTTPS wins when 443 is open, then plain HTTP on 80, then the
    first open non-standard port. When nothing is known open (the
    tcp check was not selected, or every port was closed) an
    explicit --only http still has to try something: 443/80 from
    --ports if present, else plain HTTP on the first --ports value
    (so `--only http --ports 8080` probes http://target:8080).
    The plain --http fallback stays https://target, as before.
    """
    url_host = _url_host(target)
    if 443 in open_ports:
        return f"https://{url_host}"
    if 80 in open_ports:
        return f"http://{url_host}"
    if open_ports:
        return f"http://{url_host}:{open_ports[0]}"
    if only_mode:
        if 443 in ports:
            return f"https://{url_host}"
        if 80 in ports:
            return f"http://{url_host}"
        if ports:
            return f"http://{url_host}:{ports[0]}"
    return f"https://{url_host}"


def run_diagnostics(target: str, ports: list[int], timeout: float,
                    insecure: bool = False, do_ping: bool = True,
                    force_http: bool = False,
                    only: list[str] | None = None) -> dict:
    """Run the selected checks (all of them when only is None).

    With --only, exactly the named checks run and the verdict and
    exit code come from those alone. A named http/tls check is
    attempted even when tcp was not selected or 80/443 were not
    open; --no-ping still turns a named ping into a skip, and
    --http cannot add http back when --only leaves it out.
    """
    selected_list = _validate_only(only)
    selected = (set(selected_list) if selected_list is not None
                else set(CHECK_NAMES))
    checks: list[dict] = []

    if "local" in selected:
        checks.append(check_local())

    # Connect to the first resolved address when the dns check ran,
    # so TCP results are not polluted by a second, hidden DNS
    # lookup. Without it, the target itself is handed to ping/TCP/
    # HTTP/TLS, which resolve it as part of connecting.
    connect_host = target
    if "dns" in selected:
        dns = check_dns(target)
        checks.append(dns)
        if dns["data"].get("addresses"):
            connect_host = dns["data"]["addresses"][0]

    if "ping" in selected:
        if do_ping:
            checks.append(check_ping(connect_host, timeout=timeout))
        else:
            checks.append(result("ping", "skip", "Skipped (--no-ping)"))

    open_ports: list[int] = []
    if "tcp" in selected:
        tcp = check_tcp(connect_host, ports, timeout=timeout)
        checks.append(tcp)
        open_ports = tcp["data"]["open_ports"]

    if "http" in selected:
        if selected_list is not None or force_http \
                or 80 in open_ports or 443 in open_ports:
            url = _http_url(target, ports, open_ports,
                            only_mode=selected_list is not None)
            checks.append(check_http(url, timeout=max(timeout, 5.0),
                                     insecure=insecure))
        else:
            checks.append(result(
                "http", "skip",
                "Ports 80/443 not open; use --http to force"))

    if "tls" in selected:
        if selected_list is not None:
            # Named explicitly: try it. A single --ports value
            # picks a non-standard TLS port (--ports 8443).
            tls_port = (ports[0] if len(ports) == 1
                        and 443 not in ports else 443)
            checks.append(check_tls(
                connect_host, tls_port, timeout=max(timeout, 5.0),
                server_hostname=None if is_ip_address(target)
                else target))
        elif 443 in open_ports:
            checks.append(check_tls(
                connect_host, 443, timeout=max(timeout, 5.0),
                server_hostname=None if is_ip_address(target)
                else target))
        else:
            checks.append(result("tls", "skip", "Port 443 not open"))

    verdict_text, exit_code = verdict(checks, only=selected_list)
    return {
        "tool": "netdiag",
        "version": __version__,
        "target": target,
        "timestamp": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "only": selected_list,
        "checks": checks,
        "verdict": verdict_text,
        "exit_code": exit_code,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netdiag",
        description="Network diagnostic report for L1 support "
                    "tickets: DNS, ping, TCP, HTTP, TLS, local context.",
    )
    parser.add_argument("target", help="Hostname or IP address to check")
    parser.add_argument("--ports", type=parse_ports, default=[80, 443],
                        help="TCP ports, e.g. 22,80,443 or 8000-8010 "
                             "(default: 80,443)")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="Per-check timeout in seconds (0.1-60, "
                             "default 2; HTTP/TLS use at least 5)")
    parser.add_argument("--format", type=str.lower,
                        choices=["text", "json"],
                        default="text", help="Output format")
    parser.add_argument("--only", type=parse_only, default=None,
                        metavar="CHECKS",
                        help="Run only these checks, comma-separated: "
                             "dns,ping,tcp,http,tls,local "
                             "(e.g. --only dns,tcp). The verdict and "
                             "exit code use only the selected checks")
    parser.add_argument("--http", action="store_true",
                        help="Run the HTTP/HTTPS check even if "
                             "80/443 are not in --ports or not open")
    parser.add_argument("--insecure", action="store_true",
                        help="Skip TLS certificate verification in the "
                             "HTTP check")
    parser.add_argument("--no-ping", action="store_true",
                        help="Skip the ICMP ping check")
    parser.add_argument("--quiet", action="store_true",
                        help="Print only warn/fail check lines and the "
                             "verdict (no banner, no full report); "
                             "JSON output is unaffected")
    parser.add_argument("--no-banner", action="store_true",
                        help="Do not show the ASCII banner on "
                             "interactive runs (it is already hidden "
                             "when output is piped, JSON, or NO_COLOR "
                             "is set)")
    parser.add_argument("--version", action="version",
                        version=f"netdiag {__version__}")
    args = parser.parse_args(argv)

    if not 0.1 <= args.timeout <= 60:
        parser.error("--timeout must be between 0.1 and 60 seconds")
    target = validate_target(args.target)
    if target is None:
        parser.error("Target must be a hostname or IP address "
                     "(no scheme, port or path; use --ports)")

    # Decoration is decided from the real stdout: banner/colour
    # only for a human at a terminal, never for pipes or JSON.
    color = args.format == "text" and _use_color(sys.stdout)
    if color and sys.platform == "win32" \
            and not _enable_windows_ansi():
        color = False
    if should_show_banner(sys.stdout, output_format=args.format,
                          no_banner=args.no_banner,
                          quiet=args.quiet):
        print(render_banner(color=color))
        print()

    report = run_diagnostics(
        target, args.ports, args.timeout,
        insecure=args.insecure, do_ping=not args.no_ping,
        force_http=args.http, only=args.only)
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_text(
            report, color=color, quiet=args.quiet,
            ascii_only=not _stream_supports_unicode(sys.stdout)))
    return report["exit_code"]


def run() -> None:
    """Synchronous entry point for the `netdiag` console script."""
    try:
        sys.exit(main())
    except BrokenPipeError:
        # e.g. `netdiag host --format json | head`
        try:
            sys.stdout.close()
        except OSError:
            pass
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    run()
