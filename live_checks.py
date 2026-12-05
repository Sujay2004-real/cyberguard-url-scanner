"""Optional HTTP reachability and URL reputation checks."""

from __future__ import annotations

import http.client
import ipaddress
import os
import re
import socket
import ssl
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from reputation_providers import query_openai_url_risk, query_virustotal_url

# URLhaus requires a free key: https://auth.abuse.ch/
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
_MAX_REDIRECTS = 2
_MAX_TARGET_LENGTH = 4096
_HEAD_TIMEOUT = 3.0
_PROBE_TIMEOUT = 8.0
_PORTS = {"http": 80, "https": 443}
_REDIRECTS = {301, 302, 303, 307, 308}
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_SPECIAL_IPV4 = tuple(
    ipaddress.IPv4Network(network)
    for network in ("192.0.0.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.175.48.0/24")
)


def _valid_url_text(value: str) -> bool:
    return 0 < len(value) <= _MAX_TARGET_LENGTH and "\\" not in value and not any(
        ord(char) < 33 or ord(char) == 127 for char in value
    )


def _public_probe_address(host: str, port: int) -> ipaddress.IPv4Address | None:
    try:
        addresses = [ipaddress.IPv4Address(host)]
    except ipaddress.AddressValueError:
        if "." not in host:
            return None
        records = socket.getaddrinfo(f"{host}.", port, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        addresses = [ipaddress.IPv4Address(record[4][0]) for record in records]

    if not addresses or any(
        not address.is_global or address.is_multicast or any(address in network for network in _SPECIAL_IPV4)
        for address in addresses
    ):
        return None
    return addresses[0]


class _PinnedProbeConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: ipaddress.IPv4Address, tls: bool):
        super().__init__(host, port, timeout=_HEAD_TIMEOUT)
        self._address = address
        self._tls = tls

    def connect(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            sock.settimeout(self.timeout)
            sock.connect((str(self._address), self.port))
            if self._tls:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
            self.sock = sock
        except BaseException:
            sock.close()
            raise


def query_urlhaus(url: str, auth_key: str) -> dict[str, Any]:
    try:
        import requests
    except ImportError:
        return {"checked": False, "error": "requests_not_installed"}

    headers = {"Auth-Key": auth_key}
    try:
        r = requests.post(
            URLHAUS_URL,
            data={"url": url},
            headers=headers,
            timeout=_PROBE_TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        return {"checked": True, "error": str(e)}

    status = data.get("query_status")
    if status == "no_results":
        return {"checked": True, "listed": False}
    if status != "ok" or not data.get("id"):
        return {"checked": True, "listed": False, "query_status": status}

    return {
        "checked": True,
        "listed": True,
        "urlhaus_reference": data.get("urlhaus_reference"),
        "url_status": data.get("url_status"),
        "threat": data.get("threat"),
        "host": data.get("host"),
    }


def safe_http_probe(start_url: str) -> dict[str, Any]:
    current = start_url
    redirects = 0

    while True:
        if not _valid_url_text(current):
            return {"ok": False, "error": "unsupported_target"}
        try:
            parsed = urlsplit(current)
            port = _PORTS.get(parsed.scheme)
            host = (parsed.hostname or "").removesuffix(".").encode("idna").decode("ascii").lower()
            if (
                port is None
                or parsed.port not in (None, port)
                or parsed.username is not None
                or parsed.netloc.startswith("[")
                or len(host) > 253
                or not all(_DNS_LABEL.fullmatch(label) for label in host.split("."))
            ):
                return {"ok": False, "error": "unsupported_target"}
        except ValueError:
            return {"ok": False, "error": "unsupported_target"}

        try:
            address = _public_probe_address(host, port)
        except OSError:
            return {"ok": False, "error": "dns_error"}
        if address is None:
            return {"ok": False, "error": "non_public_address"}

        target = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=")
        if parsed.query:
            target += "?" + quote(parsed.query, safe="/?%:@!$&'()*+,;=")
        connection = _PinnedProbeConnection(host, port, address, tls=parsed.scheme == "https")
        try:
            connection.request("HEAD", target, headers={"Host": host, "Connection": "close"})
            with connection.getresponse() as response:
                status = response.status
                if status not in _REDIRECTS:
                    content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip()
                    return {
                        "ok": True,
                        "status_code": status,
                        "content_type": content_type[:120] or None,
                        "final_host": host,
                        "redirects": redirects,
                    }
                location = response.getheader("Location")
        except (OSError, http.client.HTTPException):
            return {"ok": False, "error": "connection_failed"}
        finally:
            connection.close()

        if redirects >= _MAX_REDIRECTS:
            return {"ok": False, "error": "redirect_limit"}
        if not location or not _valid_url_text(location):
            return {"ok": False, "error": "invalid_redirect"}
        try:
            current = urljoin(current, location)
        except ValueError:
            return {"ok": False, "error": "invalid_redirect"}
        redirects += 1


def run_live_checks(
    raw_url: str,
    host: str,
    scheme: str,
    *,
    blocklist_meta: dict[str, Any] | None = None,
    use_virustotal: bool = False,
    use_openai: bool = False,
    vt_key: str | None = None,
    openai_key: str | None = None,
    do_probe: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    meta: dict[str, Any] = {}
    if blocklist_meta is not None:
        meta["blocklist"] = blocklist_meta

    key = (os.environ.get("URLHAUS_AUTH_KEY") or "").strip()
    if key:
        uh = query_urlhaus(raw_url, key)
        meta["urlhaus"] = uh
        if uh.get("listed"):
            ref = uh.get("urlhaus_reference") or "URLhaus"
            threat = uh.get("threat") or "malware"
            findings.append(
                {
                    "severity": "high",
                    "code": "urlhaus_listed",
                    "message": f"URL appears in URLhaus ({threat}). See: {ref}",
                    "weight": 70,
                }
            )
    else:
        meta["urlhaus"] = {"checked": False, "reason": "set URLHAUS_AUTH_KEY for URLhaus (free at https://auth.abuse.ch/)"}

    if scheme in ("http", "https"):
        if use_virustotal:
            vt = query_virustotal_url(raw_url, user_key=vt_key)
            meta["virustotal"] = vt
            if vt.get("checked") and not vt.get("error"):
                verdict = vt.get("verdict")
                eng = int(vt.get("engines_flagged") or 0)
                if verdict == "malicious":
                    findings.append(
                        {
                            "severity": "high",
                            "code": "virustotal_malicious",
                            "message": f"VirusTotal: {vt.get('malicious', 0)} engines flagged this URL as malicious.",
                            "weight": 78,
                        }
                    )
                elif verdict == "suspicious" or (eng >= 3 and vt.get("malicious", 0) == 0):
                    findings.append(
                        {
                            "severity": "medium",
                            "code": "virustotal_suspicious",
                            "message": f"VirusTotal: suspicious aggregate score (flagged engines: {eng}).",
                            "weight": 42,
                        }
                    )
        else:
            meta["virustotal"] = {"checked": False, "reason": "disabled (pass virustotal=true)"}

    if scheme in ("http", "https"):
        if use_openai:
            ai = query_openai_url_risk(raw_url, user_key=openai_key)
            meta["openai"] = ai
            if ai.get("checked") and not ai.get("error"):
                risk = ai.get("risk", "benign")
                conf = float(ai.get("confidence") or 0)
                if risk == "malicious" and conf >= 0.45:
                    findings.append(
                        {
                            "severity": "medium",
                            "code": "openai_malicious",
                            "message": f"AI assessment: malicious (confidence {conf:.2f}).",
                            "weight": 32,
                        }
                    )
                elif risk == "suspicious" and conf >= 0.5:
                    findings.append(
                        {
                            "severity": "low",
                            "code": "openai_suspicious",
                            "message": f"AI assessment: suspicious (confidence {conf:.2f}).",
                            "weight": 18,
                        }
                    )
        else:
            meta["openai"] = {"checked": False, "reason": "disabled (pass ai=true); requires OPENAI_API_KEY"}

    urlhaus_listed = bool(meta.get("urlhaus", {}).get("listed"))
    blocklist_hit = bool(meta.get("blocklist", {}).get("hit"))
    vt = meta.get("virustotal") or {}
    vt_flagged = bool(
        vt.get("checked")
        and not vt.get("error")
        and vt.get("verdict") in ("malicious", "suspicious")
    )

    if scheme in ("http", "https"):
        if not do_probe:
            meta["probe"] = {"skipped": True, "reason": "http_probe_disabled (pass live:true for fetch)"}
        elif blocklist_hit or urlhaus_listed or vt_flagged:
            meta["probe"] = {"skipped": True, "reason": "already_flagged_by_reputation"}
        else:
            probe = safe_http_probe(raw_url)
            meta["probe"] = probe
            if probe.get("ok"):
                sc = probe.get("status_code")
                if isinstance(sc, int) and sc >= 500:
                    findings.append(
                        {
                            "severity": "low",
                            "code": "probe_server_error",
                            "message": f"HTTP probe got status {sc} from final URL.",
                            "weight": 5,
                        }
                    )
            else:
                err = probe.get("error")
                if err == "non_public_address":
                    findings.append(
                        {
                            "severity": "medium",
                            "code": "probe_blocked_ssrf",
                            "message": "Live fetch blocked: target resolves to a non-public address.",
                            "weight": 15,
                        }
                    )
                elif err == "dns_error":
                    findings.append(
                        {
                            "severity": "low",
                            "code": "probe_dns_failed",
                            "message": "Live fetch could not resolve the host.",
                            "weight": 4,
                        }
                    )

    return findings, meta
