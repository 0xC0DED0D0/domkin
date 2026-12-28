"""HTTPS confirmation channel (Section 7)."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from email.message import Message
from urllib.parse import urlparse

from domkin.dac.records import https_confirmation_url, is_dac_txt, parse_record
from domkin.errors import RecordError

MAX_HTTPS_BYTES = 1024
HTTP_TIMEOUT = 10.0
DEFAULT_FRESHNESS = 3600

FetchFn = Callable[[str], "HttpsFetchResult"]


@dataclass
class HttpsFetchResult:
    url: str
    status: int | None
    body: bytes = b""
    content_type: str | None = None
    cache_control: str | None = None
    error: str | None = None
    kind: str = "ok"  # ok, not-confirmed, temperror, permerror
    freshness: int = DEFAULT_FRESHNESS


def fetch_confirmation(
    confirming: str, token: str, fetch: FetchFn | None = None
) -> HttpsFetchResult:
    """Fetch the HTTPS confirmation resource for *token* at *confirming*."""
    url = https_confirmation_url(confirming, token)
    getter = fetch or fetch_https
    return getter(url)


def interpret_https_result(fetched: HttpsFetchResult) -> tuple[str, str | None, object | None]:
    """Map an HTTPS fetch to (result, error, parsed record or None).

    Result is one of confirmed-candidate (ok record), not-confirmed, temperror,
    or permerror. The caller still examines the confirmation's ``d`` and ``x``.
    """
    if fetched.kind == "temperror":
        return "temperror", fetched.error, None
    if fetched.kind == "permerror":
        return "permerror", fetched.error, None
    if fetched.kind == "not-confirmed" or fetched.status in {404, 410}:
        return "not-confirmed", fetched.error, None
    if fetched.status != 200:
        if fetched.status is not None and fetched.status >= 500:
            return "temperror", fetched.error or f"HTTP {fetched.status}", None
        return "permerror", fetched.error or f"HTTP {fetched.status}", None
    media = _media_type(fetched.content_type)
    if media != "text/plain":
        return "permerror", "HTTPS confirmation media type is not text/plain", None
    if len(fetched.body) > MAX_HTTPS_BYTES:
        return "permerror", "HTTPS confirmation exceeds 1024 octets", None
    try:
        text = _decode_confirmation_body(fetched.body)
    except RecordError as exc:
        return "permerror", str(exc), None
    if not is_dac_txt(text):
        return "permerror", "HTTPS confirmation is not a DAC record", None
    try:
        record = parse_record(text)
    except RecordError as exc:
        return "permerror", str(exc), None
    return "ok", None, record


def fetch_https(url: str) -> HttpsFetchResult:
    """Retrieve an HTTPS confirmation with Section 7.2 restrictions."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return HttpsFetchResult(url=url, status=None, kind="permerror", error="HTTPS only")
    if parsed.port not in {None, 443}:
        return HttpsFetchResult(
            url=url, status=None, kind="permerror", error="HTTPS port must be 443"
        )
    if parsed.username or parsed.password:
        return HttpsFetchResult(
            url=url, status=None, kind="permerror", error="userinfo is not allowed"
        )
    host = parsed.hostname
    path = parsed.path or "/"
    checked = _resolve_global(host)
    if isinstance(checked, str):
        kind = "temperror" if checked.startswith("DNS resolution failed") else "permerror"
        return HttpsFetchResult(url=url, status=None, kind=kind, error=checked)
    ip = checked[0]
    context = ssl.create_default_context()
    conn = _PinnedHTTPSConnection(host, ip, timeout=HTTP_TIMEOUT, context=context)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Accept": "text/plain",
                "Host": host,
                "Connection": "close",
            },
        )
        response = conn.getresponse()
        status = response.status
        content_type = response.getheader("Content-Type")
        cache_control = response.getheader("Cache-Control")
        body = response.read(MAX_HTTPS_BYTES + 1)
    except TimeoutError:
        return HttpsFetchResult(url=url, status=None, kind="temperror", error="timeout")
    except ssl.SSLError as exc:
        return HttpsFetchResult(url=url, status=None, kind="temperror", error=f"TLS failure: {exc}")
    except OSError as exc:
        return HttpsFetchResult(url=url, status=None, kind="temperror", error=str(exc))
    except http.client.HTTPException as exc:
        return HttpsFetchResult(url=url, status=None, kind="temperror", error=str(exc))
    finally:
        conn.close()

    freshness = freshness_lifetime(cache_control)
    if status in {301, 302, 303, 307, 308}:
        return HttpsFetchResult(
            url=url,
            status=status,
            body=body,
            content_type=content_type,
            cache_control=cache_control,
            kind="permerror",
            error=f"HTTP {status} redirect is not followed",
            freshness=freshness,
        )
    if status in {404, 410}:
        return HttpsFetchResult(
            url=url,
            status=status,
            body=body,
            content_type=content_type,
            cache_control=cache_control,
            kind="not-confirmed",
            error=f"HTTP {status}",
            freshness=freshness,
        )
    if status >= 500:
        return HttpsFetchResult(
            url=url,
            status=status,
            body=body,
            content_type=content_type,
            cache_control=cache_control,
            kind="temperror",
            error=f"HTTP {status}",
            freshness=freshness,
        )
    if status != 200:
        return HttpsFetchResult(
            url=url,
            status=status,
            body=body,
            content_type=content_type,
            cache_control=cache_control,
            kind="permerror",
            error=f"HTTP {status}",
            freshness=freshness,
        )
    if len(body) > MAX_HTTPS_BYTES:
        return HttpsFetchResult(
            url=url,
            status=status,
            body=body,
            content_type=content_type,
            cache_control=cache_control,
            kind="permerror",
            error="HTTPS confirmation exceeds 1024 octets",
            freshness=freshness,
        )
    return HttpsFetchResult(
        url=url,
        status=status,
        body=body,
        content_type=content_type,
        cache_control=cache_control,
        kind="ok",
        freshness=freshness,
    )


def freshness_lifetime(cache_control: str | None) -> int:
    if not cache_control:
        return DEFAULT_FRESHNESS
    lowered = cache_control.lower()
    directives = [part.strip() for part in lowered.split(",")]
    names = {part.split("=", 1)[0].strip() for part in directives}
    if "no-store" in names or "no-cache" in names:
        return 0
    for part in directives:
        if part.startswith("max-age="):
            raw = part.split("=", 1)[1].strip().strip('"')
            try:
                return max(0, int(raw))
            except ValueError:
                return DEFAULT_FRESHNESS
    return DEFAULT_FRESHNESS


def _decode_confirmation_body(body: bytes) -> str:
    if body.endswith(b"\r\n"):
        body = body[:-2]
    elif body.endswith(b"\n"):
        body = body[:-1]
    if b"\n" in body or b"\r" in body:
        raise RecordError("HTTPS confirmation contains more than one record")
    try:
        return body.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RecordError("HTTPS confirmation is not ASCII") from exc


def _media_type(content_type: str | None) -> str | None:
    if not content_type:
        return None
    message = Message()
    message["content-type"] = content_type
    main = message.get_content_type()
    return main.lower() if main else None


def _resolve_global(host: str) -> list[str] | str:
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return f"DNS resolution failed: {exc}"
    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return f"unrecognized address {addr}"
        if not ip.is_global:
            return f"address {addr} is not globally reachable"
        if addr not in addresses:
            addresses.append(addr)
    if not addresses:
        return "confirming domain has no globally reachable address"
    return addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a previously checked address while validating the certificate name."""

    def __init__(self, host: str, pinned_ip: str, **kwargs):  # noqa: ANN003
        super().__init__(host, port=443, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, 443), self.timeout)
        context = self._context or ssl.create_default_context()
        self.sock = context.wrap_socket(sock, server_hostname=self.host)
