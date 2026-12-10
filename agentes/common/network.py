"""Shared network helpers: offline switch, http(s)-only URL opening and bounded response reading."""
from __future__ import annotations

import os
import urllib.parse
import urllib.request
from typing import Any, Union

DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_ALLOWED_SCHEMES = frozenset({"http", "https"})
_STDLIB_URLOPEN = urllib.request.urlopen


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response body exceeds the allowed byte limit."""


def is_offline() -> bool:
    """AGENTES_OFFLINE=1 (or --offline on the CLI) disables every network lookup."""
    # "si"/"sí" are accepted as well, since some users set the variable in Spanish.
    return os.environ.get("AGENTES_OFFLINE", "").strip().lower() in ("1", "true", "yes", "si", "sí")


def validate_http_url(url: str) -> str:
    """Ensure url uses an http:// or https:// scheme with a non-empty host."""
    if not isinstance(url, str):
        raise ValueError(f"Unsupported or invalid URL: {url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES or not parsed.netloc:
        raise ValueError(
            f"Unsupported or invalid URL scheme in {url!r}: only http:// and https:// are allowed."
        )
    return url


# Python's default urlopen installs FileHandler and FTPHandler, and its HTTPRedirectHandler
# still allows 302 redirects to ftp://. Both the initial URL and every redirect target are
# therefore gated through validate_http_url.
class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks HTTP redirects that switch to non-http(s) schemes such as file:// or ftp://."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_http_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_SAFE_OPENER = urllib.request.build_opener(_SafeRedirectHandler)


def safe_urlopen(req: Union[str, urllib.request.Request], *, timeout: float) -> Any:
    """
    Open an http:// or https:// URL (or Request) with redirect scheme validation.
    Rejects non-http(s) schemes such as file:// or ftp:// before making any request.
    """
    url = req.full_url if isinstance(req, urllib.request.Request) else req
    validate_http_url(url)
    # Honour offline test stubs that swap out urllib.request.urlopen while still enforcing
    # scheme validation above.
    if urllib.request.urlopen is not _STDLIB_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - scheme restricted to http/https above
    return _SAFE_OPENER.open(req, timeout=timeout)


def read_bounded(stream: Any, max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES) -> bytes:
    """Read at most max_bytes from a response stream, raising ResponseTooLargeError if exceeded."""
    # Request one extra byte so an oversized body is detected on chunked or headerless streams
    # without trusting Content-Length.
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ResponseTooLargeError(f"HTTP response exceeds {max_bytes} bytes.")
    return data
