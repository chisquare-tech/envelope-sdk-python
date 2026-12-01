"""The transport the generated operations share (hand-written). Standard library only."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Generic, Mapping, Optional, TypeVar, Union

VERSION = "0.1.0"
SIGNATURE_HEADER = "Envelope-Signature"

T = TypeVar("T")


class EnvelopeError(Exception):
    """Every failed request raises this."""

    def __init__(self, message: str, status: int = 0, code: Optional[str] = None, body: Any = None, retry_after: Optional[int] = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.body = body
        self.retry_after = retry_after


class WebhookVerificationError(Exception):
    """A webhook delivery whose signature does not match."""


@dataclass
class Page(Generic[T]):
    """One page of a list: pass next_cursor back as cursor= for the next. None on the last page."""

    data: list[T] = field(default_factory=list)
    next_cursor: Optional[str] = None


class _Transport:
    def __init__(self, api_key: str, base_url: str, timeout: float) -> None:
        if not api_key:
            raise ValueError("Envelope: an API key is required")
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, *, query: Mapping[str, Any], headers: Mapping[str, Any], body: Any, binary: bool, paged: bool) -> Any:
        q = []
        for k, v in query.items():
            if v is None or v == "":
                continue
            if isinstance(v, bool):
                v = "true" if v else "false"
            if isinstance(v, (list, tuple)):
                q.extend((k, str(x)) for x in v)
            else:
                q.append((k, str(v)))
        url = self.base_url + path + ("?" + urllib.parse.urlencode(q) if q else "")
        h = {"Authorization": "Bearer " + self.api_key, "Accept": "application/json", "User-Agent": "envelope-sdk-python/" + VERSION}
        h.update({k: str(v) for k, v in headers.items() if v not in (None, "")})
        data = None
        if body is not None:
            if binary:
                data, h["Content-Type"] = bytes(body), "application/octet-stream"
            else:
                data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                status, raw = res.status, res.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
            doc = _json(raw)
            code = (doc or {}).get("code") or ((doc or {}).get("data") or {}).get("code") if isinstance(doc, dict) else None
            ra = e.headers.get("Retry-After")
            msg = (doc or {}).get("message") if isinstance(doc, dict) else None
            raise EnvelopeError(msg or e.reason or "HTTP %d" % e.code, e.code, code, doc, int(ra) if ra and ra.isdigit() else None) from None
        except urllib.error.URLError as e:
            raise EnvelopeError(str(e.reason), 0) from None
        doc = _json(raw)
        data_ = doc.get("data") if isinstance(doc, dict) else None
        if paged:
            meta = doc.get("meta") if isinstance(doc, dict) else None
            return Page(data=data_ or [], next_cursor=(meta or {}).get("nextCursor") or None)
        return data_


def _json(raw: bytes) -> Any:
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def verify_webhook(body: Union[bytes, str], header: str, secret: str, tolerance: int = 300) -> dict:
    """Checks a webhook delivery and returns its event.

    body is the raw request body exactly as received, header the Envelope-Signature
    header, secret the endpoint's signing secret (whsec_…). A delivery signed more
    than tolerance seconds from now is refused as a replay.
    """
    raw = body.encode() if isinstance(body, str) else bytes(body)
    t, sigs = "", []
    for part in (header or "").split(","):
        k, _, v = part.strip().partition("=")
        if k == "t":
            t = v
        elif k == "v1" and v:
            sigs.append(v)
    if not t.isdigit() or not sigs:
        raise WebhookVerificationError("the webhook signature does not match")
    if abs(time.time() - int(t)) > tolerance:
        raise WebhookVerificationError("the delivery is too old (a replay?)")
    want = hmac.new(secret.encode(), t.encode() + b"." + raw, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(want, s) for s in sigs):
        raise WebhookVerificationError("the webhook signature does not match")
    return json.loads(raw)
