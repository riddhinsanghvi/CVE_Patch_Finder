"""Small HTTP helper. Failures raise, so nothing can mistake an outage for "no results"."""
import json
import urllib.error
import urllib.request
from urllib.parse import urlparse

MAX_BYTES = 60_000_000


class FetchError(Exception):
    pass


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Blocks redirects to another host or to plain HTTP, so tokens cannot leak."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urlparse(req.full_url), urlparse(newurl)
        if (old.scheme, old.netloc) != (new.scheme, new.netloc):
            raise FetchError(f"redirect to another host refused: {new.netloc}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_SameHostRedirect)


def request(url, headers=None, body=None, timeout=60, method=None):
    data = None if body is None else json.dumps(body).encode()
    all_headers = {"User-Agent": "advisory-pipeline/1.0", **(headers or {})}
    if data is not None:
        all_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=all_headers, method=method)
    try:
        with _opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise FetchError(f"HTTP {exc.code} from {urlparse(url).netloc}") from exc
    except (OSError, ValueError) as exc:
        raise FetchError(f"{type(exc).__name__} from {urlparse(url).netloc}") from exc
    if len(raw) > MAX_BYTES:
        raise FetchError("response too large")
    return raw


def get_json(url, headers=None, body=None, timeout=60, method=None):
    try:
        return json.loads(request(url, headers, body, timeout, method))
    except ValueError as exc:
        raise FetchError(f"invalid JSON from {urlparse(url).netloc}") from exc
