"""On disk cache of GitHub responses, keyed by URL, for conditional requests.

How it saves API quota: each cached response keeps the ETag GitHub sent.
The next request for the same URL sends `If-None-Match: <etag>`. If nothing
changed, GitHub answers 304 Not Modified with no body, and an authorised
304 does not count against the rate limit. The cached body is then reused.

Only the URL, the ETag and the response body are stored, never request
headers, so the token never reaches the cache. The cache does hold real
access data (who has access to what), so it lives in the gitignored
.accessguide folder.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class CachedResponse:
    """What is kept for one URL."""

    etag: str
    body: Any
    link: str | None  # Link header, so pagination still works on a 304


class ResponseCache:
    """A folder of small JSON files, one per URL."""

    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def _path(self, url: str) -> Path:
        # Hash the URL so any query string makes a safe file name.
        return self.folder / (hashlib.sha256(url.encode()).hexdigest() + ".json")

    def get(self, url: str) -> CachedResponse | None:
        """Return the cached entry for url, or None."""
        path = self._path(url)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text())
            return CachedResponse(etag=data["etag"], body=data["body"], link=data.get("link"))
        except (ValueError, KeyError):
            # A damaged file is treated as a miss and overwritten later.
            return None

    def put(self, url: str, etag: str, body: Any, link: str | None) -> None:
        """Store or replace the entry for url."""
        self._path(url).write_text(json.dumps({"etag": etag, "body": body, "link": link}))
