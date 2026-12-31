from __future__ import annotations

import re
from html import unescape


TITLE_RE = re.compile(r"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)
META_DESC_RE = re.compile(
    r'<meta[^>]+name=["\']description["\'][^>]+content=["\'](.*?)["\']',
    re.IGNORECASE | re.DOTALL,
)


def extract_page_metadata(content: str, content_type: str) -> dict[str, str]:
    if "html" not in content_type:
        return {}

    metadata: dict[str, str] = {}
    title_match = TITLE_RE.search(content)
    if title_match:
        metadata["title"] = unescape(" ".join(title_match.group(1).split()))
    desc_match = META_DESC_RE.search(content)
    if desc_match:
        metadata["description"] = unescape(" ".join(desc_match.group(1).split()))
    return metadata
