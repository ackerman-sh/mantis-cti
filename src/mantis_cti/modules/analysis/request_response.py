from __future__ import annotations

from mantis_cti.models import CrawlRecord


def analyze_crawl_record(record: CrawlRecord) -> dict[str, object]:
    headers = {key.lower(): value for key, value in record.headers.items()}
    signals: list[str] = []

    if record.status_code >= 500:
        signals.append("server_error")
    elif record.status_code in (401, 403):
        signals.append("restricted_access")
    elif record.status_code in (301, 302, 307, 308):
        signals.append("redirected")

    if "text/html" in record.content_type:
        signals.append("html_content")
    if "server" in headers:
        signals.append("server_header_present")

    return {
        "status_code": record.status_code,
        "content_type": record.content_type,
        "signals": signals,
        "header_keys": sorted(headers.keys()),
    }
