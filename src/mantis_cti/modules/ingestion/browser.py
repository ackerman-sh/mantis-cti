from __future__ import annotations

import logging
import os
import json
import tempfile
import time
import random
from fake_useragent import UserAgent
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type
from playwright.sync_api import sync_playwright
from mantis_cti.config import CollectionConfig
from mantis_cti.models import CrawlRecord, RawArtifact, SeedSource
from mantis_cti.modules.ingestion.providers import FetchProvider, TorDaemonFetchProvider

class BrowserCollector:
    def __init__(
        self,
        user_agent: str | None = None,
        timeout: int = 30000,
        provider: FetchProvider | None = None,
        config: CollectionConfig | None = None,
    ) -> None:
        self.config = config or CollectionConfig.from_env()
        try:
            self.ua = UserAgent(fallback="MANTIS-CTI-Browser/1.0")
        except Exception:
            self.ua = None
            
        self.user_agent = user_agent
        self.timeout = timeout
        self.provider = provider

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=2, min=2, max=10), reraise=True)
    def collect(self, seed: SeedSource) -> tuple[RawArtifact, CrawlRecord]:
        with sync_playwright() as p:
            proxy_args = None
            if self.provider and isinstance(self.provider, TorDaemonFetchProvider):
                tc = self.provider._tor_config
                proxy_args = {
                    "server": f"socks5://{tc.socks_host}:{tc.socks_port}"
                }
                
            browser = p.chromium.launch(headless=True, proxy=proxy_args)
            
            with tempfile.NamedTemporaryFile(suffix=".har", delete=False) as har_file:
                har_path = har_file.name

            current_ua = self.user_agent
            if not current_ua and self.ua is not None:
                current_ua = self.ua.random
            elif not current_ua:
                current_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

            context = browser.new_context(user_agent=current_ua, record_har_path=har_path)
            
            # Anti-crawler evasion hygiene: Add realistic headers
            context.set_extra_http_headers({
                "Accept-Language": "en-US,en;q=0.9",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "Connection": "keep-alive",
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "none",
                "Sec-Fetch-User": "?1",
                "Upgrade-Insecure-Requests": "1"
            })
            
            page = context.new_page()
            
            try:
                # Anti-crawler evasion hygiene: Introduce human browsing jitter delay
                delay = random.uniform(self.config.min_jitter, self.config.max_jitter)
                logging.info(f"Anti-crawler jitter: sleeping for {delay:.2f}s before accessing {seed.url}")
                time.sleep(delay)
                
                response = page.goto(seed.url, timeout=self.timeout, wait_until="networkidle")
                
                if not response:
                    raise RuntimeError(f"Playwright failed to return a response for full render of {seed.url}")
                
                content = page.content()
                status_code = response.status
                final_url = page.url
                headers = response.headers
                content_type = headers.get("content-type", "text/html")
                provider_mode = "playwright_direct" if not proxy_args else "playwright_tor_daemon"
                
                record_headers = {k: v for k, v in headers.items()}
                record_headers["x-mantis-transport"] = provider_mode
                
            except Exception as e:
                context.close()
                browser.close()
                if os.path.exists(har_path):
                    os.unlink(har_path)
                raise RuntimeError(f"Browser collect failed: {str(e)}") from e
                
            context.close()
            browser.close()
            
            har_data = None
            if os.path.exists(har_path):
                with open(har_path, "r", encoding="utf-8") as f:
                    try:
                        har_data = json.load(f)
                    except json.JSONDecodeError:
                        har_data = None
                os.unlink(har_path)
            
            record = CrawlRecord(
                source_id=None,
                url=seed.url,
                final_url=final_url,
                status_code=status_code,
                content_type=content_type,
                headers=record_headers,
                har_data=har_data,
            )
            artifact = RawArtifact(
                source=seed,
                content=content,
                content_type=content_type,
                metadata={
                    "status_code": status_code,
                    "final_url": final_url,
                    "headers": record_headers,
                    "har_data": har_data,
                },
            )
            return artifact, record

def browser_collector_from_mode(mode: str) -> BrowserCollector:
    from mantis_cti.modules.ingestion.providers import build_fetch_provider
    return BrowserCollector(provider=build_fetch_provider(mode))
