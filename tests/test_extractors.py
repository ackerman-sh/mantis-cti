"""
Tests: Extractor Quality Controls
tests/test_extractors.py
"""
from __future__ import annotations

import pytest
from mantis_cti.modules.analysis.extractors import extract
from mantis_cti.modules.utils.validators import (
    filter_hosts, is_valid_hostname, is_valid_onion, is_valid_hash,
    is_valid_email, is_valid_cve,
)


# ── Asset extension denylist ──────────────────────────────────────────────────

class TestAssetExtensionDenylist:
    """JS/CSS/image/font asset filenames must never appear in extracted domains."""

    @pytest.mark.parametrize("text", [
        "loaded from cdn.example.com/jquery.min.js",
        "resource at assets.io/style.chunk.css",
        "image from img.cdn.net/banner.png",
        "font from fonts.test.com/roboto.woff2",
    ])
    def test_asset_urls_not_in_domains(self, text):
        result = extract(text)
        for d in result.domains:
            assert not any(d.endswith(ext) for ext in (".js", ".css", ".png", ".woff2"))

    def test_real_domain_alongside_asset_preserved(self):
        text = "attack infra at malicious.io loaded jquery.js and bootstrap.css"
        result = extract(text)
        # Real domain kept
        assert "malicious.io" in result.domains
        # Asset filenames not in domains
        assert "jquery.js" not in result.domains
        assert "bootstrap.css" not in result.domains


# ── Onion address validation ──────────────────────────────────────────────────

class TestOnionExtraction:
    V3_ONION = "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
    V2_ONION = "expyuzz4wqqyqhjn.onion"

    def test_v3_onion_extracted(self):
        text = f"access the market at http://{self.V3_ONION}/market"
        result = extract(text)
        assert any(self.V3_ONION in link for link in result.onion_links)

    def test_v2_onion_extracted(self):
        text = f"service at {self.V2_ONION}"
        result = extract(text)
        # v2 should be extracted as onion link
        onion_found = any(self.V2_ONION in link for link in result.onion_links)
        # Accept either onion_links or domains depending on extractor implementation
        domain_found = self.V2_ONION in result.domains
        assert onion_found or domain_found

    def test_invalid_onion_not_extracted(self):
        text = "not-an-onion: randomstringthatisntright.onion"
        result = extract(text)
        for link in result.onion_links:
            # Each extracted onion must be structurally valid v2 or v3
            host = link.replace("http://", "").replace("https://", "").split("/")[0]
            assert is_valid_onion(host), f"Invalid onion extracted: {host}"


# ── CVE extraction ────────────────────────────────────────────────────────────

class TestCVEExtraction:
    def test_standard_cve(self):
        result = extract("patch for CVE-2024-44308 released today")
        assert "CVE-2024-44308" in result.cves

    def test_multiple_cves(self):
        result = extract("CVE-2023-1234 and CVE-2024-99999 are being exploited")
        assert "CVE-2023-1234" in result.cves
        assert "CVE-2024-99999" in result.cves

    def test_lowercase_cve_normalized(self):
        result = extract("exploit for cve-2024-12345 in the wild")
        # Should be uppercased in output
        assert any("CVE-2024-12345" in c for c in result.cves)

    def test_no_false_cve_from_numbers(self):
        result = extract("the server version is 2024.1234.5 running on port 443")
        for cve in result.cves:
            assert cve.upper().startswith("CVE-"), f"False CVE extracted: {cve}"

    def test_all_cves_structurally_valid(self):
        result = extract("CVE-2024-12345 and CVE-2023-99999 and badformat CVE-24-123")
        for cve in result.cves:
            assert is_valid_cve(cve), f"Invalid CVE in output: {cve}"


# ── Hash extraction ───────────────────────────────────────────────────────────

class TestHashExtraction:
    MD5    = "d41d8cd98f00b204e9800998ecf8427e"
    SHA1   = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_md5_extracted(self):
        result = extract(f"sample hash: {self.MD5}")
        assert self.MD5 in result.hashes or self.MD5.lower() in result.hashes

    def test_sha256_extracted(self):
        result = extract(f"artifact: {self.SHA256}")
        assert any(h.lower() == self.SHA256.lower() for h in result.hashes)

    def test_all_hashes_structurally_valid(self):
        result = extract(f"malware hashes: {self.MD5} {self.SHA256}")
        for h in result.hashes:
            assert is_valid_hash(h), f"Invalid hash in output: {h}"


# ── IP address extraction ─────────────────────────────────────────────────────

class TestIPExtraction:
    def test_public_ip_extracted(self):
        result = extract("C2 server at 185.220.101.1 port 443")
        assert "185.220.101.1" in result.ip_addresses

    def test_multiple_ips(self):
        result = extract("hosts: 1.2.3.4, 5.6.7.8, 9.10.11.12")
        assert len(result.ip_addresses) >= 3

    def test_no_false_ip_from_version_strings(self):
        result = extract("software version 1.2.3.4.5.6 and OS 10.0.19041")
        # 1.2.3.4 might be a valid-looking IP — but multi-octet version strings
        # like 1.2.3.4.5.6 should not be extracted
        for ip in result.ip_addresses:
            parts = ip.split(".")
            assert len(parts) == 4, f"Non-IPv4 extracted as IP: {ip}"


# ── Email extraction ──────────────────────────────────────────────────────────

class TestEmailExtraction:
    def test_valid_email_extracted(self):
        result = extract("contact the broker at broker@darkforum.net for access")
        assert "broker@darkforum.net" in result.emails or any(
            "broker@darkforum.net" in e for e in result.emails
        )

    def test_all_emails_valid(self):
        result = extract("contact admin@evil.io and support@market.onion.example.com")
        for email in result.emails:
            assert is_valid_email(email), f"Invalid email extracted: {email}"


# ── Credential term extraction ────────────────────────────────────────────────

class TestCredentialTerms:
    def test_credential_terms_detected(self):
        result = extract("fresh combo lists: username:password login credentials database dump")
        assert len(result.credential_terms) > 0

    def test_generic_text_no_cred_terms(self):
        result = extract("weather today is sunny and 25 degrees celsius")
        # Should produce no credential terms
        assert len(result.credential_terms) == 0


# ── Crypto address extraction ─────────────────────────────────────────────────

class TestCryptoExtraction:
    BTC_LEGACY = "1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf"     # Genesis block
    BTC_BECH32 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"

    def test_btc_legacy_extracted(self):
        result = extract(f"send payment to {self.BTC_LEGACY}")
        assert any(self.BTC_LEGACY in addr for addr in result.crypto_addresses)

    def test_extraction_is_deterministic(self):
        text = "CVE-2024-1234 and malware hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        r1 = extract(text)
        r2 = extract(text)
        assert r1.cves == r2.cves
        assert r1.hashes == r2.hashes


# ── Fake hostname filter (asset names treated as domains) ─────────────────────

class TestFakeHostnameFilter:
    @pytest.mark.parametrize("bad_host", [
        "jquery",
        "bootstrap.min",
        "vendor.bundle",
        "main.chunk",
        "app.js",
        "runtime.js",
    ])
    def test_asset_names_not_in_domains(self, bad_host):
        result = extract(f"loading from {bad_host} at {bad_host}.example.com")
        assert bad_host not in result.domains

    def test_real_domains_alongside_assets_kept(self):
        text = ("Loading jquery.js from cdn.darknet.io/jquery.js "
                "and bootstrap.css while C2 at malware-c2.io")
        result = extract(text)
        real_domains = [d for d in result.domains if d in ("cdn.darknet.io", "malware-c2.io")]
        assert len(real_domains) >= 1
