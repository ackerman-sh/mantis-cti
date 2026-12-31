"""
Tests: Shared Validator Utilities
tests/test_validators.py
"""
from __future__ import annotations

import pytest
from mantis_cti.modules.utils.validators import (
    is_ipv4,
    is_valid_onion_v2,
    is_valid_onion_v3,
    is_valid_onion,
    is_valid_hostname,
    is_valid_domain,
    is_valid_email,
    is_valid_md5,
    is_valid_sha1,
    is_valid_sha256,
    is_valid_hash,
    is_valid_cve,
    filter_hosts,
    filter_onions,
    filter_hashes,
    filter_emails,
    filter_cves,
)


# ── IPv4 ──────────────────────────────────────────────────────────────────────

class TestIPv4:
    def test_valid_ip(self):
        assert is_ipv4("1.2.3.4")
        assert is_ipv4("192.168.1.1")
        assert is_ipv4("255.255.255.255")

    def test_invalid_ip(self):
        assert not is_ipv4("256.0.0.1")
        assert not is_ipv4("not-an-ip")
        assert not is_ipv4("evil.example.com")

    def test_localhost(self):
        assert is_ipv4("127.0.0.1")


# ── Onion validators ──────────────────────────────────────────────────────────

class TestOnionValidators:
    # v2 = exactly 16 base32 chars + .onion
    V2_VALID   = "expyuzz4wqqyqhjn.onion"
    V2_SHORT   = "expyuzz4wqqyqhj.onion"   # 15 chars
    V2_LONG    = "expyuzz4wqqyqhjnn.onion"  # 17 chars

    # v3 = exactly 56 base32 chars + .onion
    V3_VALID   = "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
    V3_SHORT   = "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csy.onion"  # 55

    def test_v2_valid(self):
        assert is_valid_onion_v2(self.V2_VALID)

    def test_v2_short_fails(self):
        assert not is_valid_onion_v2(self.V2_SHORT)

    def test_v2_long_fails(self):
        assert not is_valid_onion_v2(self.V2_LONG)

    def test_v3_valid(self):
        assert is_valid_onion_v3(self.V3_VALID)

    def test_v3_short_fails(self):
        assert not is_valid_onion_v3(self.V3_SHORT)

    def test_combined_accepts_both(self):
        assert is_valid_onion(self.V2_VALID)
        assert is_valid_onion(self.V3_VALID)

    def test_combined_rejects_random(self):
        assert not is_valid_onion("notanonion.onion")
        assert not is_valid_onion("evil.example.com")

    def test_case_insensitive(self):
        assert is_valid_onion(self.V3_VALID.upper())


# ── Hostname / Domain validators ──────────────────────────────────────────────

class TestHostnameValidation:
    def test_valid_fqdn(self):
        assert is_valid_hostname("evil.example.com")
        assert is_valid_hostname("api.darkmarket.io")
        assert is_valid_hostname("forum.hackingforum.net")

    def test_ip_rejected(self):
        assert not is_valid_hostname("1.2.3.4")
        assert not is_valid_hostname("192.168.1.1")

    def test_onion_rejected(self):
        # Onions are not valid hostnames (they have their own validator)
        assert not is_valid_hostname("juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion")

    def test_single_label_rejected(self):
        assert not is_valid_hostname("localhost")
        assert not is_valid_hostname("admin")
        assert not is_valid_hostname("intranet")

    def test_internal_labels_rejected(self):
        assert not is_valid_hostname("server.local")
        assert not is_valid_hostname("host.internal")
        assert not is_valid_hostname("app.corp")

    def test_asset_extensions_rejected(self):
        assert not is_valid_hostname("jquery.min")
        assert not is_valid_hostname("app.js")
        assert not is_valid_hostname("style.css")

    def test_asset_library_names_rejected(self):
        assert not is_valid_hostname("jquery.com")     # known asset name as SLD
        assert not is_valid_hostname("bootstrap.com")
        assert not is_valid_hostname("webpack.org")

    def test_too_long_rejected(self):
        # > 253 chars
        long_host = "a" * 250 + ".com"
        assert not is_valid_hostname(long_host)

    def test_valid_tld_required(self):
        assert not is_valid_hostname("nodot")
        assert not is_valid_hostname("badtld.12345")

    def test_is_valid_domain_alias(self):
        assert is_valid_domain("evil.example.com") == is_valid_hostname("evil.example.com")


# ── Email ─────────────────────────────────────────────────────────────────────

class TestEmailValidation:
    def test_valid_emails(self):
        assert is_valid_email("user@example.com")
        assert is_valid_email("admin+tag@darkforum.net")
        assert is_valid_email("a.b.c@sub.domain.io")

    def test_no_at_sign(self):
        assert not is_valid_email("notanemail")

    def test_missing_domain(self):
        assert not is_valid_email("user@")

    def test_missing_tld(self):
        assert not is_valid_email("user@domain")


# ── Hash validators ───────────────────────────────────────────────────────────

class TestHashValidation:
    MD5    = "d41d8cd98f00b204e9800998ecf8427e"
    SHA1   = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_md5_valid(self):
        assert is_valid_md5(self.MD5)

    def test_sha1_valid(self):
        assert is_valid_sha1(self.SHA1)

    def test_sha256_valid(self):
        assert is_valid_sha256(self.SHA256)

    def test_combined(self):
        assert is_valid_hash(self.MD5)
        assert is_valid_hash(self.SHA1)
        assert is_valid_hash(self.SHA256)

    def test_wrong_length(self):
        assert not is_valid_hash("d41d8cd98f00b204")  # too short
        assert not is_valid_hash("z" * 64)             # non-hex chars

    def test_uppercase_accepted(self):
        assert is_valid_md5(self.MD5.upper())


# ── CVE validator ─────────────────────────────────────────────────────────────

class TestCVEValidation:
    def test_valid_cves(self):
        assert is_valid_cve("CVE-2024-12345")
        assert is_valid_cve("CVE-2023-1234")
        assert is_valid_cve("CVE-2020-1234567")

    def test_case_insensitive(self):
        assert is_valid_cve("cve-2024-12345")

    def test_malformed(self):
        assert not is_valid_cve("CVE-24-1234")       # 2-digit year
        assert not is_valid_cve("CVE-2024-123")      # too few digits
        assert not is_valid_cve("CVSS-2024-12345")   # wrong prefix
        assert not is_valid_cve("not a cve")


# ── Batch filter helpers ──────────────────────────────────────────────────────

class TestFilterHelpers:
    def test_filter_hosts_removes_assets(self):
        raw = ["evil.example.com", "jquery.min.js", "bootstrap.css", "api.darknet.io"]
        result = filter_hosts(raw)
        # JS/CSS names should be filtered; real domains kept
        assert "evil.example.com" in result
        assert "api.darknet.io" in result
        # Asset-like names gone
        for r in result:
            assert ".js" not in r and ".css" not in r

    def test_filter_hosts_deduplicates(self):
        raw = ["evil.example.com", "evil.example.com", "  EVIL.EXAMPLE.COM  "]
        result = filter_hosts(raw)
        assert result.count("evil.example.com") == 1

    def test_filter_onions_accepts_valid(self):
        onions = [
            "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion",
            "expyuzz4wqqyqhjn.onion",
        ]
        result = filter_onions(onions)
        assert len(result) == 2

    def test_filter_onions_rejects_junk(self):
        result = filter_onions(["notreal.onion", "short.onion"])
        assert len(result) == 0

    def test_filter_hashes_accepts_valid(self):
        hashes = [
            "d41d8cd98f00b204e9800998ecf8427e",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ]
        result = filter_hashes(hashes)
        assert len(result) == 2

    def test_filter_emails_removes_invalid(self):
        emails = ["good@example.com", "bad@", "notanemail", "also.good@darknet.io"]
        result = filter_emails(emails)
        assert "good@example.com" in result
        assert "also.good@darknet.io" in result
        assert len(result) == 2

    def test_filter_cves_deduplicates_and_uppercases(self):
        cves = ["CVE-2024-1234", "cve-2024-1234", "CVE-2023-5678", "bad-cve"]
        result = filter_cves(cves)
        assert result == ["CVE-2023-5678", "CVE-2024-1234"]  # sorted

    def test_filter_onions_handles_full_urls(self):
        urls = ["http://expyuzz4wqqyqhjn.onion/page", "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/"]
        result = filter_onions(urls)
        assert len(result) == 2
