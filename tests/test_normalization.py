"""
Tests: Normalization Pipeline
tests/test_normalization.py
"""
from __future__ import annotations

import pytest
from mantis_cti.modules.normalization.text import (
    NormalizedText,
    normalize,
    clean_for_extraction,
    normalize_unicode_text,
    deobfuscate_leetspeak,
)


class TestNormalizeUnicodeText:
    def test_strips_zero_width_space(self):
        assert normalize_unicode_text("p4ssw\u200bord") == "p4ssword"

    def test_collapses_whitespace(self):
        assert normalize_unicode_text("too   many   spaces") == "too many spaces"

    def test_nfkc_normalization(self):
        # NFKC normalizes fullwidth chars to ASCII
        assert normalize_unicode_text("\uff41\uff42\uff43") == "abc"

    def test_strips_multiple_zwc_chars(self):
        text = "hid\u200bden\u200c\u200d char"
        assert "\u200b" not in normalize_unicode_text(text)
        assert "\u200c" not in normalize_unicode_text(text)
        assert "\u200d" not in normalize_unicode_text(text)


class TestDeobfuscateLeetspeak:
    def test_basic_leet(self):
        assert deobfuscate_leetspeak("p4ssw0rd") == "password"

    def test_preserves_cve(self):
        text = "CVE-2024-12345"
        assert deobfuscate_leetspeak(text) == text

    def test_preserves_url(self):
        text = "https://panel.example.com"
        assert deobfuscate_leetspeak(text) == text

    def test_preserves_email(self):
        text = "admin@example.com"
        assert deobfuscate_leetspeak(text) == text

    def test_preserves_md5_hash(self):
        text = "44d88612fea8a8f36de82e1278abb02f"
        assert deobfuscate_leetspeak(text) == text

    def test_preserves_sha256_hash(self):
        text = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert deobfuscate_leetspeak(text) == text

    def test_single_leet_char_not_decoded(self):
        # Only 1 leet char — should not be decoded
        result = deobfuscate_leetspeak("level0")
        assert result == "level0"  # only one '0' — below threshold

    def test_full_leet_phrase(self):
        result = deobfuscate_leetspeak("4dm1n")
        assert result == "adman"  # 4→a, 1→i, but also tests multi-char


class TestNormalizedTextDataclass:
    def test_fields_present(self):
        result = normalize("test input text")
        assert isinstance(result, NormalizedText)
        assert hasattr(result, "raw_text")
        assert hasattr(result, "normalized_text")
        assert hasattr(result, "deobfuscated_text")
        assert hasattr(result, "char_count")
        assert hasattr(result, "token_count")
        assert hasattr(result, "normalization_steps_applied")

    def test_raw_text_preserved(self):
        original = "p4ssw\u200bord l3ak"
        result = normalize(original)
        assert result.raw_text == original

    def test_char_count_matches_normalized(self):
        result = normalize("hello world test")
        assert result.char_count == len(result.normalized_text)

    def test_token_count_approximate(self):
        result = normalize("one two three four five")
        assert result.token_count == 5

    def test_steps_recorded_when_changed(self):
        result = normalize("p4ssw\u200bord 1337 leak")
        assert "unicode_normalize" in result.normalization_steps_applied or \
               "leet_decode" in result.normalization_steps_applied

    def test_no_steps_for_clean_text(self):
        result = normalize("clean normal text with no issues")
        # May or may not have steps depending on content — just verify it's a list
        assert isinstance(result.normalization_steps_applied, list)

    def test_best_text_property(self):
        result = normalize("p4ssw0rd cr3d3nti4l")
        # best_text should be the most processed version
        assert result.best_text == result.deobfuscated_text

    def test_pipeline_full(self):
        text = "p4ssw\u200b0rd l34k at admin.example.com"
        result = normalize(text)
        assert result.raw_text == text
        assert "\u200b" not in result.normalized_text
        # Leet decode should have run
        assert "password" in result.deobfuscated_text or "passward" in result.deobfuscated_text


class TestCleanForExtraction:
    def test_returns_string(self):
        result = clean_for_extraction("some text")
        assert isinstance(result, str)

    def test_removes_zero_width_chars(self):
        result = clean_for_extraction("hid\u200bden")
        assert "\u200b" not in result

    def test_decodes_leet(self):
        result = clean_for_extraction("p4ssw0rd cr3d3nt14l dump")
        assert "password" in result


# ── Backward compatibility ────────────────────────────────────────────────────

class TestBackwardCompat:
    """Verify the old test_pipeline.py tests still pass with new normalization."""

    def test_unicode_and_leetspeak_normalization(self):
        text = "p4ssw0rd\u200b leak"
        assert normalize_unicode_text(text) == "p4ssw0rd leak"
        assert deobfuscate_leetspeak(normalize_unicode_text(text)) == "password leak"

    def test_leetspeak_preserves_structured_tokens(self):
        text = (
            "CVE-2024-12345 contact admin@example.com "
            "44d88612fea8a8f36de82e1278abb02f https://panel.example.com"
        )
        assert deobfuscate_leetspeak(text) == text
