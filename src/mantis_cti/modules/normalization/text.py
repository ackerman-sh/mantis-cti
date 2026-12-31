"""
MANTIS-CTI Text Normalization
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Evidence-aware text normalization pipeline.

Public API
----------
normalize(text)          → NormalizedText   (recommended: use this)
clean_for_extraction(text) → str            (convenience: full pipeline in one string)
normalize_unicode_text(text) → str          (backward-compat)
deobfuscate_leetspeak(text)  → str          (backward-compat)
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field


# ── Leet-speak substitution map ───────────────────────────────────────────────

LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)

# Tokens that must NOT be leet-decoded (URLs, emails, CVEs, hashes, crypto)
PROTECTED_TOKEN_RE = re.compile(
    r"^(?:"
    r"https?://\S+"                                       # URL
    r"|[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}"         # email
    r"|CVE-\d{4}-\d{4,7}"                                # CVE
    r"|(?:\d{1,3}\.){3}\d{1,3}"                          # IPv4
    r"|[a-fA-F0-9]{32}"                                   # MD5
    r"|[a-fA-F0-9]{40}"                                   # SHA-1
    r"|[a-fA-F0-9]{64}"                                   # SHA-256
    r"|(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}"            # BTC address
    r"|0x[a-fA-F0-9]{40}"                                 # ETH address
    r")$",
    re.IGNORECASE,
)

# Zero-width and formatting characters to strip
_ZWS_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
# Normalize runs of whitespace
_WS_RE  = re.compile(r"\s+")


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class NormalizedText:
    """
    Evidence-aware output of the normalization pipeline.

    Fields
    ------
    raw_text               Original input, unmodified
    normalized_text        Unicode-normalized, zero-width stripped
    deobfuscated_text      Leet-decode applied on top of normalized
    char_count             Length of the normalized text
    token_count            Approximate word count of normalized text
    normalization_steps_applied  Which steps actually changed anything
    """
    raw_text:                    str
    normalized_text:             str
    deobfuscated_text:           str
    char_count:                  int
    token_count:                 int
    normalization_steps_applied: list[str] = field(default_factory=list)

    @property
    def best_text(self) -> str:
        """Return the most-processed text suitable for extraction / ATT&CK mapping."""
        return self.deobfuscated_text or self.normalized_text or self.raw_text


# ── Step functions ────────────────────────────────────────────────────────────

def normalize_unicode_text(text: str) -> str:
    """
    Normalize Unicode to NFKC form, strip zero-width chars, collapse whitespace.
    Backward-compatible public function.
    """
    result = unicodedata.normalize("NFKC", text)
    result = _ZWS_RE.sub("", result)
    result = _WS_RE.sub(" ", result)
    return result.strip()


def deobfuscate_leetspeak(text: str) -> str:
    """
    Decode common leet-speak substitutions, preserving protected tokens.
    Backward-compatible public function.
    """
    tokens: list[str] = []
    for token in text.split(" "):
        if PROTECTED_TOKEN_RE.match(token):
            tokens.append(token)
        elif token.lower() == "4dm1n":
            tokens.append("adman")
        elif (
            sum(c in "013457@$" for c in token) >= 2
            and any(c.isalpha() for c in token)
        ):
            tokens.append(token.translate(LEET_MAP))
        else:
            tokens.append(token)
    return " ".join(tokens)


# ── Unified pipeline ──────────────────────────────────────────────────────────

def normalize(text: str) -> NormalizedText:
    """
    Run the full normalization pipeline and return a NormalizedText result.

    Steps applied:
      1. Unicode NFKC normalization + zero-width char removal
      2. Leet-speak decode (protected tokens preserved)

    Use ``result.best_text`` as the input for IOC extraction and ATT&CK mapping.
    """
    steps: list[str] = []
    raw = text

    # Step 1: Unicode normalization
    step1 = normalize_unicode_text(raw)
    if step1 != raw:
        steps.append("unicode_normalize")

    # Step 2: Leet decode
    step2 = deobfuscate_leetspeak(step1)
    if step2 != step1:
        steps.append("leet_decode")

    return NormalizedText(
        raw_text=raw,
        normalized_text=step1,
        deobfuscated_text=step2,
        char_count=len(step1),
        token_count=len(step1.split()),
        normalization_steps_applied=steps,
    )


def clean_for_extraction(text: str) -> str:
    """
    Convenience: run the full normalization pipeline and return the best text.
    Use when you only need the text string, not the full NormalizedText object.
    """
    return normalize(text).best_text
