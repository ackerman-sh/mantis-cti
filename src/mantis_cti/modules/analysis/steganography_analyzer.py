"""
MANTIS-CTI Steganography & Binary Media Analyzer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Zero-dependency binary analysis engine. Requires no external libraries.
Detects hidden payloads, embedded commands, and covert channels in media files.

Detection capabilities:
  1. URL / IP extraction from raw binary stream (JPEG, PNG, binary blobs)
  2. JPEG EOF (\\xFF\\xD9) + PNG IEND appended data detection
  3. LSB (Least Significant Bit) anomaly detection in pixel-like byte patterns
  4. GIF comment block (\\x21\\xFE) hidden text extraction
  5. PDF embedded stream + auto-action trigger detection
  6. Null-byte padding pattern analysis
  7. High-entropy region detection (possible encrypted payloads)
  8. PGP / RSA key fingerprint detection in binary context

All analysis is non-destructive. Results are structured with a confidence score.
"""
from __future__ import annotations

import logging
import math
import re
from typing import Any

logger = logging.getLogger("mantis.steg")

# ---------------------------------------------------------------------------
# Compiled binary patterns
# ---------------------------------------------------------------------------

_URL_B = re.compile(rb"https?://[^\s<>\"'{}|\\^`\x00-\x1f]+", re.IGNORECASE)
_IP_B  = re.compile(rb"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
_ONION_B = re.compile(rb"[a-z2-7]{16,56}\.onion", re.IGNORECASE)
_GIF_COMMENT_B = re.compile(rb"\x21\xfe(.{1,255})", re.DOTALL)
_PGP_B = re.compile(rb"-----BEGIN (PGP|RSA|ENCRYPTED)[^-]*-----", re.IGNORECASE)
_PDF_JS_B = re.compile(rb"/AA\s*<<|/OpenAction\s*<<|/JavaScript\s*<<", re.IGNORECASE)
_PDF_EMBED_B = re.compile(rb"/EmbeddedFile\s*<<|/Type\s*/EmbeddedFile", re.IGNORECASE)

# File type markers
_JPEG_SOI = b"\xff\xd8"
_JPEG_EOI = b"\xff\xd9"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_PNG_IEND = b"\x49\x45\x4e\x44\xae\x42\x60\x82"  # IEND chunk
_GIF_MAGIC = b"GIF8"
_PDF_MAGIC = b"%PDF"


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (bits per byte) of a byte sequence."""
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    entropy = 0.0
    total = len(data)
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _detect_lsb_anomaly(data: bytes, sample_size: int = 1024) -> dict[str, Any]:
    """
    Detect LSB steganography by checking if the least-significant bits of
    bytes form non-random patterns. High LSB uniformity indicates hidden data.
    """
    sample = data[:sample_size]
    if len(sample) < 64:
        return {"lsb_anomaly": False, "lsb_entropy": None}
    lsb_bits = bytes(b & 1 for b in sample)
    ones = sum(lsb_bits)
    ratio = ones / len(lsb_bits)
    # Random data: ratio should be ~0.5. Significant deviation = anomaly.
    anomaly = abs(ratio - 0.5) > 0.15
    lsb_entropy = _shannon_entropy(lsb_bits)
    return {
        "lsb_anomaly": anomaly,
        "lsb_ones_ratio": round(ratio, 4),
        "lsb_entropy": round(lsb_entropy, 4),
        "note": "LSB ratio deviated — possible steganographic encoding" if anomaly else "",
    }


def _detect_appended_data(data: bytes) -> dict[str, Any]:
    """Find data appended past standard file EOF markers."""
    appended = b""
    file_type = "unknown"

    if data[:2] == _JPEG_SOI:
        file_type = "jpeg"
        eof_idx = data.rfind(_JPEG_EOI)
        if eof_idx != -1 and eof_idx + 2 < len(data):
            appended = data[eof_idx + 2:]

    elif data[:8] == _PNG_MAGIC:
        file_type = "png"
        eof_idx = data.rfind(_PNG_IEND)
        if eof_idx != -1 and eof_idx + 8 < len(data):
            appended = data[eof_idx + 8:]

    elif data[:4] == _GIF_MAGIC:
        file_type = "gif"
        # GIF trailer: 0x3B
        eof_idx = data.rfind(b"\x3b")
        if eof_idx != -1 and eof_idx + 1 < len(data):
            appended = data[eof_idx + 1:]

    if not appended:
        return {"has_appended_data": False, "appended_bytes": 0, "file_type": file_type}

    printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in appended)
    return {
        "has_appended_data": True,
        "file_type": file_type,
        "appended_bytes": len(appended),
        "appended_entropy": round(_shannon_entropy(appended), 4),
        "appended_preview": printable[:120],
        "appended_hex_head": appended[:16].hex(),
    }


def _extract_gif_comments(data: bytes) -> list[str]:
    """Extract any comment blocks embedded in GIF data."""
    results = []
    for m in _GIF_COMMENT_B.finditer(data):
        comment_data = m.group(1)
        try:
            results.append(comment_data.decode("utf-8", errors="replace"))
        except Exception:
            results.append(comment_data.hex())
    return results


def _detect_pdf_threats(data: bytes) -> dict[str, Any]:
    """Detect dangerous PDF constructs: auto-action JS, embedded files."""
    if _PDF_MAGIC not in data[:10]:
        return {"is_pdf": False}
    return {
        "is_pdf": True,
        "has_auto_action_js": bool(_PDF_JS_B.search(data)),
        "has_embedded_file": bool(_PDF_EMBED_B.search(data)),
    }


def _detect_high_entropy_regions(data: bytes, chunk_size: int = 256) -> list[dict]:
    """Find regions with entropy > 7.5 bits/byte — possible encrypted payloads."""
    high_entropy = []
    for i in range(0, len(data) - chunk_size, chunk_size):
        chunk = data[i : i + chunk_size]
        e = _shannon_entropy(chunk)
        if e >= 7.5:
            high_entropy.append({
                "offset": i,
                "length": chunk_size,
                "entropy": round(e, 4),
                "hex_sample": chunk[:8].hex(),
            })
    return high_entropy[:10]  # cap at 10 regions


# ---------------------------------------------------------------------------
# Main analysis entry-point
# ---------------------------------------------------------------------------

def extract_exif_metadata(image_bytes: bytes) -> dict[str, Any]:
    """
    Deep binary analysis of media/document bytes.

    Returns a structured dict with:
      - latent_urls, latent_ips, onion_links extracted from binary stream
      - appended_data details (past EOF markers)
      - LSB anomaly detection results
      - GIF comment block contents
      - PDF threat construct detection
      - High-entropy region map
      - Overall confidence_score (0.0–1.0)
      - is_suspicious flag for quick triage gating
    """
    logger.info(f"SteganographyAnalyzer: scanning {len(image_bytes):,} bytes")

    # --- String extraction from binary stream ---
    latent_urls = sorted({
        m.group().decode("ascii", errors="ignore")
        for m in _URL_B.finditer(image_bytes)
    })
    latent_ips = sorted({
        m.group().decode("ascii", errors="ignore")
        for m in _IP_B.finditer(image_bytes)
    })
    onion_links = sorted({
        m.group().decode("ascii", errors="ignore")
        for m in _ONION_B.finditer(image_bytes)
    })
    pgp_markers = bool(_PGP_B.search(image_bytes))

    # --- Structural analysis ---
    appended = _detect_appended_data(image_bytes)
    lsb = _detect_lsb_anomaly(image_bytes)
    gif_comments = _extract_gif_comments(image_bytes)
    pdf_threats = _detect_pdf_threats(image_bytes)
    high_entropy = _detect_high_entropy_regions(image_bytes)
    overall_entropy = _shannon_entropy(image_bytes[:4096])

    # --- Confidence scoring ---
    suspicion_score = 0.0
    if latent_urls:           suspicion_score += 0.25
    if latent_ips:            suspicion_score += 0.15
    if onion_links:           suspicion_score += 0.30
    if appended["has_appended_data"]:  suspicion_score += 0.35
    if lsb.get("lsb_anomaly"):        suspicion_score += 0.20
    if gif_comments:                   suspicion_score += 0.15
    if pdf_threats.get("has_auto_action_js"): suspicion_score += 0.40
    if pdf_threats.get("has_embedded_file"):  suspicion_score += 0.25
    if len(high_entropy) >= 3:        suspicion_score += 0.15
    if pgp_markers:                    suspicion_score += 0.10
    confidence_score = min(1.0, suspicion_score)

    result = {
        "bytes_analyzed": len(image_bytes),
        "overall_entropy": round(overall_entropy, 4),
        "latent_urls": latent_urls,
        "latent_ips": latent_ips,
        "onion_links": onion_links,
        "pgp_markers_found": pgp_markers,
        "appended_data": appended,
        "lsb_analysis": lsb,
        "gif_comments": gif_comments,
        "pdf_analysis": pdf_threats,
        "high_entropy_regions": high_entropy,
        "confidence_score": round(confidence_score, 3),
        "is_suspicious": confidence_score >= 0.25,
    }

    if result["is_suspicious"]:
        logger.warning(
            f"⚠ Steganography alert — confidence={confidence_score:.2f} "
            f"({len(latent_urls)} URLs, {len(onion_links)} onions, "
            f"appended={appended['has_appended_data']})"
        )
    return result


class SteganographyAnalyzer:
    """Wrapper class for steganography analysis integration with orchestrator."""

    def analyze(self, media_bytes: bytes) -> dict[str, Any]:
        return extract_exif_metadata(media_bytes)
