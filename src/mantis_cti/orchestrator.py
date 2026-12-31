"""
MANTIS-CTI Orchestrator
~~~~~~~~~~~~~~~~~~~~~~~~~
Coordinates the full analysis pipeline:
  1. Text normalisation (unicode, leetspeak deobfuscation)
  2. Artifact extraction (URLs, IPs, CVEs, hashes, onions, crypto, domains)
  3. Encoded string detection (base64, hex) — gated by AnalysisConfig
  4. NLP summarisation — gated by AnalysisConfig.enable_nlp_summary
  5. Named entity recognition — gated by AnalysisConfig.enable_ner
  6. ReAct intent analysis — gated by AnalysisConfig.enable_react_agent
  7. Triage scoring (keyword hits, length confidence)
  8. Semantic modifiers — gated by AnalysisConfig.enable_semantic_mods
  9. ATT&CK mapping — gated by AnalysisConfig.enable_attack_mapping
 10. Steganography analysis on embedded media — gated by AnalysisConfig.enable_steganography

Each step is individually isolated — one module failure never kills a finding.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from mantis_cti.config import get_analysis_config
from mantis_cti.models import CTIFinding, CrawlRecord, NormalizedArtifact, SeedSource
from mantis_cti.modules.analysis.extractors import extract
from mantis_cti.modules.analysis.metadata import extract_page_metadata
from mantis_cti.modules.analysis.nlp_agent import LightweightNLPAuditor
from mantis_cti.modules.analysis.profile import AnalysisProfile
from mantis_cti.modules.analysis.request_response import analyze_crawl_record
from mantis_cti.modules.ingestion.seeds import SeedRegistry
from mantis_cti.modules.mapping.attack import map_to_attack
from mantis_cti.modules.normalization.text import normalize
from mantis_cti.modules.output.stix_taxii import build_bundle, save_bundle
from mantis_cti.modules.triage.scoring import score_artifacts
from mantis_cti.storage.postgres import PostgresStore

logger = logging.getLogger("mantis.orchestrator")


def process_source(
    seed: SeedSource,
    content: str,
    metadata: dict | None = None,
    source_id: int | None = None,
    media_bytes: bytes | None = None,
    analysis_profile: AnalysisProfile | dict | None = None,
) -> CTIFinding:
    """
    Transform raw content into a fully enriched CTI Finding.
    Each analysis step is independently fault-isolated.

    Args:
        seed:        The SeedSource being processed.
        content:     Raw text content from the collector.
        metadata:    Optional pre-collected metadata dict.
        source_id:   DB source ID (may be None for demo runs).
        media_bytes: Optional raw media bytes for steganography/CNN analysis.
    """
    cfg = get_analysis_config()
    profile = AnalysisProfile.from_value(analysis_profile)
    registry = SeedRegistry([seed])
    raw = registry.ingest(seed, content, metadata=metadata)

    # ── Step 1: Text normalisation ──────────────────────────────────────────
    try:
        normalized_result = normalize(raw.content)
        normalized_text = normalized_result.normalized_text
        deobfuscated_text = normalized_result.deobfuscated_text
    except Exception as exc:
        logger.warning(f"Text normalisation failed: {exc} — using raw content")
        normalized_text = raw.content
        deobfuscated_text = normalized_text

    # ── Step 2: Artifact extraction ─────────────────────────────────────────
    try:
        extracted = extract(deobfuscated_text)
    except Exception as exc:
        logger.error(f"Artifact extraction failed: {exc}")
        from mantis_cti.models import ExtractedArtifacts
        extracted = ExtractedArtifacts()

    normalized = NormalizedArtifact(
        raw=raw,
        normalized_text=normalized_text,
        deobfuscated_text=deobfuscated_text,
        extracted=extracted,
    )

    # ── Step 3: NLP Summary + NER ───────────────────────────────────────────
    auditor = LightweightNLPAuditor()
    try:
        summary_result = auditor.summarize(
            normalized,
            allow_model=profile.enabled("nlp_summary", cfg),
        )
        summary = summary_result.summary
    except Exception as exc:
        logger.warning(f"NLP summarisation failed: {exc}")
        summary = f"Intel source: {seed.url} (NLP unavailable)"
        summary_result = None

    ner_entities: list[dict] = []
    ner_result = None
    if profile.enabled("ner", cfg):
        try:
            ner_result = auditor.extract_entities(
                deobfuscated_text,
                allow_model=profile.enabled("ner", cfg),
            )
            ner_entities = list(ner_result.entities)
        except Exception as exc:
            logger.warning(f"NER extraction failed: {exc}")

    # ── Step 4: ReAct intent classification ────────────────────────────────
    intent_analysis: dict = {}
    if profile.enabled("react_agent", cfg):
        try:
            from mantis_cti.modules.analysis.react_agent import ReActTriageAgent
            intent_analysis = ReActTriageAgent().analyze_intent(normalized)
        except Exception as exc:
            logger.warning(f"ReAct agent failed: {exc}")

    # ── Step 5: Triage scoring ──────────────────────────────────────────────
    try:
        assessment = score_artifacts(extracted, deobfuscated_text)
    except Exception as exc:
        logger.error(f"Scoring failed: {exc}")
        from mantis_cti.models import TriageAssessment
        assessment = TriageAssessment(score=0, priority="low", reasons=["scoring_error"])

    # ── Step 6: Semantic modifiers ──────────────────────────────────────────
    if profile.enabled("semantic_mods", cfg):
        try:
            from mantis_cti.modules.analysis.semantic import apply_semantic_modifiers
            assessment = apply_semantic_modifiers(deobfuscated_text, assessment)
        except Exception as exc:
            logger.warning(f"Semantic modifier step failed: {exc}")

    # ── Step 7: ATT&CK mapping ──────────────────────────────────────────────
    mappings = []
    if profile.enabled("attack_mapping", cfg):
        try:
            mappings = map_to_attack(deobfuscated_text, extracted)
        except Exception as exc:
            logger.warning(f"ATT&CK mapping failed: {exc}")

    # ── Step 8: Steganography (media bytes path) ────────────────────────────
    steg_result: dict = {}
    has_media = bool(media_bytes and len(media_bytes) > 64)
    if profile.enabled("steganography", cfg) and has_media:
        try:
            from mantis_cti.modules.analysis.steganography_analyzer import SteganographyAnalyzer
            steg_result = SteganographyAnalyzer().analyze(media_bytes)
            if steg_result.get("is_suspicious"):
                assessment.reasons.append(
                    f"Steganography alert: confidence={steg_result['confidence_score']:.2f}"
                )
                # Boost score slightly if suspicious media was found
                boosted = min(10, assessment.score + 1)
                assessment = assessment.__class__(
                    score=boosted,
                    priority=assessment.priority,
                    reasons=assessment.reasons,
                )
        except Exception as exc:
            logger.warning(f"Steganography analysis failed: {exc}")

    # ── Step 8b: Vision & OCR (media bytes path) ────────────────────────────
    vision_result: dict = {}
    if profile.enabled("cnn_vision", cfg) and has_media:
        try:
            from mantis_cti.modules.analysis.visual_analyzer import get_visual_analyzer
            vision_result = get_visual_analyzer().analyze(media_bytes, allow_model=True)
            if vision_result.get("is_suspicious"):
                assessment.reasons.append(
                    f"Visual CNN alert: {vision_result.get('top_category', 'unknown')} "
                    f"({vision_result.get(vision_result.get('top_category', 'safe'), 0.0):.2f})"
                )
                boosted = min(10, assessment.score + 2)
                assessment = assessment.__class__(
                    score=boosted,
                    priority=assessment.priority,
                    reasons=assessment.reasons,
                )
            
            # Merge OCR text back into context
            ocr_text = vision_result.get("ocr_text", "").strip()
            if ocr_text:
                deobfuscated_text = deobfuscated_text + "\n[OCR Extracted Text]: " + ocr_text
                # Re-run extractors lightly to pick up things found in OCR
                extracted_ocr = extract(ocr_text)
                # Merge lists
                extracted.urls = sorted(list(set(extracted.urls + extracted_ocr.urls)))
                extracted.onion_links = sorted(list(set(extracted.onion_links + extracted_ocr.onion_links)))
                extracted.domains = sorted(list(set(extracted.domains + extracted_ocr.domains)))
                extracted.ip_addresses = sorted(list(set(extracted.ip_addresses + extracted_ocr.ip_addresses)))
                extracted.emails = sorted(list(set(extracted.emails + extracted_ocr.emails)))
                extracted.hashes = sorted(list(set(extracted.hashes + extracted_ocr.hashes)))
                extracted.cves = sorted(list(set(extracted.cves + extracted_ocr.cves)))

        except Exception as exc:
            logger.warning(f"CNN/OCR Vision analysis failed: {exc}")

    # Also scan the HTML content itself as binary for embedded steg patterns
    if profile.enabled("steganography", cfg) and content:
        try:
            from mantis_cti.modules.analysis.steganography_analyzer import SteganographyAnalyzer
            html_bytes = content.encode("utf-8", errors="ignore")
            html_steg = SteganographyAnalyzer().analyze(html_bytes)
            if html_steg.get("onion_links"):
                for onion in html_steg["onion_links"]:
                    if onion not in extracted.onion_links:
                        extracted.onion_links.append(onion)
        except Exception as exc:
            logger.warning(f"HTML binary steg scan failed: {exc}")

    # ── Step 9: Assemble finding metadata ───────────────────────────────────
    extra_metadata: dict = {}
    extra_metadata["analysis_profile"] = profile.to_dict()
    if summary_result:
        extra_metadata["nlp_summary"] = {
            "mode": summary_result.mode,
            "confidence": summary_result.confidence,
            "source_artifact_ref": summary_result.source_artifact_ref,
            "extracted_snippets": summary_result.extracted_snippets,
        }
    if ner_result:
        extra_metadata["ner_result"] = {
            "mode": ner_result.mode,
            "confidence": ner_result.confidence,
            "entity_count": len(ner_result.entities),
        }
    if ner_entities:
        extra_metadata["ner_entities"] = ner_entities
    if intent_analysis:
        extra_metadata["intent_analysis"] = intent_analysis
    if steg_result:
        extra_metadata["steganography"] = steg_result
    if vision_result:
        extra_metadata["visual_analysis"] = vision_result

    return CTIFinding(
        source_id=source_id,
        source_url=seed.url,
        summary=str(summary),
        assessment=assessment,
        artifacts=extracted,
        mappings=mappings,
        analysis_mode=summary_result.mode if summary_result else "heuristic",
        analysis_outputs=extra_metadata,
    )


def demo_pipeline() -> tuple[list[CTIFinding], list[CrawlRecord]]:
    seed = SeedSource(
        url="https://intel.example/forum/thread-1",
        platform_type="surface_web",
        capture_method="manual_seed",
        tags=("demo", "forum"),
    )
    content = (
        "Selling corp login combo dump for portal.admin.example.com and api.portal.admin.example.com. "
        "Contact operator via mail drop test@shadow.example. "
        "CVE-2024-12345 exploit chain confirmed. "
        "Panel at https://portal.admin.example.com/login with hash "
        "44d88612fea8a8f36de82e1278abb02f and BTC bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080. "
        "Selling ransomware builder for 0.5 BTC — mimikatz included."
    )
    finding = process_source(seed, content, metadata={"note": "demo content"})
    record = CrawlRecord(
        source_id=None,
        url=seed.url,
        final_url=seed.url,
        status_code=200,
        content_type="text/plain",
        headers={"x-mantis-source": "demo"},
    )
    rr_analysis = analyze_crawl_record(record)
    metadata = extract_page_metadata(content, "text/html")
    record.headers["x-mantis-signals"] = ",".join(rr_analysis["signals"])
    if metadata:
        record.headers["x-mantis-page-title"] = metadata.get("title", "")
    return [finding], [record]


def main() -> None:
    findings, records = demo_pipeline()
    bundle = build_bundle(findings)
    output_path = Path("output_bundle.json")
    save_bundle(bundle, output_path)
    try:
        store = PostgresStore()
        store.initialize()
        for record in records:
            store.save_crawl_record(record)
        for finding in findings:
            store.save_finding(finding)
    except Exception as exc:
        print(json.dumps({"postgres_persist_error": str(exc)}, indent=2))
    print(json.dumps(bundle.to_dict(), indent=2))


if __name__ == "__main__":
    main()
