"""
MANTIS-CTI NLP Analysis Agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Provides two-tier NLP capability:

  Tier 1 (always available, zero dependencies):
    Signal-based summary — always runs instantly, returns mode="heuristic".

  Tier 2 (requires model download, off by default):
    - DistilBART CNN (sshleifer/distilbart-cnn-12-6) — abstractive summarisation
      ~870 MB disk, ~1.5 GB peak RAM, ~8 s/doc on CPU
    - BERT NER (dslim/bert-base-NER) — named entity extraction
      ~400 MB disk, ~700 MB peak RAM, ~1 s/doc on CPU

Enable via:
  MANTIS_ENABLE_NLP=true    (or PATCH /api/config/analysis {"enable_nlp_summary": true})
  MANTIS_ENABLE_NER=true    (or PATCH /api/config/analysis {"enable_ner": true})

Output contracts
----------------
summarize() → NLPResult
  .summary:           str
  .mode:              "heuristic" | "model_driven"
  .confidence:        float  0.0–1.0
  .extracted_snippets: list[str]   top signal phrases
  .source_artifact_ref: str        which field was used as input

extract_entities() → NERResult
  .entities:   list[{"type": str, "value": str, "score": float}]
  .mode:        "heuristic" | "model_driven"
  .confidence:  float
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from mantis_cti.models import NormalizedArtifact

logger = logging.getLogger("mantis.nlp")

# Module-level model cache (loaded once, reused across requests)
_bart_pipeline: Any = None
_ner_pipeline:  Any = None

_BART_MODEL = "sshleifer/distilbart-cnn-12-6"
_NER_MODEL  = "dslim/bert-base-NER"


# ── Output dataclasses ────────────────────────────────────────────────────────

@dataclass
class NLPResult:
    """
    Summary result from the NLP agent.

    Attributes
    ----------
    summary              Best available summary for the artifact
    mode                 "heuristic" (Tier 1) or "model_driven" (Tier 2 BART)
    confidence           0.0–1.0 — 1.0 = model output, < 0.8 = signal-based estimate
    extracted_snippets   Up to 3 signal phrases that drove the heuristic summary
    source_artifact_ref  Which text field was used: "deobfuscated_text" | "raw_text"
    """
    summary:              str
    mode:                 Literal["heuristic", "model_driven"] = "heuristic"
    confidence:           float = 0.75
    extracted_snippets:   list[str] = field(default_factory=list)
    source_artifact_ref:  str = "deobfuscated_text"

    def __str__(self) -> str:
        return self.summary


@dataclass
class NERResult:
    """
    Named-entity result from the NLP agent.

    Attributes
    ----------
    entities    List of {"type": str, "value": str, "score": float}
    mode        "heuristic" (empty list) or "model_driven" (BERT NER)
    confidence  Average entity score, or 0.0 if no entities
    """
    entities:   list[dict[str, Any]] = field(default_factory=list)
    mode:       Literal["heuristic", "model_driven"] = "heuristic"
    confidence: float = 0.0


# ── Model loading ─────────────────────────────────────────────────────────────

def _get_models_dir() -> Path:
    from mantis_cti.config import get_analysis_config
    cfg = get_analysis_config()
    d = Path(cfg.models_dir)
    d.mkdir(parents=True, exist_ok=True)
    return d


def _load_bart() -> Any | None:
    global _bart_pipeline
    try:
        from mantis_cti.modules.models.registry import assert_model_access
        assert_model_access("distilbart-cnn")
    except Exception as exc:
        _bart_pipeline = None
        logger.info(f"[NLP] DistilBART blocked by Model Registry: {exc}")
        return None
    if _bart_pipeline is not None:
        return _bart_pipeline
    try:
        from transformers import pipeline, AutoTokenizer, AutoModelForSeq2SeqLM
        models_dir = _get_models_dir()
        bart_dir = models_dir / "distilbart-cnn"
        if not (bart_dir / "config.json").exists():
            raise FileNotFoundError(
                f"DistilBART files were not found in {bart_dir}. "
                f"Expected a local config.json; refusing remote fallback."
            )
        logger.info(f"[NLP] Loading DistilBART from local directory {bart_dir}")
        tokenizer = AutoTokenizer.from_pretrained(str(bart_dir), local_files_only=True)
        model = AutoModelForSeq2SeqLM.from_pretrained(str(bart_dir), local_files_only=True)
        try:
            p = pipeline("summarization", model=model, tokenizer=tokenizer, device=-1)
        except Exception:
            def p(text, **kwargs):
                inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=1024)
                outputs = model.generate(
                    inputs["input_ids"],
                    max_length=kwargs.get("max_length", 180),
                    min_length=kwargs.get("min_length", 40),
                )
                return [{"summary_text": tokenizer.decode(outputs[0], skip_special_tokens=True)}]
        _bart_pipeline = p
        logger.info("[NLP] DistilBART loaded successfully.")
        return _bart_pipeline
    except Exception as exc:
        logger.error(f"[NLP] Failed to load DistilBART: {exc}. Using heuristic mode.")
        return None


def _load_ner() -> Any | None:
    global _ner_pipeline
    try:
        from mantis_cti.modules.models.registry import assert_model_access
        assert_model_access("bert-ner")
    except Exception as exc:
        _ner_pipeline = None
        logger.info(f"[NLP] BERT NER blocked by Model Registry: {exc}")
        return None
    if _ner_pipeline is not None:
        return _ner_pipeline
    try:
        from transformers import pipeline, AutoTokenizer, AutoModelForTokenClassification
        models_dir = _get_models_dir()
        ner_dir = models_dir / "bert-ner"
        if not (ner_dir / "config.json").exists():
            raise FileNotFoundError(
                f"BERT NER files were not found in {ner_dir}. "
                f"Expected a local config.json; refusing remote fallback."
            )
        logger.info(f"[NLP] Loading BERT NER from local directory {ner_dir}")
        tokenizer = AutoTokenizer.from_pretrained(str(ner_dir), local_files_only=True)
        model = AutoModelForTokenClassification.from_pretrained(str(ner_dir), local_files_only=True)
        _ner_pipeline = pipeline(
            "ner",
            model=model,
            tokenizer=tokenizer,
            aggregation_strategy="simple",
            device=-1,
        )
        logger.info("[NLP] BERT NER loaded successfully.")
        return _ner_pipeline
    except Exception as exc:
        logger.error(f"[NLP] Failed to load BERT NER: {exc}")
        return None


# ── Tier 1 — heuristic helpers ────────────────────────────────────────────────

def _signal_summary(artifact: NormalizedArtifact) -> tuple[str, list[str]]:
    """
    Tier-1 instant summary — always available, zero model dependencies.
    Returns (summary_string, extracted_snippets).
    """
    signals: list[str] = []
    snippets: list[str] = []
    ex = artifact.extracted

    if ex.cves:
        snip = f"CVE refs: {', '.join(ex.cves[:3])}"
        signals.append(f"references {len(ex.cves)} CVE(s): {', '.join(ex.cves[:3])}")
        snippets.append(snip)
    if ex.hashes:
        snip = f"hash indicators: {len(ex.hashes)}"
        signals.append(f"contains {len(ex.hashes)} hash indicator(s)")
        snippets.append(snip)
    if ex.crypto_addresses:
        snip = "crypto payment addresses present"
        signals.append("contains cryptocurrency payment address(es)")
        snippets.append(snip)
    if ex.credential_terms:
        snip = f"credential terms: {', '.join(ex.credential_terms[:4])}"
        signals.append(f"credential-related terms: {', '.join(ex.credential_terms[:4])}")
        snippets.append(snip)
    if ex.domains:
        signals.append(f"mentions {len(ex.domains)} domain(s): {', '.join(ex.domains[:3])}")
    if ex.onion_links:
        signals.append(f"references {len(ex.onion_links)} .onion link(s)")
    if ex.ip_addresses:
        signals.append(f"contains {len(ex.ip_addresses)} IP address(es)")

    if not signals:
        return "Low-context source with limited explicit CTI signals.", []

    return "Source " + "; ".join(signals) + ".", snippets[:3]


def _bart_summary(text: str, bart: Any) -> str:
    """Run DistilBART abstractive summarisation on truncated text."""
    chunk = text[:1024]
    try:
        result = bart(chunk, max_length=180, min_length=40, do_sample=False, truncation=True)
        return result[0]["summary_text"].strip()
    except Exception as exc:
        logger.warning(f"[NLP] DistilBART inference failed: {exc}")
        return ""


def _run_ner(text: str, ner: Any) -> list[dict[str, Any]]:
    """Run BERT NER on text, return deduplicated entity list."""
    chunk = text[:512]
    try:
        entities = ner(chunk)
        seen: set[tuple] = set()
        results = []
        for ent in entities:
            key = (ent.get("entity_group", ""), ent.get("word", ""))
            if key not in seen:
                seen.add(key)
                results.append({
                    "type":  ent.get("entity_group", "UNKNOWN"),
                    "value": ent.get("word", ""),
                    "score": round(float(ent.get("score", 0)), 3),
                })
        return results
    except Exception as exc:
        logger.warning(f"[NLP] BERT NER inference failed: {exc}")
        return []


# ── Public class ──────────────────────────────────────────────────────────────

class LightweightNLPAuditor:
    """
    Two-tier NLP analysis — always produces a structured NLPResult.
    Promotes to AI-enhanced output (mode="model_driven") when models are available.
    """

    def summarize(self, artifact: NormalizedArtifact, allow_model: bool | None = None) -> NLPResult:
        """
        Return the best available NLPResult for the artifact.

        - Tier 1 always runs first (instant, heuristic).
        - If BART is enabled and loaded, Tier 2 replaces the summary text
          but the heuristic snippets are retained for evidence traceability.
        """
        from mantis_cti.config import get_analysis_config
        cfg = get_analysis_config()

        tier1_text, snippets = _signal_summary(artifact)

        # Determine which text field to use as BART input
        source_ref = "deobfuscated_text"
        raw_obj = getattr(artifact, "raw", None)
        input_text = (
            getattr(artifact, "deobfuscated_text", None)
            or getattr(artifact, "normalized_text", None)
            or getattr(raw_obj, "content", "")
            or getattr(artifact, "raw_text", "")
        )
        if getattr(artifact, "deobfuscated_text", None):
            source_ref = "deobfuscated_text"
        elif getattr(artifact, "normalized_text", None):
            source_ref = "normalized_text"
        else:
            source_ref = "raw_text"

        should_use_model = cfg.enable_nlp_summary if allow_model is None else bool(allow_model)
        if should_use_model:
            bart = _load_bart()
            if bart:
                ai_text = _bart_summary(input_text, bart)
                if ai_text:
                    return NLPResult(
                        summary=f"{ai_text} [{tier1_text}]",
                        mode="model_driven",
                        confidence=0.92,
                        extracted_snippets=snippets,
                        source_artifact_ref=source_ref,
                    )

        # Tier 1 fallback
        return NLPResult(
            summary=tier1_text,
            mode="heuristic",
            confidence=0.75,
            extracted_snippets=snippets,
            source_artifact_ref=source_ref,
        )

    def extract_entities(self, text: str, allow_model: bool | None = None) -> NERResult:
        """
        Run BERT NER if enabled.
        Always returns an NERResult (mode="heuristic" with empty list when disabled).
        """
        from mantis_cti.config import get_analysis_config
        cfg = get_analysis_config()

        should_use_model = cfg.enable_ner if allow_model is None else bool(allow_model)
        if not should_use_model:
            return NERResult(mode="heuristic", confidence=0.0)

        ner = _load_ner()
        if ner is None:
            return NERResult(mode="heuristic", confidence=0.0)

        entities = _run_ner(text, ner)
        avg_confidence = (
            sum(e["score"] for e in entities) / len(entities) if entities else 0.0
        )
        return NERResult(
            entities=entities,
            mode="model_driven",
            confidence=round(avg_confidence, 3),
        )
