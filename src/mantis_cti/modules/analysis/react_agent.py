"""
MANTIS-CTI ReAct Triage Agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Intent-classification and reasoning engine powered by FLAN-T5-Small.

Model: google/flan-t5-small
  - ~300 MB disk, ~600 MB RAM, ~3 s/query on CPU
  - Instruction-following T5 fine-tuned for zero/few-shot reasoning
  - Downloaded to models/flan-t5-small/ on first use
  - 100% offline after download

Enable via: MANTIS_ENABLE_REACT=true
or PATCH /api/config/analysis {"enable_react_agent": true}

When disabled (default), returns a structured result based on
deterministic keyword heuristics — always safe to run.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from mantis_cti.models import NormalizedArtifact

logger = logging.getLogger("mantis.react")

_flan_pipeline = None
_FLAN_MODEL = "google/flan-t5-small"

_PROMPT_TEMPLATE = (
    "You are a cybersecurity threat intelligence analyst.\n"
    "Analyze the following threat intelligence text and answer these questions:\n"
    "1. What is the PRIMARY THREAT (ransomware, phishing, data breach, c2, exploit, unknown)?\n"
    "2. Who is the LIKELY THREAT ACTOR (cybercriminal, nation-state, hacktivist, script-kiddie, unknown)?\n"
    "3. What is the TARGET SECTOR (finance, healthcare, government, education, technology, generic, unknown)?\n"
    "4. What is the URGENCY (critical, high, medium, low)?\n"
    "Answer each question on a new line as: LABEL: value\n"
    "\nText:\n{text}\n"
)

# Deterministic fallback classification without model
_THREAT_KEYWORDS: dict[str, list[str]] = {
    "ransomware": ["ransomware", "ransom", "encrypt files", "decryption key", "lockbit", "cl0p", "hive", "blackcat"],
    "phishing": ["phish", "fake login", "credential harvest", "lure", "spear phish"],
    "data_breach": ["dump", "combo", "password leak", "data leak", "leaked database", "credential dump"],
    "c2": ["botnet", "c2", "beacon", "command and control", "rat", "panel"],
    "exploit": ["exploit", "0day", "rce", "zero day", "cve", "vulnerability"],
    "infostealer": ["stealer", "infostealer", "raccoon", "redline", "vidar", "lumma"],
}

_SECTOR_KEYWORDS: dict[str, list[str]] = {
    "finance": ["bank", "swift", "financial", "payment", "atm", "fintech"],
    "healthcare": ["hospital", "health", "medical", "ehr", "patient"],
    "government": ["government", "military", "ministry", "federal", "defense"],
    "technology": ["saas", "software", "tech company", "developer", "api key"],
    "education": ["university", "school", "student", "education"],
}


def _heuristic_classify(text: str) -> dict[str, Any]:
    """Deterministic keyword-based classification — always available."""
    lowered = text.lower()

    # Threat type
    primary_threat = "unknown"
    threat_confidence = 0.0
    for label, keywords in _THREAT_KEYWORDS.items():
        hits = sum(1 for k in keywords if k in lowered)
        score = hits / len(keywords)
        if score > threat_confidence:
            threat_confidence = score
            primary_threat = label

    # Sector
    target_sector = "generic"
    for sector, keywords in _SECTOR_KEYWORDS.items():
        if any(k in lowered for k in keywords):
            target_sector = sector
            break

    # Urgency from scoring hints
    urgency = "low"
    if any(k in lowered for k in ["0day", "zero day", "critical", "emergency", "wiper"]):
        urgency = "critical"
    elif any(k in lowered for k in ["ransom", "exfil", "active campaign", "selling"]):
        urgency = "high"
    elif any(k in lowered for k in ["exploit", "vulnerability", "compromised"]):
        urgency = "medium"

    return {
        "primary_threat": primary_threat,
        "threat_confidence": round(min(1.0, threat_confidence * 5), 3),
        "threat_actor": "unknown",
        "target_sector": target_sector,
        "urgency": urgency,
        "method": "heuristic",
        "agent_chain_steps": [],
    }


def _parse_flan_output(output: str) -> dict[str, str]:
    """Parse FLAN-T5 numbered answer output into a structured dict."""
    result: dict[str, str] = {}
    for line in output.strip().splitlines():
        if ":" in line:
            key, _, val = line.partition(":")
            result[key.strip().upper().replace(" ", "_")] = val.strip().lower()
    return result


def _get_models_dir() -> Path:
    from mantis_cti.config import get_analysis_config
    return Path(get_analysis_config().models_dir)


def _load_flan() -> Any | None:
    global _flan_pipeline
    if _flan_pipeline is not None:
        return _flan_pipeline
    try:
        from transformers import pipeline, AutoTokenizer, AutoModelForSeq2SeqLM
        flan_dir = _get_models_dir() / "flan-t5-small"
        if not (flan_dir / "config.json").exists():
            raise FileNotFoundError(
                f"FLAN-T5-Small files were not found in {flan_dir}. "
                f"Expected a local config.json; refusing remote fallback."
            )
        logger.info(f"Loading FLAN-T5-Small from local directory {flan_dir}")

        tokenizer = AutoTokenizer.from_pretrained(str(flan_dir), local_files_only=True)
        model = AutoModelForSeq2SeqLM.from_pretrained(str(flan_dir), local_files_only=True)
        
        try:
            p = pipeline("text2text-generation", model=model, tokenizer=tokenizer, device=-1)
        except Exception:
            def p(text, **kwargs):
                inputs = tokenizer(text, return_tensors="pt")
                outputs = model.generate(
                    inputs["input_ids"],
                    max_length=256,
                )
                return [{"generated_text": tokenizer.decode(outputs[0], skip_special_tokens=True)}]
        
        _flan_pipeline = p
        logger.info("FLAN-T5-Small loaded successfully.")
        return _flan_pipeline
    except Exception as exc:
        logger.error(f"Failed to load FLAN-T5-Small: {exc}. Using heuristic fallback.")
        return None


class ReActTriageAgent:
    """
    Intent analysis agent.
    Uses FLAN-T5-Small when enabled, deterministic heuristics otherwise.
    """

    def __init__(self) -> None:
        pass  # All state is module-level for cache persistence

    def analyze_intent(self, artifact: NormalizedArtifact) -> dict[str, Any]:
        """
        Classify threat intent, sector, actor type, and urgency.
        Returns a structured dict regardless of model availability.
        """
        from mantis_cti.config import get_analysis_config
        cfg = get_analysis_config()

        text = artifact.deobfuscated_text
        base = _heuristic_classify(text)

        if not cfg.enable_react_agent:
            return base

        flan = _load_flan()
        if flan is None:
            return base

        try:
            prompt = _PROMPT_TEMPLATE.format(text=text[:1200])
            raw_output = flan(prompt)[0]["generated_text"]
            parsed = _parse_flan_output(raw_output)
            return {
                "primary_threat": parsed.get("PRIMARY_THREAT", base["primary_threat"]),
                "threat_confidence": base["threat_confidence"],
                "threat_actor": parsed.get("LIKELY_THREAT_ACTOR", "unknown"),
                "target_sector": parsed.get("TARGET_SECTOR", base["target_sector"]),
                "urgency": parsed.get("URGENCY", base["urgency"]),
                "method": "flan-t5-small",
                "raw_model_output": raw_output[:400],
                "agent_chain_steps": ["heuristic_pre_filter", "flan_t5_inference"],
            }
        except Exception as exc:
            logger.warning(f"FLAN-T5 inference failed: {exc}. Using heuristic result.")
            return base
