from __future__ import annotations

import re

from mantis_cti.config import ProjectConfig
from mantis_cti.models import ExtractedArtifacts, TriageAssessment


HIGH_SIGNAL_TERMS = {
    "credential": {"credential", "combo", "login", "password", "dump", "leak"},
    "malware": {"payload", "rat", "loader", "stealer", "botnet", "exploit"},
    "sale": {"sell", "selling", "market", "access", "ransom", "initial access"},
}


def score_artifacts(extracted: ExtractedArtifacts, text: str, config: ProjectConfig | None = None) -> TriageAssessment:
    cfg = config or ProjectConfig()
    reasons: list[str] = []
    score = 0
    lowered = text.lower()

    keyword_hits = []
    for term in {term for terms in HIGH_SIGNAL_TERMS.values() for term in terms}:
        pattern = re.compile(rf"\b{re.escape(term)}\b")
        if pattern.search(lowered):
            keyword_hits.append(term)
    keyword_hits = sorted(set(keyword_hits))
    if keyword_hits:
        score += len(keyword_hits) * cfg.triage.keyword
        reasons.append(f"keyword hits: {', '.join(keyword_hits)}")

    if extracted.credential_terms:
        score += len(extracted.credential_terms) * cfg.triage.credential
        reasons.append("credential-related terms present")

    indicator_count = len(extracted.domains) + len(extracted.ip_addresses) + len(extracted.hashes)
    if indicator_count:
        score += min(indicator_count, 3) * cfg.triage.network_indicator
        reasons.append("network or file indicators extracted")

    if extracted.cves:
        score += len(extracted.cves) * cfg.triage.vulnerability
        reasons.append("known vulnerability references present")

    if extracted.crypto_addresses:
        score += min(len(extracted.crypto_addresses), 2) * cfg.triage.crypto
        reasons.append("crypto payment addresses present")

    corroboration = 0
    if extracted.urls and extracted.domains:
        corroboration += 1
    if extracted.cves and (extracted.hashes or extracted.ip_addresses):
        corroboration += 1
    if corroboration:
        score += corroboration * cfg.triage.corroboration
        reasons.append("multi-signal corroboration present")
        
    # 15. Confidence-Weighted Semantic Scaling
    # Penalize very short pages to avoid heuristic false positives
    text_length = len(text.strip())
    confidence_multiplier = min(1.0, text_length / 500.0)
    if indicator_count + len(extracted.cves) + len(extracted.credential_terms) >= 3:
        confidence_multiplier = max(confidence_multiplier, 0.75)
    
    score = int(score * confidence_multiplier)
    if confidence_multiplier < 1.0:
        reasons.append(f"score mathematically penalized down by length weighting ({confidence_multiplier:.2f})")

    final_score = min(score, cfg.max_triage_score)
    if final_score >= 8:
        priority = "high"
    elif final_score >= 4:
        priority = "medium"
    else:
        priority = "low"
    return TriageAssessment(score=final_score, priority=priority, reasons=reasons)
