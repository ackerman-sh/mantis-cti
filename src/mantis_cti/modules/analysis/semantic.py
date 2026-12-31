from __future__ import annotations

import re
from mantis_cti.models import TriageAssessment

def apply_semantic_modifiers(text: str, current_assessment: TriageAssessment) -> TriageAssessment:
    """Organic context parsing to weight the triage score.
    For instance, we want to distinguish "selling" an exploit from "disclosing" one.
    """
    lowered = text.lower()
    score_modifier = 0
    reasons = current_assessment.reasons.copy()

    # Rule 1: Sales intent
    if re.search(r"\b(selling|wts|price|buy from me|contact .* to buy)\b", lowered):
        score_modifier += 2
        reasons.append("Detected strong sales intent surrounding artifacts")

    # Rule 2: Disclosure / Educational
    if re.search(r"\b(patch|disclose|research|educational|whitehat)\b", lowered):
        score_modifier -= 1
        reasons.append("Detected possible educational or defensive context")

    new_score = max(0, min(10, current_assessment.score + score_modifier))
    
    # Evaluate new priority bracket
    if new_score >= 8:
        priority = "high"
    elif new_score >= 4:
        priority = "medium"
    else:
        priority = "low"

    return TriageAssessment(score=new_score, priority=priority, reasons=reasons)
