import logging
from typing import Text
from mantis_cti.config import SafetyConfig

logger = logging.getLogger(__name__)

def safety_filter(text: Text, config: SafetyConfig | None = None) -> bool:
    """
    Returns True if the text is safe to process (no illegal strings detected).
    Returns False if blocked patterns are found.
    """
    cfg = config or SafetyConfig.from_env()
    lowered = text.lower()
    for word in cfg.blocked_patterns:
        if word in lowered:
            logger.warning(f"Safety Filter Triggered! Found blocked pattern: '{word}'")
            return False
    return True

def detect_language(text: Text) -> str:
    """
    Returns standard ISO language code.
    Fallback to 'unknown' if detection fails or is missing dependencies.
    """
    # Only try to detect language if there is significant text
    if not text or len(text.strip()) < 10:
        return "unknown"
        
    try:
        from langdetect import detect
        return detect(text)
    except Exception:
        return "unknown"
