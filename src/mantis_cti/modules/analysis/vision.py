from __future__ import annotations


class VisionAnalyzer:
    """Reserved interface for OCR and visual CTI extraction.

    The project requires CNN-based visual analysis, but a real OCR/vision stack
    should be selected only after confirming the runtime and model constraints.
    """

    def available(self) -> bool:
        return False
