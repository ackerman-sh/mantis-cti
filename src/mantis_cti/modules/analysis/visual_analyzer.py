"""
MANTIS-CTI CNN Visual Analyzer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Image classification for threat intelligence use cases.

Model: microsoft/resnet-50
  - ~100 MB disk, ~300 MB RAM, ~0.5 s/image on CPU
  - Pre-trained on ImageNet; labels remapped to CTI categories
  - Downloaded to models/resnet-50/ on first use
  - 100% offline after download
  - Requires: Pillow, transformers, torch

Enable via: MANTIS_ENABLE_CNN=true
or PATCH /api/config/analysis {"enable_cnn_vision": true}

When disabled (default), analyze() returns a safe null-result dict.
"""
from __future__ import annotations

import io
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("mantis.vision")

_cnn_pipeline = None
_ocr_reader = None
_RESNET_MODEL = "microsoft/resnet-50"

# ImageNet labels → CTI threat categories mapping
# These labels are known to correlate with threat actor panel UIs and malware screenshots
_CTI_LABEL_MAP: dict[str, str] = {
    "web_site":            "phishing_template",
    "keyboard":            "keylogger_related",
    "computer_keyboard":   "keylogger_related",
    "monitor":             "remote_access_panel",
    "desktop_computer":    "remote_access_panel",
    "screen":              "remote_access_panel",
    "website":             "phishing_template",
    "book_jacket":         "credential_document",
    "envelope":            "credential_document",
    "wallet":              "financial_fraud",
    "credit_card":         "financial_fraud",
    "cash_register":       "financial_fraud",
}

_NEUTRAL_DEFAULT = {
    "phishing_template": 0.0,
    "malware_panel": 0.0,
    "keylogger_related": 0.0,
    "remote_access_panel": 0.0,
    "credential_document": 0.0,
    "financial_fraud": 0.0,
    "safe": 1.0,
    "method": "disabled",
    "model": None,
}


def _get_models_dir() -> Path:
    from mantis_cti.config import get_analysis_config
    models_dir = Path(get_analysis_config().models_dir)
    models_dir.mkdir(parents=True, exist_ok=True)
    return models_dir


def _load_resnet() -> Any | None:
    global _cnn_pipeline
    try:
        from mantis_cti.modules.models.registry import assert_model_access
        assert_model_access("resnet-50")
    except Exception as exc:
        _cnn_pipeline = None
        logger.info(f"ResNet-50 blocked by Model Registry: {exc}")
        return None
    if _cnn_pipeline is not None:
        return _cnn_pipeline
    try:
        from transformers import pipeline, AutoImageProcessor, AutoModelForImageClassification
        resnet_dir = _get_models_dir() / "resnet-50"
        if not (resnet_dir / "config.json").exists():
            raise FileNotFoundError(
                f"ResNet-50 files were not found in {resnet_dir}. "
                f"Expected a local config.json; refusing remote fallback."
            )
        logger.info(f"Loading ResNet-50 from local directory {resnet_dir}")
        processor = AutoImageProcessor.from_pretrained(str(resnet_dir), local_files_only=True)
        model = AutoModelForImageClassification.from_pretrained(str(resnet_dir), local_files_only=True)
        _cnn_pipeline = pipeline(
            "image-classification",
            model=model,
            image_processor=processor,
            device=-1,  # CPU
        )
        logger.info("ResNet-50 loaded successfully.")
        return _cnn_pipeline
    except Exception as exc:
        logger.error(f"Failed to load ResNet-50: {exc}")
        return None


def _load_ocr(allow_download: bool = False) -> Any | None:
    global _ocr_reader
    if _ocr_reader is not None:
        return _ocr_reader
    try:
        import easyocr
        ocr_dir = _get_models_dir() / "easyocr"
        ocr_dir.mkdir(parents=True, exist_ok=True)
        has_detector = any(ocr_dir.rglob("craft_mlt_25k.*"))
        has_recognizer = any(ocr_dir.rglob("english_g2.*")) or any(ocr_dir.rglob("english_g1.*"))
        if not allow_download and not (has_detector and has_recognizer):
            logger.info(
                "EasyOCR local weights are not present under %s; skipping OCR without downloading.",
                ocr_dir,
            )
            return None
        logger.info(
            "Loading EasyOCR from %s%s",
            ocr_dir,
            "" if allow_download else " (offline mode)",
        )
        _ocr_reader = easyocr.Reader(
            ["en"],
            model_storage_directory=str(ocr_dir),
            download_enabled=allow_download,
        )
        logger.info("EasyOCR loaded successfully.")
        return _ocr_reader
    except Exception as exc:
        logger.error(f"Failed to load EasyOCR: {exc}")
        return None


def _bytes_to_image(image_bytes: bytes) -> Any:
    """Convert raw bytes to PIL Image."""
    from PIL import Image
    return Image.open(io.BytesIO(image_bytes)).convert("RGB")


def _map_to_cti_categories(predictions: list[dict]) -> dict[str, float]:
    """Remap ImageNet labels to CTI threat categories."""
    cti_scores: dict[str, float] = {
        "phishing_template": 0.0,
        "malware_panel": 0.0,
        "keylogger_related": 0.0,
        "remote_access_panel": 0.0,
        "credential_document": 0.0,
        "financial_fraud": 0.0,
        "safe": 0.0,
    }

    matched_score = 0.0
    for pred in predictions:
        label = pred.get("label", "").lower().replace(" ", "_")
        score = float(pred.get("score", 0.0))
        cti_cat = _CTI_LABEL_MAP.get(label)
        if cti_cat and cti_cat in cti_scores:
            cti_scores[cti_cat] += score
            matched_score += score

    # Unmatched confidence → safe
    cti_scores["safe"] = max(0.0, 1.0 - matched_score)
    return {k: round(v, 4) for k, v in cti_scores.items()}


class CNNVisualAnalyzer:
    """
    CNN-based image threat analyzer.
    Uses ResNet-50 when enabled, returns null-config dict otherwise.
    """

    def available(self) -> bool:
        from mantis_cti.config import get_analysis_config
        return get_analysis_config().enable_cnn_vision

    def predict_image(
        self,
        image_bytes: bytes,
        allow_model: bool | None = None,
        allow_ocr: bool = True,
    ) -> dict[str, Any]:
        """
        Analyze image bytes.

        Returns:
            dict with CTI category scores (0.0–1.0), method, model name.
        """
        from mantis_cti.config import get_analysis_config
        cfg = get_analysis_config()

        should_use_model = cfg.enable_cnn_vision if allow_model is None else bool(allow_model)
        if not should_use_model:
            return dict(_NEUTRAL_DEFAULT)

        if not image_bytes or len(image_bytes) < 64:
            logger.debug("Image too small for CNN analysis.")
            return dict(_NEUTRAL_DEFAULT)

        extracted_text = ""
        ocr = _load_ocr(allow_download=False) if allow_ocr else None
        if ocr is not None:
            try:
                # EasyOCR handles raw bytes wrapped in io.BytesIO or just the byte array directly
                results = ocr.readtext(image_bytes)
                extracted_text = " ".join([res[1] for res in results])
                if extracted_text:
                    logger.info(f"OCR extracted {len(extracted_text)} characters.")
            except Exception as exc:
                logger.warning(f"OCR failed: {exc}")

        cnn = _load_resnet()
        if cnn is None:
            res = dict(_NEUTRAL_DEFAULT)
            res["ocr_text"] = extracted_text
            return res

        try:
            image = _bytes_to_image(image_bytes)
            predictions = cnn(image)
            category_scores = _map_to_cti_categories(predictions)
            top_category = max(
                (k for k in category_scores if k != "safe"),
                key=lambda k: category_scores[k],
            )
            is_suspicious = category_scores.get(top_category, 0.0) > 0.15
            logger.info(
                f"CNN analysis: top={top_category} "
                f"({category_scores[top_category]:.3f}), "
                f"suspicious={is_suspicious}"
            )
            return {
                **category_scores,
                "top_category": top_category,
                "is_suspicious": is_suspicious,
                "method": f"resnet-50{'+easyocr' if extracted_text else ''}",
                "model": _RESNET_MODEL,
                "ocr_text": extracted_text,
            }
        except Exception as exc:
            logger.warning(f"CNN inference failed: {exc}")
            return dict(_NEUTRAL_DEFAULT)

    # Backward-compatibility alias
    def analyze(
        self,
        image_bytes: bytes,
        allow_model: bool | None = None,
        allow_ocr: bool = True,
    ) -> dict[str, Any]:
        return self.predict_image(image_bytes, allow_model=allow_model, allow_ocr=allow_ocr)


# Module-level singleton
_analyzer_instance: CNNVisualAnalyzer | None = None


def get_visual_analyzer() -> CNNVisualAnalyzer:
    global _analyzer_instance
    if _analyzer_instance is None:
        _analyzer_instance = CNNVisualAnalyzer()
    return _analyzer_instance
