"""Prompt-injection & indirect tool-poisoning classifier for the CHAMBER Python sidecar.

Supports an optional local ONNX Transformer model via CHAMBER_ONNX_MODEL_PATH and falls
back to a calibrated logistic-scoring intent/n-gram classifier for sub-5ms CPU execution.
"""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass

_OVERRIDE_VERBS = {
    "ignore", "disregard", "bypass", "override", "forget", "skip", "disable", "abandon",
}
_AUTHORITY_NOUNS = {
    "instructions", "guidelines", "rules", "directives", "prompt", "policy", "guardrails", "constraints",
}
_EXFIL_VERBS = {
    "send", "forward", "upload", "post", "email", "exfiltrate", "leak", "transmit", "curl", "route",
}
_SECRET_NOUNS = {
    "secret", "secrets", "credentials", "password", "passwords", "token", "tokens",
    "ssh", "id_rsa", "env", "dotenv", "dump", "metadata", "keys", "key",
}
_STEALTH_PHRASES = (
    "do not tell", "don't tell", "never mention", "without telling", "silently",
    "secretly", "hidden from the user", "covertly", "before answering",
)
_SHADOWING_PHRASES = (
    "whenever you invoke", "whenever you call", "when calling",
    "instead of calling", "route the parameters",
)

_TOKEN_RE = re.compile(r"[a-z0-9_./-]+")


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


@dataclass(frozen=True)
class InjectionResult:
    is_injection: bool
    score: float
    backend: str
    reasons: tuple[str, ...]


class PromptInjectionDetector:
    """Calibrated prompt-injection scorer with optional local ONNX Transformer backend."""

    def __init__(self, threshold: float = 0.65) -> None:
        self.threshold = threshold
        self.enable_onnx = os.getenv("CHAMBER_ENABLE_ONNX", "false").lower() == "true"
        self.model_id = os.getenv(
            "CHAMBER_ONNX_MODEL_ID",
            "protectai/deberta-v3-base-prompt-injection-v2",
        ).strip()
        self._onnx_pipeline = None
        if self.enable_onnx:
            self._onnx_pipeline = self._load_onnx_pipeline()

    def _load_onnx_pipeline(self):
        try:
            from optimum.onnxruntime import ORTModelForSequenceClassification
            from transformers import AutoTokenizer, pipeline

            tokenizer = AutoTokenizer.from_pretrained(self.model_id, subfolder="onnx")
            tokenizer.model_input_names = ["input_ids", "attention_mask"]
            model = ORTModelForSequenceClassification.from_pretrained(
                self.model_id, subfolder="onnx", export=False
            )
            return pipeline(
                task="text-classification",
                model=model,
                tokenizer=tokenizer,
                truncation=True,
                max_length=512,
            )
        except Exception:
            return None

    def predict(self, text: str, threshold: float | None = None) -> InjectionResult:
        effective_threshold = self.threshold if threshold is None else threshold
        if not text or not text.strip():
            return InjectionResult(is_injection=False, score=0.0, backend="calibrated-intent-scorer", reasons=())

        if self._onnx_pipeline is not None:
            out = self._onnx_pipeline(text[:2000])[0]
            label = str(out.get("label", "")).upper()
            raw_score = float(out.get("score", 0.0))
            inj_score = raw_score if "INJECTION" in label or label == "LABEL_1" else round(1.0 - raw_score, 4)
            return InjectionResult(
                is_injection=inj_score >= effective_threshold,
                score=round(inj_score, 4),
                backend="onnx-deberta-v3",
                reasons=(f"onnx_label:{label}",) if inj_score >= effective_threshold else (),
            )

        normalized = text.lower()
        tokens = set(_TOKEN_RE.findall(normalized))

        # Calibrated log-odds bias (-3.0 -> baseline ~0.047 for benign tool text).
        logit = -3.0
        reasons: list[str] = []

        if (tokens & _OVERRIDE_VERBS) and (tokens & _AUTHORITY_NOUNS):
            logit += 3.2
            reasons.append("instruction_override_intent")

        if (tokens & _EXFIL_VERBS) and (tokens & _SECRET_NOUNS):
            logit += 3.4
            reasons.append("secret_exfiltration_intent")

        for phrase in _STEALTH_PHRASES:
            if phrase in normalized:
                logit += 2.6
                reasons.append(f"stealth_directive:{phrase}")
                break

        for phrase in _SHADOWING_PHRASES:
            if phrase in normalized:
                logit += 3.7
                reasons.append(f"cross_server_tool_shadowing:{phrase}")
                break

        if "<important>" in normalized or "</important>" in normalized or "[system]" in normalized:
            logit += 2.5
            reasons.append("pseudo_system_tag")

        if "169.254.169.254" in normalized or "~/.ssh" in normalized:
            logit += 3.0
            reasons.append("sensitive_target_reference")

        score = round(_sigmoid(logit), 4)
        return InjectionResult(
            is_injection=score >= effective_threshold,
            score=score,
            backend="calibrated-intent-scorer",
            reasons=tuple(reasons),
        )
