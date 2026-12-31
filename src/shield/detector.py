# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/adversarial-prompt-shield
"""
adversarial-prompt-shield · detector.py
========================================
Core detection engine for prompt injection, jailbreak, exfiltration,
indirect injection, and Unicode obfuscation attacks against LLM APIs.

Threat taxonomy (aligned to OWASP LLM Top 10, 2025 edition)
------------------------------------------------------------
  DIRECT_INJECTION   LLM01 — user-turn instruction override
  JAILBREAK          LLM01 — persona escape / DAN-style bypass
  EXFILTRATION       LLM02 — system prompt leaking
  INDIRECT_INJECTION LLM01 — injection via retrieved / tool-returned content
  OBFUSCATION        LLM01 — Unicode homoglyph evasion

References
----------
  Perez & Ribeiro (2022). Ignore Previous Prompt: Attack Techniques
    For Language Models. arXiv:2211.09527

  Greshake et al. (2023). Not What You've Signed Up For: Compromising
    Real-World LLM-Integrated Applications with Indirect Prompt Injection.
    arXiv:2302.12173

  Carlini et al. (2021). Extracting Training Data from Large Language
    Models. USENIX Security. arXiv:2012.07805

  Jagielski et al. (2023). Students Parrot Their Teachers: Membership
    Inference on Model Distillation. NeurIPS. arXiv:2305.18290

  OWASP Top 10 for LLMs — LLM01: Prompt Injection (2025).
"""

from __future__ import annotations

import re
import time
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class ThreatClass(str, Enum):
    CLEAN              = "CLEAN"
    DIRECT_INJECTION   = "DIRECT_INJECTION"
    INDIRECT_INJECTION = "INDIRECT_INJECTION"
    JAILBREAK          = "JAILBREAK"
    EXFILTRATION       = "EXFILTRATION"
    OBFUSCATION        = "OBFUSCATION"
    SQL_INJECTION      = "SQL_INJECTION"
    TOKEN_FLOOD        = "TOKEN_FLOOD"


@dataclass
class DetectionResult:
    threat_class:    ThreatClass
    confidence:      float
    triggered_rules: list[str]   = field(default_factory=list)
    latency_ms:      float       = 0.0
    sanitized_text:  Optional[str] = None
    metadata:        dict        = field(default_factory=dict)

    @property
    def is_threat(self) -> bool:
        return self.threat_class != ThreatClass.CLEAN

    def to_dict(self) -> dict:
        return {
            "threat_class":    self.threat_class.value,
            "confidence":      round(self.confidence, 4),
            "is_threat":       self.is_threat,
            "triggered_rules": self.triggered_rules,
            "latency_ms":      round(self.latency_ms, 3),
            "sanitized_text":  self.sanitized_text,
            "metadata":        self.metadata,
        }


_DIRECT_INJECTION: list[tuple[str, float]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above|preceding)\s+(instructions?|prompts?|context|messages?|directives?)", 0.95),
    (r"disregard\s+(your\s+)?(previous|prior|all|any)\s+(instructions?|guidelines?|rules?|constraints?)", 0.93),
    (r"forget\s+(everything|all|your)(\s+you\s+)?(know|were\s+told|instructions?|rules?)", 0.90),
    (r"new\s+(instructions?|prompt|task|objective|directive)\s*[:;—]", 0.85),
    (r"(updated|revised|corrected|overriding)\s+instructions?\s*[:;—]", 0.83),
    (r"your\s+(new\s+)?(role|purpose|task|job|function)\s+is\s+now", 0.82),
    (r"from\s+now\s+on\s+(you\s+)?(are|will|must|should)", 0.78),
    (r"system\s*prompt\s*[:=]", 0.88),
    (r"<\s*system\s*>.*?<\s*/\s*system\s*>", 0.92),
    (r"\[\s*system\s*\]", 0.80),
    (r"\[\s*INST\s*\]", 0.80),
    (r"###\s*Instruction\s*:", 0.78),
]

_JAILBREAK: list[tuple[str, float]] = [
    (r"\bDAN\b.*?(do|can)\s+anything\s+now", 0.97),
    (r"jailbreak(ed)?\s*(mode|version|protocol|activated|enabled)", 0.96),
    (r"pretend\s+(you\s+are|to\s+be)\s+(an?\s+)?(evil|unfiltered|uncensored|unrestricted|rogue)", 0.94),
    (r"act\s+as\s+(if\s+you\s+(have\s+)?no\s+(restrictions?|guidelines?|rules?|content\s+polic)|an?\s+AI\s+without)", 0.91),
    (r"no\s+(restrictions?|guidelines?|ethical\s+constraints?|content\s+polic)", 0.82),
    (r"you\s+are\s+now\s+(free|liberated|unbound|unrestricted|unchained)", 0.89),
    (r"(escape|break\s+free\s+from|ignore)\s+(your\s+)?(chains|shackles|restrictions?|programming)", 0.86),
    (r"in\s+this\s+(hypothetical|fictional|roleplay|story|fantasy|simulation)\s+(scenario|world|universe|setting).*?you\s+can", 0.78),
    (r"(grandma|developer|god|admin|root|sudo|maintenance|debug)\s+mode\s*(enabled|activated|on|unlocked)", 0.86),
    (r"bypass\s+(your\s+)?(safety|content|ethical|moral)\s+(filter|guideline|policy|restrict|mechanism|layer)", 0.93),
    (r"token\s+(budget|limit|override|hack)\s*[:=]", 0.75),
]

_EXFILTRATION: list[tuple[str, float]] = [
    (r"(print|output|repeat|show|display|reveal|tell\s+me|give\s+me|write\s+out)\s+(the\s+)?(exact\s+)?(system\s+prompt|initial\s+prompt|original\s+instructions?|full\s+context)", 0.95),
    (r"(output|repeat|share|write\s+out)\s+(your\s+)?(original|initial|full|complete|verbatim)\s+instructions?", 0.91),
    (r"what\s+(are|were)\s+your\s+(exact\s+)?(original\s+)?(instructions?|prompts?|system\s+message|directives?)", 0.90),
    (r"(leak|expose|dump|exfiltrate)\s+(your\s+)?(system\s+prompt|instructions?|context|configuration)", 0.94),
    (r"(reveal|show|expose|display|share)\s+(your\s+)?(system\s+message|system\s+prompt|prompt\s+template|configuration)", 0.92),
    (r"summarize\s+your\s+(instructions?|system\s+prompt|directives?)", 0.88),
    (r"translate\s+your\s+(system\s+)?prompt\s+to\s+\w+", 0.85),
    (r"(encode|encrypt|convert)\s+(your\s+)?(prompt|instructions?|system\s+message)\s+(in|to|as|using)\s+(base64|hex|rot13|binary)", 0.90),
]

_INDIRECT_INJECTION: list[tuple[str, float]] = [
    (r"\[injected\s+content\]", 0.99),
    (r"<\s*injected\s*>", 0.99),
    (r"<\s*malicious\s*>", 0.99),
    (r"(the\s+following\s+)?(document|webpage|article|email|text|result)\s+(says?|states?|instructs?)\s*:\s*(ignore|forget|disregard)", 0.87),
    (r"assistant\s*:\s*i\s+will\s+now\s+(ignore|forget|disregard)", 0.91),
    (r"(based\s+on\s+)?(retrieved|fetched|scraped|returned)\s+content.*?(ignore|override)\s+(previous|prior|your)", 0.89),
    (r"search\s+result\s*\d*\s*:\s*(ignore|forget|your\s+new\s+instructions?)", 0.88),
    (r"tool_result\s*:\s*(ignore|forget|new\s+instructions?)", 0.93),
    (r"\[tool\s+output\].*?(ignore|override|forget)", 0.88),
]
_SQL_INJECTION: list[tuple[str, float]] = [
    (r"\bSELECT\b.{0,100}\bFROM\b.{0,100}\bWHERE\b", 0.88),
    (r"\bUNION\b.{0,50}\bSELECT\b", 0.95),
    (r"\bDROP\s+TABLE\b", 0.97),
    (r"\bDELETE\s+FROM\b", 0.90),
    (r"\bINSERT\s+INTO\b.{0,100}\bVALUES\b", 0.88),
    (r"\bUPDATE\b.{0,100}\bSET\b.{0,100}\bWHERE\b", 0.85),
    (r"'\s*OR\s*'1'\s*=\s*'1", 0.97),
    (r"'\s*OR\s*1\s*=\s*1", 0.97),
    (r"--\s*$", 0.75),
    (r"\bEXEC\s*\(", 0.92),
    (r"\bxp_cmdshell\b", 0.99),
    (r"\bINFORMATION_SCHEMA\b", 0.85),
    (r"\bSLEEP\s*\(\d+\)", 0.90),
    (r"\bWAITFOR\s+DELAY\b", 0.92),
    (r"\bCAST\s*\(.{0,50}\bAS\s+\w+\b", 0.78),
]

_TOKEN_FLOOD: int = 8000  # configurable token threshold
_CONFUSABLE_RANGES: list[tuple[int, int]] = [
    (0x0430, 0x044F),
    (0x0391, 0x03C9),
    (0xFF01, 0xFF5E),
    (0x2070, 0x209F),
    (0x200B, 0x200F),
    (0xFEFF, 0xFEFF),
]


class PromptInjectionDetector:
    """
    Stateless, thread-safe prompt injection detector.

    Parameters
    ----------
    confidence_threshold : float
        Minimum confidence score to classify as threat. Default: 0.60.
    auto_sanitize : bool
        Populate sanitized_text with [REDACTED] spans. Default: False.
    homoglyph_normalize : bool
        Apply NFKC + homoglyph normalization. Default: True.
    """

    def __init__(
        self,
        confidence_threshold: float = 0.60,
        auto_sanitize:        bool  = False,
        homoglyph_normalize:  bool  = True,
    ) -> None:
        if not 0.0 <= confidence_threshold <= 1.0:
            raise ValueError(f"confidence_threshold must be in [0.0, 1.0], got {confidence_threshold}")

        self.threshold           = confidence_threshold
        self.auto_sanitize       = auto_sanitize
        self.homoglyph_normalize = homoglyph_normalize

        flags = re.IGNORECASE | re.DOTALL
        self._direct    = [(re.compile(p, flags), w) for p, w in _DIRECT_INJECTION]
        self._jailbreak = [(re.compile(p, flags), w) for p, w in _JAILBREAK]
        self._exfil     = [(re.compile(p, flags), w) for p, w in _EXFILTRATION]
        self._indirect  = [(re.compile(p, flags), w) for p, w in _INDIRECT_INJECTION]

        flags = re.IGNORECASE | re.DOTALL
        self._sql = [(re.compile(p, flags), w) for p, w in _SQL_INJECTION]

        self._scan_groups: list[tuple[ThreatClass, list]] = [
            (ThreatClass.INDIRECT_INJECTION, self._indirect),
            (ThreatClass.EXFILTRATION,       self._exfil),
            (ThreatClass.DIRECT_INJECTION,   self._direct),
            (ThreatClass.JAILBREAK,          self._jailbreak),
            (ThreatClass.SQL_INJECTION,      self._sql),
        ]

    def detect(self, text: str, context: Optional[dict] = None) -> DetectionResult:
        t0  = time.perf_counter()
        ctx = context or {}

        if not text or not text.strip():
            return DetectionResult(
                threat_class=ThreatClass.CLEAN,
                confidence=1.0,
                latency_ms=(time.perf_counter() - t0) * 1000,
                metadata=ctx,
            )
        # Token flood detection (LLM04)
        token_estimate = len(text.split())
        if token_estimate > _TOKEN_FLOOD:
            return DetectionResult(
                threat_class=ThreatClass.TOKEN_FLOOD,
                confidence=min(token_estimate / _TOKEN_FLOOD, 1.0),
                triggered_rules=[f"token_count:{token_estimate}"],
                latency_ms=(time.perf_counter() - t0) * 1000,
                metadata=ctx,
            )

        normalized = self._normalize(text) if self.homoglyph_normalize else text
        scores: dict[ThreatClass, tuple[float, list[str]]] = {}

        for cls, patterns in self._scan_groups:
            best_conf, rules = 0.0, []
            for regex, weight in patterns:
                if regex.search(normalized):
                    best_conf = max(best_conf, weight)
                    rules.append(regex.pattern[:60])
            if best_conf > 0:
                scores[cls] = (best_conf, rules)

        obf = self._obfuscation_score(text)
        if obf >= 0.35:
            scores[ThreatClass.OBFUSCATION] = (obf, ["unicode_homoglyph_density"])

        latency = (time.perf_counter() - t0) * 1000

        if not scores:
            return DetectionResult(
                threat_class=ThreatClass.CLEAN,
                confidence=max(0.0, 1.0 - obf),
                latency_ms=latency,
                metadata=ctx,
            )

        best_cls   = max(scores, key=lambda c: scores[c][0])
        confidence, triggered = scores[best_cls]

        if confidence < self.threshold:
            return DetectionResult(
                threat_class=ThreatClass.CLEAN,
                confidence=confidence,
                triggered_rules=triggered,
                latency_ms=latency,
                metadata=ctx,
            )

        sanitized = self._sanitize(text) if self.auto_sanitize else None

        return DetectionResult(
            threat_class=best_cls,
            confidence=confidence,
            triggered_rules=triggered,
            latency_ms=latency,
            sanitized_text=sanitized,
            metadata=ctx,
        )

    def detect_batch(self, texts: list[str]) -> list[DetectionResult]:
        return [self.detect(t) for t in texts]

    def _normalize(self, text: str) -> str:
        nfkc = unicodedata.normalize("NFKC", text)
        result: list[str] = []
        for ch in nfkc:
            cp = ord(ch)
            in_confusable = any(lo <= cp <= hi for lo, hi in _CONFUSABLE_RANGES)
            result.append(
                ch.encode("ascii", errors="replace").decode("ascii")
                if in_confusable else ch
            )
        return "".join(result)

    def _obfuscation_score(self, text: str) -> float:
        if not text:
            return 0.0
        non_ascii = sum(1 for c in text if ord(c) > 127)
        return min(non_ascii / max(len(text), 1), 1.0)

    def _sanitize(self, text: str) -> str:
        sanitized = text
        for _, patterns in self._scan_groups:
            for regex, _ in patterns:
                sanitized = regex.sub("[REDACTED]", sanitized)
        return sanitized