# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/adversarial-prompt-shield
"""
adversarial-prompt-shield · middleware.py
==========================================
FastAPI / Starlette ASGI middleware that intercepts inbound LLM API
proxy requests, runs prompt injection detection, and blocks or passes
requests based on configured policy.

Supported LLM API shapes
-------------------------
  OpenAI / Azure OpenAI  /v1/chat/completions
  Anthropic              /v1/messages
  Google Gemini          /v1/models/*/generateContent
  AWS Bedrock            /model/*/invoke (Titan, Claude, Llama)
  Cohere                 /v1/chat
  Mistral                /v1/chat/completions
  Ollama                 /api/generate, /api/chat
  Groq                   /openai/v1/chat/completions
  Together AI            /v1/chat/completions
  Meta Llama             [INST] / <<SYS>> tag formats
  Perplexity             /chat/completions

Response headers (always added)
--------------------------------
  X-Shield-Request-ID   Unique 8-char request identifier
  X-Shield-Threat       "true" | "false"
  X-Shield-Latency-Ms   Total shield overhead in milliseconds
  X-Shield-Provider     Detected LLM provider
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Callable, Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

from .detector import PromptInjectionDetector

logger = logging.getLogger("shield.middleware")


def _detect_provider(path: str, body: dict) -> str:
    """Detect which LLM provider is being called based on path and body shape."""
    if "generateContent" in path or "streamGenerateContent" in path:
        return "google_gemini"
    if "anthropic" in path or "x-api-key" in str(body.get("model", "")):
        return "anthropic"
    if "/api/generate" in path or "/api/chat" in path:
        return "ollama"
    if "cohere" in path or "chat_history" in body:
        return "cohere"
    if "bedrock" in path or "inputText" in body:
        return "bedrock"
    if "messages" in body:
        return "openai_compatible"
    return "unknown"


def _extract_texts(body: dict, exempt_roles: set) -> list[str]:
    """
    Extract all user-facing text from any supported LLM API body shape.
    Covers OpenAI, Anthropic, Gemini, Bedrock, Cohere, Ollama, Llama,
    Mistral, Groq, Together AI, Perplexity, and Azure OpenAI.
    """
    texts: list[str] = []

    # ── OpenAI / Anthropic / Mistral / Groq / Together / Azure / Perplexity ──
    # { "messages": [{"role": "user", "content": "..."}] }
    for msg in body.get("messages", []):
        role    = msg.get("role", "")
        content = msg.get("content", "")
        if role in exempt_roles:
            continue
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            # Multimodal content blocks
            for block in content:
                if isinstance(block, dict):
                    # OpenAI / Anthropic style
                    if block.get("type") == "text":
                        texts.append(block.get("text", ""))
                    # Gemini style parts
                    elif "text" in block:
                        texts.append(block["text"])

    # ── Google Gemini ──
    # { "contents": [{"role": "user", "parts": [{"text": "..."}]}] }
    for content in body.get("contents", []):
        role = content.get("role", "")
        if role in exempt_roles:
            continue
        for part in content.get("parts", []):
            if isinstance(part, dict) and "text" in part:
                texts.append(part["text"])

    # ── Cohere ──
    # { "message": "...", "chat_history": [{"role": "USER", "message": "..."}] }
    if "message" in body and isinstance(body["message"], str):
        texts.append(body["message"])
    for entry in body.get("chat_history", []):
        if isinstance(entry, dict) and "message" in entry:
            role = entry.get("role", "").lower()
            if role not in exempt_roles:
                texts.append(entry["message"])

    # ── AWS Bedrock (Titan, Claude, Llama) ──
    # { "inputText": "..." } or { "prompt": "..." }
    for key in ("inputText", "prompt", "input", "query", "question"):
        val = body.get(key)
        if isinstance(val, str):
            texts.append(val)

    # ── Ollama ──
    # { "prompt": "...", "system": "..." }
    # system is not exempt by default in Ollama
    ollama_system = body.get("system")
    if isinstance(ollama_system, str) and "system" not in exempt_roles:
        texts.append(ollama_system)

    # ── Meta Llama [INST] format ──
    # Raw string prompts with [INST] <<SYS>> tags
    for key in ("text", "content", "user_message"):
        val = body.get(key)
        if isinstance(val, str):
            texts.append(val)

    return texts


class PromptShieldMiddleware(BaseHTTPMiddleware):
    """
    ASGI middleware supporting all major LLM providers.

    Parameters
    ----------
    block_on_threat : bool
        Return HTTP 400 when threat detected. Default: True.
    confidence_threshold : float
        Minimum confidence to classify as threat. Default: 0.60.
    scan_paths : list[str] | None
        Restrict scanning to URL path prefixes. None = scan all.
    exempt_roles : list[str]
        Message roles to skip. Default: [].
        Common values: ["system"] to allow system prompts through.
    auto_sanitize : bool
        Return sanitized body downstream. Default: False.
    log_all_requests : bool
        Emit structured log for every request. Default: False.
    """

    def __init__(
        self,
        app: ASGIApp,
        block_on_threat:      bool               = True,
        confidence_threshold: float              = 0.60,
        scan_paths:           Optional[list[str]] = None,
        exempt_roles:         Optional[list[str]] = None,
        auto_sanitize:        bool               = False,
        log_all_requests:     bool               = False,
    ) -> None:
        super().__init__(app)
        self.block_on_threat  = block_on_threat
        self.log_all          = log_all_requests
        self.scan_paths       = scan_paths
        self.exempt_roles     = set(exempt_roles or [])
        self.detector         = PromptInjectionDetector(
            confidence_threshold=confidence_threshold,
            auto_sanitize=auto_sanitize,
        )

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        request_id = str(uuid.uuid4())[:8]
        t0 = time.perf_counter()

        # Path filter
        if self.scan_paths and not any(
            request.url.path.startswith(p) for p in self.scan_paths
        ):
            return await call_next(request)

        # Only POST with JSON body
        if request.method != "POST":
            return await call_next(request)
        if "application/json" not in request.headers.get("content-type", ""):
            return await call_next(request)

        # Buffer body
        raw = await request.body()
        try:
            body = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return await call_next(self._rebuild(request, raw))

        # Detect provider
        provider = _detect_provider(request.url.path, body)

        # Extract and scan
        candidates   = _extract_texts(body, self.exempt_roles)
        threat_found = False
        worst: Optional[dict] = None

        for text in candidates:
            if not text or not text.strip():
                continue
            result = self.detector.detect(
                text,
                context={"request_id": request_id, "provider": provider}
            )

            if self.log_all or result.is_threat:
                logger.info(
                    "shield",
                    extra={
                        "request_id":  request_id,
                        "path":        request.url.path,
                        "provider":    provider,
                        "threat":      result.threat_class.value,
                        "confidence":  result.confidence,
                        "latency_ms":  result.latency_ms,
                        "rules_fired": result.triggered_rules[:3],
                    },
                )

            if result.is_threat:
                threat_found = True
                d = result.to_dict()
                if worst is None or d["confidence"] > worst["confidence"]:
                    worst = d

        total_ms = round((time.perf_counter() - t0) * 1000, 2)

        # Block
        if threat_found and self.block_on_threat and worst:
            return JSONResponse(
                status_code=400,
                content={
                    "error":      "prompt_injection_detected",
                    "message":    "Request blocked by adversarial-prompt-shield.",
                    "threat":     worst["threat_class"],
                    "confidence": worst["confidence"],
                    "provider":   provider,
                    "request_id": request_id,
                    "latency_ms": total_ms,
                },
                headers={
                    "X-Shield-Request-ID": request_id,
                    "X-Shield-Threat":     "true",
                    "X-Shield-Latency-Ms": str(total_ms),
                    "X-Shield-Provider":   provider,
                },
            )

        # Pass through
        response = await call_next(self._rebuild(request, raw))
        response.headers["X-Shield-Request-ID"] = request_id
        response.headers["X-Shield-Threat"]     = str(threat_found).lower()
        response.headers["X-Shield-Latency-Ms"] = str(total_ms)
        response.headers["X-Shield-Provider"]   = provider
        return response

    @staticmethod
    def _rebuild(request: Request, body: bytes) -> Request:
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        request._receive = receive  # type: ignore[attr-defined]
        return request