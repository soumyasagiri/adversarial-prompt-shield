# Changelog

All notable changes to `adversarial-prompt-shield` are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [1.3.1]

### Fixed
- README install command, which pointed to a package that was never published
- Empty CI workflow; tests now run on Python 3.10, 3.11 and 3.12
- Package version, which still said 1.2.0 after the v1.3.0 tag

### Added
- Full Apache 2.0 license text, `NOTICE`, `CITATION.cff`, and copyright headers

---

## [1.2.0] — 2026-04-03

### Added
- Full multi-provider LLM support: Google Gemini, Cohere, Ollama, Meta Llama,
  Mistral, Groq, Together AI, Azure OpenAI, AWS Bedrock (Titan, Claude, Llama)
- `X-Shield-Provider` response header — detects and reports LLM provider per request
- `_detect_provider()` — automatic provider detection from path and body shape
- Gemini `contents[].parts[].text` extraction
- Cohere `message` and `chat_history[].message` extraction
- Ollama `system` key scanning
- Meta Llama `[INST]` and `<<SYS>>` injection pattern detection
- Multi-provider proxy example supporting 6 LLM providers via env var
- 18 middleware integration tests via FastAPI TestClient
- Provider-specific test cases for Gemini, Cohere, Ollama

### Changed
- Pattern library expanded to 38 patterns across 5 threat classes
- `ThreatClass` is now a `str` Enum for clean JSON serialization
- Obfuscation threshold lowered from 0.40 to 0.35

### References
- Carlini et al. (2021). Extracting Training Data from Large Language Models.
  USENIX Security. arXiv:2012.07805
- Jagielski et al. (2023). Students Parrot Their Teachers: Membership
  Inference on Model Distillation. NeurIPS. arXiv:2305.18290

---

## [1.1.0] — 2026-01-20

### Added
- `auto_sanitize` mode — returns `[REDACTED]` spans in `sanitized_text`
- `detect_batch()` method for scanning lists of prompts
- Unicode normalization: NFKC + Cyrillic/Greek/fullwidth homoglyph substitution
- `OBFUSCATION` threat class for high-density non-ASCII inputs
- `metadata` / `context` passthrough in `DetectionResult`
- `INDIRECT_INJECTION` class — detects RAG pipeline poisoning

### Changed
- Confidence weights recalibrated on adversarial prompt dataset
- Zero-width character ranges added to confusable ranges

---

## [1.0.0] — 2025-11-05

### Added
- Initial release
- `PromptInjectionDetector` with `DIRECT_INJECTION`, `JAILBREAK`,
  `EXFILTRATION` detection
- `DetectionResult` dataclass with `is_threat`, `confidence`,
  `triggered_rules`, `latency_ms`
- `homoglyph_normalize` flag
- 30 unit tests across clean inputs, injection, jailbreak, exfiltration