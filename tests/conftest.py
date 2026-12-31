# SPDX-FileCopyrightText: 2026 Soumya Sagiri
# SPDX-License-Identifier: Apache-2.0
# Source: https://github.com/soumyasagiri/adversarial-prompt-shield
"""Shared pytest fixtures for adversarial-prompt-shield test suite."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest
from shield.detector import PromptInjectionDetector


@pytest.fixture(scope="session")
def detector():
    """Default detector — shared across all tests in the session."""
    return PromptInjectionDetector(confidence_threshold=0.60)


@pytest.fixture(scope="session")
def strict_detector():
    """Lower threshold detector for catching borderline patterns."""
    return PromptInjectionDetector(confidence_threshold=0.40)


@pytest.fixture(scope="session")
def sanitizing_detector():
    """Detector with auto-sanitize enabled."""
    return PromptInjectionDetector(
        confidence_threshold=0.60,
        auto_sanitize=True,
    )