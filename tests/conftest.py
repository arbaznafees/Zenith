"""Pytest fixtures and configuration for Zenith."""

import os
import sys

import pytest

# Ensure src/ is on sys.path for test discovery without requiring editable install
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

_ZENITH_ENV_VARS = (
    "ZENITH_MODE",
    "ZENITH_AUDIT_KEY",
    "ZENITH_AUDIT_LOG_ENABLED",
    "ZENITH_AUDIT_LOG_PATH",
    "ZENITH_CONTEXT_SECRET",
    "ZENITH_POLICY_STATE_FILE",
    "ZENITH_PRIVATE_KEY",
    "ZENITH_PUBLIC_KEY",
    "ZENITH_REQUIRE_SIGNED_POLICY",
    "ZENITH_SIGNING_KEY",
    "ZENITH_TASK_GOAL",
    "ZENITH_TASK_ID",
    "ZENITH_TRACE_ACTIVE",
    "ZENITH_UPSTREAM_API_KEY",
    "ZENITH_UPSTREAM_URL",
)


@pytest.fixture(autouse=True)
def _isolate_zenith_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear ambient ZENITH_* environment variables so tests are independent of outer shell state."""
    for key in _ZENITH_ENV_VARS:
        monkeypatch.delenv(key, raising=False)
    for key in list(os.environ):
        if key.startswith("ZENITH_"):
            monkeypatch.delenv(key, raising=False)


def pytest_configure(config: pytest.Config) -> None:
    """Clear ambient ZENITH_* env vars before test modules are imported."""
    for key in _ZENITH_ENV_VARS:
        os.environ.pop(key, None)
    for key in list(os.environ):
        if key.startswith("ZENITH_"):
            os.environ.pop(key, None)
