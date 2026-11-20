"""Pytest fixtures and configuration for Zenith."""

import pytest
import os
import sys

# Ensure src/ is on sys.path for test discovery without requiring editable install
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
