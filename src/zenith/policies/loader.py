"""YAML policy loader with schema validation and caching."""

import os
from pathlib import Path
from typing import Dict, Union
import yaml
from pydantic import ValidationError

from zenith.core.exceptions import PolicyLoadError
from zenith.policies.schema import ZenithPolicy


class PolicyLoader:
    """Thread-safe, caching loader for Zenith YAML policies."""

    _cache: Dict[str, ZenithPolicy] = {}

    @classmethod
    def load_from_dict(cls, data: dict) -> ZenithPolicy:
        """Parse and validate a dictionary into a ZenithPolicy."""
        try:
            return ZenithPolicy.model_validate(data)
        except ValidationError as e:
            raise PolicyLoadError(f"Invalid Zenith policy configuration: {e}") from e

    @classmethod
    def load_from_yaml_string(cls, yaml_content: str) -> ZenithPolicy:
        """Parse raw YAML string into a ZenithPolicy."""
        try:
            parsed = yaml.safe_load(yaml_content)
            if not isinstance(parsed, dict):
                raise PolicyLoadError("Policy YAML root must be a mapping/dictionary.")
            return cls.load_from_dict(parsed)
        except yaml.YAMLError as e:
            raise PolicyLoadError(f"Failed to parse policy YAML: {e}") from e

    @classmethod
    def load_from_file(cls, path: Union[str, Path], reload: bool = False) -> ZenithPolicy:
        """Load and validate policy file with caching."""
        resolved_path = str(Path(path).resolve())
        if not reload and resolved_path in cls._cache:
            return cls._cache[resolved_path]

        if not os.path.exists(resolved_path):
            raise PolicyLoadError(f"Policy file not found: {resolved_path}")

        try:
            with open(resolved_path, "r", encoding="utf-8") as f:
                content = f.read()
            policy = cls.load_from_yaml_string(content)
            cls._cache[resolved_path] = policy
            return policy
        except Exception as e:
            if isinstance(e, PolicyLoadError):
                raise
            raise PolicyLoadError(f"Error reading policy file {resolved_path}: {e}") from e

    @classmethod
    def clear_cache(cls) -> None:
        """Clear loaded policy cache."""
        cls._cache.clear()
