"""
SOARPlaybook Playbook Parser

Loads and validates YAML playbook definition files, producing a canonical
internal representation consumed by the execution engine.

Author: Edward Marez
License: MIT
"""

import os
import re
from typing import Any, Dict, List, Optional, Tuple

import yaml

from soarplaybook.utils import setup_logger

logger = setup_logger("soarplaybook.parser")

# Required top-level keys in a playbook definition
REQUIRED_PLAYBOOK_KEYS = {"name", "steps"}

# Required keys for every step
REQUIRED_STEP_KEYS = {"id", "name"}

# Valid step types
VALID_STEP_TYPES = {"action", "decision", "parallel", "manual"}


class PlaybookValidationError(Exception):
    """Raised when a playbook fails structural or semantic validation."""
    pass


class PlaybookParser:
    """
    Reads, validates, and normalizes YAML playbook definitions.

    Usage::

        parser = PlaybookParser()
        playbook = parser.load("playbooks/phishing_response.yml")
        errors = parser.validate(playbook)
    """

    def __init__(self):
        self._raw: Optional[Dict[str, Any]] = None
        self._path: Optional[str] = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def load(self, path: str) -> Dict[str, Any]:
        """
        Load a playbook from a YAML file.

        Returns the normalized playbook dict on success.
        Raises PlaybookValidationError for any structural issue.
        """
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Playbook file not found: {path}")

        with open(path, "r", encoding="utf-8") as f:
            try:
                raw = yaml.safe_load(f)
            except yaml.YAMLError as exc:
                raise PlaybookValidationError(f"YAML parse error in {path}: {exc}") from exc

        if not isinstance(raw, dict):
            raise PlaybookValidationError(f"Playbook must be a YAML mapping, got {type(raw).__name__}")

        # Support both top-level 'playbook:' wrapper and bare format
        if "playbook" in raw:
            pb = raw["playbook"]
        else:
            pb = raw

        errors = self._validate_structure(pb)
        if errors:
            raise PlaybookValidationError(
                f"Playbook validation failed for '{path}':\n  " + "\n  ".join(errors)
            )

        normalized = self._normalize(pb)
        self._raw = normalized
        self._path = path
        logger.debug("Loaded playbook '%s' with %d steps from %s",
                     normalized.get("name"), len(normalized.get("steps", [])), path)
        return {"playbook": normalized}

    def load_from_string(self, yaml_text: str) -> Dict[str, Any]:
        """Parse a playbook from a YAML string (useful for testing)."""
        try:
            raw = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            raise PlaybookValidationError(f"YAML parse error: {exc}") from exc

        if "playbook" in raw:
            pb = raw["playbook"]
        else:
            pb = raw

        errors = self._validate_structure(pb)
        if errors:
            raise PlaybookValidationError("Validation failed:\n  " + "\n  ".join(errors))

        normalized = self._normalize(pb)
        return {"playbook": normalized}

    def validate(self, playbook_def: Dict[str, Any]) -> List[str]:
        """
        Validate an already-loaded playbook dict.

        Returns a list of error strings (empty list = valid).
        """
        pb = playbook_def.get("playbook", playbook_def)
        return self._validate_structure(pb)

    def list_playbooks(self, directory: str) -> List[Dict[str, Any]]:
        """
        Scan a directory for .yml / .yaml playbook files.

        Returns a list of summary dicts: name, file, description, severity, steps.
        """
        summaries = []
        if not os.path.isdir(directory):
            logger.warning("Playbooks directory not found: %s", directory)
            return summaries

        for fname in sorted(os.listdir(directory)):
            if not (fname.endswith(".yml") or fname.endswith(".yaml")):
                continue
            fpath = os.path.join(directory, fname)
            try:
                pb_def = self.load(fpath)
                pb = pb_def["playbook"]
                summaries.append({
                    "file": fpath,
                    "name": pb.get("name", fname),
                    "description": pb.get("description", ""),
                    "severity": pb.get("severity", "unknown"),
                    "version": pb.get("version", "1.0"),
                    "author": pb.get("author", ""),
                    "mitre_attack": pb.get("mitre_attack", []),
                    "steps": len(pb.get("steps", [])),
                })
            except (PlaybookValidationError, FileNotFoundError, Exception) as exc:
                logger.warning("Could not load %s: %s", fpath, exc)
                summaries.append({"file": fpath, "error": str(exc)})
        return summaries

    def get_step_map(self, playbook_def: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        """Build a step_id → step_dict lookup for fast navigation."""
        pb = playbook_def.get("playbook", playbook_def)
        return {step["id"]: step for step in pb.get("steps", [])}

    def get_first_step_id(self, playbook_def: Dict[str, Any]) -> Optional[str]:
        """Return the id of the first step in the playbook."""
        pb = playbook_def.get("playbook", playbook_def)
        steps = pb.get("steps", [])
        return steps[0]["id"] if steps else None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _validate_structure(self, pb: Dict[str, Any]) -> List[str]:
        """Return a list of structural validation errors for a playbook dict."""
        errors: List[str] = []

        for key in REQUIRED_PLAYBOOK_KEYS:
            if key not in pb:
                errors.append(f"Missing required playbook key: '{key}'")

        steps = pb.get("steps", [])
        if not isinstance(steps, list) or len(steps) == 0:
            errors.append("'steps' must be a non-empty list")
            return errors  # can't validate steps further

        seen_ids: set = set()
        referenced_ids: set = set()
        step_ids: set = {s.get("id") for s in steps if isinstance(s, dict) and "id" in s}

        for i, step in enumerate(steps):
            prefix = f"Step[{i}]"
            if not isinstance(step, dict):
                errors.append(f"{prefix}: must be a mapping")
                continue

            for key in REQUIRED_STEP_KEYS:
                if key not in step:
                    errors.append(f"{prefix}: missing required key '{key}'")

            step_id = step.get("id", f"<step_{i}>")
            if step_id in seen_ids:
                errors.append(f"{prefix}: duplicate step id '{step_id}'")
            seen_ids.add(step_id)

            step_type = step.get("type", "action")
            if step_type == "decision":
                if "condition" not in step:
                    errors.append(f"{prefix} '{step_id}': decision step missing 'condition'")
                for branch in ("on_true", "on_false"):
                    target = step.get(branch)
                    if target:
                        referenced_ids.add(target)

            next_id = step.get("next")
            if next_id is not None:
                referenced_ids.add(next_id)
            on_error = step.get("on_error")
            if on_error is not None:
                referenced_ids.add(on_error)

            parallel_steps = step.get("parallel_steps", [])
            for sub_id in (parallel_steps or []):
                if sub_id is not None:
                    referenced_ids.add(sub_id)

        # Cross-reference check: all referenced steps must exist
        for ref in referenced_ids:
            if ref is not None and ref not in step_ids:
                errors.append(f"Step reference '{ref}' does not exist in the playbook")

        return errors

    def _normalize(self, pb: Dict[str, Any]) -> Dict[str, Any]:
        """Fill in defaults and normalize a raw playbook dict."""
        pb.setdefault("version", "1.0")
        pb.setdefault("author", "Edward Marez")
        pb.setdefault("severity", "medium")
        pb.setdefault("description", "")
        pb.setdefault("mitre_attack", [])
        pb.setdefault("variables", {})
        pb.setdefault("tags", [])

        for step in pb.get("steps", []):
            step.setdefault("type", "action" if "action" in step else ("decision" if "condition" in step else "action"))
            step.setdefault("inputs", {})
            step.setdefault("outputs", [])
            step.setdefault("on_error", None)
            step.setdefault("timeout_seconds", 30)
            step.setdefault("retry", 0)

        return pb
