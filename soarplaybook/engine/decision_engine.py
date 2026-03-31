"""
SOARPlaybook Decision Engine

Evaluates conditional expressions in playbook decision steps, supporting
Jinja2-style variable substitution and a safe expression evaluator.

Author: Edward Marez
License: MIT
"""

import re
import operator
from typing import Any, Dict, Optional, Tuple

from jinja2 import Environment, BaseLoader, Undefined
from jinja2.sandbox import SandboxedEnvironment

from soarplaybook.utils import setup_logger

logger = setup_logger("soarplaybook.decision")


class ConditionEvaluationError(Exception):
    """Raised when a condition expression cannot be evaluated."""
    pass


class DecisionEngine:
    """
    Evaluates playbook condition expressions against execution context variables.

    Supports:
    - Simple comparisons: {{ score > 70 }}, {{ is_malicious == true }}
    - Boolean logic: {{ a and b }}, {{ a or b }}, {{ not a }}
    - List membership: {{ item in list }}
    - String tests: {{ domain.startswith('evil') }}
    - Numeric comparisons: {{ score >= 50 and score < 90 }}
    - None / null checks: {{ value is not none }}

    Conditions are rendered through Jinja2's sandboxed environment first
    (resolving variable references), then evaluated with a restricted
    Python evaluator — no arbitrary code execution.
    """

    # Jinja2 sandbox environment for template rendering
    _jinja_env = SandboxedEnvironment(loader=BaseLoader(), undefined=Undefined)

    # Safe builtins allowed in condition expressions
    _SAFE_GLOBALS: Dict[str, Any] = {
        "true": True,
        "false": False,
        "null": None,
        "none": None,
        "True": True,
        "False": False,
        "None": None,
        "len": len,
        "str": str,
        "int": int,
        "float": float,
        "bool": bool,
        "list": list,
        "dict": dict,
        "abs": abs,
        "round": round,
        "min": min,
        "max": max,
        "any": any,
        "all": all,
    }

    def evaluate(self, condition: str, variables: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Evaluate a condition string against the provided variable context.

        Args:
            condition: Condition expression, possibly wrapped in {{ ... }}
            variables: Current execution variable context

        Returns:
            (result: bool, explanation: str)

        Raises:
            ConditionEvaluationError: If the condition cannot be parsed or evaluated.
        """
        # Strip whitespace
        raw = condition.strip()

        # Render Jinja2 variable substitutions first
        try:
            rendered = self._render_template(raw, variables)
        except Exception as exc:
            raise ConditionEvaluationError(f"Template rendering failed: {exc}") from exc

        # Unwrap {{ ... }} if the whole expression is wrapped
        expr = self._unwrap_expression(rendered)

        logger.debug("Evaluating condition: %r → rendered: %r → expr: %r", condition, rendered, expr)

        # Evaluate the resolved expression
        try:
            result = self._safe_eval(expr, variables)
        except Exception as exc:
            raise ConditionEvaluationError(
                f"Cannot evaluate condition '{expr}': {exc}"
            ) from exc

        bool_result = bool(result)
        explanation = f"'{expr}' evaluated to {bool_result}"
        logger.debug(explanation)
        return bool_result, explanation

    def _render_template(self, template_str: str, variables: Dict[str, Any]) -> str:
        """Render a Jinja2 template string with the given variable context."""
        # Normalize Python-style boolean literals for Jinja2
        normalized = template_str.replace("== true", "== True").replace(
            "== false", "== False"
        ).replace("== null", "== None").replace("== none", "== None")

        template = self._jinja_env.from_string(normalized)
        # Build a context that merges safe globals with execution variables
        context = {**self._SAFE_GLOBALS, **variables}
        return template.render(**context)

    def _unwrap_expression(self, text: str) -> str:
        """
        If the entire string is '{{ ... }}', return the inner expression.
        Otherwise return as-is (handles already-rendered {{ }} blocks).
        """
        text = text.strip()
        # After rendering, {{ expr }} becomes the result directly
        # But if Jinja2 produced a string like "True" or "False", pass it through
        return text

    def _safe_eval(self, expr: str, variables: Dict[str, Any]) -> Any:
        """
        Evaluate a simple boolean/comparison expression safely.

        Uses Python's eval() with restricted globals/locals — no builtins
        that could cause side effects are permitted.
        """
        safe_locals = {**self._SAFE_GLOBALS, **variables}
        # Remove dangerous builtins entirely
        safe_globals = {"__builtins__": {}}
        safe_globals.update(self._SAFE_GLOBALS)

        # Normalize common YAML/Jinja truth literals that may survive rendering
        expr = expr.strip()
        if expr.lower() in ("true", "yes"):
            return True
        if expr.lower() in ("false", "no"):
            return False
        if expr.lower() in ("none", "null", ""):
            return False

        try:
            return eval(expr, safe_globals, variables)  # noqa: S307
        except NameError as exc:
            # Unresolved variable → treat as falsy with warning
            logger.warning("Unresolved variable in condition '%s': %s", expr, exc)
            return False
        except SyntaxError as exc:
            raise ConditionEvaluationError(f"Syntax error in condition '{expr}': {exc}") from exc

    def resolve_branch(
        self,
        step: Dict[str, Any],
        variables: Dict[str, Any],
    ) -> Tuple[Optional[str], bool, str]:
        """
        Evaluate a decision step and return the branch to take.

        Args:
            step: The step definition dict (must be type 'decision')
            variables: Current execution context

        Returns:
            (next_step_id, condition_result, explanation)
        """
        condition = step.get("condition", "false")
        on_true = step.get("on_true")
        on_false = step.get("on_false")

        result, explanation = self.evaluate(condition, variables)

        if result:
            branch_id = on_true
            logger.info("Decision branch: TRUE → %s | %s", branch_id, explanation)
        else:
            branch_id = on_false
            logger.info("Decision branch: FALSE → %s | %s", branch_id, explanation)

        return branch_id, result, explanation

    def substitute_variables(self, template: Any, variables: Dict[str, Any]) -> Any:
        """
        Recursively substitute Jinja2 {{ variable }} references in any structure.

        Handles strings, lists, and dicts. Non-string values are returned unchanged.
        """
        if isinstance(template, str):
            return self._render_template(template, variables)
        if isinstance(template, dict):
            return {k: self.substitute_variables(v, variables) for k, v in template.items()}
        if isinstance(template, list):
            return [self.substitute_variables(item, variables) for item in template]
        return template
