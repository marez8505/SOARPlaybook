"""
Tests for DecisionEngine — condition evaluation and variable substitution.

Author: Edward Marez
License: MIT
"""

import pytest

from soarplaybook.engine.decision_engine import DecisionEngine, ConditionEvaluationError


class TestConditionEvaluation:
    def setup_method(self):
        self.engine = DecisionEngine()

    # ── Simple boolean comparisons ──────────────────────────────────────

    def test_true_literal(self):
        result, _ = self.engine.evaluate("True", {})
        assert result is True

    def test_false_literal(self):
        result, _ = self.engine.evaluate("False", {})
        assert result is False

    def test_equality_true(self):
        result, _ = self.engine.evaluate("{{ score == 90 }}", {"score": 90})
        assert result is True

    def test_equality_false(self):
        result, _ = self.engine.evaluate("{{ score == 90 }}", {"score": 50})
        assert result is False

    def test_greater_than(self):
        result, _ = self.engine.evaluate("{{ score > 70 }}", {"score": 85})
        assert result is True

    def test_less_than_false(self):
        result, _ = self.engine.evaluate("{{ score > 70 }}", {"score": 50})
        assert result is False

    def test_greater_or_equal(self):
        result, _ = self.engine.evaluate("{{ score >= 70 }}", {"score": 70})
        assert result is True

    def test_less_or_equal(self):
        result, _ = self.engine.evaluate("{{ score <= 30 }}", {"score": 30})
        assert result is True

    def test_not_equal(self):
        result, _ = self.engine.evaluate("{{ status != 'benign' }}", {"status": "malware"})
        assert result is True

    # ── Boolean variable references ─────────────────────────────────────

    def test_boolean_variable_true(self):
        result, _ = self.engine.evaluate("{{ is_malicious }}", {"is_malicious": True})
        assert result is True

    def test_boolean_variable_false(self):
        result, _ = self.engine.evaluate("{{ is_malicious }}", {"is_malicious": False})
        assert result is False

    def test_boolean_equality_with_true_literal(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious == True }}", {"is_malicious": True}
        )
        assert result is True

    def test_boolean_equality_with_false_literal(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious == False }}", {"is_malicious": False}
        )
        assert result is True

    # ── AND / OR logic ──────────────────────────────────────────────────

    def test_and_both_true(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious and score > 50 }}",
            {"is_malicious": True, "score": 80},
        )
        assert result is True

    def test_and_one_false(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious and score > 50 }}",
            {"is_malicious": False, "score": 80},
        )
        assert result is False

    def test_or_one_true(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious or score > 70 }}",
            {"is_malicious": False, "score": 80},
        )
        assert result is True

    def test_or_both_false(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious or score > 70 }}",
            {"is_malicious": False, "score": 50},
        )
        assert result is False

    def test_not_expression(self):
        result, _ = self.engine.evaluate(
            "{{ not is_malicious }}", {"is_malicious": False}
        )
        assert result is True

    # ── Complex multi-condition ─────────────────────────────────────────

    def test_complex_condition(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious == True or reputation_score > 70 or is_newly_registered == True }}",
            {"is_malicious": False, "reputation_score": 80, "is_newly_registered": False},
        )
        assert result is True

    def test_complex_condition_all_false(self):
        result, _ = self.engine.evaluate(
            "{{ is_malicious == True or reputation_score > 70 or is_newly_registered == True }}",
            {"is_malicious": False, "reputation_score": 50, "is_newly_registered": False},
        )
        assert result is False

    # ── String comparisons ──────────────────────────────────────────────

    def test_string_equality(self):
        result, _ = self.engine.evaluate(
            "{{ verdict == 'malware' }}", {"verdict": "malware"}
        )
        assert result is True

    def test_string_inequality(self):
        result, _ = self.engine.evaluate(
            "{{ verdict == 'malware' }}", {"verdict": "benign"}
        )
        assert result is False

    # ── List / membership ───────────────────────────────────────────────

    def test_in_operator(self):
        result, _ = self.engine.evaluate(
            "{{ 'admin' in users }}", {"users": ["admin", "jdoe"]}
        )
        assert result is True

    def test_not_in_operator(self):
        result, _ = self.engine.evaluate(
            "{{ 'unknown' in users }}", {"users": ["admin", "jdoe"]}
        )
        assert result is False

    # ── Edge cases ──────────────────────────────────────────────────────

    def test_unresolved_variable_is_falsy(self):
        """Unresolved variables should log a warning and evaluate to False."""
        result, _ = self.engine.evaluate("{{ nonexistent_var }}", {})
        assert result is False

    def test_empty_string_is_falsy(self):
        result, _ = self.engine.evaluate("{{ value }}", {"value": ""})
        assert result is False

    def test_zero_is_falsy(self):
        result, _ = self.engine.evaluate("{{ count }}", {"count": 0})
        assert result is False

    def test_positive_int_is_truthy(self):
        result, _ = self.engine.evaluate("{{ count }}", {"count": 42})
        assert result is True

    def test_none_variable_is_falsy(self):
        result, _ = self.engine.evaluate("{{ value }}", {"value": None})
        assert result is False

    # ── resolve_branch ──────────────────────────────────────────────────

    def test_resolve_branch_true(self):
        step = {
            "condition": "{{ score > 70 }}",
            "on_true": "block_step",
            "on_false": "monitor_step",
        }
        branch_id, result, explanation = self.engine.resolve_branch(
            step, {"score": 85}
        )
        assert result is True
        assert branch_id == "block_step"
        assert "True" in explanation or "true" in explanation.lower()

    def test_resolve_branch_false(self):
        step = {
            "condition": "{{ score > 70 }}",
            "on_true": "block_step",
            "on_false": "monitor_step",
        }
        branch_id, result, explanation = self.engine.resolve_branch(
            step, {"score": 40}
        )
        assert result is False
        assert branch_id == "monitor_step"

    def test_resolve_branch_missing_on_false(self):
        step = {
            "condition": "{{ is_malicious }}",
            "on_true": "block_step",
        }
        branch_id, result, _ = self.engine.resolve_branch(step, {"is_malicious": False})
        assert branch_id is None

    # ── substitute_variables ────────────────────────────────────────────

    def test_substitute_string(self):
        result = self.engine.substitute_variables(
            "Block {{ domain }}", {"domain": "evil.com"}
        )
        assert result == "Block evil.com"

    def test_substitute_nested_dict(self):
        template = {"key": "Value is {{ value }}", "other": "static"}
        result = self.engine.substitute_variables(template, {"value": "42"})
        assert result["key"] == "Value is 42"
        assert result["other"] == "static"

    def test_substitute_list(self):
        template = ["{{ a }}", "{{ b }}", "static"]
        result = self.engine.substitute_variables(template, {"a": "hello", "b": "world"})
        assert result == ["hello", "world", "static"]

    def test_substitute_non_string_passthrough(self):
        result = self.engine.substitute_variables(42, {})
        assert result == 42

    def test_substitute_missing_variable_renders_empty(self):
        result = self.engine.substitute_variables("Value: {{ missing }}", {})
        # Jinja2 renders undefined as empty string by default
        assert "missing" not in result or result == "Value: "
