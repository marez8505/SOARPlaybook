"""
Tests for PlaybookParser — YAML loading, validation, and normalization.

Author: Edward Marez
License: MIT
"""

import os
import textwrap
import pytest

from soarplaybook.engine.playbook_parser import PlaybookParser, PlaybookValidationError

# Path to the bundled playbooks directory
PLAYBOOKS_DIR = os.path.join(os.path.dirname(__file__), "..", "soarplaybook", "playbooks")

# Minimal valid playbook YAML
MINIMAL_PLAYBOOK = textwrap.dedent("""\
    playbook:
      name: "Test Playbook"
      steps:
        - id: "step_1"
          name: "Single Step"
          action: "ioc_lookup.check_ip"
""")

# Playbook with a decision branch
DECISION_PLAYBOOK = textwrap.dedent("""\
    playbook:
      name: "Decision Playbook"
      steps:
        - id: "step_1"
          name: "Check IP"
          action: "ioc_lookup.check_ip"
          outputs:
            - is_malicious
          next: "step_2"
        - id: "step_2"
          name: "Decide"
          type: "decision"
          condition: "{{ is_malicious == True }}"
          on_true: "step_3"
          on_false: "step_4"
        - id: "step_3"
          name: "Block"
          action: "firewall.block_ip"
        - id: "step_4"
          name: "Monitor"
          action: "ticket.create"
""")

# Playbook missing 'name' — should fail
INVALID_NO_NAME = textwrap.dedent("""\
    playbook:
      steps:
        - id: "step_1"
          name: "Only Step"
          action: "ioc_lookup.check_ip"
""")

# Playbook with duplicate step IDs — should fail
INVALID_DUPLICATE_IDS = textwrap.dedent("""\
    playbook:
      name: "Bad Playbook"
      steps:
        - id: "step_1"
          name: "Step A"
          action: "ioc_lookup.check_ip"
        - id: "step_1"
          name: "Step B"
          action: "ioc_lookup.check_domain"
""")

# Playbook with broken reference — should fail
INVALID_BAD_REFERENCE = textwrap.dedent("""\
    playbook:
      name: "Bad Ref Playbook"
      steps:
        - id: "step_1"
          name: "Step A"
          action: "ioc_lookup.check_ip"
          next: "step_999"
""")

# Playbook with decision missing condition — should fail
INVALID_DECISION_NO_CONDITION = textwrap.dedent("""\
    playbook:
      name: "Bad Decision"
      steps:
        - id: "step_1"
          name: "Decide"
          type: "decision"
          on_true: "step_2"
          on_false: "step_3"
        - id: "step_2"
          name: "A"
          action: "ioc_lookup.check_ip"
        - id: "step_3"
          name: "B"
          action: "ioc_lookup.check_ip"
""")


class TestPlaybookParserLoad:
    def setup_method(self):
        self.parser = PlaybookParser()

    def test_load_minimal_playbook(self):
        pb = self.parser.load_from_string(MINIMAL_PLAYBOOK)
        assert "playbook" in pb
        assert pb["playbook"]["name"] == "Test Playbook"

    def test_load_decision_playbook(self):
        pb = self.parser.load_from_string(DECISION_PLAYBOOK)
        assert pb["playbook"]["name"] == "Decision Playbook"
        steps = pb["playbook"]["steps"]
        assert len(steps) == 4

    def test_normalization_defaults(self):
        """Parser should fill in missing optional fields."""
        pb = self.parser.load_from_string(MINIMAL_PLAYBOOK)
        meta = pb["playbook"]
        assert meta["version"] == "1.0"
        assert meta["severity"] == "medium"
        assert meta["author"] == "Edward Marez"
        assert meta["mitre_attack"] == []
        assert meta["variables"] == {}

    def test_step_defaults(self):
        pb = self.parser.load_from_string(MINIMAL_PLAYBOOK)
        step = pb["playbook"]["steps"][0]
        assert "inputs" in step
        assert "outputs" in step
        assert step["on_error"] is None

    def test_load_yaml_string_bare_format(self):
        """Playbooks without top-level 'playbook:' wrapper should also parse."""
        bare = textwrap.dedent("""\
            name: "Bare Playbook"
            steps:
              - id: "s1"
                name: "Step"
                action: "ioc_lookup.check_ip"
        """)
        pb = self.parser.load_from_string(bare)
        assert pb["playbook"]["name"] == "Bare Playbook"

    def test_load_all_bundled_playbooks(self):
        """Every shipped YAML playbook must parse without errors."""
        if not os.path.isdir(PLAYBOOKS_DIR):
            pytest.skip("Playbooks directory not found")
        for fname in os.listdir(PLAYBOOKS_DIR):
            if fname.endswith(".yml") or fname.endswith(".yaml"):
                path = os.path.join(PLAYBOOKS_DIR, fname)
                pb = self.parser.load(path)
                assert "playbook" in pb, f"Playbook format invalid in {fname}"
                assert pb["playbook"].get("name"), f"Missing name in {fname}"

    def test_file_not_found_raises(self):
        with pytest.raises(FileNotFoundError):
            self.parser.load("/nonexistent/path/playbook.yml")

    def test_invalid_yaml_raises(self):
        bad_yaml = "{{invalid: yaml: content"
        with pytest.raises(PlaybookValidationError):
            self.parser.load_from_string(bad_yaml)


class TestPlaybookParserValidation:
    def setup_method(self):
        self.parser = PlaybookParser()

    def test_valid_playbook_no_errors(self):
        pb = self.parser.load_from_string(MINIMAL_PLAYBOOK)
        errors = self.parser.validate(pb)
        assert errors == []

    def test_missing_name_fails(self):
        with pytest.raises(PlaybookValidationError) as exc_info:
            self.parser.load_from_string(INVALID_NO_NAME)
        assert "name" in str(exc_info.value).lower()

    def test_duplicate_step_ids_fail(self):
        with pytest.raises(PlaybookValidationError) as exc_info:
            self.parser.load_from_string(INVALID_DUPLICATE_IDS)
        assert "duplicate" in str(exc_info.value).lower()

    def test_broken_next_reference_fails(self):
        with pytest.raises(PlaybookValidationError) as exc_info:
            self.parser.load_from_string(INVALID_BAD_REFERENCE)
        assert "step_999" in str(exc_info.value)

    def test_decision_without_condition_fails(self):
        with pytest.raises(PlaybookValidationError) as exc_info:
            self.parser.load_from_string(INVALID_DECISION_NO_CONDITION)
        assert "condition" in str(exc_info.value).lower()


class TestPlaybookParserHelpers:
    def setup_method(self):
        self.parser = PlaybookParser()

    def test_get_step_map(self):
        pb = self.parser.load_from_string(DECISION_PLAYBOOK)
        step_map = self.parser.get_step_map(pb)
        assert "step_1" in step_map
        assert "step_2" in step_map
        assert "step_3" in step_map
        assert "step_4" in step_map

    def test_get_first_step_id(self):
        pb = self.parser.load_from_string(MINIMAL_PLAYBOOK)
        first = self.parser.get_first_step_id(pb)
        assert first == "step_1"

    def test_list_playbooks(self):
        if not os.path.isdir(PLAYBOOKS_DIR):
            pytest.skip("Playbooks directory not found")
        summaries = self.parser.list_playbooks(PLAYBOOKS_DIR)
        assert len(summaries) >= 6
        names = [s.get("name") for s in summaries if "error" not in s]
        assert any("Phishing" in n for n in names)
        assert any("Ransomware" in n for n in names)

    def test_list_nonexistent_dir_returns_empty(self):
        summaries = self.parser.list_playbooks("/nonexistent/dir")
        assert summaries == []

    def test_phishing_playbook_has_mitre_tags(self):
        if not os.path.isdir(PLAYBOOKS_DIR):
            pytest.skip("Playbooks directory not found")
        phishing = os.path.join(PLAYBOOKS_DIR, "phishing_response.yml")
        pb = self.parser.load(phishing)
        assert len(pb["playbook"]["mitre_attack"]) >= 1

    def test_phishing_playbook_has_enough_steps(self):
        if not os.path.isdir(PLAYBOOKS_DIR):
            pytest.skip("Playbooks directory not found")
        phishing = os.path.join(PLAYBOOKS_DIR, "phishing_response.yml")
        pb = self.parser.load(phishing)
        assert len(pb["playbook"]["steps"]) >= 8
