"""
Tests for PlaybookEngine and StateManager integration.

Author: Edward Marez
License: MIT
"""

import os
import json
import textwrap
import pytest

from soarplaybook.engine.playbook_parser import PlaybookParser
from soarplaybook.engine.playbook_engine import PlaybookEngine, PlaybookExecutionError
from soarplaybook.engine.state_manager import StateManager, ExecutionStatus, StepStatus

# Path to bundled playbooks
PLAYBOOKS_DIR = os.path.join(os.path.dirname(__file__), "..", "soarplaybook", "playbooks")

# Simple single-action playbook
SIMPLE_PLAYBOOK = textwrap.dedent("""\
    playbook:
      name: "Simple Test"
      steps:
        - id: "step_1"
          name: "IP Lookup"
          action: "ioc_lookup.check_ip"
          inputs:
            ip_address: "185.220.101.45"
          outputs:
            - reputation_score
            - is_malicious
""")

# Playbook with decision branching
DECISION_PLAYBOOK = textwrap.dedent("""\
    playbook:
      name: "Decision Test"
      variables:
        is_malicious: false
      steps:
        - id: "step_1"
          name: "Check IP"
          action: "ioc_lookup.check_ip"
          inputs:
            ip_address: "185.220.101.45"
            threshold: 70
          outputs:
            - is_malicious
            - reputation_score
          next: "step_2"
        - id: "step_2"
          name: "Decide"
          type: "decision"
          condition: "{{ is_malicious == True }}"
          on_true: "step_3"
          on_false: "step_4"
        - id: "step_3"
          name: "Block IP"
          action: "firewall.block_ip"
          inputs:
            ip_address: "185.220.101.45"
            reason: "Malicious"
          outputs:
            - rule_id
        - id: "step_4"
          name: "Create Ticket"
          action: "ticket.create"
          inputs:
            title: "Monitor IP"
            severity: "low"
          outputs:
            - ticket_id
""")

# Playbook with variable substitution
VARIABLE_PLAYBOOK = textwrap.dedent("""\
    playbook:
      name: "Variable Test"
      variables:
        target_domain: "example.com"
      steps:
        - id: "step_1"
          name: "Check Domain"
          action: "ioc_lookup.check_domain"
          inputs:
            domain: "{{ target_domain }}"
          outputs:
            - reputation_score
            - sender_domain
""")

# Playbook with error handler
ERROR_HANDLER_PLAYBOOK = textwrap.dedent("""\
    playbook:
      name: "Error Handler Test"
      steps:
        - id: "step_1"
          name: "Lookup"
          action: "ioc_lookup.check_ip"
          inputs:
            ip_address: "1.2.3.4"
          next: "step_2"
        - id: "step_2"
          name: "Error Step"
          action: "ioc_lookup.check_ip"
          inputs:
            ip_address: "5.6.7.8"
          on_error: "step_3"
          next: "step_3"
        - id: "step_3"
          name: "Recovery"
          action: "ticket.create"
          inputs:
            title: "Recovery ticket"
            severity: "low"
""")


class TestStateManager:
    def test_initial_state(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb)
        assert state.status == ExecutionStatus.PENDING
        assert state.step_records == []
        assert state.audit_log == []
        assert state.playbook_name == "Simple Test"

    def test_variables_initialized_from_playbook(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(DECISION_PLAYBOOK)
        state = StateManager(pb)
        assert state.get_variable("is_malicious") is False

    def test_initial_variables_override_playbook_defaults(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(DECISION_PLAYBOOK)
        state = StateManager(pb, initial_vars={"is_malicious": True})
        assert state.get_variable("is_malicious") is True

    def test_set_and_get_variable(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb)
        state.set_variable("test_key", "test_value")
        assert state.get_variable("test_key") == "test_value"

    def test_update_variables_batch(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb)
        state.update_variables({"a": 1, "b": "hello", "c": True})
        assert state.get_variable("a") == 1
        assert state.get_variable("b") == "hello"
        assert state.get_variable("c") is True

    def test_begin_and_complete_step(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb)
        record = state.begin_step("step_1", "Test Step", "ioc_lookup.check_ip")
        assert record.status == StepStatus.RUNNING
        state.complete_step(record, {"is_malicious": True}, duration_ms=123.4)
        assert record.status == StepStatus.COMPLETED
        # Output should be promoted to variables
        assert state.get_variable("is_malicious") is True

    def test_fail_step(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb)
        record = state.begin_step("step_1", "Test Step")
        state.fail_step(record, "Simulated failure", duration_ms=50.0)
        assert record.status == StepStatus.FAILED
        assert record.error == "Simulated failure"

    def test_audit_log_populated(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb)
        state.start_execution()
        assert len(state.audit_log) > 0
        events = [e["event"] for e in state.audit_log]
        assert "execution_started" in events

    def test_serialization_roundtrip(self, tmp_path):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb, initial_vars={"test": "value"})
        state.start_execution()
        record = state.begin_step("step_1", "Test Step", "ioc_lookup.check_ip")
        state.complete_step(record, {"score": 85}, 100.0)
        state.complete_execution()

        path = str(tmp_path / "state.json")
        state.save(path)
        assert os.path.isfile(path)

        restored = StateManager.load(path)
        assert restored.playbook_name == "Simple Test"
        assert restored.status == ExecutionStatus.COMPLETED
        assert len(restored.step_records) == 1

    def test_get_summary_structure(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        state = StateManager(pb)
        summary = state.get_summary()
        required_keys = [
            "execution_id", "incident_id", "playbook", "severity",
            "status", "steps_completed", "steps_failed", "total_steps",
        ]
        for key in required_keys:
            assert key in summary, f"Missing key '{key}' in summary"

    def test_unique_execution_ids(self):
        parser = PlaybookParser()
        pb = parser.load_from_string(SIMPLE_PLAYBOOK)
        s1 = StateManager(pb)
        s2 = StateManager(pb)
        assert s1.execution_id != s2.execution_id
        assert s1.incident_id != s2.incident_id


class TestPlaybookEngineExecution:
    def setup_method(self):
        self.parser = PlaybookParser()
        self.engine = PlaybookEngine(verbose=False)

    def _load(self, yaml_text):
        return self.parser.load_from_string(yaml_text)

    def test_simple_playbook_executes(self):
        pb = self._load(SIMPLE_PLAYBOOK)
        state = self.engine.run_from_dict(pb, simulation=True)
        assert state.status == ExecutionStatus.COMPLETED
        assert len(state.step_records) == 1
        assert state.step_records[0].status == StepStatus.COMPLETED

    def test_decision_playbook_executes(self):
        pb = self._load(DECISION_PLAYBOOK)
        # Force malicious=True to guarantee the block branch
        state = self.engine.run_from_dict(
            pb, variables={"is_malicious": True}, simulation=True
        )
        assert state.status == ExecutionStatus.COMPLETED
        # Should have hit step_1, step_2 (decision), step_3 (block)
        step_ids = [r.step_id for r in state.step_records]
        assert "step_1" in step_ids
        assert "step_2" in step_ids

    def test_decision_false_branch(self):
        pb = self._load(DECISION_PLAYBOOK)
        # Force reputation score to be low — use ip address that scores low
        state = self.engine.run_from_dict(
            pb, variables={"is_malicious": False}, simulation=True
        )
        assert state.status == ExecutionStatus.COMPLETED

    def test_variable_substitution_in_inputs(self):
        pb = self._load(VARIABLE_PLAYBOOK)
        state = self.engine.run_from_dict(
            pb,
            variables={"target_domain": "test.example.com"},
            simulation=True,
        )
        assert state.status == ExecutionStatus.COMPLETED
        # The domain should have been substituted and looked up
        record = state.step_records[0]
        assert record.inputs.get("domain") == "test.example.com"

    def test_outputs_promoted_to_variables(self):
        pb = self._load(SIMPLE_PLAYBOOK)
        state = self.engine.run_from_dict(pb, simulation=True)
        assert state.status == ExecutionStatus.COMPLETED
        # check_ip for known malicious IP should set reputation_score
        assert state.get_variable("reputation_score") is not None

    def test_execution_log_saved(self, tmp_path):
        pb = self._load(SIMPLE_PLAYBOOK)
        log_path = str(tmp_path / "test_exec.json")
        state = self.engine.run_from_dict(pb, simulation=True, log_path=log_path)
        assert os.path.isfile(log_path)
        with open(log_path) as f:
            data = json.load(f)
        assert data["playbook_name"] == "Simple Test"
        assert data["status"] == "completed"

    def test_simulation_flag_set_on_state(self):
        pb = self._load(SIMPLE_PLAYBOOK)
        state = self.engine.run_from_dict(pb, simulation=True)
        assert state.is_simulation is True

    def test_real_mode_flag_not_set(self):
        pb = self._load(SIMPLE_PLAYBOOK)
        state = self.engine.run_from_dict(pb, simulation=False)
        assert state.is_simulation is False

    def test_phishing_playbook_executes(self):
        """End-to-end test of the shipped phishing response playbook."""
        if not os.path.isdir(PLAYBOOKS_DIR):
            pytest.skip("Playbooks directory not found")
        phishing = os.path.join(PLAYBOOKS_DIR, "phishing_response.yml")
        state = self.engine.run(
            playbook_path=phishing,
            variables={
                "email_sender": "attacker@evil.com",
                "email_subject": "Urgent",
                "suspicious_url": "http://evil.com/login",
                "attachment_hash": "e10adc3949ba59abbe56e057f20f883e",
                "affected_users": ["alice@company.com"],
            },
            simulation=True,
        )
        assert state.status == ExecutionStatus.COMPLETED
        assert len(state.step_records) > 0

    def test_malware_playbook_executes(self):
        if not os.path.isdir(PLAYBOOKS_DIR):
            pytest.skip("Playbooks directory not found")
        malware = os.path.join(PLAYBOOKS_DIR, "malware_detection.yml")
        state = self.engine.run(
            playbook_path=malware,
            variables={
                "hostname": "DESKTOP-001",
                "ip_address": "10.0.0.50",
                "file_hash": "e10adc3949ba59abbe56e057f20f883e",
                "process_name": "evil.exe",
            },
            simulation=True,
        )
        assert state.status == ExecutionStatus.COMPLETED

    def test_ransomware_playbook_executes(self):
        if not os.path.isdir(PLAYBOOKS_DIR):
            pytest.skip("Playbooks directory not found")
        ransomware = os.path.join(PLAYBOOKS_DIR, "ransomware_response.yml")
        state = self.engine.run(
            playbook_path=ransomware,
            variables={
                "infected_hostname": "SERVER-DC01",
                "infected_ip": "10.0.0.5",
                "c2_ip": "185.220.101.45",
                "c2_domain": "c2-beacon.xyz",
                "ransomware_family": "LockBit 3.0",
                "file_hash": "aabbccdd11223344556677889900aabb",
                "affected_users": ["admin@company.com"],
                "vss_deleted": False,
                "backup_accessible": True,
            },
            simulation=True,
        )
        assert state.status == ExecutionStatus.COMPLETED

    def test_step_records_have_durations(self):
        pb = self._load(SIMPLE_PLAYBOOK)
        state = self.engine.run_from_dict(pb, simulation=True)
        for record in state.step_records:
            if record.status == StepStatus.COMPLETED:
                assert record.duration_ms is not None
                assert record.duration_ms >= 0
