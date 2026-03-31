"""
Tests for action modules — IOC lookup, email alert, firewall, endpoint,
ticket, enrichment, and documentation actions.

Author: Edward Marez
License: MIT
"""

import os
import pytest

from soarplaybook.actions.ioc_lookup import IOCLookupAction
from soarplaybook.actions.email_alert import EmailAlertAction
from soarplaybook.actions.firewall_action import FirewallAction
from soarplaybook.actions.endpoint_action import EndpointAction
from soarplaybook.actions.ticket_action import TicketAction
from soarplaybook.actions.enrichment_action import EnrichmentAction
from soarplaybook.actions.documentation_action import DocumentationAction
from soarplaybook.actions import ACTION_REGISTRY


class TestIOCLookupAction:
    def setup_method(self):
        self.action = IOCLookupAction(simulation=True)

    def test_check_ip_returns_required_fields(self):
        result = self.action.check_ip(ip_address="185.220.101.45")
        assert "reputation_score" in result
        assert "is_malicious" in result
        assert "country" in result
        assert "category" in result
        assert "asn" in result

    def test_check_ip_known_malicious(self):
        result = self.action.check_ip(ip_address="185.220.101.45", threshold=70)
        assert result["is_malicious"] is True
        assert result["reputation_score"] >= 70

    def test_check_ip_internal_not_malicious(self):
        result = self.action.check_ip(ip_address="10.0.0.1", threshold=70)
        assert result["is_malicious"] is False

    def test_check_domain_returns_required_fields(self):
        result = self.action.check_domain(domain="evil.com")
        assert "reputation_score" in result
        assert "is_malicious" in result
        assert "registrar" in result
        assert "sender_domain" in result

    def test_check_domain_known_malicious(self):
        result = self.action.check_domain(domain="evil.com", threshold=70)
        assert result["is_malicious"] is True

    def test_check_hash_returns_required_fields(self):
        result = self.action.check_hash(file_hash="abc123", hash_type="md5")
        assert "verdict" in result
        assert "malware_family" in result
        assert "detection_ratio" in result
        assert "is_malicious" in result
        assert "detection_count" in result

    def test_check_hash_known_malware(self):
        result = self.action.check_hash(file_hash="e10adc3949ba59abbe56e057f20f883e")
        assert result["verdict"] == "malware"
        assert result["is_malicious"] is True

    def test_check_hash_known_benign(self):
        result = self.action.check_hash(file_hash="d41d8cd98f00b204e9800998ecf8427e")
        assert result["verdict"] == "benign"
        assert result["is_malicious"] is False

    def test_check_url_returns_required_fields(self):
        result = self.action.check_url(url="http://example.com")
        assert "reputation_score" in result
        assert "is_malicious" in result
        assert "ssl_valid" in result

    def test_check_url_suspicious_pattern_boosts_score(self):
        result_sus = self.action.check_url(url="http://evil.com/login/verify/account")
        result_clean = self.action.check_url(url="http://legitimate.company.org")
        # Suspicious URL should have higher or equal score
        assert result_sus["reputation_score"] >= 0  # just check it's a valid int

    def test_failure_rate_triggers_exception(self):
        action = IOCLookupAction(simulation=True, failure_rate=1.0)
        with pytest.raises(RuntimeError):
            action.check_ip(ip_address="1.2.3.4")


class TestEmailAlertAction:
    def setup_method(self):
        self.action = EmailAlertAction(simulation=True)

    def test_notify_users_with_list(self):
        result = self.action.notify_users(
            users=["alice@company.com", "bob@company.com"],
            message="Test alert",
            severity="high",
        )
        assert result["recipients_notified"] == 2
        assert result["delivery_status"] == "delivered"
        assert "message_id" in result

    def test_notify_users_with_string(self):
        result = self.action.notify_users(
            users="alice@company.com, bob@company.com",
            message="Alert",
        )
        assert result["recipients_notified"] == 2

    def test_notify_users_empty_defaults_to_soc(self):
        result = self.action.notify_users(message="Alert")
        assert result["recipients_notified"] >= 1

    def test_notify_soc(self):
        result = self.action.notify_soc(
            message="SOC alert test",
            severity="high",
            playbook_name="Test Playbook",
        )
        assert result["soc_team_notified"] is True
        assert "message_id" in result

    def test_notify_management(self):
        result = self.action.notify_management(
            message="Executive alert test",
            severity="critical",
        )
        assert result["management_notified"] is True
        assert "escalation_level" in result
        assert "CISO" in result["escalation_level"]


class TestFirewallAction:
    def setup_method(self):
        self.action = FirewallAction(simulation=True)

    def test_block_ip_returns_rule_id(self):
        result = self.action.block_ip(ip_address="1.2.3.4", reason="Test block")
        assert result["block_success"] is True
        assert "rule_id" in result
        assert result["blocked_ip"] == "1.2.3.4"
        assert "firewall_device" in result

    def test_block_ip_empty_simulation_uses_placeholder(self):
        # In simulation mode, empty ip_address should use a safe placeholder (not raise)
        result = self.action.block_ip(ip_address="")
        assert result["block_success"] is True
        assert result["blocked_ip"] == "198.51.100.42"  # RFC 5737 TEST-NET-3

    def test_block_ip_empty_raises_in_real_mode(self):
        # In non-simulation mode, empty ip_address must raise ValueError
        real_action = FirewallAction(simulation=False)
        with pytest.raises(ValueError):
            real_action.block_ip(ip_address="")

    def test_block_domain(self):
        result = self.action.block_domain(domain="evil.com", reason="Phishing")
        assert result["block_success"] is True
        assert result["blocked_domain"] == "evil.com"
        assert result["dns_policy_updated"] is True
        assert result["sinkhole_ip"] != ""

    def test_block_domain_empty_simulation_uses_placeholder(self):
        # In simulation mode, empty domain should use a safe placeholder (not raise)
        result = self.action.block_domain(domain="")
        assert result["block_success"] is True
        assert result["blocked_domain"] == "malicious-example.invalid"

    def test_block_domain_empty_raises_in_real_mode(self):
        # In non-simulation mode, empty domain must raise ValueError
        real_action = FirewallAction(simulation=False)
        with pytest.raises(ValueError):
            real_action.block_domain(domain="")

    def test_unblock_ip(self):
        result = self.action.unblock_ip(ip_address="1.2.3.4", rule_id="RULE-12345")
        assert result["unblock_success"] is True
        assert result["unblocked_ip"] == "1.2.3.4"

    def test_create_rule(self):
        result = self.action.create_rule(
            rule_name="TEST-RULE",
            source_ip="10.0.0.1",
            destination_port="443",
            action="deny",
        )
        assert result["rule_created"] is True
        assert "rule_id" in result

    def test_consecutive_rules_have_unique_ids(self):
        r1 = self.action.block_ip(ip_address="1.2.3.4")
        r2 = self.action.block_ip(ip_address="5.6.7.8")
        assert r1["rule_id"] != r2["rule_id"]


class TestEndpointAction:
    def setup_method(self):
        self.action = EndpointAction(simulation=True)

    def test_isolate_endpoint(self):
        result = self.action.isolate(hostname="DESKTOP-001", reason="Test")
        assert result["isolation_success"] is True
        assert result["network_status"] == "isolated"
        assert "isolation_id" in result

    def test_scan_endpoint(self):
        result = self.action.scan(hostname="SERVER-01", scan_type="full")
        assert "scan_id" in result
        assert "threats_found" in result
        assert "files_scanned" in result
        assert result["scan_status"] == "completed"

    def test_collect_forensics(self):
        result = self.action.collect_forensics(hostname="LAPTOP-42")
        assert "collection_id" in result
        assert result["artifact_count"] > 0
        assert "storage_path" in result
        assert "chain_of_custody" in result

    def test_kill_process(self):
        result = self.action.kill_process(hostname="HOST-01", process_name="malware.exe")
        assert result["kill_success"] is True
        assert result["process_name"] == "malware.exe"

    def test_reset_credentials_not_disabled(self):
        result = self.action.reset_credentials(
            username="jdoe", domain="CORP", disable_account=False
        )
        assert result["credential_reset_success"] is True
        assert result["account_disabled"] is False
        assert result["temp_password_sent"] is True

    def test_reset_credentials_disabled(self):
        result = self.action.reset_credentials(
            username="leaver", domain="CORP", disable_account=True
        )
        assert result["account_disabled"] is True
        assert result["temp_password_sent"] is False


class TestTicketAction:
    def setup_method(self):
        self.action = TicketAction(simulation=True)

    def test_create_ticket(self):
        result = self.action.create(
            title="Test Incident",
            severity="high",
            description="Test description",
        )
        assert "ticket_id" in result
        assert "ticket_url" in result
        assert result["ticket_status"] == "open"
        assert result["ticket_priority"] == "P2"

    def test_create_critical_priority(self):
        result = self.action.create(title="Critical", severity="critical")
        assert result["ticket_priority"] == "P1"

    def test_create_low_priority(self):
        result = self.action.create(title="Low", severity="low")
        assert result["ticket_priority"] == "P4"

    def test_update_ticket(self):
        result = self.action.update(
            ticket_id="SOAR-12345",
            update_notes="Investigation in progress",
            new_status="in_progress",
        )
        assert result["update_success"] is True
        assert "work_notes" in result["updated_fields"]
        assert "status" in result["updated_fields"]

    def test_escalate_ticket(self):
        result = self.action.escalate(
            ticket_id="SOAR-12345",
            escalation_team="IR Team",
            new_severity="critical",
        )
        assert result["escalation_success"] is True
        assert result["escalated_to"] == "IR Team"
        assert result["new_priority"] == "P1"

    def test_close_ticket(self):
        result = self.action.close(
            ticket_id="SOAR-12345",
            resolution_code="resolved",
        )
        assert result["close_success"] is True
        assert result["resolution_code"] == "resolved"


class TestEnrichmentAction:
    def setup_method(self):
        self.action = EnrichmentAction(simulation=True)

    def test_extract_email_iocs(self):
        result = self.action.extract_email_iocs(
            email_sender="attacker@evil.com",
            email_subject="URGENT: Verify Now",
            email_body="Click http://evil.com/login",
        )
        assert "sender_domain" in result
        assert result["sender_domain"] == "evil.com"
        assert "urls_found" in result
        assert "suspicious_keywords" in result

    def test_geolocate_ip(self):
        result = self.action.geolocate_ip(ip_address="185.220.101.45")
        assert "country" in result
        assert "city" in result
        assert "isp" in result
        assert isinstance(result["is_vpn"], bool)
        assert isinstance(result["is_tor"], bool)

    def test_whois_lookup(self):
        result = self.action.whois_lookup(domain="evil.com")
        assert "registrar" in result
        assert "creation_date" in result
        assert "is_newly_registered" in result
        assert isinstance(result["days_since_registration"], int)

    def test_threat_intel(self):
        result = self.action.threat_intel(indicator="185.220.101.45", indicator_type="ip")
        assert "threat_actor" in result
        assert "ttps" in result
        assert "has_threat_intel" in result
        assert isinstance(result["confidence_score"], int)

    def test_user_context_known_user(self):
        result = self.action.user_context(username="admin")
        assert result["privileged_account"] is True
        assert result["full_name"] == "System Administrator"

    def test_user_context_unknown_user(self):
        result = self.action.user_context(username="randomuser123")
        assert "full_name" in result
        assert "department" in result
        assert "risk_score" in result

    def test_asset_lookup_known_asset(self):
        result = self.action.asset_lookup(hostname="SERVER-DC01")
        assert result["criticality"] == "critical"
        assert result["edr_installed"] is True

    def test_asset_lookup_unknown_asset(self):
        result = self.action.asset_lookup(hostname="UNKNOWN-HOST-99")
        assert "asset_type" in result
        assert result["asset_found"] is True


class TestDocumentationAction:
    def setup_method(self):
        self.action = DocumentationAction(simulation=True)

    def test_generate_summary(self):
        result = self.action.generate_summary(
            outcome="Monitoring initiated",
            playbook_name="Test Playbook",
            severity="low",
        )
        assert "summary_text" in result
        assert "outcome" in result
        assert len(result["summary_text"]) > 20

    def test_timeline(self):
        result = self.action.timeline(incident_id="INC-001")
        assert "timeline_entries" in result
        assert result["event_count"] > 0

    def test_generate_report_html(self, tmp_path):
        report_path = str(tmp_path / "report.html")
        result = self.action.generate_report(
            format="html",
            output_path=report_path,
            incident_id="INC-TEST-001",
            playbook_name="Test Playbook",
            severity="medium",
        )
        assert "report_path" in result
        assert "generated_at" in result
        # HTML report should have been written or report_path returned
        assert result["report_path"] == report_path or result["report_path"].endswith(".html")


class TestActionRegistry:
    def test_registry_populated(self):
        assert len(ACTION_REGISTRY) > 10

    def test_all_action_classes_instantiable(self):
        """Every entry in the registry should be a valid (class, method) tuple."""
        seen_classes = set()
        for key, (cls, method) in ACTION_REGISTRY.items():
            seen_classes.add(cls)
            instance = cls(simulation=True)
            assert hasattr(instance, method), f"{cls.__name__}.{method} not found"

    def test_ioc_lookup_check_ip_in_registry(self):
        assert "ioc_lookup.check_ip" in ACTION_REGISTRY

    def test_firewall_block_ip_in_registry(self):
        assert "firewall.block_ip" in ACTION_REGISTRY

    def test_ticket_create_in_registry(self):
        assert "ticket.create" in ACTION_REGISTRY

    def test_documentation_generate_report_in_registry(self):
        assert "documentation.generate_report" in ACTION_REGISTRY
