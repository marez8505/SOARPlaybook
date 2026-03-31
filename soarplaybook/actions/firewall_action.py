"""
SOARPlaybook Firewall Action

Simulates firewall rule management for blocking/unblocking IPs and domains.
In a real SOAR platform this would integrate with:
  - Palo Alto Networks PAN-OS
  - Cisco ASA / Firepower
  - Fortinet FortiGate
  - Check Point
  - AWS Security Groups / NACLs

Author: Edward Marez
License: MIT
"""

import random
from typing import Any, Dict, Optional, List, Union

from soarplaybook.actions.base_action import BaseAction
from soarplaybook.utils import now_iso, generate_ticket_id


# Simulated firewall rule ID counter (shared across instances in a session)
_rule_counter = [10000]


class FirewallAction(BaseAction):
    """
    Firewall rule management action module.

    Simulates API calls to network security devices for creating,
    enforcing, and removing block rules during incident response.
    """

    INTEGRATION = "Palo Alto PAN-OS / Cisco ASA (simulated)"

    def block_ip(
        self,
        ip_address: str = "",
        reason: str = "Malicious activity detected",
        direction: str = "both",
        duration_hours: int = 0,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Block an IP address at the perimeter firewall.

        Args:
            ip_address: The IP to block
            reason: Human-readable justification for the block
            direction: 'inbound', 'outbound', or 'both'
            duration_hours: 0 = permanent block; >0 = temporary

        Returns:
            rule_id, success, firewall_device, block_status
        """
        self._sim_delay(200, 800)
        self._maybe_fail("block_ip")

        ip = str(ip_address).strip()
        if not ip:
            if self.simulation:
                # In simulation mode, use a placeholder IP so the demo runs end-to-end
                ip = "198.51.100.42"  # RFC 5737 TEST-NET-3 documentation address
            else:
                raise ValueError("ip_address is required for block_ip action")

        _rule_counter[0] += 1
        rule_id = f"RULE-{_rule_counter[0]}"
        firewall = random.choice(["fw-perimeter-01", "fw-perimeter-02", "fw-dmz-01"])
        duration_label = f"{duration_hours}h" if duration_hours > 0 else "permanent"

        self._sim_banner(
            f"Create DENY rule on {firewall} for IP {ip} | direction={direction} | duration={duration_label}"
        )

        outputs = {
            "block_success": True,
            "rule_id": rule_id,
            "blocked_ip": ip,
            "firewall_device": firewall,
            "rule_direction": direction,
            "rule_duration": duration_label,
            "reason": reason,
            "applied_at": now_iso(),
            "change_ticket": generate_ticket_id(),
        }
        self._log_action("block_ip", {"ip": ip, "reason": reason}, outputs)
        return outputs

    def block_domain(
        self,
        domain: str = "",
        reason: str = "Malicious domain detected",
        category: str = "Malware",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Block a domain via DNS sinkholing and URL filtering policies.

        Returns:
            rule_id, success, policy_updated, sinkhole_ip
        """
        self._sim_delay(200, 600)
        self._maybe_fail("block_domain")

        domain = str(domain).strip().lower().rstrip("/")
        if not domain:
            if self.simulation:
                # In simulation mode, use a placeholder domain so the demo runs end-to-end
                domain = "malicious-example.invalid"
            else:
                raise ValueError("domain is required for block_domain action")

        _rule_counter[0] += 1
        rule_id = f"DNS-BLOCK-{_rule_counter[0]}"
        sinkhole_ip = "100.64.0.1"  # RFC 6598 shared address space — safe sinkhole

        self._sim_banner(
            f"Add '{domain}' to DNS blocklist (sinkhole → {sinkhole_ip}) | category={category}"
        )

        outputs = {
            "block_success": True,
            "rule_id": rule_id,
            "blocked_domain": domain,
            "sinkhole_ip": sinkhole_ip,
            "url_filter_policy": f"Security-Policy-{category}",
            "dns_policy_updated": True,
            "reason": reason,
            "applied_at": now_iso(),
            "change_ticket": generate_ticket_id(),
        }
        self._log_action("block_domain", {"domain": domain}, outputs)
        return outputs

    def unblock_ip(
        self,
        ip_address: str = "",
        rule_id: str = "",
        reason: str = "False positive confirmed",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Remove a previously created block rule for an IP address.

        Returns:
            success, removed_rule_id, firewall_device
        """
        self._sim_delay(200, 600)
        self._maybe_fail("unblock_ip")

        ip = str(ip_address).strip()
        firewall = random.choice(["fw-perimeter-01", "fw-perimeter-02"])

        self._sim_banner(f"Remove block rule for IP {ip} from {firewall} | reason={reason}")

        outputs = {
            "unblock_success": True,
            "removed_rule_id": rule_id or "RULE-UNKNOWN",
            "unblocked_ip": ip,
            "firewall_device": firewall,
            "reason": reason,
            "removed_at": now_iso(),
        }
        self._log_action("unblock_ip", {"ip": ip}, outputs)
        return outputs

    def create_rule(
        self,
        rule_name: str = "",
        source_ip: str = "any",
        destination_ip: str = "any",
        destination_port: str = "any",
        protocol: str = "tcp",
        action: str = "deny",
        reason: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Create a custom firewall rule with full tuple specification.

        Returns:
            rule_id, success, rule_summary
        """
        self._sim_delay(300, 900)
        self._maybe_fail("create_rule")

        _rule_counter[0] += 1
        rule_id = f"CUSTOM-{_rule_counter[0]}"
        firewall = "fw-perimeter-01"

        effective_name = rule_name or f"SOAR-Auto-{rule_id}"

        self._sim_banner(
            f"Create firewall rule '{effective_name}': "
            f"{source_ip} → {destination_ip}:{destination_port}/{protocol} [{action.upper()}]"
        )

        rule_summary = (
            f"{action.upper()} {protocol.upper()} "
            f"from {source_ip} to {destination_ip} port {destination_port}"
        )
        outputs = {
            "rule_created": True,
            "rule_id": rule_id,
            "rule_name": effective_name,
            "rule_summary": rule_summary,
            "firewall_device": firewall,
            "action": action,
            "created_at": now_iso(),
            "change_ticket": generate_ticket_id(),
        }
        self._log_action("create_rule", {"name": effective_name, "summary": rule_summary}, outputs)
        return outputs
