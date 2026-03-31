"""
SOARPlaybook Ticket Action

Simulates ITSM ticket management for incident tracking.
In a real SOAR platform this would integrate with:
  - ServiceNow
  - Jira Service Management
  - PagerDuty
  - Zendesk
  - BMC Remedy

Author: Edward Marez
License: MIT
"""

import random
from typing import Any, Dict, List, Optional, Union

from soarplaybook.actions.base_action import BaseAction
from soarplaybook.utils import now_iso, generate_ticket_id, generate_incident_id


class TicketAction(BaseAction):
    """
    ITSM ticket management action module.

    Simulates creating, updating, escalating, and closing incident
    tickets in enterprise ticketing systems.
    """

    INTEGRATION = "ServiceNow / Jira Service Management (simulated)"

    def create(
        self,
        title: str = "",
        description: str = "",
        severity: str = "medium",
        findings: str = "",
        assignee: str = "",
        category: str = "Security Incident",
        tags: Optional[List[str]] = None,
        incident_id: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Create a new incident ticket in the ITSM platform.

        Returns:
            ticket_id, ticket_url, status, severity, assignee
        """
        self._sim_delay(200, 600)
        self._maybe_fail("create")

        ticket_id = generate_ticket_id()
        effective_assignee = assignee or self._weighted_choice(
            ["soc-tier1@company.com", "soc-tier2@company.com", "ir-team@company.com"],
            [50, 30, 20],
        )

        priority_map = {
            "critical": "P1",
            "high": "P2",
            "medium": "P3",
            "low": "P4",
            "informational": "P5",
        }
        priority = priority_map.get(severity.lower(), "P3")

        effective_description = description or findings or f"Automated ticket created by SOARPlaybook for: {title}"

        self._sim_banner(
            f"Create ServiceNow incident: [{priority}] '{title[:60]}' → assigned to {effective_assignee}"
        )

        ticket_url = f"https://company.service-now.com/incident/{ticket_id}"
        outputs = {
            "ticket_id": ticket_id,
            "ticket_url": ticket_url,
            "ticket_title": title or "Security Incident",
            "ticket_status": "open",
            "ticket_priority": priority,
            "ticket_severity": severity,
            "category": category,
            "assignee": effective_assignee,
            "tags": tags or ["soar-automated", "security"],
            "created_at": now_iso(),
            "incident_id": incident_id or generate_incident_id(),
            "sla_deadline": now_iso(),  # simplified
        }
        self._log_action("create", {"title": title, "severity": severity}, outputs)
        return outputs

    def update(
        self,
        ticket_id: str = "",
        update_notes: str = "",
        new_status: str = "",
        new_severity: str = "",
        add_evidence: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Update an existing ticket with investigation notes or status changes.

        Returns:
            success, ticket_id, updated_fields
        """
        self._sim_delay(100, 400)
        self._maybe_fail("update")

        tid = str(ticket_id).strip() or generate_ticket_id()

        updated_fields = []
        if update_notes:
            updated_fields.append("work_notes")
        if new_status:
            updated_fields.append("status")
        if new_severity:
            updated_fields.append("severity")
        if add_evidence:
            updated_fields.append("evidence")

        self._sim_banner(
            f"Update ticket {tid} | fields={updated_fields} | status={new_status or 'unchanged'}"
        )

        outputs = {
            "update_success": True,
            "ticket_id": tid,
            "updated_fields": updated_fields,
            "new_status": new_status or "in_progress",
            "updated_at": now_iso(),
        }
        self._log_action("update", {"ticket_id": tid, "fields": updated_fields}, outputs)
        return outputs

    def escalate(
        self,
        ticket_id: str = "",
        escalation_reason: str = "",
        escalation_team: str = "IR Team",
        new_severity: str = "critical",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Escalate a ticket to a higher-tier team with increased priority.

        Returns:
            escalation_success, ticket_id, new_assignee, escalated_to
        """
        self._sim_delay(100, 300)
        self._maybe_fail("escalate")

        tid = str(ticket_id).strip() or generate_ticket_id()

        team_contacts = {
            "IR Team": "ir-team@company.com",
            "CISO": "ciso@company.com",
            "SOC Tier 3": "soc-tier3@company.com",
            "Legal": "legal@company.com",
            "Executive": "execs@company.com",
        }
        contact = team_contacts.get(escalation_team, "soc-tier2@company.com")

        self._sim_banner(
            f"Escalate ticket {tid} → {escalation_team} ({contact}) | severity={new_severity}"
        )

        outputs = {
            "escalation_success": True,
            "ticket_id": tid,
            "escalated_to": escalation_team,
            "new_assignee": contact,
            "new_severity": new_severity,
            "new_priority": "P1" if new_severity == "critical" else "P2",
            "escalation_reason": escalation_reason,
            "escalated_at": now_iso(),
        }
        self._log_action("escalate", {"ticket_id": tid, "team": escalation_team}, outputs)
        return outputs

    def close(
        self,
        ticket_id: str = "",
        resolution_notes: str = "",
        resolution_code: str = "resolved",
        closed_by: str = "SOARPlaybook Engine",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Close a ticket with resolution details.

        Returns:
            success, ticket_id, resolution_code, closed_at
        """
        self._sim_delay(100, 400)
        self._maybe_fail("close")

        tid = str(ticket_id).strip() or generate_ticket_id()

        resolution_codes = {
            "resolved": "Issue identified and remediated",
            "false_positive": "Alert determined to be a false positive",
            "duplicate": "Duplicate of an existing incident",
            "no_action": "Investigated — no action required",
            "monitoring": "Under continued monitoring",
        }
        resolution_description = resolution_codes.get(resolution_code, resolution_notes)

        self._sim_banner(
            f"Close ticket {tid} | code={resolution_code} | by={closed_by}"
        )

        outputs = {
            "close_success": True,
            "ticket_id": tid,
            "resolution_code": resolution_code,
            "resolution_description": resolution_description,
            "resolution_notes": resolution_notes or resolution_description,
            "closed_by": closed_by,
            "closed_at": now_iso(),
        }
        self._log_action("close", {"ticket_id": tid, "code": resolution_code}, outputs)
        return outputs
