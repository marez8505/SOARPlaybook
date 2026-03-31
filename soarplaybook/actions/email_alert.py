"""
SOARPlaybook Email Alert Action

Simulates sending alert notifications via email.
In a real SOAR platform this would integrate with:
  - SendGrid
  - Microsoft 365 / Exchange
  - Gmail API
  - SMTP relay

Author: Edward Marez
License: MIT
"""

import random
from typing import Any, Dict, List, Optional, Union

from soarplaybook.actions.base_action import BaseAction
from soarplaybook.utils import now_display, generate_ticket_id


class EmailAlertAction(BaseAction):
    """
    Email notification action module.

    Simulates composing and sending alert emails to users, SOC teams,
    and management during incident response workflows.
    """

    INTEGRATION = "Microsoft 365 / Exchange (simulated)"

    def notify_users(
        self,
        users: Union[str, List[str]] = None,
        message: str = "",
        subject: str = "",
        severity: str = "medium",
        incident_id: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Send an alert notification email to one or more affected users.

        Returns:
            recipients_notified, message_id, delivery_status
        """
        self._sim_delay(50, 200)
        self._maybe_fail("notify_users")

        if users is None:
            users = []
        if isinstance(users, str):
            users = [u.strip() for u in users.split(",") if u.strip()] if users else []

        if not users:
            users = ["soc-team@company.com"]

        effective_subject = subject or f"[{severity.upper()}] Security Alert - Action Required"

        email_body = (
            f"SOARPlaybook Automated Alert\n"
            f"Timestamp: {now_display()}\n"
            f"Severity: {severity.upper()}\n"
            f"Incident: {incident_id or 'N/A'}\n\n"
            f"{message or 'An automated security action has been completed.'}\n\n"
            f"This is an automated message from the SOARPlaybook incident response platform."
        )

        self._sim_banner(
            f"Send email to {users} | Subject: {effective_subject[:50]}"
        )

        message_id = f"<{generate_ticket_id().lower()}@soarplaybook.local>"
        outputs = {
            "recipients_notified": len(users),
            "recipient_list": users,
            "message_id": message_id,
            "subject": effective_subject,
            "delivery_status": "delivered",
            "email_body_preview": email_body[:200],
        }
        self._log_action("notify_users", {"users": users, "subject": effective_subject}, outputs)
        return outputs

    def notify_soc(
        self,
        message: str = "",
        subject: str = "",
        severity: str = "high",
        playbook_name: str = "",
        incident_id: str = "",
        findings: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Send an alert to the SOC team distribution list.

        Returns:
            message_id, delivery_status, soc_team_notified
        """
        self._sim_delay(50, 200)
        self._maybe_fail("notify_soc")

        soc_dl = "soc@company.com"
        effective_subject = (
            subject
            or f"[{severity.upper()}] SOC Alert: {playbook_name or 'Incident Response Action'}"
        )

        email_body = (
            f"SOC Notification — SOARPlaybook Engine\n"
            f"{'=' * 50}\n"
            f"Incident ID : {incident_id or 'N/A'}\n"
            f"Playbook    : {playbook_name or 'N/A'}\n"
            f"Severity    : {severity.upper()}\n"
            f"Timestamp   : {now_display()}\n\n"
            f"Message:\n{message}\n\n"
            f"Findings:\n{findings or 'See attached execution log.'}\n"
        )

        self._sim_banner(f"Send SOC alert | Subject: {effective_subject[:50]}")

        message_id = f"<soc-{generate_ticket_id().lower()}@soarplaybook.local>"
        outputs = {
            "soc_team_notified": True,
            "soc_email": soc_dl,
            "message_id": message_id,
            "subject": effective_subject,
            "delivery_status": "delivered",
        }
        self._log_action("notify_soc", {"subject": effective_subject}, outputs)
        return outputs

    def notify_management(
        self,
        message: str = "",
        subject: str = "",
        severity: str = "critical",
        incident_id: str = "",
        executive_summary: str = "",
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Send an executive-level notification to management/CISO.

        Returns:
            message_id, management_notified, escalation_level
        """
        self._sim_delay(50, 300)
        self._maybe_fail("notify_management")

        management_dl = "management@company.com"
        effective_subject = (
            subject
            or f"[{severity.upper()}] Executive Briefing: Security Incident {incident_id}"
        )

        self._sim_banner(
            f"Send executive notification | Severity: {severity} | Subject: {effective_subject[:50]}"
        )

        escalation_level = {
            "critical": "CISO + VP Engineering + CEO",
            "high": "CISO + VP Engineering",
            "medium": "CISO",
            "low": "Security Manager",
        }.get(severity.lower(), "Security Manager")

        message_id = f"<mgmt-{generate_ticket_id().lower()}@soarplaybook.local>"
        outputs = {
            "management_notified": True,
            "management_email": management_dl,
            "message_id": message_id,
            "subject": effective_subject,
            "delivery_status": "delivered",
            "escalation_level": escalation_level,
        }
        self._log_action("notify_management", {"severity": severity}, outputs)
        return outputs
