"""
SOARPlaybook Report Generator

Generates formatted incident response reports from saved execution log files.
Supports HTML and text output formats.

Author: Edward Marez
License: MIT
"""

import json
import os
from typing import Any, Dict, Optional

from soarplaybook.utils import setup_logger, now_display, format_duration

logger = setup_logger("soarplaybook.report")


class ReportGenerator:
    """
    Generates human-readable incident response reports from execution log JSON files.

    Decoupled from the DocumentationAction so reports can be generated
    independently after a playbook run completes.
    """

    SUPPORTED_FORMATS = ("html", "text", "txt")

    def __init__(self):
        self._state: Optional[Dict[str, Any]] = None

    def load_execution_log(self, log_path: str) -> "ReportGenerator":
        """
        Load a saved execution log JSON file.

        Args:
            log_path: Path to the .json execution log saved by StateManager.save()

        Returns:
            self (for chaining)
        """
        if not os.path.isfile(log_path):
            raise FileNotFoundError(f"Execution log not found: {log_path}")

        with open(log_path, "r", encoding="utf-8") as f:
            self._state = json.load(f)
        logger.info("Loaded execution log: %s", log_path)
        return self

    def generate(
        self,
        output_format: str = "html",
        output_path: Optional[str] = None,
    ) -> str:
        """
        Render the loaded execution log as a report.

        Args:
            output_format: 'html' or 'text'
            output_path: File path to write the report to. If None, returns content only.

        Returns:
            The rendered report content string.
        """
        if self._state is None:
            raise RuntimeError("No execution log loaded. Call load_execution_log() first.")

        fmt = output_format.lower().strip()
        if fmt not in self.SUPPORTED_FORMATS:
            raise ValueError(f"Unsupported format '{fmt}'. Choose from: {self.SUPPORTED_FORMATS}")

        if fmt == "html":
            content = self._render_html()
        else:
            content = self._render_text()

        if output_path:
            os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(content)
            logger.info("Report written to: %s", output_path)

        return content

    def print_summary(self) -> None:
        """Print a compact execution summary to stdout."""
        if self._state is None:
            print("No execution log loaded.")
            return

        s = self._state
        steps = s.get("step_records", [])
        total_ms = sum(r.get("duration_ms") or 0 for r in steps)
        completed = sum(1 for r in steps if r.get("status") == "completed")
        failed = sum(1 for r in steps if r.get("status") == "failed")

        print(f"\n{'=' * 60}")
        print(f"  Execution Report — {s.get('playbook_name', 'Unknown')}")
        print(f"{'=' * 60}")
        print(f"  Execution ID : {s.get('execution_id')}")
        print(f"  Incident ID  : {s.get('incident_id')}")
        print(f"  Status       : {s.get('status', '').upper()}")
        print(f"  Severity     : {s.get('playbook_severity', '').upper()}")
        print(f"  Start Time   : {s.get('start_time')}")
        print(f"  End Time     : {s.get('end_time')}")
        print(f"  Duration     : {format_duration(total_ms / 1000)}")
        print(f"  Steps Done   : {completed}/{len(steps)} ({failed} failed)")
        print(f"  MITRE ATT&CK : {', '.join(s.get('mitre_attack', [])) or 'N/A'}")
        print(f"{'=' * 60}\n")

        # Step table
        print(f"  {'#':<4} {'Step':<35} {'Status':<12} {'Duration'}")
        print(f"  {'-'*4} {'-'*35} {'-'*12} {'-'*10}")
        for i, step in enumerate(steps, 1):
            dur = f"{step.get('duration_ms', 0):.0f}ms" if step.get("duration_ms") else "—"
            status = step.get("status", "?").upper()
            name = (step.get("step_name") or step.get("step_id") or "")[:35]
            print(f"  {i:<4} {name:<35} {status:<12} {dur}")
        print()

    # ------------------------------------------------------------------
    # Rendering helpers
    # ------------------------------------------------------------------

    def _render_text(self) -> str:
        s = self._state
        steps = s.get("step_records", [])
        total_ms = sum(r.get("duration_ms") or 0 for r in steps)
        completed = sum(1 for r in steps if r.get("status") == "completed")
        failed = sum(1 for r in steps if r.get("status") == "failed")

        lines = [
            "=" * 70,
            "INCIDENT RESPONSE REPORT — SOARPlaybook Engine",
            "=" * 70,
            f"Incident ID    : {s.get('incident_id')}",
            f"Execution ID   : {s.get('execution_id')}",
            f"Playbook       : {s.get('playbook_name')}",
            f"Version        : {s.get('playbook_version')}",
            f"Author         : {s.get('author')}",
            f"Severity       : {s.get('playbook_severity', '').upper()}",
            f"Status         : {s.get('status', '').upper()}",
            f"Simulation     : {s.get('is_simulation')}",
            f"Start Time     : {s.get('start_time')}",
            f"End Time       : {s.get('end_time')}",
            f"Total Duration : {format_duration(total_ms / 1000)}",
            f"Steps Complete : {completed} / {len(steps)}",
            f"Steps Failed   : {failed}",
            f"MITRE ATT&CK   : {', '.join(s.get('mitre_attack', [])) or 'None'}",
            "",
            "STEP EXECUTION LOG",
            "-" * 70,
        ]

        for i, step in enumerate(steps, 1):
            lines.append(
                f"[{i:02d}] {step.get('step_name', '')} [{step.get('status', '').upper()}]"
            )
            if step.get("action"):
                lines.append(f"     Action   : {step['action']}")
            if step.get("duration_ms") is not None:
                lines.append(f"     Duration : {step['duration_ms']:.0f}ms")
            if step.get("error"):
                lines.append(f"     Error    : {step['error']}")
            outputs = step.get("outputs") or {}
            for k, v in list(outputs.items())[:3]:
                lines.append(f"     {k}: {str(v)[:60]}")

        lines += [
            "",
            "INCIDENT VARIABLES",
            "-" * 70,
        ]
        for k, v in s.get("variables", {}).items():
            if v not in (None, "", [], {}):
                lines.append(f"  {k}: {str(v)[:80]}")

        lines += [
            "",
            f"Generated : {now_display()}",
            "Generated by SOARPlaybook Engine v1.0.0 | Author: Edward Marez",
            "=" * 70,
        ]
        return "\n".join(lines)

    def _render_html(self) -> str:
        """Delegate to the DocumentationAction HTML renderer via state dict."""
        from soarplaybook.actions.documentation_action import DocumentationAction
        action = DocumentationAction(simulation=True)

        s = self._state
        inc_id = s.get("incident_id", "UNKNOWN")
        pb_name = s.get("playbook_name", "Unknown Playbook")
        severity = s.get("playbook_severity", "medium")
        status = s.get("status", "completed")

        outcome = (
            f"Playbook '{pb_name}' executed with status {status.upper()}. "
            f"Generated from saved execution log."
        )

        content, _ = action._render_html_report(
            incident_id=inc_id,
            playbook_name=pb_name,
            severity=severity,
            outcome=outcome,
            output_path="",  # no write here; we'll handle it above
            state=s,
        )
        return content

    def from_dict(self, state_dict: Dict[str, Any]) -> "ReportGenerator":
        """Load state directly from a dict (for testing)."""
        self._state = state_dict
        return self
