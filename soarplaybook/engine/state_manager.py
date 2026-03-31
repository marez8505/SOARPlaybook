"""
SOARPlaybook State Manager

Tracks playbook execution state, variables, context, and supports
persistence for resuming interrupted playbook runs.

Author: Edward Marez
License: MIT
"""

import json
import os
import copy
from enum import Enum
from typing import Any, Dict, List, Optional
from soarplaybook.utils import now_iso, generate_execution_id, generate_incident_id, safe_json_dumps


class ExecutionStatus(str, Enum):
    """Playbook execution lifecycle states."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PAUSED = "paused"
    AWAITING_INPUT = "awaiting_input"


class StepStatus(str, Enum):
    """Individual step lifecycle states."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class StepRecord:
    """Immutable record of a single step execution."""

    def __init__(
        self,
        step_id: str,
        step_name: str,
        action: Optional[str] = None,
        status: StepStatus = StepStatus.PENDING,
    ):
        self.step_id = step_id
        self.step_name = step_name
        self.action = action
        self.status = status
        self.start_time: Optional[str] = None
        self.end_time: Optional[str] = None
        self.duration_ms: Optional[float] = None
        self.inputs: Dict[str, Any] = {}
        self.outputs: Dict[str, Any] = {}
        self.error: Optional[str] = None
        self.branch_taken: Optional[str] = None  # for decision steps
        self.condition_result: Optional[bool] = None
        self.log_entries: List[str] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_id": self.step_id,
            "step_name": self.step_name,
            "action": self.action,
            "status": self.status.value,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_ms": self.duration_ms,
            "inputs": self.inputs,
            "outputs": self.outputs,
            "error": self.error,
            "branch_taken": self.branch_taken,
            "condition_result": self.condition_result,
            "log_entries": self.log_entries,
        }


class StateManager:
    """
    Central state tracker for a single playbook execution run.

    Holds:
    - Playbook metadata
    - Global variable context (updated as steps produce outputs)
    - Ordered audit log of every step
    - Current execution pointer
    - Persistence interface (save/load from JSON)
    """

    def __init__(self, playbook_def: Dict[str, Any], initial_vars: Optional[Dict[str, Any]] = None):
        meta = playbook_def.get("playbook", playbook_def)
        self.execution_id: str = generate_execution_id()
        self.incident_id: str = generate_incident_id()
        self.playbook_name: str = meta.get("name", "Unknown Playbook")
        self.playbook_version: str = str(meta.get("version", "1.0"))
        self.playbook_severity: str = meta.get("severity", "medium")
        self.mitre_attack: List[str] = meta.get("mitre_attack", [])
        self.description: str = meta.get("description", "")
        self.author: str = meta.get("author", "Edward Marez")

        # Start with playbook-defined variable defaults, then overlay caller-supplied values
        self.variables: Dict[str, Any] = {}
        pb_vars = meta.get("variables", {})
        if isinstance(pb_vars, dict):
            self.variables.update(copy.deepcopy(pb_vars))
        if initial_vars:
            self.variables.update(initial_vars)

        self.status: ExecutionStatus = ExecutionStatus.PENDING
        self.current_step_id: Optional[str] = None
        self.step_records: List[StepRecord] = []
        self._step_record_map: Dict[str, StepRecord] = {}

        self.start_time: Optional[str] = None
        self.end_time: Optional[str] = None
        self.audit_log: List[Dict[str, Any]] = []
        self.is_simulation: bool = False

    # ------------------------------------------------------------------
    # Variable management
    # ------------------------------------------------------------------

    def get_variable(self, key: str, default: Any = None) -> Any:
        """Retrieve a variable from execution context."""
        return self.variables.get(key, default)

    def set_variable(self, key: str, value: Any) -> None:
        """Set or update a variable in execution context."""
        self.variables[key] = value
        self._audit("variable_set", {"key": key, "value": value})

    def update_variables(self, updates: Dict[str, Any]) -> None:
        """Batch-update variables."""
        for key, value in updates.items():
            self.set_variable(key, value)

    # ------------------------------------------------------------------
    # Step tracking
    # ------------------------------------------------------------------

    def begin_step(self, step_id: str, step_name: str, action: Optional[str] = None) -> StepRecord:
        """Mark a step as started and return its record."""
        record = StepRecord(step_id, step_name, action, StepStatus.RUNNING)
        record.start_time = now_iso()
        self.step_records.append(record)
        self._step_record_map[step_id] = record
        self.current_step_id = step_id
        self._audit("step_started", {"step_id": step_id, "step_name": step_name, "action": action})
        return record

    def complete_step(
        self,
        record: StepRecord,
        outputs: Optional[Dict[str, Any]] = None,
        duration_ms: float = 0.0,
    ) -> None:
        """Mark a step as successfully completed."""
        record.status = StepStatus.COMPLETED
        record.end_time = now_iso()
        record.duration_ms = duration_ms
        record.outputs = outputs or {}
        # Promote step outputs into global variable context
        self.update_variables(record.outputs)
        self._audit(
            "step_completed",
            {"step_id": record.step_id, "outputs": record.outputs, "duration_ms": duration_ms},
        )

    def fail_step(self, record: StepRecord, error: str, duration_ms: float = 0.0) -> None:
        """Mark a step as failed with an error message."""
        record.status = StepStatus.FAILED
        record.end_time = now_iso()
        record.duration_ms = duration_ms
        record.error = error
        self._audit("step_failed", {"step_id": record.step_id, "error": error})

    def skip_step(self, step_id: str, step_name: str, reason: str = "") -> StepRecord:
        """Mark a step as skipped (not on current branch)."""
        record = StepRecord(step_id, step_name, None, StepStatus.SKIPPED)
        record.start_time = now_iso()
        record.end_time = now_iso()
        record.duration_ms = 0.0
        record.error = reason
        self.step_records.append(record)
        self._step_record_map[step_id] = record
        self._audit("step_skipped", {"step_id": step_id, "reason": reason})
        return record

    def get_step_record(self, step_id: str) -> Optional[StepRecord]:
        return self._step_record_map.get(step_id)

    # ------------------------------------------------------------------
    # Execution lifecycle
    # ------------------------------------------------------------------

    def start_execution(self) -> None:
        self.status = ExecutionStatus.RUNNING
        self.start_time = now_iso()
        self._audit("execution_started", {
            "execution_id": self.execution_id,
            "incident_id": self.incident_id,
            "playbook": self.playbook_name,
            "simulation": self.is_simulation,
        })

    def complete_execution(self) -> None:
        self.status = ExecutionStatus.COMPLETED
        self.end_time = now_iso()
        self._audit("execution_completed", {
            "execution_id": self.execution_id,
            "steps_run": len([r for r in self.step_records if r.status == StepStatus.COMPLETED]),
        })

    def fail_execution(self, reason: str) -> None:
        self.status = ExecutionStatus.FAILED
        self.end_time = now_iso()
        self._audit("execution_failed", {"reason": reason})

    # ------------------------------------------------------------------
    # Audit log
    # ------------------------------------------------------------------

    def _audit(self, event_type: str, data: Dict[str, Any]) -> None:
        entry = {"timestamp": now_iso(), "event": event_type, "data": data}
        self.audit_log.append(entry)

    def add_log(self, message: str, level: str = "INFO") -> None:
        """Append a free-form log message to the audit trail."""
        self._audit("log", {"level": level, "message": message})

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Serialize full execution state to a dictionary."""
        return {
            "execution_id": self.execution_id,
            "incident_id": self.incident_id,
            "playbook_name": self.playbook_name,
            "playbook_version": self.playbook_version,
            "playbook_severity": self.playbook_severity,
            "mitre_attack": self.mitre_attack,
            "description": self.description,
            "author": self.author,
            "status": self.status.value,
            "is_simulation": self.is_simulation,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "current_step_id": self.current_step_id,
            "variables": self.variables,
            "step_records": [r.to_dict() for r in self.step_records],
            "audit_log": self.audit_log,
        }

    def save(self, path: str) -> str:
        """Persist execution state to a JSON file. Returns the file path."""
        os.makedirs(os.path.dirname(path) if os.path.dirname(path) else ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(safe_json_dumps(self.to_dict()))
        return path

    @classmethod
    def load(cls, path: str) -> "StateManager":
        """Restore a StateManager from a saved JSON file (for resumability)."""
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        # Reconstruct a minimal playbook_def so the constructor is happy
        pb_def = {
            "playbook": {
                "name": data["playbook_name"],
                "version": data["playbook_version"],
                "severity": data["playbook_severity"],
                "mitre_attack": data["mitre_attack"],
                "description": data["description"],
                "author": data["author"],
                "variables": data["variables"],
            }
        }
        instance = cls(pb_def)
        instance.execution_id = data["execution_id"]
        instance.incident_id = data["incident_id"]
        instance.status = ExecutionStatus(data["status"])
        instance.is_simulation = data.get("is_simulation", False)
        instance.start_time = data["start_time"]
        instance.end_time = data["end_time"]
        instance.current_step_id = data["current_step_id"]
        instance.variables = data["variables"]
        instance.audit_log = data["audit_log"]
        for sr in data.get("step_records", []):
            rec = StepRecord(sr["step_id"], sr["step_name"], sr["action"], StepStatus(sr["status"]))
            rec.start_time = sr["start_time"]
            rec.end_time = sr["end_time"]
            rec.duration_ms = sr["duration_ms"]
            rec.inputs = sr["inputs"]
            rec.outputs = sr["outputs"]
            rec.error = sr["error"]
            rec.branch_taken = sr["branch_taken"]
            rec.condition_result = sr["condition_result"]
            rec.log_entries = sr["log_entries"]
            instance.step_records.append(rec)
            instance._step_record_map[rec.step_id] = rec
        return instance

    def get_summary(self) -> Dict[str, Any]:
        """Return a compact execution summary dictionary."""
        completed = [r for r in self.step_records if r.status == StepStatus.COMPLETED]
        failed = [r for r in self.step_records if r.status == StepStatus.FAILED]
        skipped = [r for r in self.step_records if r.status == StepStatus.SKIPPED]
        total_ms = sum(r.duration_ms or 0 for r in self.step_records)
        return {
            "execution_id": self.execution_id,
            "incident_id": self.incident_id,
            "playbook": self.playbook_name,
            "severity": self.playbook_severity,
            "status": self.status.value,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "total_duration_ms": total_ms,
            "steps_completed": len(completed),
            "steps_failed": len(failed),
            "steps_skipped": len(skipped),
            "total_steps": len(self.step_records),
            "mitre_attack": self.mitre_attack,
        }
