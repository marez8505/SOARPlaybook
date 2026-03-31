"""
SOARPlaybook Execution Engine

Executes playbooks step by step, handling:
- Action dispatch
- Conditional branching (decision nodes)
- Parallel step execution
- Error handling and retry logic
- Full audit logging via StateManager

Author: Edward Marez
License: MIT
"""

import time
import threading
import concurrent.futures
from typing import Any, Dict, List, Optional, Tuple

from soarplaybook.engine.playbook_parser import PlaybookParser
from soarplaybook.engine.decision_engine import DecisionEngine, ConditionEvaluationError
from soarplaybook.engine.state_manager import StateManager, ExecutionStatus, StepStatus
from soarplaybook.utils import setup_logger, format_duration, colorize, severity_badge

logger = setup_logger("soarplaybook.engine")

# Lazy-loaded action registry to avoid circular imports
_ACTION_REGISTRY = None


def _get_action_registry():
    global _ACTION_REGISTRY
    if _ACTION_REGISTRY is None:
        from soarplaybook.actions import ACTION_REGISTRY
        _ACTION_REGISTRY = ACTION_REGISTRY
    return _ACTION_REGISTRY


class PlaybookExecutionError(Exception):
    """Raised for unrecoverable playbook execution failures."""
    pass


class PlaybookEngine:
    """
    Core playbook execution engine.

    Walks the step graph defined by the playbook, dispatching each step
    to the appropriate action module and tracking all state via StateManager.

    Supports:
    - Sequential step execution with 'next' pointer
    - Decision branching (on_true / on_false)
    - Parallel step groups (parallel_steps list)
    - Error step routing (on_error)
    - Retry logic (retry count per step)
    - Simulation/dry-run mode (no real side effects, uses preset data)
    """

    MAX_STEPS = 200  # circuit breaker — prevent infinite loops

    def __init__(self, verbose: bool = True):
        self.parser = PlaybookParser()
        self.decision_engine = DecisionEngine()
        self.verbose = verbose

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(
        self,
        playbook_path: str,
        variables: Optional[Dict[str, Any]] = None,
        simulation: bool = False,
        log_path: Optional[str] = None,
    ) -> StateManager:
        """
        Execute a playbook from a YAML file.

        Args:
            playbook_path: Path to the .yml playbook file
            variables: Initial variable overrides
            simulation: If True, actions use simulated data and mark as dry-run
            log_path: Optional path to save the execution log JSON

        Returns:
            The completed StateManager with full execution state.
        """
        playbook_def = self.parser.load(playbook_path)
        return self._execute(playbook_def, variables or {}, simulation, log_path)

    def run_from_dict(
        self,
        playbook_def: Dict[str, Any],
        variables: Optional[Dict[str, Any]] = None,
        simulation: bool = False,
        log_path: Optional[str] = None,
    ) -> StateManager:
        """Execute a playbook from an already-loaded dict."""
        return self._execute(playbook_def, variables or {}, simulation, log_path)

    # ------------------------------------------------------------------
    # Internal execution loop
    # ------------------------------------------------------------------

    def _execute(
        self,
        playbook_def: Dict[str, Any],
        variables: Dict[str, Any],
        simulation: bool,
        log_path: Optional[str],
    ) -> StateManager:
        state = StateManager(playbook_def, variables)
        state.is_simulation = simulation

        if simulation:
            self._print(colorize("[SIMULATION MODE] No real actions will be executed.", "yellow"))

        self._print(
            f"\n{colorize('=' * 60, 'cyan')}\n"
            f"  Playbook : {state.playbook_name}\n"
            f"  Severity : {severity_badge(state.playbook_severity)}\n"
            f"  Exec ID  : {state.execution_id}\n"
            f"  Incident : {state.incident_id}\n"
            f"{colorize('=' * 60, 'cyan')}\n"
        )

        step_map = self.parser.get_step_map(playbook_def)
        first_step_id = self.parser.get_first_step_id(playbook_def)

        if not first_step_id:
            raise PlaybookExecutionError("Playbook contains no steps")

        state.start_execution()
        current_step_id: Optional[str] = first_step_id
        executed_count = 0

        try:
            while current_step_id is not None:
                if executed_count >= self.MAX_STEPS:
                    raise PlaybookExecutionError(
                        f"Circuit breaker: exceeded {self.MAX_STEPS} steps — possible loop detected"
                    )

                step = step_map.get(current_step_id)
                if step is None:
                    raise PlaybookExecutionError(
                        f"Step '{current_step_id}' referenced but not found in playbook"
                    )

                current_step_id = self._execute_step(step, step_map, state, simulation)
                executed_count += 1

            state.complete_execution()
            self._print_summary(state)

        except Exception as exc:
            state.fail_execution(str(exc))
            self._print(colorize(f"\n[ERROR] Execution failed: {exc}", "red"))
            logger.error("Playbook execution failed: %s", exc, exc_info=True)

        finally:
            if log_path:
                saved = state.save(log_path)
                self._print(colorize(f"\n  Execution log saved to: {saved}", "cyan"))

        return state

    def _execute_step(
        self,
        step: Dict[str, Any],
        step_map: Dict[str, Dict[str, Any]],
        state: StateManager,
        simulation: bool,
    ) -> Optional[str]:
        """
        Execute a single step. Returns the ID of the next step to run, or None.
        """
        step_id = step["id"]
        step_name = step["name"]
        step_type = step.get("type", "action")

        # Substitute variables in step inputs
        raw_inputs = step.get("inputs", {})
        resolved_inputs = self.decision_engine.substitute_variables(raw_inputs, state.variables)

        record = state.begin_step(step_id, step_name, step.get("action"))
        record.inputs = resolved_inputs

        self._print(
            f"\n  {colorize('►', 'cyan')} Step: {colorize(step_name, 'bold')} [{step_id}]"
        )

        t_start = time.monotonic()

        try:
            if step_type == "decision":
                next_id = self._execute_decision(step, record, state)
            elif step_type == "parallel":
                next_id = self._execute_parallel(step, step_map, state, simulation)
                record.status = StepStatus.COMPLETED
                record.end_time = record.start_time  # parallel sets its own timing
            elif step_type == "manual":
                next_id = self._execute_manual(step, record, state)
            else:
                next_id = self._execute_action(step, record, state, resolved_inputs, simulation)

            elapsed_ms = (time.monotonic() - t_start) * 1000
            if record.status != StepStatus.COMPLETED:
                state.complete_step(record, record.outputs, elapsed_ms)
            else:
                record.duration_ms = elapsed_ms

            self._print(
                f"    {colorize('✓', 'green')} Completed in {format_duration(elapsed_ms / 1000)}"
            )
            return next_id

        except Exception as exc:
            elapsed_ms = (time.monotonic() - t_start) * 1000
            on_error = step.get("on_error")
            error_msg = str(exc)
            state.fail_step(record, error_msg, elapsed_ms)
            self._print(colorize(f"    ✗ Failed: {error_msg}", "red"))

            if on_error and on_error in step_map:
                self._print(colorize(f"    → Routing to error handler: {on_error}", "yellow"))
                return on_error

            retry = step.get("retry", 0)
            if retry > 0:
                step["retry"] = retry - 1
                self._print(colorize(f"    ↻ Retrying ({retry} attempts left)...", "yellow"))
                return step_id  # retry current step

            raise PlaybookExecutionError(f"Step '{step_id}' failed with no error handler: {error_msg}") from exc

    def _execute_action(
        self,
        step: Dict[str, Any],
        record,
        state: StateManager,
        resolved_inputs: Dict[str, Any],
        simulation: bool,
    ) -> Optional[str]:
        """Dispatch to the appropriate action class/method."""
        action_key = step.get("action", "")
        registry = _get_action_registry()

        if not action_key:
            raise PlaybookExecutionError(f"Step '{step['id']}' has no 'action' defined")

        entry = registry.get(action_key)
        if not entry:
            raise PlaybookExecutionError(f"Unknown action: '{action_key}'")

        action_class, method_name = entry
        action_instance = action_class(simulation=simulation)
        method = getattr(action_instance, method_name, None)
        if method is None:
            raise PlaybookExecutionError(
                f"Action class {action_class.__name__} has no method '{method_name}'"
            )

        self._print(
            f"    {colorize('⚡', 'yellow')} Executing: {action_key}"
            + (" [SIM]" if simulation else "")
        )

        result = method(**resolved_inputs)

        # Map declared output names from step definition to result dict
        declared_outputs: List[str] = step.get("outputs", [])
        outputs: Dict[str, Any] = {}
        if isinstance(result, dict):
            outputs.update(result)
        if declared_outputs:
            for out_key in declared_outputs:
                if out_key not in outputs and isinstance(result, dict):
                    outputs[out_key] = result.get(out_key)

        record.outputs = outputs

        # Print key result values
        if outputs:
            for k, v in list(outputs.items())[:4]:  # show up to 4 outputs
                self._print(f"    {colorize('·', 'blue')} {k}: {v}")

        return step.get("next")

    def _execute_decision(
        self,
        step: Dict[str, Any],
        record,
        state: StateManager,
    ) -> Optional[str]:
        """Evaluate a condition and choose the next branch."""
        try:
            branch_id, result, explanation = self.decision_engine.resolve_branch(
                step, state.variables
            )
        except ConditionEvaluationError as exc:
            raise PlaybookExecutionError(f"Decision evaluation error: {exc}") from exc

        record.condition_result = result
        record.branch_taken = branch_id
        record.outputs = {"condition_result": result, "branch_taken": branch_id}

        direction = colorize("TRUE", "green") if result else colorize("FALSE", "red")
        self._print(f"    {colorize('?', 'magenta')} Condition: {step.get('condition')}")
        self._print(f"    {colorize('→', 'magenta')} Result: {direction} → {branch_id}")

        state.complete_step(record, record.outputs)
        return branch_id

    def _execute_parallel(
        self,
        step: Dict[str, Any],
        step_map: Dict[str, Dict[str, Any]],
        state: StateManager,
        simulation: bool,
    ) -> Optional[str]:
        """Execute a group of steps concurrently and wait for all to complete."""
        parallel_ids: List[str] = step.get("parallel_steps", [])
        if not parallel_ids:
            return step.get("next")

        self._print(
            f"    {colorize('⧖', 'magenta')} Launching {len(parallel_ids)} parallel steps"
        )

        results: Dict[str, Any] = {}
        errors: List[str] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(parallel_ids)) as executor:
            future_to_id = {
                executor.submit(
                    self._execute_step, step_map[sid], step_map, state, simulation
                ): sid
                for sid in parallel_ids
                if sid in step_map
            }
            for future in concurrent.futures.as_completed(future_to_id):
                sid = future_to_id[future]
                try:
                    future.result()
                except Exception as exc:
                    errors.append(f"{sid}: {exc}")

        if errors:
            raise PlaybookExecutionError(
                f"Parallel steps failed: {'; '.join(errors)}"
            )

        return step.get("next")

    def _execute_manual(
        self,
        step: Dict[str, Any],
        record,
        state: StateManager,
    ) -> Optional[str]:
        """
        Simulate a manual decision point.

        In a real SOAR platform this would pause and wait for analyst input.
        In simulation/demo mode we auto-approve.
        """
        prompt = step.get("prompt", "Manual action required — approve to continue?")
        self._print(
            f"    {colorize('[MANUAL]', 'yellow')} {prompt}"
        )
        if state.is_simulation:
            self._print(colorize("    → Auto-approved (simulation mode)", "yellow"))
            record.outputs = {"manual_decision": "approved", "auto_approved": True}
        else:
            # In real execution, auto-approve for demo purposes
            # (a real system would block on analyst input)
            record.outputs = {"manual_decision": "approved", "auto_approved": True}
            self._print(colorize("    → Approved (demo auto-approve)", "cyan"))

        state.complete_step(record, record.outputs)
        return step.get("next")

    # ------------------------------------------------------------------
    # Output helpers
    # ------------------------------------------------------------------

    def _print(self, msg: str) -> None:
        if self.verbose:
            print(msg)

    def _print_summary(self, state: StateManager) -> None:
        summary = state.get_summary()
        status_color = "green" if state.status == ExecutionStatus.COMPLETED else "red"
        self._print(
            f"\n{colorize('=' * 60, 'cyan')}\n"
            f"  EXECUTION SUMMARY\n"
            f"{colorize('=' * 60, 'cyan')}\n"
            f"  Incident ID : {summary['incident_id']}\n"
            f"  Status      : {colorize(summary['status'].upper(), status_color)}\n"
            f"  Steps Done  : {summary['steps_completed']} / {summary['total_steps']}\n"
            f"  Duration    : {format_duration(summary['total_duration_ms'] / 1000)}\n"
            f"  MITRE       : {', '.join(summary['mitre_attack']) or 'N/A'}\n"
            f"{colorize('=' * 60, 'cyan')}\n"
        )
