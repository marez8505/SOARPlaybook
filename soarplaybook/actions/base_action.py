"""
SOARPlaybook Base Action

Abstract base class for all action modules. Provides:
- Simulation mode toggle
- Consistent logging interface
- Standardized response format
- Configurable success/failure for testing

Author: Edward Marez
License: MIT
"""

import time
import random
from abc import ABC
from typing import Any, Dict, Optional

from soarplaybook.utils import setup_logger, now_iso


class ActionResult:
    """Standardized result wrapper returned by all action methods."""

    def __init__(
        self,
        success: bool,
        action_name: str,
        outputs: Optional[Dict[str, Any]] = None,
        message: str = "",
        raw_response: Optional[Dict[str, Any]] = None,
    ):
        self.success = success
        self.action_name = action_name
        self.outputs = outputs or {}
        self.message = message
        self.raw_response = raw_response or {}
        self.timestamp = now_iso()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "action_name": self.action_name,
            "outputs": self.outputs,
            "message": self.message,
            "timestamp": self.timestamp,
        }


class BaseAction(ABC):
    """
    Abstract base class for all SOARPlaybook action modules.

    Each concrete action class simulates a real SOAR platform integration.
    In simulation mode the action logs what it *would* do without actually
    making network calls, creating tickets, or modifying firewall rules.

    Attributes:
        simulation: If True, all actions are dry-run (no real side effects)
        failure_rate: Float 0.0–1.0; probability of simulated random failure
                      (useful for testing error handling paths)
    """

    # Class-level logger (subclasses inherit)
    logger = setup_logger("soarplaybook.action")

    def __init__(self, simulation: bool = False, failure_rate: float = 0.0):
        self.simulation = simulation
        self.failure_rate = failure_rate
        self._action_class = self.__class__.__name__

    # ------------------------------------------------------------------
    # Simulation helpers
    # ------------------------------------------------------------------

    def _sim_delay(self, min_ms: float = 50, max_ms: float = 300) -> None:
        """Simulate realistic API latency in non-simulation runs."""
        if not self.simulation:
            time.sleep(random.uniform(min_ms, max_ms) / 1000)

    def _maybe_fail(self, action_name: str) -> None:
        """Randomly raise an error based on failure_rate (for testing)."""
        if self.failure_rate > 0 and random.random() < self.failure_rate:
            raise RuntimeError(
                f"[Simulated failure] Action '{action_name}' failed randomly "
                f"(failure_rate={self.failure_rate:.0%})"
            )

    def _log_action(self, method: str, inputs: Dict[str, Any], outputs: Dict[str, Any]) -> None:
        """Log an action execution with inputs and outputs."""
        sim_tag = "[SIM] " if self.simulation else ""
        self.logger.info(
            "%s%s.%s | inputs=%s | outputs=%s",
            sim_tag,
            self._action_class,
            method,
            {k: str(v)[:60] for k, v in inputs.items()},
            {k: str(v)[:60] for k, v in outputs.items()},
        )

    def _sim_banner(self, description: str) -> None:
        """Print a simulation mode notice for what would happen in production."""
        if self.simulation:
            print(f"    [SIM] Would: {description}")

    # ------------------------------------------------------------------
    # Standard result builders
    # ------------------------------------------------------------------

    def _success(
        self,
        action_name: str,
        outputs: Dict[str, Any],
        message: str = "",
    ) -> Dict[str, Any]:
        """Build a successful action result dict (also returned as dict for engine)."""
        self._log_action(action_name, {}, outputs)
        return outputs

    def _failure(self, action_name: str, error: str) -> None:
        """Log a failure and raise an exception."""
        self.logger.error("[%s] %s failed: %s", self._action_class, action_name, error)
        raise RuntimeError(f"{self._action_class}.{action_name} failed: {error}")

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    @staticmethod
    def _weighted_choice(options: list, weights: list) -> Any:
        """Return a weighted random choice from options."""
        total = sum(weights)
        r = random.uniform(0, total)
        cumulative = 0
        for option, weight in zip(options, weights):
            cumulative += weight
            if r <= cumulative:
                return option
        return options[-1]

    @staticmethod
    def _random_ip() -> str:
        """Generate a random non-RFC-1918 IP for simulation."""
        first_octets = [1, 23, 45, 67, 89, 104, 185, 195, 210]
        return (
            f"{random.choice(first_octets)}."
            f"{random.randint(1, 254)}."
            f"{random.randint(1, 254)}."
            f"{random.randint(1, 254)}"
        )
