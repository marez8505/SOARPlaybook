"""
SOARPlaybook - Security Orchestration, Automation, and Response Playbook Engine

Author: Edward Marez
License: MIT

A professional SOAR platform simulator that demonstrates SOC automation skills
through playbook-driven incident response workflows.
"""

__version__ = "1.0.0"
__author__ = "Edward Marez"
__license__ = "MIT"

from soarplaybook.engine.playbook_engine import PlaybookEngine
from soarplaybook.engine.playbook_parser import PlaybookParser
from soarplaybook.engine.state_manager import StateManager

__all__ = ["PlaybookEngine", "PlaybookParser", "StateManager"]
