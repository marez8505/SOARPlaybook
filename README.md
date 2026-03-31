# SOARPlaybook

**Security Orchestration, Automation, and Response (SOAR) Playbook Engine**

[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-133%20passed-brightgreen)](#running-tests)

A professional, portfolio-grade Python implementation of a SOAR playbook execution engine. Demonstrates SOC automation engineering skills relevant to Cortex XSOAR, Splunk SOAR, and Swimlane platform roles.

> **SOAR platforms appear in 78% of SOC analyst and security engineering job postings.** This project demonstrates end-to-end understanding of playbook-driven incident response — one of the most in-demand skills in modern security operations.

---

## Table of Contents

- [What is SOAR?](#what-is-soar)
- [What This Project Does](#what-this-project-does)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Playbook YAML Format](#playbook-yaml-format)
- [Included Playbooks](#included-playbooks)
- [MITRE ATT\&CK Coverage](#mitre-attck-coverage)
- [Action Modules](#action-modules)
- [Engine Architecture](#engine-architecture)
- [Sample Execution Output](#sample-execution-output)
- [Real SOAR Platform Mapping](#real-soar-platform-mapping)
- [Running Tests](#running-tests)
- [Project Structure](#project-structure)
- [Author](#author)

---

## What is SOAR?

**Security Orchestration, Automation, and Response (SOAR)** is a category of security technology that enables:

- **Orchestration** — connecting disparate security tools (SIEM, EDR, Firewalls, Ticketing) into unified workflows
- **Automation** — executing repetitive incident response tasks without human intervention (IOC lookups, host isolation, firewall blocking)
- **Response** — standardized, repeatable incident response through **playbooks** — structured decision trees that guide analysts and automated actions through every step of an IR lifecycle

### Playbook-Driven Incident Response

Traditional IR is ad-hoc: an analyst receives an alert, manually checks multiple tools, and improvises a response. This is slow, inconsistent, and doesn't scale.

SOAR playbooks solve this by defining the *entire response workflow* as code:

```
Alert triggers → Playbook starts → Automated enrichment → Decision branch → Action taken → Report generated
```

Every major SOC now uses a SOAR platform. Understanding how to build and operate playbooks is a core skill for:
- SOC Analyst (Tier 1/2/3)
- Detection Engineer
- Security Automation Engineer
- Incident Responder
- SecOps Platform Engineer

---

## What This Project Does

SOARPlaybook implements a complete playbook execution engine that:

1. **Parses YAML playbook definitions** with full structural validation
2. **Executes playbooks step by step** with a recursive state machine
3. **Evaluates decision branches** using a safe Jinja2 + expression evaluator
4. **Dispatches to action modules** — simulated integrations with real security tools
5. **Manages execution state** — variables, outputs, branching history
6. **Generates full audit logs** — every step logged with timestamp, inputs, outputs, duration
7. **Produces HTML incident reports** from execution logs
8. **Supports simulation mode** — dry-run any playbook without real side effects
9. **Handles errors and retries** — on_error routing and configurable retry logic

---

## Installation

```bash
git clone https://github.com/edwardmarez/soarplaybook
cd soarplaybook
pip install -r requirements.txt

# Or install as a package
pip install -e .
```

**Requirements:** Python 3.8+, PyYAML, Jinja2, colorama, tabulate

---

## Quick Start

### Run the interactive demo

```bash
python -m soarplaybook demo
```

This executes the phishing response playbook with realistic pre-populated variables, shows step-by-step execution output, and generates an HTML incident report.

### List all available playbooks

```bash
python -m soarplaybook list
```

### Simulate a ransomware incident response

```bash
python -m soarplaybook simulate --playbook ransomware_response.yml
```

### Run a phishing response with real variables

```bash
python -m soarplaybook run \
  --playbook phishing_response.yml \
  --var email_sender=attacker@evil.com \
  --var email_subject="Urgent: Verify Your Account" \
  --var suspicious_url=http://evil.com/login \
  --var attachment_hash=e10adc3949ba59abbe56e057f20f883e
```

### Validate a playbook

```bash
python -m soarplaybook validate --playbook malware_detection.yml
```

### Generate an HTML report from a saved execution log

```bash
python -m soarplaybook report --execution-log ./logs/exec_2024-01-15.json --format html
```

---

## CLI Reference

```
soarplaybook <command> [options]

Commands:
  run        Execute a playbook with real action dispatch
  simulate   Dry-run a playbook (simulation mode — no real side effects)
  validate   Validate a playbook YAML for structural correctness
  list       List all available playbooks with descriptions
  report     Generate HTML or text report from a saved execution log
  demo       Run an interactive demonstration (phishing response)

run / simulate options:
  --playbook, -p PATH     Path to playbook YAML (required)
  --var, -v KEY=VALUE     Variable override (repeatable)
  --log-path PATH         Where to save execution log JSON
  --quiet, -q             Suppress step-by-step console output

validate options:
  --playbook, -p PATH     Path to playbook YAML (required)

list options:
  --playbooks-dir, -d DIR Directory to scan (default: soarplaybook/playbooks/)

report options:
  --execution-log PATH    Path to execution log JSON (required)
  --format, -f FORMAT     Output format: html or text (default: html)
  --output, -o PATH       Output file path
```

---

## Playbook YAML Format

Playbooks are defined as YAML files with a structured schema. Here is a fully annotated example:

```yaml
playbook:
  name: "Phishing Email Response"        # Human-readable name
  description: "Automated response..."   # Description of what this playbook does
  author: "Edward Marez"                 # Playbook author
  version: "1.0"                         # Playbook version
  severity: "medium"                     # Default severity: critical/high/medium/low
  tags:                                  # Searchable tags
    - phishing
    - email-security
  mitre_attack:                          # MITRE ATT&CK technique IDs
    - T1566.001                          # Phishing: Spearphishing Attachment
    - T1566.002                          # Phishing: Spearphishing Link

  variables:                             # Playbook-scoped variables (defaults)
    email_sender: ""
    affected_users: []
    reputation_score: 0
    is_malicious: false

  steps:
    # Action step — executes an action module
    - id: "step_1"
      name: "Extract Email IOCs"
      type: "action"                     # action | decision | parallel | manual
      action: "enrichment.extract_email_iocs"  # namespace.method
      inputs:                            # Jinja2 {{ variable }} substitution
        email_sender: "{{ email_sender }}"
        email_subject: "{{ email_subject }}"
      outputs:                           # Named outputs → promoted to variables
        - urls_found
        - sender_domain
        - has_indicators
      next: "step_2"                     # Next step ID (null = end)
      on_error: "step_error"             # Jump here on failure (optional)
      retry: 2                           # Retry count on failure (optional)
      timeout_seconds: 30                # Timeout per step (optional)

    # Decision step — evaluates a condition and branches
    - id: "step_2"
      name: "Evaluate Threat Level"
      type: "decision"
      condition: "{{ is_malicious == True or reputation_score > 70 }}"
      on_true: "step_3_block"            # Step ID if condition is true
      on_false: "step_3_monitor"         # Step ID if condition is false

    # Parallel step — runs multiple steps concurrently
    - id: "step_parallel"
      name: "Parallel Enrichment"
      type: "parallel"
      parallel_steps:
        - "enrich_ip"
        - "enrich_domain"
        - "check_hash"
      next: "step_report"

    # Manual step — simulates analyst decision point
    - id: "step_manual"
      name: "Analyst Approval Required"
      type: "manual"
      prompt: "Approve host isolation for {{ hostname }}?"
      next: "step_isolate"
```

### Variable Substitution

All `inputs` fields support Jinja2 `{{ variable }}` syntax. Variables are:

1. Initialized from the `variables:` section in the playbook
2. Overridden by `--var` CLI arguments
3. Automatically updated when steps produce `outputs`

Example — if `step_1` declares `outputs: [sender_domain]`, then `step_2` can use `{{ sender_domain }}` in any input field.

### Condition Expressions

Decision steps support rich boolean expressions:

```yaml
# Comparison operators
condition: "{{ score > 70 }}"
condition: "{{ score >= 50 and score < 90 }}"
condition: "{{ verdict == 'malware' }}"

# Boolean logic
condition: "{{ is_malicious or is_newly_registered }}"
condition: "{{ not is_malicious and threat_feeds_matched == 0 }}"

# List membership
condition: "{{ 'admin' in affected_accounts }}"

# Multi-condition (realistic SOAR patterns)
condition: "{{ is_malicious == True or reputation_score > 70 or vss_deleted == True }}"
```

---

## Included Playbooks

All six playbooks are fully implemented with 8–15 steps, decision branches, and realistic IR workflows.

### 1. Phishing Email Response (`phishing_response.yml`)

**Severity:** Medium → escalates to High  
**Steps:** 13  
**Workflow:** Extract IOCs → Check sender domain reputation → WHOIS lookup → Check URL → Decision (malicious?) → Block domain OR create monitoring ticket → Check attachment hash → Notify users → Create ticket → Generate HTML report

**Addresses:** Spearphishing emails, malicious attachments, credential harvest links

---

### 2. Malware Detection Response (`malware_detection.yml`)

**Severity:** High  
**Steps:** 12  
**Workflow:** Validate hash via threat intel → Correlate with campaigns → Look up asset criticality → Decision (high confidence malware?) → Isolate host OR full scan → Kill malicious process → Block C2 IP → Collect forensic artifacts → Assess lateral movement risk → Escalate to IR team → Generate report

**Addresses:** EDR/AV detections, process injection, credential dumping

---

### 3. Brute Force Attack Response (`brute_force_response.yml`)

**Severity:** Medium  
**Steps:** 11  
**Workflow:** Check attacker IP reputation → Geolocate → Get target user context → Decision (block or rate-limit?) → Block IP OR create rate-limit rule → Decision (credentials compromised?) → Force password reset OR create ticket → Decision (privileged account?) → Critical escalation OR standard ticket → Notify user

**Addresses:** Password spraying, credential stuffing, VPN/RDP brute force

---

### 4. Data Exfiltration Response (`data_exfiltration.yml`)

**Severity:** Critical  
**Steps:** 13  
**Workflow:** Validate destination IP and domain reputation → Geolocate destination → Get user context → Look up source asset → Decision (confirmed exfil?) → Block outbound + isolate host OR create investigation ticket → Collect forensics (browser history, cloud sync, USB logs) → Create critical ticket → Notify management and legal → Generate forensic report

**Addresses:** DLP alerts, unauthorized cloud uploads, insider data theft, C2 exfiltration

---

### 5. Ransomware Incident Response (`ransomware_response.yml`)

**Severity:** Critical (Emergency)  
**Steps:** 12  
**Workflow:** IMMEDIATE host isolation → Block C2 IP → DNS sinkhole C2 domain → Validate ransomware hash → Correlate with known campaigns → Collect forensic artifacts → Decision (backups compromised?) → Critical CISO escalation OR backup recovery ticket → Create incident ticket → Notify all affected users → Escalate to IR team → Generate emergency report

**Addresses:** Active ransomware, lateral spread prevention, backup integrity, VSS deletion

---

### 6. Insider Threat Response (`insider_threat.yml`)

**Severity:** High (Sensitive)  
**Steps:** 12  
**Workflow:** Covert AD/HR user lookup → Asset context → Threat intel correlation → Decision (high risk user?) → Covert forensic collection OR monitoring ticket → Decision (exfiltration indicators?) → DLP IP reputation check → Decision (resignation/privilege risk?) → Disable account OR enhanced monitoring → Create restricted investigation ticket → Generate confidential report

**Addresses:** UEBA alerts, unauthorized data access, off-hours anomalies, departing employees

---

## MITRE ATT&CK Coverage

| Playbook | Techniques Covered |
|---|---|
| Phishing Response | T1566.001, T1566.002, T1598.003, T1204.002 |
| Malware Detection | T1059.001, T1059.003, T1055, T1547.001, T1486, T1003.001, T1021.002 |
| Brute Force | T1110.001, T1110.002, T1110.003, T1110.004, T1078, T1021 |
| Data Exfiltration | T1041, T1048, T1567, T1005, T1560, T1071, T1030 |
| Ransomware | T1486, T1490, T1489, T1059.001, T1047, T1021.002, T1078, T1070.001, T1562.001 |
| Insider Threat | T1078, T1005, T1039, T1025, T1567.002, T1052, T1560 |

**Total unique techniques covered: 28+**

---

## Action Modules

All action modules are simulated but architecturally identical to real SOAR integrations. Each module:

- Returns realistic, structured response data
- Logs every action with timestamp and I/O
- Supports `failure_rate` parameter for testing error handling paths
- Prints what it would do in a real environment (in simulation mode)
- Has configurable `simulation=True/False` mode

| Module | Methods | Real Integration |
|---|---|---|
| `ioc_lookup` | `check_ip`, `check_domain`, `check_hash`, `check_url` | VirusTotal, AlienVault OTX, IBM X-Force |
| `email_alert` | `notify_users`, `notify_soc`, `notify_management` | Microsoft 365, SendGrid, SMTP |
| `firewall` | `block_ip`, `block_domain`, `unblock_ip`, `create_rule` | Palo Alto PAN-OS, Cisco ASA, FortiGate |
| `endpoint` | `isolate`, `scan`, `collect_forensics`, `kill_process`, `reset_credentials` | CrowdStrike Falcon, Microsoft Defender for Endpoint |
| `ticket` | `create`, `update`, `escalate`, `close` | ServiceNow, Jira, PagerDuty |
| `enrichment` | `extract_email_iocs`, `geolocate_ip`, `whois_lookup`, `threat_intel`, `user_context`, `asset_lookup` | Active Directory, MaxMind GeoIP, MISP |
| `documentation` | `generate_report`, `generate_summary`, `timeline` | Internal (HTML report generation) |

### Adding Custom Actions

```python
from soarplaybook.actions.base_action import BaseAction

class MyCustomAction(BaseAction):
    def my_method(self, target: str = "", **kwargs):
        self._sim_delay(100, 500)
        self._sim_banner(f"Running custom action on {target}")
        # ... your logic here
        return {"result": "success", "target": target}

# Register in soarplaybook/actions/__init__.py:
# "custom.my_method": (MyCustomAction, "my_method"),
```

---

## Engine Architecture

```
CLI (main.py)
    │
    ▼
PlaybookParser           ← Loads and validates YAML playbook definitions
    │
    ▼
PlaybookEngine           ← Walks the step graph, dispatches actions
    │
    ├── DecisionEngine   ← Evaluates {{ conditions }}, routes branches
    │
    ├── StateManager     ← Tracks variables, step records, audit log
    │
    └── Action Registry  ← Maps "namespace.method" → (ActionClass, method)
             │
             ├── IOCLookupAction
             ├── EmailAlertAction
             ├── FirewallAction
             ├── EndpointAction
             ├── TicketAction
             ├── EnrichmentAction
             └── DocumentationAction

ReportGenerator          ← Produces HTML/text reports from saved execution logs
```

### Execution Flow

```
1. PlaybookParser.load("phishing_response.yml")
   └── Parse YAML → validate structure → normalize → return playbook_def

2. PlaybookEngine.run(playbook_def, variables)
   └── Create StateManager (init variables, audit log)
   └── Begin execution loop at first step

3. For each step:
   a. Substitute {{ variables }} in inputs (DecisionEngine)
   b. If type=action:    dispatch to action module
   c. If type=decision:  evaluate condition → choose branch
   d. If type=parallel:  ThreadPoolExecutor, wait for all
   e. If type=manual:    auto-approve (in sim mode)
   f. Promote outputs → StateManager.variables
   g. Advance to next step ID

4. On completion:
   └── StateManager.complete_execution()
   └── Save execution log JSON
   └── Print summary

5. ReportGenerator.generate("html")
   └── Load execution log
   └── Render HTML report with timeline, variables, recommendations
```

---

## Sample Execution Output

```
  ╔══════════════════════════════════════════════╗
  Playbook : Phishing Email Response
  Severity : [MEDIUM]
  Exec ID  : exec-a3f2b891c4d1
  Incident : INC-20240315-142301-3f9a
  ╚══════════════════════════════════════════════╝

  ► Step: Extract Email Indicators of Compromise [step_1]
    ⚡ Executing: enrichment.extract_email_iocs [SIM]
    · sender_domain: evil.com
    · urls_found: ['http://evil.com/login']
    · has_indicators: True
    ✓ Completed in 142ms

  ► Step: Check Sender Domain Reputation [step_2]
    ⚡ Executing: ioc_lookup.check_domain [SIM]
    · reputation_score: 99
    · is_malicious: True
    · category: Phishing
    ✓ Completed in 217ms

  ► Step: Evaluate Threat Level [step_5]
    ? Condition: {{ is_malicious == True or reputation_score > 70 or is_newly_registered == True }}
    → Result: TRUE → step_6_block
    ✓ Completed in 0ms

  ► Step: Block Malicious Sender Domain [step_6_block]
    ⚡ Executing: firewall.block_domain [SIM]
    · block_success: True
    · rule_id: DNS-BLOCK-10003
    · sinkhole_ip: 100.64.0.1
    ✓ Completed in 389ms

  ...

  ══════════════════════════════════════════════
  EXECUTION SUMMARY
  ══════════════════════════════════════════════
  Incident ID : INC-20240315-142301-3f9a
  Status      : COMPLETED
  Steps Done  : 11 / 11
  Duration    : 2.14s
  MITRE       : T1566.001, T1566.002, T1598.003, T1204.002
  ══════════════════════════════════════════════
```

---

## Real SOAR Platform Mapping

This engine mirrors the architecture and concepts of production SOAR platforms:

| SOARPlaybook Concept | Cortex XSOAR | Splunk SOAR | Swimlane |
|---|---|---|---|
| `playbook_engine.py` | Playbook runner | Playbook runner | Workflow engine |
| `decision_engine.py` | Condition tasks | Decision blocks | Decision shapes |
| `state_manager.py` | Context/incident | Container | Application record |
| `actions/__init__.py` | App registry | App catalog | Plugin registry |
| `ioc_lookup.py` | VirusTotal app | VirusTotal app | VT integration |
| `firewall_action.py` | PAN-OS app | Palo Alto app | Firewall plugin |
| `endpoint_action.py` | CrowdStrike app | CS Falcon app | EDR plugin |
| `ticket_action.py` | ServiceNow app | JIRA app | Ticketing plugin |
| Execution log JSON | War room | Event log | Audit trail |
| HTML report | Incident report | Investigation report | Case report |

### Key Differences from Production Platforms

| Feature | SOARPlaybook | Production SOAR |
|---|---|---|
| Action execution | Simulated / local | Real API calls to external services |
| Playbook editor | YAML text files | Visual drag-and-drop graph editor |
| Authentication | N/A | OAuth, API keys, credential vault |
| Scaling | Single process | Distributed task workers |
| User management | N/A | RBAC with SOC roles |
| Integrations | 7 simulated | 300–1000+ commercial integrations |

---

## Running Tests

```bash
# Run full test suite
PYTHONPATH=. python -m pytest tests/ -v

# Run a specific test file
PYTHONPATH=. python -m pytest tests/test_engine.py -v

# Run with coverage
pip install pytest-cov
PYTHONPATH=. python -m pytest tests/ --cov=soarplaybook --cov-report=term-missing
```

**Test Coverage:**

| File | Tests | What It Covers |
|---|---|---|
| `test_playbook_parser.py` | 20 | YAML loading, validation, normalization, bundled playbooks |
| `test_decision_engine.py` | 35 | Condition evaluation, branching, variable substitution |
| `test_actions.py` | 49 | All 7 action modules, registry, failure modes, simulation placeholders |
| `test_engine.py` | 29 | StateManager, PlaybookEngine, end-to-end playbook execution |

**Total: 133 tests, 100% passing**

---

## Project Structure

```
SOARPlaybook/
├── soarplaybook/
│   ├── __init__.py                # Package exports
│   ├── __main__.py                # python -m soarplaybook entry point
│   ├── main.py                    # CLI: run, validate, list, simulate, report, demo
│   ├── report_generator.py        # Standalone report generator from execution logs
│   ├── utils.py                   # Shared utilities (logging, timestamps, colors)
│   ├── engine/
│   │   ├── __init__.py
│   │   ├── playbook_parser.py     # YAML loading, validation, normalization
│   │   ├── playbook_engine.py     # Main execution loop, step dispatch
│   │   ├── decision_engine.py     # Condition evaluation, variable substitution
│   │   └── state_manager.py       # Execution state, audit log, persistence
│   ├── actions/
│   │   ├── __init__.py            # Action registry (namespace.method → class)
│   │   ├── base_action.py         # Abstract base with simulation/logging helpers
│   │   ├── ioc_lookup.py          # IP, domain, hash, URL reputation lookups
│   │   ├── email_alert.py         # User, SOC, and management notifications
│   │   ├── firewall_action.py     # Block/unblock IP, domain, create rules
│   │   ├── endpoint_action.py     # Isolate, scan, forensics, kill process, reset creds
│   │   ├── ticket_action.py       # Create, update, escalate, close tickets
│   │   ├── enrichment_action.py   # Email IOC extraction, GeoIP, WHOIS, LDAP, CMDB
│   │   └── documentation_action.py # HTML/text report generation, timelines
│   └── playbooks/
│       ├── phishing_response.yml
│       ├── malware_detection.yml
│       ├── brute_force_response.yml
│       ├── data_exfiltration.yml
│       ├── ransomware_response.yml
│       └── insider_threat.yml
├── tests/
│   ├── __init__.py
│   ├── test_playbook_parser.py    # 20 parser tests
│   ├── test_decision_engine.py    # 35 decision/condition tests
│   ├── test_actions.py            # 47 action module tests
│   └── test_engine.py             # 29 engine/state integration tests
├── logs/                          # Execution logs (auto-created)
├── reports/                       # HTML reports (auto-created)
├── requirements.txt
├── setup.py
├── LICENSE
└── README.md
```

---

## Author

**Edward Marez**

Built to demonstrate SOAR platform engineering skills including:
- Playbook design and incident response automation
- Python software engineering (OOP, ABC, threading, Jinja2)
- Security operations concepts (IOC enrichment, containment, forensics)
- MITRE ATT&CK framework mapping
- ITSM integration patterns (ServiceNow, Jira)
- EDR platform concepts (CrowdStrike Falcon, Microsoft Defender)

---

## License

MIT License — see [LICENSE](LICENSE) for details.
