"""
SOARPlaybook CLI Entry Point

Provides command-line interface for running, simulating, validating,
and reporting on playbook executions.

Author: Edward Marez
License: MIT

Usage:
    python -m soarplaybook run --playbook playbooks/phishing_response.yml
    python -m soarplaybook simulate --playbook playbooks/ransomware_response.yml
    python -m soarplaybook validate --playbook playbooks/phishing_response.yml
    python -m soarplaybook list --playbooks-dir playbooks/
    python -m soarplaybook report --execution-log ./logs/exec_001.json --format html
    python -m soarplaybook demo
"""

import argparse
import os
import sys
import json

from soarplaybook.utils import (
    print_banner,
    colorize,
    parse_key_value_pairs,
    severity_badge,
    now_iso,
    format_duration,
    setup_logger,
)
from soarplaybook.engine.playbook_parser import PlaybookParser, PlaybookValidationError
from soarplaybook.engine.playbook_engine import PlaybookEngine, PlaybookExecutionError
from soarplaybook.report_generator import ReportGenerator

logger = setup_logger("soarplaybook.cli")

# Default playbooks directory relative to this file
_DEFAULT_PLAYBOOKS_DIR = os.path.join(os.path.dirname(__file__), "playbooks")


def _resolve_playbook_path(path: str) -> str:
    """Resolve a playbook path, checking both absolute and relative to package."""
    if os.path.isfile(path):
        return path
    alt = os.path.join(_DEFAULT_PLAYBOOKS_DIR, path)
    if os.path.isfile(alt):
        return alt
    # try adding .yml
    for candidate in (path + ".yml", alt + ".yml"):
        if os.path.isfile(candidate):
            return candidate
    return path  # return as-is and let the engine raise FileNotFoundError


def cmd_run(args: argparse.Namespace) -> int:
    """Execute a playbook with optional variable overrides."""
    playbook_path = _resolve_playbook_path(args.playbook)
    variables = parse_key_value_pairs(args.var or [])

    log_path = args.log_path
    if not log_path:
        os.makedirs("./logs", exist_ok=True)
        log_path = f"./logs/exec_{now_iso().replace(':', '-').replace('T', '_').replace('Z', '')}.json"

    print_banner()
    engine = PlaybookEngine(verbose=not args.quiet)
    try:
        state = engine.run(
            playbook_path=playbook_path,
            variables=variables,
            simulation=False,
            log_path=log_path,
        )
        return 0 if state.status.value == "completed" else 1
    except (FileNotFoundError, PlaybookValidationError, PlaybookExecutionError) as exc:
        print(colorize(f"\n[ERROR] {exc}", "red"))
        return 1


def cmd_simulate(args: argparse.Namespace) -> int:
    """Dry-run a playbook with simulated data — no real side effects."""
    playbook_path = _resolve_playbook_path(args.playbook)
    variables = parse_key_value_pairs(args.var or [])

    log_path = args.log_path
    if not log_path:
        os.makedirs("./logs", exist_ok=True)
        log_path = f"./logs/sim_{now_iso().replace(':', '-').replace('T', '_').replace('Z', '')}.json"

    print_banner()
    engine = PlaybookEngine(verbose=not args.quiet)
    try:
        state = engine.run(
            playbook_path=playbook_path,
            variables=variables,
            simulation=True,
            log_path=log_path,
        )
        return 0 if state.status.value == "completed" else 1
    except (FileNotFoundError, PlaybookValidationError, PlaybookExecutionError) as exc:
        print(colorize(f"\n[ERROR] {exc}", "red"))
        return 1


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate a playbook YAML file for structural correctness."""
    playbook_path = _resolve_playbook_path(args.playbook)
    parser = PlaybookParser()

    print(f"\n  Validating: {playbook_path}")
    try:
        pb_def = parser.load(playbook_path)
        errors = parser.validate(pb_def)
        if errors:
            print(colorize(f"\n  FAILED — {len(errors)} error(s) found:", "red"))
            for err in errors:
                print(colorize(f"    ✗ {err}", "red"))
            return 1
        else:
            pb = pb_def["playbook"]
            print(colorize(f"\n  VALID ✓", "green"))
            print(f"  Name     : {pb.get('name')}")
            print(f"  Version  : {pb.get('version')}")
            print(f"  Severity : {severity_badge(pb.get('severity', 'medium'))}")
            print(f"  Steps    : {len(pb.get('steps', []))}")
            print(f"  MITRE    : {', '.join(pb.get('mitre_attack', [])) or 'N/A'}")
            return 0
    except (FileNotFoundError, PlaybookValidationError) as exc:
        print(colorize(f"\n  FAILED: {exc}", "red"))
        return 1


def cmd_list(args: argparse.Namespace) -> int:
    """List all playbooks in a directory with summary information."""
    pb_dir = args.playbooks_dir or _DEFAULT_PLAYBOOKS_DIR
    parser = PlaybookParser()
    summaries = parser.list_playbooks(pb_dir)

    if not summaries:
        print(colorize(f"\n  No playbooks found in: {pb_dir}", "yellow"))
        return 0

    print(f"\n  {'=' * 72}")
    print(f"  Playbooks in: {pb_dir}")
    print(f"  {'=' * 72}")
    print(
        f"  {'Name':<38} {'Severity':<12} {'Steps':<7} {'Version'}"
    )
    print(f"  {'-' * 38} {'-' * 12} {'-' * 7} {'-' * 10}")

    for pb in summaries:
        if "error" in pb:
            print(colorize(f"  [ERROR] {os.path.basename(pb['file'])}: {pb['error'][:50]}", "red"))
        else:
            sev = pb.get("severity", "?")
            sev_colored = severity_badge(sev)
            name = pb.get("name", "")[:38]
            steps = pb.get("steps", 0)
            ver = pb.get("version", "?")
            print(f"  {name:<38} {sev_colored:<20} {steps:<7} v{ver}")
            if pb.get("description"):
                desc = pb["description"].strip().replace("\n", " ")[:65]
                print(f"  {'':38}  {colorize(desc, 'blue')}")
            if pb.get("mitre_attack"):
                mitre = ", ".join(pb["mitre_attack"][:3])
                print(f"  {'':38}  MITRE: {mitre}")
            print()

    print(f"  {'=' * 72}")
    print(f"  Total: {len(summaries)} playbook(s)\n")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Generate a report from a saved execution log."""
    log_path = args.execution_log
    fmt = (args.format or "html").lower()
    output_path = args.output

    if not os.path.isfile(log_path):
        print(colorize(f"\n[ERROR] Execution log not found: {log_path}", "red"))
        return 1

    generator = ReportGenerator()
    generator.load_execution_log(log_path)
    generator.print_summary()

    if not output_path:
        base = os.path.splitext(log_path)[0]
        output_path = f"{base}_report.{fmt if fmt != 'text' else 'txt'}"

    content = generator.generate(output_format=fmt, output_path=output_path)
    print(colorize(f"  Report saved to: {output_path}", "green"))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """
    Run a full demonstration using the phishing response playbook
    with realistic pre-populated variables.
    """
    print_banner()
    print(colorize("  SOAR PLATFORM DEMONSTRATION", "cyan"))
    print(colorize("  ─" * 30, "cyan"))
    print()
    print("  This demo simulates a complete phishing email incident response.")
    print("  The engine will execute each step, evaluate decision branches,")
    print("  and generate a full HTML incident report.\n")
    print(colorize("  Press Enter to begin...", "yellow"))
    input()

    playbook_path = os.path.join(_DEFAULT_PLAYBOOKS_DIR, "phishing_response.yml")

    demo_vars = {
        "email_sender": "attacker@evil.com",
        "email_subject": "URGENT: Verify Your Account Now",
        "email_body": "Click here to verify: http://evil.com/login?token=abc123",
        "suspicious_url": "http://evil.com/login",
        "attachment_hash": "e10adc3949ba59abbe56e057f20f883e",
        "affected_users": ["alice@company.com", "bob@company.com", "charlie@company.com"],
        "sender_domain": "evil.com",
    }

    os.makedirs("./logs", exist_ok=True)
    os.makedirs("./reports", exist_ok=True)

    log_path = f"./logs/demo_{now_iso().replace(':', '-').replace('T', '_').replace('Z', '')}.json"

    engine = PlaybookEngine(verbose=True)
    state = engine.run(
        playbook_path=playbook_path,
        variables=demo_vars,
        simulation=True,
        log_path=log_path,
    )

    # Auto-generate the HTML report
    report_path = f"./reports/demo_phishing_report.html"
    generator = ReportGenerator()
    generator.from_dict(state.to_dict())
    generator.generate(output_format="html", output_path=report_path)

    print(colorize(f"\n  Demo complete!", "green"))
    print(f"  Execution log : {log_path}")
    print(f"  HTML report   : {report_path}")
    print()
    print(colorize("  Try these commands next:", "cyan"))
    print(f"    python -m soarplaybook list")
    print(f"    python -m soarplaybook simulate --playbook ransomware_response.yml")
    print(f"    python -m soarplaybook report --execution-log {log_path}")
    print()

    return 0 if state.status.value == "completed" else 1


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="soarplaybook",
        description="SOARPlaybook — Security Orchestration, Automation, and Response Playbook Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  soarplaybook run --playbook phishing_response.yml --var email_sender=attacker@evil.com
  soarplaybook simulate --playbook ransomware_response.yml
  soarplaybook validate --playbook malware_detection.yml
  soarplaybook list
  soarplaybook report --execution-log ./logs/exec_001.json --format html
  soarplaybook demo
""",
    )

    subparsers = parser.add_subparsers(dest="command", title="commands")
    subparsers.required = True

    # run
    run_p = subparsers.add_parser("run", help="Execute a playbook")
    run_p.add_argument("--playbook", "-p", required=True, help="Path to playbook YAML file")
    run_p.add_argument(
        "--var", "-v", action="append", metavar="KEY=VALUE",
        help="Variable override (can be specified multiple times)",
    )
    run_p.add_argument("--log-path", help="Path to save execution log JSON")
    run_p.add_argument("--quiet", "-q", action="store_true", help="Suppress step-by-step output")

    # simulate
    sim_p = subparsers.add_parser("simulate", help="Dry-run a playbook (no real side effects)")
    sim_p.add_argument("--playbook", "-p", required=True, help="Path to playbook YAML file")
    sim_p.add_argument("--var", "-v", action="append", metavar="KEY=VALUE")
    sim_p.add_argument("--log-path", help="Path to save simulation log JSON")
    sim_p.add_argument("--quiet", "-q", action="store_true")

    # validate
    val_p = subparsers.add_parser("validate", help="Validate a playbook YAML structure")
    val_p.add_argument("--playbook", "-p", required=True, help="Path to playbook YAML file")

    # list
    list_p = subparsers.add_parser("list", help="List available playbooks")
    list_p.add_argument(
        "--playbooks-dir", "-d",
        default=None,
        help=f"Directory to scan (default: {_DEFAULT_PLAYBOOKS_DIR})",
    )

    # report
    rep_p = subparsers.add_parser("report", help="Generate report from execution log")
    rep_p.add_argument("--execution-log", required=True, help="Path to execution log JSON file")
    rep_p.add_argument(
        "--format", "-f", choices=["html", "text"], default="html",
        help="Report format (default: html)",
    )
    rep_p.add_argument("--output", "-o", help="Output file path")

    # demo
    subparsers.add_parser("demo", help="Run a full interactive demonstration")

    return parser


def main() -> None:
    """Main CLI entry point."""
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "run": cmd_run,
        "simulate": cmd_simulate,
        "validate": cmd_validate,
        "list": cmd_list,
        "report": cmd_report,
        "demo": cmd_demo,
    }

    handler = dispatch.get(args.command)
    if handler is None:
        parser.print_help()
        sys.exit(1)

    sys.exit(handler(args))


if __name__ == "__main__":
    main()
