#!/usr/bin/env python3
"""
Claude Code Permission Resolver — MVP
======================================
Aggregates the five tiers of Claude Code configuration and produces a
Permission Trace that explains exactly why a command is allowed, blocked,
or requires confirmation.

Usage:
    python claude_permission_resolver.py bash "rm -rf tmp"
    python claude_permission_resolver.py read "~/.bashrc"
    python claude_permission_resolver.py write "./src/**"

    # Verbose: show every tier even if no rule matched there
    python claude_permission_resolver.py --verbose bash "git push origin main"

    # Dry-run against a custom project directory
    python claude_permission_resolver.py --project-dir /path/to/repo bash "npm run build"
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import platform
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

# ─────────────────────────────────────────────────────────────────────────────
# ANSI colour helpers (disabled automatically on Windows / non-TTY)
# ─────────────────────────────────────────────────────────────────────────────
USE_COLOUR = sys.stdout.isatty() and platform.system() != "Windows"

def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOUR else text

def red(t: str)    -> str: return _c("31;1", t)
def green(t: str)  -> str: return _c("32;1", t)
def yellow(t: str) -> str: return _c("33;1", t)
def cyan(t: str)   -> str: return _c("36;1", t)
def bold(t: str)   -> str: return _c("1", t)
def dim(t: str)    -> str: return _c("2", t)

# ─────────────────────────────────────────────────────────────────────────────
# Domain model
# ─────────────────────────────────────────────────────────────────────────────

class Verdict(str, Enum):
    ALLOW  = "ALLOW"
    DENY   = "DENY"
    ASK    = "ASK"
    NONE   = "NO_MATCH"   # tier had no relevant rule


class ToolKind(str, Enum):
    BASH  = "bash"
    READ  = "read"
    WRITE = "write"
    EDIT  = "edit"
    OTHER = "other"


@dataclass
class Rule:
    """A single parsed permission entry."""
    verdict: Verdict
    raw_pattern: str            # e.g. "Bash(git *)" or "~/.ssh/**"
    tool_kind: ToolKind
    match_target: str           # normalised inner pattern (e.g. "git *")
    source_file: str
    tier_name: str

    def __str__(self) -> str:
        return f"[{self.verdict.value}] {self.raw_pattern!r}  ← {self.source_file}"


@dataclass
class TierResult:
    """Outcome of evaluating a single configuration tier."""
    tier_name: str
    source_path: str
    rules_found: list[Rule] = field(default_factory=list)
    matched_rule: Optional[Rule] = None
    verdict: Verdict = Verdict.NONE
    note: str = ""


@dataclass
class TraceReport:
    """Full resolution trace for one (tool, command) query."""
    tool_kind: ToolKind
    command: str
    tier_results: list[TierResult] = field(default_factory=list)
    winning_rule: Optional[Rule] = None
    final_verdict: Verdict = Verdict.NONE
    shadowed_rules: list[tuple[Rule, Rule]] = field(default_factory=list)
    shell_operator_detected: bool = False
    shell_operators_found: list[str] = field(default_factory=list)

# ─────────────────────────────────────────────────────────────────────────────
# Configuration paths
# ─────────────────────────────────────────────────────────────────────────────

SHELL_OPERATORS = ["&&", "||", ";", "|", "`", "$("]

def get_managed_path() -> Path:
    system = platform.system()
    if system == "Darwin":
        return Path("/Library/Application Support/ClaudeCode/managed-settings.json")
    elif system == "Windows":
        return Path(r"C:\ProgramData\ClaudeCode\managed-settings.json")
    else:  # Linux / WSL
        return Path("/etc/claude-code/managed-settings.json")


def get_config_paths(project_dir: Path) -> list[tuple[str, Path]]:
    """Return ordered list of (tier_name, path) from HIGHEST to LOWEST priority."""
    home = Path.home()
    return [
        ("Managed (Org Policy)",        get_managed_path()),
        # CLI flags are handled separately via --cli-allow/--cli-deny arguments
        ("Local Override",              project_dir / ".claude" / "settings.local.json"),
        ("Project (Team Shared)",       project_dir / ".claude" / "settings.json"),
        ("User Global",                 home / ".claude" / "settings.json"),
    ]

# ─────────────────────────────────────────────────────────────────────────────
# Pattern matching
# ─────────────────────────────────────────────────────────────────────────────

_BASH_TOOL_RE = re.compile(r'^Bash\((.+)\)$', re.IGNORECASE)
_FILE_TOOL_RE = re.compile(r'^(?:Read|Write|Edit|ReadFolder)\((.+)\)$', re.IGNORECASE)
_GENERIC_TOOL_RE = re.compile(r'^(\w+)\((.+)\)$', re.IGNORECASE)


def detect_tool_kind(raw: str) -> tuple[ToolKind, str]:
    """Parse a raw rule string like 'Bash(git *)' into (ToolKind, inner_pattern)."""
    m = _BASH_TOOL_RE.match(raw.strip())
    if m:
        return ToolKind.BASH, m.group(1)

    m = _FILE_TOOL_RE.match(raw.strip())
    if m:
        verb = raw.strip().split("(")[0].lower()
        kind = ToolKind.READ if verb == "read" else (ToolKind.WRITE if verb in ("write", "edit") else ToolKind.OTHER)
        return kind, m.group(1)

    m = _GENERIC_TOOL_RE.match(raw.strip())
    if m:
        return ToolKind.OTHER, m.group(2)

    # Bare string — treat as a bash prefix or wildcard
    return ToolKind.BASH, raw.strip()


def bash_prefix_match(pattern: str, command: str) -> bool:
    """
    Bash rules use prefix matching.
    'git *'  matches 'git commit -m "fix"' but NOT 'gitk'.
    Supports '*' as a glob at end of prefix.
    """
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return command.startswith(prefix)
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatch(command, pattern)
    # Exact or starts-with-space boundary
    return command == pattern or command.startswith(pattern + " ")


def file_glob_match(pattern: str, path_str: str) -> bool:
    """
    File rules use gitignore-style globbing.
    Expands ~ and handles ** for recursive matches.
    """
    expanded_pattern = os.path.expanduser(pattern)
    expanded_path    = os.path.expanduser(path_str)
    # Use pathlib PurePosixPath for cross-platform glob semantics
    if "**" in expanded_pattern:
        regex = re.escape(expanded_pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
        return bool(re.fullmatch(regex, expanded_path))
    return fnmatch.fnmatch(expanded_path, expanded_pattern)


def rule_matches(rule: Rule, tool_kind: ToolKind, command: str) -> bool:
    """Check whether a rule applies to the given tool and command."""
    if rule.tool_kind != tool_kind:
        return False
    if tool_kind == ToolKind.BASH:
        return bash_prefix_match(rule.match_target, command)
    else:
        return file_glob_match(rule.match_target, command)

# ─────────────────────────────────────────────────────────────────────────────
# Shell-operator detection
# ─────────────────────────────────────────────────────────────────────────────

def detect_shell_operators(command: str) -> list[str]:
    found = []
    for op in SHELL_OPERATORS:
        if op in command:
            found.append(op)
    return found

# ─────────────────────────────────────────────────────────────────────────────
# Config loader & rule extractor
# ─────────────────────────────────────────────────────────────────────────────

def load_json_safe(path: Path) -> Optional[dict]:
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, PermissionError, OSError) as exc:
        print(yellow(f"  ⚠ Could not read {path}: {exc}"), file=sys.stderr)
        return None


def extract_rules(data: dict, source_file: str, tier_name: str) -> list[Rule]:
    """
    Parse a settings.json dict into Rule objects.
    Handles multiple formats:
      - permissions.allow / permissions.deny / permissions.ask  (arrays of strings)
      - allowedTools / deniedTools  (legacy flat arrays)
    """
    rules: list[Rule] = []

    def _add(verdict: Verdict, entries: list[str]) -> None:
        for raw in entries:
            if not isinstance(raw, str):
                continue
            kind, target = detect_tool_kind(raw)
            rules.append(Rule(
                verdict=verdict,
                raw_pattern=raw,
                tool_kind=kind,
                match_target=target,
                source_file=source_file,
                tier_name=tier_name,
            ))

    perms = data.get("permissions", {})
    _add(Verdict.DENY,  perms.get("deny",  []) + data.get("deniedTools", []))
    _add(Verdict.ASK,   perms.get("ask",   []))
    _add(Verdict.ALLOW, perms.get("allow", []) + data.get("allowedTools", []))

    return rules

# ─────────────────────────────────────────────────────────────────────────────
# Resolution engine
# ─────────────────────────────────────────────────────────────────────────────

# Internal priority when rules of different verdicts exist in the same tier.
_VERDICT_PRIORITY = {Verdict.DENY: 0, Verdict.ASK: 1, Verdict.ALLOW: 2}


def resolve_tier(
    tier_name: str,
    path: Path,
    tool_kind: ToolKind,
    command: str,
    cli_rules: Optional[list[Rule]] = None,
) -> TierResult:
    """Evaluate a single configuration tier against the query."""
    result = TierResult(tier_name=tier_name, source_path=str(path))

    if cli_rules is not None:
        # Synthetic tier for CLI-injected rules
        rules = cli_rules
    else:
        data = load_json_safe(path)
        if data is None:
            result.note = "File not found or unreadable."
            return result
        rules = extract_rules(data, str(path), tier_name)

    result.rules_found = rules

    # Find matching rules, then pick the most restrictive by _VERDICT_PRIORITY
    matches = [r for r in rules if rule_matches(r, tool_kind, command)]
    if not matches:
        result.verdict = Verdict.NONE
        result.note = "No matching rules."
        return result

    # Sort: deny first, then ask, then allow — first match wins within priority group
    matches.sort(key=lambda r: _VERDICT_PRIORITY[r.verdict])
    result.matched_rule = matches[0]
    result.verdict = matches[0].verdict
    return result


def find_shadowed_rules(tier_results: list[TierResult]) -> list[tuple[Rule, Rule]]:
    """
    Identify rules in lower tiers that are shadowed (overridden) by a higher-tier decision.
    Returns pairs of (shadowed_rule, winning_rule).
    """
    shadowed: list[tuple[Rule, Rule]] = []
    winning_tier_idx = next(
        (i for i, t in enumerate(tier_results) if t.verdict != Verdict.NONE), None
    )
    if winning_tier_idx is None:
        return shadowed

    winner = tier_results[winning_tier_idx].matched_rule
    for lower in tier_results[winning_tier_idx + 1:]:
        if lower.matched_rule and lower.matched_rule.verdict != winner.verdict:
            shadowed.append((lower.matched_rule, winner))
    return shadowed


def resolve(
    tool_kind: ToolKind,
    command: str,
    project_dir: Path,
    cli_allow: list[str],
    cli_deny: list[str],
    verbose: bool = False,
) -> TraceReport:
    """Run the full five-tier resolution and return a TraceReport."""
    report = TraceReport(tool_kind=tool_kind, command=command)

    # Shell-operator detection for Bash commands
    if tool_kind == ToolKind.BASH:
        ops = detect_shell_operators(command)
        if ops:
            report.shell_operator_detected = True
            report.shell_operators_found = ops

    # Build CLI tier
    cli_rules: list[Rule] = []
    for raw in cli_deny:
        kind, target = detect_tool_kind(raw)
        cli_rules.append(Rule(Verdict.DENY, raw, kind, target, "<CLI flag>", "CLI Flags"))
    for raw in cli_allow:
        kind, target = detect_tool_kind(raw)
        cli_rules.append(Rule(Verdict.ALLOW, raw, kind, target, "<CLI flag>", "CLI Flags"))

    tiers: list[tuple[str, Any]] = [
        ("Managed (Org Policy)", get_managed_path()),
        ("CLI Flags",            None),  # sentinel; handled below
        ("Local Override",       project_dir / ".claude" / "settings.local.json"),
        ("Project (Team Shared)",project_dir / ".claude" / "settings.json"),
        ("User Global",          Path.home() / ".claude" / "settings.json"),
    ]

    resolved = False
    for tier_name, path in tiers:
        if tier_name == "CLI Flags":
            if not cli_rules:
                tr = TierResult(tier_name="CLI Flags", source_path="<none>", note="No flags provided.")
            else:
                tr = resolve_tier("CLI Flags", Path("<CLI>"), tool_kind, command, cli_rules=cli_rules)
        else:
            tr = resolve_tier(tier_name, path, tool_kind, command)

        report.tier_results.append(tr)

        # First match wins — capture verdict but continue scanning lower tiers for shadow detection
        if not resolved and tr.verdict != Verdict.NONE:
            report.final_verdict = tr.verdict
            report.winning_rule  = tr.matched_rule
            resolved = True
            # Mark tiers evaluated-after-resolution for display purposes
            tr.note = tr.note or ""

    # If no tier matched, fall through to default (ASK / prompt)
    if report.final_verdict == Verdict.NONE:
        report.final_verdict = Verdict.ASK
        report.winning_rule  = None

    # Shell operators override ALLOW → DENY
    if report.shell_operator_detected and report.final_verdict == Verdict.ALLOW:
        report.final_verdict = Verdict.DENY  # system-level block

    report.shadowed_rules = find_shadowed_rules(report.tier_results)
    return report

# ─────────────────────────────────────────────────────────────────────────────
# Rendering
# ─────────────────────────────────────────────────────────────────────────────

_VERDICT_STYLE = {
    Verdict.ALLOW: green,
    Verdict.DENY:  red,
    Verdict.ASK:   yellow,
    Verdict.NONE:  dim,
}

_VERDICT_ICON = {
    Verdict.ALLOW: "✅",
    Verdict.DENY:  "🚫",
    Verdict.ASK:   "⚠️ ",
    Verdict.NONE:  "·",
}


def _render_verdict_badge(v: Verdict) -> str:
    return _VERDICT_STYLE[v](f"[{v.value}]")


def print_report(report: TraceReport, verbose: bool) -> None:
    w = 72
    print()
    print(bold("═" * w))
    print(bold("  CLAUDE CODE — PERMISSION TRACE"))
    print(bold("═" * w))
    print(f"  Tool     : {bold(report.tool_kind.value.upper())}")
    print(f"  Command  : {cyan(report.command)}")
    print(bold("─" * w))

    # ── Shell operator warning ───────────────────────────────────────────────
    if report.shell_operator_detected:
        print()
        print(red("  ⚡ SHELL OPERATOR(S) DETECTED"))
        print(f"     Operators : {', '.join(repr(o) for o in report.shell_operators_found)}")
        print(
            "     Even if an ALLOW rule matches the command prefix, Claude Code\n"
            "     blocks commands containing shell operators to prevent interpreter\n"
            "     escape attacks (e.g. 'git commit && rm -rf /')."
        )

    # ── Tier-by-tier trace ───────────────────────────────────────────────────
    print()
    print(bold("  TIER-BY-TIER RESOLUTION"))
    print(bold("  " + "─" * (w - 2)))

    winning_idx = next(
        (i for i, t in enumerate(report.tier_results) if t.verdict != Verdict.NONE), None
    )

    for i, tr in enumerate(report.tier_results, 1):
        tier_label   = bold(f"  [{i}] {tr.tier_name}")
        src_label    = dim(f"      {tr.source_path}")
        is_winner    = (winning_idx is not None) and (i - 1 == winning_idx)
        is_post_win  = (winning_idx is not None) and (i - 1 > winning_idx)

        if is_post_win:
            # Only show lower tiers if they have a conflicting matched rule (shadow candidate)
            if tr.matched_rule and tr.matched_rule.verdict != report.final_verdict:
                print(tier_label + dim("  ← SHADOWED"))
                print(src_label)
                print(f"      Matched rule : {cyan(tr.matched_rule.raw_pattern)}  {dim('(ignored — higher tier resolved first)')}")
                print()
            elif verbose:
                print(tier_label + dim("  ← not evaluated (resolved above)"))
                print(src_label)
                if tr.note:
                    print(dim(f"      → {tr.note}"))
                print()
            continue

        if tr.verdict == Verdict.NONE:
            if verbose:
                print(tier_label)
                print(src_label)
                if tr.note:
                    print(dim(f"      → {tr.note}"))
                if tr.rules_found:
                    print(dim(f"      Rules loaded : {len(tr.rules_found)} (none matched)"))
                print()
        else:
            print(tier_label + (bold("  ← WINNER") if is_winner else ""))
            print(src_label)
            print(f"      Rules loaded : {len(tr.rules_found)}")
            print(f"      Matched rule : {cyan(tr.matched_rule.raw_pattern)}")
            print(f"      Decision     : {_render_verdict_badge(tr.verdict)}")
            print()

    # ── Final verdict ────────────────────────────────────────────────────────
    print(bold("─" * w))
    icon = _VERDICT_ICON[report.final_verdict]
    badge = _render_verdict_badge(report.final_verdict)

    if report.shell_operator_detected and report.final_verdict == Verdict.DENY:
        reason = red("Shell operator escape blocked by system — prefix rule overridden.")
    elif report.winning_rule:
        reason = f"Winning rule: {cyan(report.winning_rule.raw_pattern)}  ←  {dim(report.winning_rule.source_file)}"
    else:
        reason = dim("No matching rule found — falls through to default interactive prompt (ASK).")

    print(f"  {icon} FINAL VERDICT : {badge}")
    print(f"     {reason}")

    # ── Shadowed rules ───────────────────────────────────────────────────────
    if report.shadowed_rules:
        print()
        print(bold("  ⚠  SHADOWED RULES (Conflict Heatmap)"))
        print(bold("  " + "─" * (w - 2)))
        for shadowed, winner in report.shadowed_rules:
            print(
                f"  {yellow('SHADOWED')}  {cyan(shadowed.raw_pattern)}\n"
                f"            at tier: {dim(shadowed.tier_name)}  ({dim(shadowed.source_file)})\n"
                f"  {green('WINS')}      {cyan(winner.raw_pattern)}\n"
                f"            at tier: {dim(winner.tier_name)}  ({dim(winner.source_file)})\n"
            )
        print(
            dim(
                "  The shadowed rule exists but is never evaluated because a higher-\n"
                "  priority tier has already resolved the request. This may indicate\n"
                "  an unintentional policy conflict."
            )
        )

    print(bold("═" * w))
    print()

# ─────────────────────────────────────────────────────────────────────────────
# Entrypoint / CLI
# ─────────────────────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Claude Code Permission Resolver — trace why a command is allowed or blocked.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "tool",
        choices=["bash", "read", "write", "edit"],
        help="Tool type to evaluate.",
    )
    parser.add_argument(
        "command",
        help='Command or file path to test. Quote if it contains spaces: "rm -rf tmp"',
    )
    parser.add_argument(
        "--project-dir",
        default=".",
        metavar="DIR",
        help="Project root to scan for .claude/ configs (default: current directory).",
    )
    parser.add_argument(
        "--cli-allow",
        nargs="*",
        default=[],
        metavar="PATTERN",
        help='Simulate CLI --allowedTools flags. E.g. --cli-allow "Bash(git *)"',
    )
    parser.add_argument(
        "--cli-deny",
        nargs="*",
        default=[],
        metavar="PATTERN",
        help='Simulate CLI --deniedTools flags.',
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show all tiers, including those with no matching rules.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit a machine-readable JSON report instead of the human trace.",
    )
    return parser.parse_args()


def _to_json_serialisable(report: TraceReport) -> dict:
    def rule_dict(r: Optional[Rule]) -> Optional[dict]:
        if r is None:
            return None
        return {
            "verdict": r.verdict.value,
            "pattern": r.raw_pattern,
            "tool_kind": r.tool_kind.value,
            "match_target": r.match_target,
            "source_file": r.source_file,
            "tier": r.tier_name,
        }

    return {
        "tool": report.tool_kind.value,
        "command": report.command,
        "final_verdict": report.final_verdict.value,
        "shell_operator_detected": report.shell_operator_detected,
        "shell_operators": report.shell_operators_found,
        "winning_rule": rule_dict(report.winning_rule),
        "tiers": [
            {
                "name": t.tier_name,
                "path": t.source_path,
                "verdict": t.verdict.value,
                "matched_rule": rule_dict(t.matched_rule),
                "rules_found": len(t.rules_found),
                "note": t.note,
            }
            for t in report.tier_results
        ],
        "shadowed_rules": [
            {"shadowed": rule_dict(s), "wins": rule_dict(w)}
            for s, w in report.shadowed_rules
        ],
    }


def main() -> int:
    args = _parse_args()

    tool_kind = ToolKind(args.tool.lower())
    project_dir = Path(args.project_dir).resolve()

    report = resolve(
        tool_kind=tool_kind,
        command=args.command,
        project_dir=project_dir,
        cli_allow=args.cli_allow or [],
        cli_deny=args.cli_deny or [],
        verbose=args.verbose,
    )

    if args.json:
        print(json.dumps(_to_json_serialisable(report), indent=2))
    else:
        print_report(report, verbose=args.verbose)

    # Exit codes: 0 = allow, 1 = deny, 2 = ask/unknown
    exit_map = {Verdict.ALLOW: 0, Verdict.DENY: 1, Verdict.ASK: 2, Verdict.NONE: 2}
    return exit_map[report.final_verdict]


if __name__ == "__main__":
    sys.exit(main())
