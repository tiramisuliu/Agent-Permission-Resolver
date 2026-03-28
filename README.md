# Agent Permission Resolver

A permission tracing utility for Claude Code that explains exactly why a command is allowed, blocked, or requires confirmation.

## What It Does

Evaluates whether a Claude Code tool action (bash, read, write, edit) would be permitted by tracing through the five-tier configuration hierarchy and reporting which rule won and why.

## Usage

```bash
python claude_permission_resolver.py <tool> <command>
```

**Examples:**

```bash
python claude_permission_resolver.py bash "rm -rf tmp"
python claude_permission_resolver.py read "~/.bashrc"
python claude_permission_resolver.py write "./src/**"
```

**Options:**

| Flag | Description |
|------|-------------|
| `--project-dir DIR` | Project root for `.claude/` configs (default: current directory) |
| `--cli-allow PATTERN` | Simulate `--allowedTools` CLI flag |
| `--cli-deny PATTERN` | Simulate `--deniedTools` CLI flag |
| `--verbose` / `-v` | Show all tiers, including non-matching ones |
| `--json` | Emit machine-readable JSON output |

## Permission Hierarchy

Rules are evaluated in priority order (highest first):

1. **Managed** — Organization-level policy (`/etc/claude-code/managed-settings.json`)
2. **CLI Flags** — `--allowedTools` / `--deniedTools` arguments
3. **Local Override** — `.claude/settings.local.json` in project directory
4. **Project** — `.claude/settings.json` in project directory
5. **User Global** — `~/.claude/settings.json`

First match wins. Within a tier, DENY beats ASK beats ALLOW.

## Configuration Format

```json
{
  "permissions": {
    "allow": ["Bash(git *)", "Write(src/**)"],
    "deny":  ["Bash(rm -rf *)", "Write(/etc/**)"],
    "ask":   ["Bash(sudo *)", "Write(dist/**)"]
  }
}
```

**Rule syntax:**
- `Bash(pattern)` — prefix match (e.g. `git *` matches `git commit` but not `gitk`)
- `Read(path)`, `Write(path)`, `Edit(path)` — gitignore-style glob, `~` expanded

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | ALLOW |
| `1` | DENY |
| `2` | ASK or NO_MATCH |

## Demos

**Checking if `bash "rm -rf"` is allowed:**

![Resolving permission for bash rm -rf](screenshot-examples/can-my-agent-bash-rm-rf.png)

**Checking if `bash "git status"` is allowed:**

![Resolving permission for bash git status](screenshot-examples/can-my-agent-bash-git-status.png)

**Checking if reading from `src/components/App.tsx` is allowed:**

![Resolving permission for read src](screenshot-examples/can-my-agent-read-src.png)

## Requirements

Python 3.8+, no external dependencies.
