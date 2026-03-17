"""
SecretSentry - Git watcher
Watches git staging area and working directory for secrets before commit.
"""
import os
import subprocess
import time
import sys
from pathlib import Path
from typing import Optional
from .detector import SecretDetector, SecretMatch, Severity


# ─── ANSI Colors ──────────────────────────────────────────────────────────────

RESET = "\033[0m"
BOLD  = "\033[1m"
RED   = "\033[91m"
YELLOW= "\033[93m"
CYAN  = "\033[96m"
GREEN = "\033[92m"
DIM   = "\033[2m"
ORANGE= "\033[38;5;208m"

SEV_COLOR = {
    Severity.CRITICAL: RED,
    Severity.HIGH:     ORANGE,
    Severity.MEDIUM:   YELLOW,
    Severity.LOW:      CYAN,
}


def _git_root() -> Optional[Path]:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=True
        )
        return Path(result.stdout.strip())
    except subprocess.CalledProcessError:
        return None


def _staged_files(git_root: Path) -> list[str]:
    """Return list of staged file paths."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMRT"],
        capture_output=True, text=True, cwd=git_root
    )
    return [str(git_root / f) for f in result.stdout.splitlines() if f]


def _staged_content(git_root: Path, rel_path: str) -> str:
    """Get staged content of a file (what's actually going into the commit)."""
    result = subprocess.run(
        ["git", "show", f":{rel_path}"],
        capture_output=True, text=True, cwd=git_root
    )
    return result.stdout


def _print_banner():
    print(f"""
{BOLD}{CYAN}╔══════════════════════════════════════╗
║   🔐 SecretSentry v0.1.0             ║
║   Real-time secret leak detection    ║
╚══════════════════════════════════════╝{RESET}
""")


def _print_match(match: SecretMatch):
    color = SEV_COLOR[match.severity]
    print(f"  {color}{BOLD}[{match.severity.value}]{RESET} {match.secret_type}")
    print(f"  {DIM}File:{RESET}    {match.file_path}:{match.line_number}")
    print(f"  {DIM}Value:{RESET}   {match.redacted_value}")
    print(f"  {DIM}Entropy:{RESET} {match.entropy:.2f}  {DIM}Confidence:{RESET} {match.confidence:.0%}")
    if match.line_content:
        print(f"  {DIM}Line:{RESET}    {match.line_content[:120]}")
    print()


def scan_staged(detector: SecretDetector, git_root: Path, verbose: bool = True) -> list[SecretMatch]:
    """Scan all staged files for secrets."""
    staged = _staged_files(git_root)
    all_matches: list[SecretMatch] = []

    for abs_path in staged:
        try:
            rel_path = str(Path(abs_path).relative_to(git_root))
        except ValueError:
            rel_path = abs_path

        content = _staged_content(git_root, rel_path)
        if not content:
            # Fall back to reading disk copy
            matches = detector.scan_file(abs_path)
        else:
            matches = detector.scan_content(content, rel_path)

        all_matches.extend(matches)

    return all_matches


def watch_mode(git_root: Path, interval: float = 2.0):
    """Poll mode: watch staged area every N seconds."""
    detector = SecretDetector()
    _print_banner()
    print(f"{GREEN}Watching:{RESET} {git_root}")
    print(f"{DIM}Polling every {interval}s — press Ctrl+C to stop{RESET}\n")

    last_snapshot: set[str] = set()

    try:
        while True:
            matches = scan_staged(detector, git_root)
            current = {f"{m.rule_id}:{m.file_path}:{m.line_number}" for m in matches}

            new_matches = [m for m in matches
                           if f"{m.rule_id}:{m.file_path}:{m.line_number}" not in last_snapshot]

            if new_matches:
                print(f"\n{RED}{BOLD}⚠️  {len(new_matches)} new secret(s) detected in staged files!{RESET}\n")
                for m in new_matches:
                    _print_match(m)

            last_snapshot = current
            time.sleep(interval)

    except KeyboardInterrupt:
        print(f"\n{DIM}SecretSentry stopped.{RESET}")


def pre_commit_check(git_root: Path) -> int:
    """
    Pre-commit hook mode.
    Returns exit code: 0 = clean, 1 = secrets found.
    """
    detector = SecretDetector()
    matches = scan_staged(detector, git_root)

    if not matches:
        print(f"{GREEN}✅ SecretSentry: No secrets detected.{RESET}")
        return 0

    print(f"\n{RED}{BOLD}🚨 SecretSentry: COMMIT BLOCKED — {len(matches)} secret(s) found!{RESET}\n")
    critical = [m for m in matches if m.severity == Severity.CRITICAL]
    others   = [m for m in matches if m.severity != Severity.CRITICAL]

    for m in critical + others:
        _print_match(m)

    print(f"{YELLOW}Fix the issues above or use{RESET} git commit --no-verify {YELLOW}to bypass (not recommended).{RESET}\n")
    return 1
