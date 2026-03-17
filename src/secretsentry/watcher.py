"""
SecretSentry - Git watcher
Watches git staging area and working directory for secrets before commit.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from .detector import SecretDetector, SecretMatch, Severity

if TYPE_CHECKING:
    from .config import Config


# ─── ANSI Colors ──────────────────────────────────────────────────────────────

RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
GREEN = "\033[92m"
DIM = "\033[2m"
ORANGE = "\033[38;5;208m"

SEV_COLOR = {
    Severity.CRITICAL: RED,
    Severity.HIGH: ORANGE,
    Severity.MEDIUM: YELLOW,
    Severity.LOW: CYAN,
}


class GitError(Exception):
    """Raised when a git operation fails."""
    pass


class GitNotFoundError(GitError):
    """Raised when git is not installed."""
    pass


class NotARepositoryError(GitError):
    """Raised when not in a git repository."""
    pass


def check_git_available() -> bool:
    """Check if git is installed and available."""
    return shutil.which("git") is not None


def ensure_git_available() -> None:
    """Ensure git is available, raise GitNotFoundError if not."""
    if not check_git_available():
        raise GitNotFoundError(
            "Git is not installed or not in PATH. "
            "Please install git: https://git-scm.com/downloads"
        )


def git_root(start_path: Optional[Path] = None) -> Optional[Path]:
    """
    Find the git repository root.

    Args:
        start_path: Starting directory (defaults to cwd)

    Returns:
        Path to git root, or None if not in a repository
    """
    try:
        cwd = str(start_path) if start_path else None
        result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=True,
            cwd=cwd,
        )
        return Path(result.stdout.strip())
    except subprocess.CalledProcessError:
        return None
    except FileNotFoundError:
        return None


def ensure_git_repository(start_path: Optional[Path] = None) -> Path:
    """
    Ensure we're in a git repository, raise NotARepositoryError if not.

    Args:
        start_path: Starting directory (defaults to cwd)

    Returns:
        Path to git root

    Raises:
        GitNotFoundError: If git is not installed
        NotARepositoryError: If not in a git repository
    """
    ensure_git_available()
    root = git_root(start_path)
    if root is None:
        raise NotARepositoryError(
            "Not inside a git repository. "
            "Run 'git init' to create one or cd into an existing repository."
        )
    return root


def _staged_files(repo_root: Path) -> list[str]:
    """
    Get list of staged file paths.

    Args:
        repo_root: Path to git repository root

    Returns:
        List of absolute file paths
    """
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMRT"],
            capture_output=True,
            text=True,
            cwd=repo_root,
            check=True,
        )
        return [str(repo_root / f) for f in result.stdout.splitlines() if f]
    except subprocess.CalledProcessError:
        return []


def _staged_content(repo_root: Path, rel_path: str) -> str:
    """
    Get staged content of a file (what's actually going into the commit).

    Args:
        repo_root: Path to git repository root
        rel_path: Relative path from repo root

    Returns:
        Staged content of the file
    """
    try:
        result = subprocess.run(
            ["git", "show", f":{rel_path}"],
            capture_output=True,
            text=True,
            cwd=repo_root,
            check=True,
        )
        return result.stdout
    except subprocess.CalledProcessError:
        return ""


def print_banner(use_color: bool = True) -> None:
    """Print the SecretSentry banner."""
    from . import __version__

    if use_color:
        print(f"""
{BOLD}{CYAN}+======================================+
|   SecretSentry v{__version__}              |
|   Real-time secret leak detection    |
+======================================+{RESET}
""")
    else:
        print(f"""
+======================================+
|   SecretSentry v{__version__}              |
|   Real-time secret leak detection    |
+======================================+
""")


def print_match(match: SecretMatch, use_color: bool = True) -> None:
    """
    Print a single secret match.

    Args:
        match: The SecretMatch to print
        use_color: Whether to use ANSI colors
    """
    if use_color:
        color = SEV_COLOR[match.severity]
        print(f"  {color}{BOLD}[{match.severity.value}]{RESET} {match.secret_type}")
        print(f"  {DIM}File:{RESET}    {match.file_path}:{match.line_number}")
        print(f"  {DIM}Value:{RESET}   {match.redacted_value}")
        print(f"  {DIM}Entropy:{RESET} {match.entropy:.2f}  {DIM}Confidence:{RESET} {match.confidence:.0%}")
        if match.line_content:
            print(f"  {DIM}Line:{RESET}    {match.line_content[:120]}")
    else:
        print(f"  [{match.severity.value}] {match.secret_type}")
        print(f"  File:    {match.file_path}:{match.line_number}")
        print(f"  Value:   {match.redacted_value}")
        print(f"  Entropy: {match.entropy:.2f}  Confidence: {match.confidence:.0%}")
        if match.line_content:
            print(f"  Line:    {match.line_content[:120]}")
    print()


def scan_staged(
    detector: SecretDetector,
    repo_root: Path,
    verbose: bool = True,
) -> list[SecretMatch]:
    """
    Scan all staged files for secrets.

    Args:
        detector: SecretDetector instance
        repo_root: Path to git repository root
        verbose: Whether to print progress

    Returns:
        List of SecretMatch objects
    """
    staged = _staged_files(repo_root)
    all_matches: list[SecretMatch] = []

    for abs_path in staged:
        try:
            rel_path = str(Path(abs_path).relative_to(repo_root))
        except ValueError:
            rel_path = abs_path

        content = _staged_content(repo_root, rel_path)
        if not content:
            # Fall back to reading disk copy
            matches = detector.scan_file(abs_path)
        else:
            matches = detector.scan_content(content, rel_path)

        all_matches.extend(matches)

    return all_matches


def watch_mode(
    repo_root: Path,
    interval: float = 2.0,
    config: Optional["Config"] = None,
) -> None:
    """
    Poll mode: watch staged area every N seconds.

    Args:
        repo_root: Path to git repository root
        interval: Polling interval in seconds
        config: Optional configuration
    """
    detector = SecretDetector(config=config)
    use_color = config.color if config else True

    print_banner(use_color)
    if use_color:
        print(f"{GREEN}Watching:{RESET} {repo_root}")
        print(f"{DIM}Polling every {interval}s - press Ctrl+C to stop{RESET}\n")
    else:
        print(f"Watching: {repo_root}")
        print(f"Polling every {interval}s - press Ctrl+C to stop\n")

    last_snapshot: set[str] = set()

    try:
        while True:
            matches = scan_staged(detector, repo_root)
            current = {f"{m.rule_id}:{m.file_path}:{m.line_number}" for m in matches}

            new_matches = [
                m for m in matches
                if f"{m.rule_id}:{m.file_path}:{m.line_number}" not in last_snapshot
            ]

            if new_matches:
                if use_color:
                    print(f"\n{RED}{BOLD}!! {len(new_matches)} new secret(s) detected in staged files!{RESET}\n")
                else:
                    print(f"\n!! {len(new_matches)} new secret(s) detected in staged files!\n")
                for m in new_matches:
                    print_match(m, use_color)

            last_snapshot = current
            time.sleep(interval)

    except KeyboardInterrupt:
        if use_color:
            print(f"\n{DIM}SecretSentry stopped.{RESET}")
        else:
            print("\nSecretSentry stopped.")


def pre_commit_check(
    repo_root: Path,
    config: Optional["Config"] = None,
) -> int:
    """
    Pre-commit hook mode.

    Args:
        repo_root: Path to git repository root
        config: Optional configuration

    Returns:
        Exit code: 0 = clean, 1 = secrets found
    """
    detector = SecretDetector(config=config)
    use_color = config.color if config else True

    matches = scan_staged(detector, repo_root)

    if not matches:
        if use_color:
            print(f"{GREEN}[OK] SecretSentry: No secrets detected.{RESET}")
        else:
            print("[OK] SecretSentry: No secrets detected.")
        return 0

    if use_color:
        print(f"\n{RED}{BOLD}[BLOCKED] SecretSentry: COMMIT BLOCKED - {len(matches)} secret(s) found!{RESET}\n")
    else:
        print(f"\n[BLOCKED] SecretSentry: COMMIT BLOCKED - {len(matches)} secret(s) found!\n")

    critical = [m for m in matches if m.severity == Severity.CRITICAL]
    others = [m for m in matches if m.severity != Severity.CRITICAL]

    for m in critical + others:
        print_match(m, use_color)

    if use_color:
        print(f"{YELLOW}Fix the issues above or use{RESET} git commit --no-verify {YELLOW}to bypass (not recommended).{RESET}\n")
    else:
        print("Fix the issues above or use 'git commit --no-verify' to bypass (not recommended).\n")

    return 1


def install_hook(repo_root: Path) -> Path:
    """
    Install the pre-commit hook.

    Args:
        repo_root: Path to git repository root

    Returns:
        Path to installed hook

    Raises:
        OSError: If hook cannot be written
    """
    hooks_dir = repo_root / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)

    hook_path = hooks_dir / "pre-commit"

    # Check if hook already exists
    if hook_path.exists():
        existing = hook_path.read_text()
        if "secretsentry" in existing:
            # Already installed
            return hook_path

        # Append to existing hook
        hook_content = existing.rstrip() + "\n\n# SecretSentry pre-commit hook\nsecretsentry pre-commit\n"
    else:
        hook_content = """#!/bin/sh
# SecretSentry pre-commit hook
# Installed by: secretsentry install-hook

secretsentry pre-commit
"""

    hook_path.write_text(hook_content)
    hook_path.chmod(0o755)
    return hook_path


def uninstall_hook(repo_root: Path) -> bool:
    """
    Remove the pre-commit hook.

    Args:
        repo_root: Path to git repository root

    Returns:
        True if hook was removed, False if not found
    """
    hook_path = repo_root / ".git" / "hooks" / "pre-commit"

    if not hook_path.exists():
        return False

    content = hook_path.read_text()

    if "secretsentry" not in content:
        return False

    # Check if it's our standalone hook
    lines = content.strip().split("\n")
    non_comment_lines = [l for l in lines if l.strip() and not l.strip().startswith("#")]

    if len(non_comment_lines) == 1 and "secretsentry" in non_comment_lines[0]:
        # Our standalone hook - remove entirely
        hook_path.unlink()
    else:
        # Part of a larger hook - remove just our lines
        new_lines = []
        skip_next = False
        for line in lines:
            if "SecretSentry" in line or "secretsentry" in line:
                skip_next = True
                continue
            if skip_next and not line.strip():
                skip_next = False
                continue
            skip_next = False
            new_lines.append(line)

        new_content = "\n".join(new_lines).strip() + "\n"
        if new_content.strip() == "#!/bin/sh":
            hook_path.unlink()
        else:
            hook_path.write_text(new_content)

    return True


# Legacy aliases for backwards compatibility
_git_root = git_root
_print_banner = print_banner
_print_match = print_match
