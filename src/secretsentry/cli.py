"""
SecretSentry CLI
Real-time secret leak detector for local development.

Usage:
  secretsentry scan [<path>]           Scan a file or directory
  secretsentry watch                   Watch staged files (polling)
  secretsentry install-hook            Install pre-commit git hook
  secretsentry uninstall-hook          Remove pre-commit git hook
  secretsentry score                   Show hygiene score
  secretsentry init                    Create example config file
  secretsentry version                 Show version info
  secretsentry --help
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, TextIO

from . import __version__
from .config import (
    Config,
    ConfigError,
    OutputFormat,
    create_example_config,
    load_config,
)
from .detector import SecretDetector, SecretMatch, Severity


def _get_config(args: argparse.Namespace) -> Config:
    """Load configuration from file or create default."""
    config_path = Path(args.config) if hasattr(args, "config") and args.config else None

    try:
        config = load_config(config_path)
    except ConfigError as e:
        _print_error(str(e))
        sys.exit(1)

    # Override with CLI flags
    if hasattr(args, "format") and args.format:
        config.output_format = OutputFormat(args.format)

    if hasattr(args, "min_severity") and args.min_severity:
        config.min_severity = args.min_severity.upper()

    if hasattr(args, "no_color") and args.no_color:
        config.color = False

    return config


def _print_error(message: str, suggestion: Optional[str] = None) -> None:
    """Print an error message."""
    print(f"\033[91mError: {message}\033[0m", file=sys.stderr)
    if suggestion:
        print(f"\033[93mSuggestion: {suggestion}\033[0m", file=sys.stderr)


def _print_success(message: str) -> None:
    """Print a success message."""
    print(f"\033[92m{message}\033[0m")


def _format_json_output(
    matches: list[SecretMatch],
    files_scanned: int = 0,
) -> str:
    """Format matches as JSON."""
    output = {
        "version": __version__,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "files_scanned": files_scanned,
        "findings": [m.to_dict() for m in matches],
        "summary": {
            "critical": sum(1 for m in matches if m.severity == Severity.CRITICAL),
            "high": sum(1 for m in matches if m.severity == Severity.HIGH),
            "medium": sum(1 for m in matches if m.severity == Severity.MEDIUM),
            "low": sum(1 for m in matches if m.severity == Severity.LOW),
        },
    }
    return json.dumps(output, indent=2)


def _format_csv_output(matches: list[SecretMatch]) -> str:
    """Format matches as CSV."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["rule_id", "type", "severity", "file", "line", "confidence", "entropy"])
    for m in matches:
        writer.writerow(m.to_csv_row())
    return output.getvalue()


def _output_results(
    matches: list[SecretMatch],
    config: Config,
    files_scanned: int = 0,
    output_file: Optional[TextIO] = None,
    quiet: bool = False,
) -> None:
    """Output scan results in the configured format."""
    from .watcher import print_banner, print_match

    dest = output_file or sys.stdout

    if config.output_format == OutputFormat.JSON:
        print(_format_json_output(matches, files_scanned), file=dest)
        return

    if config.output_format == OutputFormat.CSV:
        print(_format_csv_output(matches), file=dest)
        return

    # Text format
    if not quiet and output_file is None:
        print_banner(config.color)

    if not matches:
        if not quiet:
            if config.color:
                print("\033[92m[OK] No secrets found.\033[0m\n")
            else:
                print("[OK] No secrets found.\n")
        return

    if config.color:
        print(f"\033[91m\033[1m[WARNING] {len(matches)} secret(s) found:\033[0m\n")
    else:
        print(f"[WARNING] {len(matches)} secret(s) found:\n")

    for m in matches:
        print_match(m, config.color)


# ─── Commands ─────────────────────────────────────────────────────────────────


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan a file or directory for secrets."""
    config = _get_config(args)
    detector = SecretDetector(config=config)

    target = Path(args.path) if args.path else Path.cwd()

    if not target.exists():
        _print_error(f"Path not found: {target}", "Check the path and try again")
        return 1

    # Collect files to scan
    if target.is_file():
        files = [target]
    else:
        files = [f for f in target.rglob("*") if f.is_file()]

    # Scan files
    file_paths = [str(f) for f in files]
    all_matches = detector.scan_files(file_paths, parallel=True)

    # Output
    output_file = None
    if hasattr(args, "export") and args.export:
        try:
            output_file = open(args.export, "w", encoding="utf-8")
        except OSError as e:
            _print_error(f"Cannot write to {args.export}: {e}")
            return 1

    try:
        quiet = hasattr(args, "quiet") and args.quiet
        _output_results(all_matches, config, len(file_paths), output_file, quiet)
    finally:
        if output_file:
            output_file.close()
            if not (hasattr(args, "quiet") and args.quiet):
                _print_success(f"Results saved to {args.export}")

    return 1 if all_matches else 0


def cmd_watch(args: argparse.Namespace) -> int:
    """Watch staged files for secrets."""
    from .watcher import NotARepositoryError, ensure_git_repository, watch_mode

    config = _get_config(args)

    try:
        root = ensure_git_repository()
    except NotARepositoryError as e:
        _print_error(str(e))
        return 1

    watch_mode(root, interval=args.interval, config=config)
    return 0


def cmd_install_hook(args: argparse.Namespace) -> int:
    """Install the pre-commit git hook."""
    from .watcher import NotARepositoryError, ensure_git_repository, install_hook

    try:
        root = ensure_git_repository()
        hook_path = install_hook(root)
        _print_success(f"[OK] Pre-commit hook installed at {hook_path}")
        return 0
    except NotARepositoryError as e:
        _print_error(str(e))
        return 1
    except OSError as e:
        _print_error(f"Cannot install hook: {e}")
        return 1


def cmd_uninstall_hook(args: argparse.Namespace) -> int:
    """Remove the pre-commit git hook."""
    from .watcher import NotARepositoryError, ensure_git_repository, uninstall_hook

    try:
        root = ensure_git_repository()
        if uninstall_hook(root):
            _print_success("[OK] Pre-commit hook removed")
            return 0
        else:
            print("No SecretSentry hook found to remove.")
            return 0
    except NotARepositoryError as e:
        _print_error(str(e))
        return 1


def cmd_pre_commit(args: argparse.Namespace) -> int:
    """Pre-commit hook handler (called by git, not directly by user)."""
    from .watcher import git_root, pre_commit_check

    from .score import record_scan

    config = _get_config(args)
    root = git_root()

    if not root:
        return 0  # Not a git repo, don't block

    # Record scan for scoring
    from .watcher import scan_staged

    detector = SecretDetector(config=config)
    matches = scan_staged(detector, root)

    blocked = len(matches) > 0
    record_scan(matches, str(root), blocked)

    return pre_commit_check(root, config)


def cmd_score(args: argparse.Namespace) -> int:
    """Show hygiene score."""
    from .score import print_score
    from .watcher import git_root

    config = _get_config(args)

    root = git_root()
    repo = str(root) if root else None

    if config.output_format == OutputFormat.JSON:
        from .score import compute_score

        result = compute_score(repo)
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print_score(repo, config.color)

    return 0


def cmd_init(args: argparse.Namespace) -> int:
    """Create example configuration file."""
    config_path = Path(".secretsentry.yaml")

    if config_path.exists() and not args.force:
        _print_error(
            f"{config_path} already exists",
            "Use --force to overwrite"
        )
        return 1

    try:
        create_example_config(config_path)
        _print_success(f"[OK] Created {config_path}")
        print("\nEdit this file to customize SecretSentry behavior.")
        return 0
    except OSError as e:
        _print_error(f"Cannot create config file: {e}")
        return 1


def cmd_version(args: argparse.Namespace) -> int:
    """Show version information."""
    print(f"SecretSentry v{__version__}")
    print(f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    return 0


# ─── Main ─────────────────────────────────────────────────────────────────────


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog="secretsentry",
        description="Real-time secret leak detector for local development",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  secretsentry scan .                    Scan current directory
  secretsentry scan src/ --format json   Scan with JSON output
  secretsentry watch                     Watch staged files
  secretsentry install-hook              Install git pre-commit hook
  secretsentry score                     View hygiene score
  secretsentry init                      Create config file

Documentation: https://github.com/yourusername/secretsentry
""",
    )

    # Global flags
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"SecretSentry v{__version__}",
    )

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # scan
    p_scan = sub.add_parser(
        "scan",
        help="Scan a file or directory for secrets",
        description="Scan files for secrets using pattern matching and entropy analysis.",
    )
    p_scan.add_argument(
        "path",
        nargs="?",
        default=None,
        help="File or directory to scan (default: current directory)",
    )
    p_scan.add_argument(
        "--format", "-f",
        choices=["text", "json", "csv"],
        default=None,
        help="Output format (default: text)",
    )
    p_scan.add_argument(
        "--min-severity",
        choices=["low", "medium", "high", "critical"],
        default=None,
        help="Minimum severity to report (default: low)",
    )
    p_scan.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    p_scan.add_argument(
        "--config", "-c",
        metavar="PATH",
        help="Path to configuration file",
    )
    p_scan.add_argument(
        "--export", "-e",
        metavar="PATH",
        help="Export results to file",
    )
    p_scan.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress non-essential output",
    )
    p_scan.add_argument(
        "--verbose",
        action="store_true",
        help="Show detailed output",
    )

    # watch
    p_watch = sub.add_parser(
        "watch",
        help="Watch staged files for secrets in real-time",
        description="Continuously monitor git staged files for secrets.",
    )
    p_watch.add_argument(
        "--interval", "-i",
        type=float,
        default=2.0,
        help="Poll interval in seconds (default: 2.0)",
    )
    p_watch.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    p_watch.add_argument(
        "--config", "-c",
        metavar="PATH",
        help="Path to configuration file",
    )

    # install-hook
    p_install = sub.add_parser(
        "install-hook",
        help="Install pre-commit git hook",
        description="Install a git pre-commit hook that blocks commits with secrets.",
    )
    p_install.add_argument(
        "--config", "-c",
        metavar="PATH",
        help="Path to configuration file",
    )

    # uninstall-hook
    p_uninstall = sub.add_parser(
        "uninstall-hook",
        help="Remove pre-commit git hook",
        description="Remove the SecretSentry pre-commit hook.",
    )
    p_uninstall.add_argument(
        "--config", "-c",
        metavar="PATH",
        help="Path to configuration file",
    )

    # pre-commit (called by git hook, not user)
    p_precommit = sub.add_parser(
        "pre-commit",
        help=argparse.SUPPRESS,
    )
    p_precommit.add_argument(
        "--config", "-c",
        metavar="PATH",
        help="Path to configuration file",
    )
    p_precommit.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )

    # score
    p_score = sub.add_parser(
        "score",
        help="Show your secret hygiene score",
        description="Display your secret hygiene score based on scan history.",
    )
    p_score.add_argument(
        "--format", "-f",
        choices=["text", "json"],
        default=None,
        help="Output format (default: text)",
    )
    p_score.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    p_score.add_argument(
        "--config", "-c",
        metavar="PATH",
        help="Path to configuration file",
    )

    # init
    p_init = sub.add_parser(
        "init",
        help="Create example configuration file",
        description="Create a .secretsentry.yaml configuration file in the current directory.",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing config file",
    )

    # version
    sub.add_parser(
        "version",
        help="Show version information",
        description="Display SecretSentry version and system information.",
    )

    args = parser.parse_args()

    dispatch = {
        "scan": cmd_scan,
        "watch": cmd_watch,
        "install-hook": cmd_install_hook,
        "uninstall-hook": cmd_uninstall_hook,
        "pre-commit": cmd_pre_commit,
        "score": cmd_score,
        "init": cmd_init,
        "version": cmd_version,
    }

    if args.command not in dispatch:
        parser.print_help()
        sys.exit(0)

    sys.exit(dispatch[args.command](args))


if __name__ == "__main__":
    main()
