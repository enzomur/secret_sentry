"""
SecretSentry CLI
Usage:
  secretsentry scan [<path>]       Scan a file or directory
  secretsentry watch               Watch staged files (polling)
  secretsentry install-hook        Install pre-commit git hook
  secretsentry score               Show hygiene score
  secretsentry --help
"""
import sys
import argparse
from pathlib import Path


def cmd_scan(args):
    from secretsentry.detector import SecretDetector
    from secretsentry.watcher import _print_match, _print_banner

    detector = SecretDetector()
    target = Path(args.path) if args.path else Path.cwd()
    _print_banner()

    files = [target] if target.is_file() else list(target.rglob("*"))
    all_matches = []

    for f in files:
        if f.is_file():
            matches = detector.scan_file(str(f))
            all_matches.extend(matches)

    if not all_matches:
        print("\033[92m✅ No secrets found.\033[0m\n")
        return 0

    print(f"\033[91m\033[1m⚠️  {len(all_matches)} secret(s) found:\033[0m\n")
    for m in all_matches:
        _print_match(m)

    return 1


def cmd_watch(args):
    from secretsentry.watcher import watch_mode, _git_root

    root = _git_root()
    if not root:
        print("\033[91mError: not inside a git repository.\033[0m")
        return 1
    watch_mode(root, interval=args.interval)
    return 0


def cmd_install_hook(args):
    from secretsentry.watcher import _git_root

    root = _git_root()
    if not root:
        print("\033[91mError: not inside a git repository.\033[0m")
        return 1

    hook_path = root / ".git" / "hooks" / "pre-commit"
    hook_content = """#!/bin/sh
secretsentry pre-commit
"""
    hook_path.write_text(hook_content)
    hook_path.chmod(0o755)
    print(f"\033[92m✅ Pre-commit hook installed at {hook_path}\033[0m")
    return 0


def cmd_pre_commit(args):
    from secretsentry.watcher import pre_commit_check, _git_root
    from secretsentry.score import record_scan
    from secretsentry.detector import SecretDetector

    root = _git_root()
    if not root:
        return 0  # Not a git repo, don't block

    from secretsentry.watcher import scan_staged
    detector = SecretDetector()
    matches = scan_staged(detector, root)

    blocked = len(matches) > 0
    record_scan(matches, str(root), blocked)

    return pre_commit_check(root)


def cmd_score(args):
    from secretsentry.score import print_score
    from secretsentry.watcher import _git_root

    root = _git_root()
    repo = str(root) if root else None
    print_score(repo)
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="secretsentry",
        description="Real-time secret leak detector for local dev",
    )
    sub = parser.add_subparsers(dest="command")

    # scan
    p_scan = sub.add_parser("scan", help="Scan a file or directory")
    p_scan.add_argument("path", nargs="?", default=None, help="File or directory to scan")

    # watch
    p_watch = sub.add_parser("watch", help="Watch staged files in real-time")
    p_watch.add_argument("--interval", type=float, default=2.0, help="Poll interval in seconds")

    # install-hook
    sub.add_parser("install-hook", help="Install pre-commit git hook")

    # pre-commit (called by git hook, not user)
    sub.add_parser("pre-commit", help=argparse.SUPPRESS)

    # score
    sub.add_parser("score", help="Show your secret hygiene score")

    args = parser.parse_args()

    dispatch = {
        "scan":         cmd_scan,
        "watch":        cmd_watch,
        "install-hook": cmd_install_hook,
        "pre-commit":   cmd_pre_commit,
        "score":        cmd_score,
    }

    if args.command not in dispatch:
        parser.print_help()
        return 0

    sys.exit(dispatch[args.command](args))


if __name__ == "__main__":
    main()
