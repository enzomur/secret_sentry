# SecretSentry

> Real-time secret leak detector for local development — catches secrets **before** they hit git.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/enzomur/secret_sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/enzomur/secret_sentry/actions)

## Why?

Tools like `truffleHog` and `gitleaks` run **after** the fact — in CI, after your secret is already committed and pushed. SecretSentry runs **before** the commit, watching your staged files in real-time.

---

## Features

- **16+ secret patterns** — AWS, GitHub, Stripe, OpenAI, Anthropic, Google, Slack, JWTs, PEM keys, and more
- **Shannon entropy analysis** — catches secrets regex alone would miss
- **False-positive filtering** — ignores template vars (`${MY_KEY}`), placeholders, and lock files
- **Git pre-commit hook** — blocks commits with critical findings
- **Watch mode** — polls staged files every 2s in real-time
- **Hygiene score** — tracks your secret hygiene over time (0–100)
- **Multiple output formats** — text, JSON, and CSV
- **Configurable** — YAML configuration with custom rules and ignore patterns
- **Parallel scanning** — fast multi-file scanning
- **Zero runtime dependencies** — only PyYAML for config (optional)

---

## Installation

### From source

```bash
git clone https://github.com/enzomur/secret_sentry.git
cd secret_sentry
pip install -e .
```

### With development dependencies

```bash
pip install -e ".[dev]"
```

---

## Quick Start

```bash
# Scan current directory
secretsentry scan .

# Install pre-commit hook (recommended)
secretsentry install-hook

# Create configuration file
secretsentry init
```

---

## Usage

### Scan a file or directory

```bash
secretsentry scan .
secretsentry scan src/config.py
secretsentry scan . --format json
secretsentry scan . --min-severity high
```

### Watch mode (real-time, polls staged files)

```bash
secretsentry watch
secretsentry watch --interval 5.0
```

### Install/uninstall pre-commit hook

```bash
secretsentry install-hook    # Install hook
secretsentry uninstall-hook  # Remove hook
```

### View your hygiene score

```bash
secretsentry score
secretsentry score --format json
```

### Create configuration file

```bash
secretsentry init
secretsentry init --force  # Overwrite existing
```

---

## CLI Reference

### Global Options

| Option | Description |
|--------|-------------|
| `--version, -v` | Show version information |
| `--help` | Show help message |

### Commands

#### `scan [PATH]`

Scan files for secrets.

| Option | Description |
|--------|-------------|
| `--format, -f` | Output format: `text`, `json`, `csv` |
| `--min-severity` | Minimum severity: `low`, `medium`, `high`, `critical` |
| `--no-color` | Disable colored output |
| `--config, -c` | Path to configuration file |
| `--export, -e` | Export results to file |
| `--quiet, -q` | Suppress non-essential output |
| `--verbose` | Show detailed output |

#### `watch`

Watch staged files in real-time.

| Option | Description |
|--------|-------------|
| `--interval, -i` | Poll interval in seconds (default: 2.0) |
| `--no-color` | Disable colored output |
| `--config, -c` | Path to configuration file |

#### `install-hook` / `uninstall-hook`

Install or remove the git pre-commit hook.

#### `score`

Show your secret hygiene score.

| Option | Description |
|--------|-------------|
| `--format, -f` | Output format: `text`, `json` |
| `--no-color` | Disable colored output |

#### `init`

Create an example `.secretsentry.yaml` configuration file.

| Option | Description |
|--------|-------------|
| `--force` | Overwrite existing configuration |

#### `version`

Show version information.

---

## Configuration

SecretSentry can be configured using a YAML file. Create one with `secretsentry init` or manually.

### Config File Locations

SecretSentry searches for configuration in this order:
1. `.secretsentry.yaml` in current directory
2. `.secretsentry.yaml` in git repository root
3. `~/.config/secretsentry/config.yaml` (global)

### Example Configuration

```yaml
# .secretsentry.yaml

# Paths to ignore (glob patterns)
ignore_paths:
  - "*.test.js"
  - "*.spec.ts"
  - "vendor/**"
  - "node_modules/**"
  - ".git/**"

# Rule IDs to ignore (use with caution)
ignore_rules:
  - GENERIC_HIGH_ENTROPY

# Minimum severity to report: LOW, MEDIUM, HIGH, CRITICAL
min_severity: LOW

# Custom rules (in addition to built-in rules)
custom_rules:
  - id: MY_INTERNAL_KEY
    type: Internal API Key
    severity: HIGH
    pattern: "int_[a-z0-9]{32}"
    entropy_threshold: 4.0

# Output settings
output:
  format: text  # text, json, csv
  color: true

# Performance settings
performance:
  max_file_size: 1000000      # Skip files larger than 1MB
  max_findings_per_file: 100  # Stop after N findings per file
  parallel_workers: 4         # Number of parallel scan workers

# Cache settings
cache:
  enabled: true
```

---

## Output Formats

### Text (default)

```
+======================================+
|   SecretSentry v1.0.0              |
|   Real-time secret leak detection    |
+======================================+

[WARNING] 2 secret(s) found:

  [CRITICAL] AWS Access Key
  File:    src/config.py:14
  Value:   AKIA************MPLE
  Entropy: 3.82  Confidence: 85%
  Line:    AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

  [HIGH] GitHub Token
  File:    .env:3
  Value:   ghp_****************************Ae17
  Entropy: 4.21  Confidence: 88%
  Line:    GITHUB_TOKEN=ghp_16C7e42F292c6912E7710c838347Ae178B4a
```

### JSON

```bash
secretsentry scan . --format json
```

```json
{
  "version": "1.0.0",
  "scan_time": "2024-01-15T10:30:00Z",
  "files_scanned": 42,
  "findings": [
    {
      "rule_id": "AWS_ACCESS_KEY",
      "type": "AWS Access Key",
      "severity": "CRITICAL",
      "file": "config.py",
      "line": 14,
      "confidence": 0.85,
      "entropy": 3.82
    }
  ],
  "summary": {
    "critical": 1,
    "high": 0,
    "medium": 0,
    "low": 0
  }
}
```

### CSV

```bash
secretsentry scan . --format csv
```

```csv
rule_id,type,severity,file,line,confidence,entropy
AWS_ACCESS_KEY,AWS Access Key,CRITICAL,config.py,14,0.85,3.82
```

---

## Supported Secret Types

| Type | Severity | Pattern |
|------|----------|---------|
| AWS Access Key | CRITICAL | `AKIA...` prefix |
| AWS Secret Key | CRITICAL | Context-based detection |
| GitHub Token (classic) | CRITICAL | `ghp_`, `gho_`, etc. |
| GitHub Fine-Grained Token | CRITICAL | `github_pat_` prefix |
| Stripe Secret Key | CRITICAL | `sk_live_`, `sk_test_` |
| Stripe Publishable Key | MEDIUM | `pk_live_`, `pk_test_` |
| OpenAI API Key | CRITICAL | `sk-...T3BlbkFJ...` |
| OpenAI API Key (v2) | CRITICAL | `sk-proj-` prefix |
| Anthropic API Key | CRITICAL | `sk-ant-` prefix |
| Google API Key | HIGH | `AIza` prefix |
| Slack Token | HIGH | `xoxb-`, `xoxp-`, etc. |
| Slack Webhook | HIGH | `hooks.slack.com` URL |
| Private Key (PEM) | CRITICAL | `-----BEGIN...PRIVATE KEY-----` |
| JWT Token | HIGH | `eyJ...` format |
| Generic Secret | MEDIUM | Variable assignment patterns |
| High Entropy String | LOW | Entropy > 5.0 |

---

## Hygiene Score

SecretSentry tracks every scan locally (`~/.secretsentry/history.json`) and computes a score:

| Grade | Score | Meaning |
|-------|-------|---------|
| A+ | 95–100 | Excellent — no recent findings |
| A | 90–94 | Great — minor findings only |
| B | 80–89 | Good — some medium findings |
| C | 70–79 | Fair — review needed |
| D | 60–69 | Poor — action required |
| F | <60 | Critical — immediate action needed |

**Penalty values:**
- CRITICAL: -25 points
- HIGH: -15 points
- MEDIUM: -8 points
- LOW: -2 points

---

## CI/CD Integration

### GitHub Actions

```yaml
# .github/workflows/security.yml
name: Security Scan

on: [push, pull_request]

jobs:
  secretsentry:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install secretsentry
      - run: secretsentry scan . --format json --min-severity medium
```

### pre-commit.com

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/enzomur/secret_sentry
    rev: v1.0.0
    hooks:
      - id: secretsentry
```

---

## Troubleshooting

### "Not inside a git repository"

SecretSentry's watch mode and hook commands require a git repository. Initialize one with:

```bash
git init
```

### False positives

If you're getting false positives, you can:

1. Add paths to `ignore_paths` in your config
2. Add rule IDs to `ignore_rules` in your config
3. Increase `min_severity` to filter out low-confidence findings

### Performance issues

For large repositories:

1. Add large directories to `ignore_paths`
2. Reduce `max_file_size` to skip large files
3. Adjust `parallel_workers` for your system

---

## Architecture

```
secretsentry/
├── src/secretsentry/
│   ├── __init__.py    # Package init with version
│   ├── detector.py    # Core detection engine
│   ├── cli.py         # CLI entry point
│   ├── watcher.py     # Git integration
│   ├── score.py       # Hygiene scoring
│   └── config.py      # Configuration system
└── tests/
    ├── conftest.py    # Shared fixtures
    ├── test_*.py      # Test modules
    └── ...
```

---

## Contributing

PRs welcome! To add a new secret rule, add an entry to `RULES` in `detector.py`:

```python
{
    "id": "MY_SERVICE_KEY",
    "type": "My Service API Key",
    "severity": Severity.CRITICAL,
    "pattern": r"myservice_[A-Za-z0-9]{32}",
    "entropy_threshold": 4.0,
}
```

### Development Setup

```bash
# Clone and install
git clone https://github.com/enzomur/secret_sentry.git
cd secret_sentry
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run linting
ruff check src/ tests/

# Run type checking
mypy src/secretsentry/
```

---

## License

MIT - see [LICENSE](LICENSE)

---

## Credits

Inspired by [truffleHog](https://github.com/trufflesecurity/trufflehog), [gitleaks](https://github.com/gitleaks/gitleaks), and [detect-secrets](https://github.com/Yelp/detect-secrets).
