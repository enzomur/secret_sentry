# 🔐 SecretSentry

> Real-time secret leak detector for local development — catches secrets **before** they hit git.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-green.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Why?

Tools like `truffleHog` and `gitleaks` run **after** the fact — in CI, after your secret is already committed and pushed. SecretSentry runs **before** the commit, watching your staged files in real-time.

---

## Features

- 🔍 **16+ secret patterns** — AWS, GitHub, Stripe, OpenAI, Anthropic, Google, Slack, JWTs, PEM keys, and more
- 📊 **Shannon entropy analysis** — catches secrets regex alone would miss
- 🧠 **False-positive filtering** — ignores template vars (`${MY_KEY}`), placeholders, and lock files
- 🪝 **Git pre-commit hook** — blocks commits with critical findings
- 👁️ **Watch mode** — polls staged files every 2s in real-time
- 📈 **Hygiene score** — tracks your secret hygiene over time (0–100)
- ⚡ **Zero runtime dependencies** — stdlib only

---

## Install

```bash
git clone https://github.com/yourusername/secretsentry.git
cd secretsentry
pip install -e .
```

---

## Usage

### Scan a file or directory
```bash
secretsentry scan .
secretsentry scan src/config.py
```

### Watch mode (real-time, polls staged files)
```bash
secretsentry watch
```

### Install pre-commit hook (auto-blocks commits with secrets)
```bash
cd your-repo
secretsentry install-hook
```

### View your hygiene score
```bash
secretsentry score
```

---

## Example Output

```
⚠️  2 secret(s) detected in staged files!

  [CRITICAL] AWS Access Key
  File:    src/config.py:14
  Value:   AKIA************MPLE
  Entropy: 3.82  Confidence: 82%
  Line:    AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

  [HIGH] GitHub Token
  File:    .env:3
  Value:   ghp_****************************Ae17
  Entropy: 4.21  Confidence: 85%
  Line:    GITHUB_TOKEN=ghp_16C7e42F292c6912E7710c838347Ae178B4a
```

---

## Hygiene Score

SecretSentry tracks every scan locally (`~/.secretsentry/history.json`) and computes a score:

| Grade | Score | Meaning |
|-------|-------|---------|
| A+    | 95–100 | Excellent — no recent findings |
| A     | 90–94  | Great — minor findings only |
| B     | 80–89  | Good — some medium findings |
| C     | 70–79  | Fair — review needed |
| D/F   | <70    | Poor — critical issues found |

---

## Supported Secret Types

| Type | Severity |
|------|----------|
| AWS Access Key | CRITICAL |
| AWS Secret Key | CRITICAL |
| GitHub Token (classic + fine-grained) | CRITICAL |
| Stripe Secret Key | CRITICAL |
| OpenAI API Key | CRITICAL |
| Anthropic API Key | CRITICAL |
| PEM Private Key | CRITICAL |
| Google API Key | HIGH |
| Slack Token / Webhook | HIGH |
| JWT Token | HIGH |
| Stripe Publishable Key | MEDIUM |
| Generic Secret Assignment | MEDIUM |
| High-Entropy String | LOW |

---

## Architecture

```
secretsentry/
├── detector.py   # Core engine: regex + entropy + false-positive filtering
├── watcher.py    # Git integration: staged file scanning + watch mode
├── score.py      # Hygiene score tracker (local JSON)
└── cli.py        # CLI entry point
```

---

## Contributing

PRs welcome. To add a new secret rule, add an entry to `RULES` in `detector.py`:

```python
{
    "id": "MY_SERVICE_KEY",
    "type": "My Service API Key",
    "severity": Severity.CRITICAL,
    "pattern": r"myservice_[A-Za-z0-9]{32}",
    "entropy_threshold": 4.0,
}
```

---

## License

MIT
