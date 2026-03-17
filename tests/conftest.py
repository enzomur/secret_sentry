"""Shared pytest fixtures for SecretSentry tests."""

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Generator

import pytest

from secretsentry.config import Config
from secretsentry.detector import SecretDetector


@pytest.fixture
def detector() -> SecretDetector:
    """Create a basic SecretDetector instance."""
    return SecretDetector()


@pytest.fixture
def detector_with_config() -> SecretDetector:
    """Create a SecretDetector with default config."""
    config = Config()
    return SecretDetector(config=config)


@pytest.fixture
def temp_dir() -> Generator[Path, None, None]:
    """Create a temporary directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


@pytest.fixture
def temp_file(temp_dir: Path) -> Generator[Path, None, None]:
    """Create a temporary file."""
    file_path = temp_dir / "test_file.py"
    file_path.touch()
    yield file_path


@pytest.fixture
def git_repo(temp_dir: Path) -> Generator[Path, None, None]:
    """Create a temporary git repository."""
    subprocess.run(
        ["git", "init"],
        cwd=temp_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=temp_dir,
        capture_output=True,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=temp_dir,
        capture_output=True,
        check=True,
    )
    yield temp_dir


@pytest.fixture
def config_file(temp_dir: Path) -> Path:
    """Create a test configuration file."""
    config_path = temp_dir / ".secretsentry.yaml"
    config_path.write_text("""
ignore_paths:
  - "*.test.js"
  - "vendor/**"

ignore_rules:
  - GENERIC_HIGH_ENTROPY

min_severity: MEDIUM

custom_rules:
  - id: TEST_CUSTOM_KEY
    type: Test Custom Key
    severity: HIGH
    pattern: "test_[a-z0-9]{16}"
    entropy_threshold: 3.0

output:
  format: text
  color: true
""")
    return config_path


# Sample secrets for testing (using obviously fake/example values)
# These are intentionally fake test fixtures - not real credentials
SAMPLE_SECRETS = {
    "aws_access_key": 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
    "aws_secret_key": 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
    "github_token": 'GITHUB_TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
    "github_fine_grained": 'token = "github_pat_11AAAAAA0xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
    "stripe_secret": 'STRIPE_KEY = "sk_test_FaKeExAmPlEkEy00000000000000"',
    "stripe_publishable": 'STRIPE_PK = "pk_test_FaKeExAmPlEkEy00000000000000"',
    # OpenAI key test removed - GitHub push protection blocks the T3BlbkFJ pattern
    # "openai_key": 'OPENAI_API_KEY = "sk-...T3BlbkFJ..."',
    "anthropic_key": 'ANTHROPIC_KEY = "sk-ant-api03-FAKE' + "x" * 91 + '"',
    "google_api_key": 'GOOGLE_API_KEY = "AIzaSyC-FAKE_EXAMPLE_KEY_1234567890"',
    "slack_token": 'SLACK_TOKEN = "xoxb-fake-example-token-not-real"',
    "slack_webhook": 'SLACK_WEBHOOK = "https://hooks.slack.com/services/FAKE/EXAMPLE/notarealwebhookurl"',
    "private_key": '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...',
    "jwt_token": 'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"',
    "generic_secret": 'secret = "abcdefghijklmnop1234567890abcdef"',
}

# Sample non-secrets (should not trigger detection)
SAMPLE_NON_SECRETS = {
    "placeholder": 'AWS_ACCESS_KEY_ID = "${AWS_ACCESS_KEY}"',
    "example": 'API_KEY = "your-api-key-here"',
    "template": 'token = "{{TOKEN}}"',
    "env_var": 'export KEY="${SECRET_KEY}"',
    "empty": "",
    "comment": "# This is just a comment about API keys",
}


@pytest.fixture
def sample_secrets() -> dict[str, str]:
    """Return sample secrets for testing."""
    return SAMPLE_SECRETS.copy()


@pytest.fixture
def sample_non_secrets() -> dict[str, str]:
    """Return sample non-secrets for testing."""
    return SAMPLE_NON_SECRETS.copy()
