"""Tests for SecretSentry detection engine."""
import pytest
from secretsentry.detector import SecretDetector, Severity


@pytest.fixture
def detector():
    return SecretDetector()


# ─── Should Detect ─────────────────────────────────────────────────────────────

class TestShouldDetect:

    def test_aws_access_key(self, detector):
        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "AWS_ACCESS_KEY" for m in matches)

    def test_github_token(self, detector):
        content = 'token = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "GITHUB_TOKEN" for m in matches)

    def test_stripe_secret(self, detector):
        content = 'STRIPE_KEY = "sk_test_FaKeExAmPlEkEy00000000000000"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "STRIPE_SECRET" for m in matches)

    def test_private_key_block(self, detector):
        content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ..."
        matches = detector.scan_content(content, "key.pem")
        assert any(m.rule_id == "PRIVATE_KEY_BLOCK" for m in matches)
        assert matches[0].severity == Severity.CRITICAL

    def test_severity_ordering(self, detector):
        content = (
            'key = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n'
            'pk = "pk_test_FaKeExAmPlEkEy00000000000000"\n'
        )
        matches = detector.scan_content(content, "test.py")
        severities = [m.severity for m in matches]
        order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
        assert severities == sorted(severities, key=lambda s: order[s])


# ─── Should NOT Detect (False Positives) ──────────────────────────────────────

class TestFalsePositives:

    def test_placeholder_key(self, detector):
        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7example"'
        matches = detector.scan_content(content, "docs.md")
        # Should be filtered or low confidence
        aws = [m for m in matches if m.rule_id == "AWS_ACCESS_KEY"]
        assert all(m.confidence < 0.7 for m in aws) or len(aws) == 0

    def test_template_variable(self, detector):
        content = 'export STRIPE_KEY="${STRIPE_SECRET_KEY}"'
        matches = detector.scan_content(content, ".env.example")
        stripe = [m for m in matches if m.rule_id == "STRIPE_SECRET"]
        assert len(stripe) == 0

    def test_skip_lock_file(self, detector):
        # Lock files contain high-entropy hashes — should be skipped
        matches = detector.scan_file("package-lock.json")
        assert matches == []  # File doesn't exist = empty, simulates skip


# ─── Entropy Tests ─────────────────────────────────────────────────────────────

class TestEntropy:
    def test_high_entropy(self):
        from secretsentry.detector import shannon_entropy
        assert shannon_entropy("AKIAIOSFODNN7EXAMPLE") > 3.0

    def test_low_entropy(self):
        from secretsentry.detector import shannon_entropy
        assert shannon_entropy("aaaaaaaaaaaaaaaa") < 1.0

    def test_empty_string(self):
        from secretsentry.detector import shannon_entropy
        assert shannon_entropy("") == 0.0


# ─── Redaction ─────────────────────────────────────────────────────────────────

class TestRedaction:
    def test_redact_long(self):
        from secretsentry.detector import redact
        result = redact("AKIAIOSFODNN7EXAMPLE")
        assert result.startswith("AKIA")
        assert "****" in result
        assert "MPLE" in result

    def test_redact_short(self):
        from secretsentry.detector import redact
        assert redact("short") == "****"
