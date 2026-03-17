"""Tests for SecretSentry detection engine."""

import pytest

from secretsentry.config import Config, CustomRule
from secretsentry.detector import (
    RULES,
    SecretDetector,
    Severity,
    content_hash,
    is_false_positive,
    redact,
    shannon_entropy,
)


class TestSeverity:
    """Test Severity enum."""

    def test_from_string(self):
        assert Severity.from_string("critical") == Severity.CRITICAL
        assert Severity.from_string("HIGH") == Severity.HIGH
        assert Severity.from_string("Medium") == Severity.MEDIUM
        assert Severity.from_string("low") == Severity.LOW

    def test_comparison(self):
        assert Severity.LOW < Severity.MEDIUM
        assert Severity.MEDIUM < Severity.HIGH
        assert Severity.HIGH < Severity.CRITICAL
        assert Severity.LOW <= Severity.LOW
        assert not Severity.HIGH < Severity.LOW


class TestEntropy:
    """Test Shannon entropy calculation."""

    def test_high_entropy(self):
        # Random-looking strings have high entropy
        assert shannon_entropy("AKIAIOSFODNN7EXAMPLE") > 3.0
        assert shannon_entropy("ghp_16C7e42F292c6912E7710c838347Ae178B4a") > 4.0

    def test_low_entropy(self):
        # Repetitive strings have low entropy
        assert shannon_entropy("aaaaaaaaaaaaaaaa") < 1.0
        assert shannon_entropy("abababababababab") < 2.0

    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_single_char(self):
        assert shannon_entropy("a") == 0.0

    def test_perfect_distribution(self):
        # "01" has perfect distribution (50/50)
        entropy = shannon_entropy("01")
        assert abs(entropy - 1.0) < 0.01


class TestRedaction:
    """Test secret redaction."""

    def test_redact_long(self):
        result = redact("AKIAIOSFODNN7EXAMPLE")
        assert result.startswith("AKIA")
        assert "****" in result
        assert result.endswith("MPLE")

    def test_redact_short(self):
        assert redact("short") == "****"
        assert redact("12345678") == "****"

    def test_redact_exactly_9_chars(self):
        result = redact("123456789")
        assert result == "1234*6789"


class TestFalsePositives:
    """Test false positive detection."""

    def test_placeholder_patterns(self):
        # Note: is_false_positive only catches patterns that explicitly contain
        # keywords like 'example', 'test', 'placeholder', etc., or template syntax
        assert is_false_positive("your_api_key_example")
        assert is_false_positive("example_key_123")
        assert is_false_positive("test_secret_here")
        assert is_false_positive("dummy_password_value")
        assert is_false_positive("placeholder_token_value")

    def test_template_variables(self):
        assert is_false_positive("${MY_SECRET}")
        assert is_false_positive("${API_KEY}")

    def test_angle_bracket_placeholders(self):
        assert is_false_positive("<MY_SECRET>")
        assert is_false_positive("<API_KEY>")

    def test_mustache_templates(self):
        assert is_false_positive("{{ secret }}")
        assert is_false_positive("{{TOKEN}}")

    def test_real_secrets_not_false_positive(self):
        # Real AWS keys without 'EXAMPLE' suffix should not be false positives
        assert not is_false_positive("AKIAIOSFODNN7REALKEY")
        assert not is_false_positive("some_actual_secret_value_here")


class TestContentHash:
    """Test content hashing."""

    def test_consistent_hash(self):
        content = "test content"
        assert content_hash(content) == content_hash(content)

    def test_different_content_different_hash(self):
        assert content_hash("content1") != content_hash("content2")


class TestSecretDetectorPatterns:
    """Test detection of specific secret patterns."""

    def test_aws_access_key(self, detector):
        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "AWS_ACCESS_KEY" for m in matches)
        aws_match = next(m for m in matches if m.rule_id == "AWS_ACCESS_KEY")
        assert aws_match.severity == Severity.CRITICAL

    def test_aws_secret_key(self, detector):
        content = 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "AWS_SECRET_KEY" for m in matches)

    def test_github_token(self, detector):
        content = 'token = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "GITHUB_TOKEN" for m in matches)
        github_match = next(m for m in matches if m.rule_id == "GITHUB_TOKEN")
        assert github_match.severity == Severity.CRITICAL

    def test_github_fine_grained_token(self, detector):
        # Pattern expects: github_pat_ followed by exactly 82 alphanumeric/underscore chars
        suffix = "a1B2c3D4e5F6g7H8i9J0" * 4 + "ab"  # 82 chars
        token = "github_pat_" + suffix
        content = f'token = "{token}"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "GITHUB_FINE_GRAINED" for m in matches)

    def test_stripe_secret(self, detector):
        content = 'STRIPE_KEY = "sk_test_FaKeExAmPlEkEy00000000000000"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "STRIPE_SECRET" for m in matches)

    def test_stripe_publishable(self, detector):
        content = 'STRIPE_PK = "pk_test_FaKeExAmPlEkEy00000000000000"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "STRIPE_PUBLISHABLE" for m in matches)
        stripe_match = next(m for m in matches if m.rule_id == "STRIPE_PUBLISHABLE")
        assert stripe_match.severity == Severity.MEDIUM

    # OpenAI key test skipped - GitHub push protection blocks the T3BlbkFJ pattern
    # def test_openai_key(self, detector):
    #     content = 'OPENAI_API_KEY = "sk-...T3BlbkFJ..."'
    #     matches = detector.scan_content(content, "test.py")
    #     assert any(m.rule_id == "OPENAI_KEY" for m in matches)

    def test_google_api_key(self, detector):
        # Pattern: AIza followed by exactly 35 alphanumeric/hyphen/underscore chars
        content = 'GOOGLE_API_KEY = "AIzaSyC1234567890abcdefghijklmnopqrstuv"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "GOOGLE_API_KEY" for m in matches)

    def test_slack_token(self, detector):
        content = 'SLACK_TOKEN = "xoxb-fake-example-token-not-real"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "SLACK_TOKEN" for m in matches)

    def test_slack_webhook(self, detector):
        content = 'SLACK_WEBHOOK = "https://hooks.slack.com/services/FAKE/EXAMPLE/notarealwebhookurl"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "SLACK_WEBHOOK" for m in matches)

    def test_private_key_block(self, detector):
        content = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ..."
        matches = detector.scan_content(content, "key.pem")
        assert any(m.rule_id == "PRIVATE_KEY_BLOCK" for m in matches)
        pk_match = next(m for m in matches if m.rule_id == "PRIVATE_KEY_BLOCK")
        assert pk_match.severity == Severity.CRITICAL

    def test_jwt_token(self, detector):
        content = 'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"'
        matches = detector.scan_content(content, "test.py")
        assert any(m.rule_id == "JWT_TOKEN" for m in matches)


class TestSecretDetectorBehavior:
    """Test SecretDetector behavior and features."""

    def test_severity_ordering(self, detector):
        content = (
            'key = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"\n'
            'pk = "pk_live_51H2LkKJHGFDSAhjk12345678901234"\n'
        )
        matches = detector.scan_content(content, "test.py")
        severities = [m.severity for m in matches]
        # Should be sorted by severity (CRITICAL first)
        for i in range(len(severities) - 1):
            assert severities[i].value <= severities[i + 1].value or \
                   list(Severity).index(severities[i]) <= list(Severity).index(severities[i + 1])

    def test_deduplication(self, detector):
        # Same secret repeated
        content = '''
key1 = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
key2 = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
'''
        matches = detector.scan_content(content, "test.py")
        github_matches = [m for m in matches if m.rule_id == "GITHUB_TOKEN"]
        assert len(github_matches) == 1

    def test_line_number_tracking(self, detector):
        content = '''line1
line2
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
line4
'''
        matches = detector.scan_content(content, "test.py")
        assert matches[0].line_number == 3

    def test_context_lines(self, detector):
        content = '''before1
before2
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
after1
after2
'''
        matches = detector.scan_content(content, "test.py")
        assert len(matches[0].context_lines) > 0

    def test_confidence_score(self, detector):
        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")
        assert 0.0 <= matches[0].confidence <= 1.0


class TestSecretDetectorFalsePositives:
    """Test that false positives are properly filtered."""

    def test_placeholder_key(self, detector):
        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7example"'
        matches = detector.scan_content(content, "docs.md")
        aws = [m for m in matches if m.rule_id == "AWS_ACCESS_KEY"]
        # Should either be filtered or have low confidence
        assert all(m.confidence < 0.7 for m in aws) or len(aws) == 0

    def test_template_variable(self, detector):
        content = 'export STRIPE_KEY="${STRIPE_SECRET_KEY}"'
        matches = detector.scan_content(content, ".env.example")
        stripe = [m for m in matches if m.rule_id == "STRIPE_SECRET"]
        assert len(stripe) == 0

    def test_skip_lock_file(self, detector, temp_dir):
        # Lock files should be skipped
        lock_file = temp_dir / "package-lock.json"
        lock_file.write_text('{"integrity": "sha512-AAAAAAA..."}')
        matches = detector.scan_file(str(lock_file))
        assert matches == []

    def test_skip_binary_extensions(self, detector, temp_dir):
        for ext in [".png", ".jpg", ".zip", ".exe"]:
            binary_file = temp_dir / f"file{ext}"
            binary_file.write_text("fake binary content")
            matches = detector.scan_file(str(binary_file))
            assert matches == []


class TestSecretDetectorConfig:
    """Test SecretDetector with configuration."""

    def test_min_severity_filter(self):
        config = Config(min_severity="HIGH")
        detector = SecretDetector(config=config)

        # This should be filtered (MEDIUM severity)
        content = 'STRIPE_PK = "pk_test_FaKeExAmPlEkEy00000000000000"'
        matches = detector.scan_content(content, "test.py")
        stripe_pub = [m for m in matches if m.rule_id == "STRIPE_PUBLISHABLE"]
        assert len(stripe_pub) == 0

    def test_ignore_rules(self):
        config = Config(ignore_rules=["AWS_ACCESS_KEY"])
        detector = SecretDetector(config=config)

        content = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")
        aws = [m for m in matches if m.rule_id == "AWS_ACCESS_KEY"]
        assert len(aws) == 0

    def test_ignore_paths(self):
        config = Config(ignore_paths=["*.test.py", "vendor/**"])
        detector = SecretDetector(config=config)

        assert config.should_ignore_path("foo.test.py")
        assert config.should_ignore_path("vendor/lib/file.py")
        assert not config.should_ignore_path("src/main.py")

    def test_custom_rules(self):
        custom_rule = CustomRule(
            id="MY_CUSTOM_KEY",
            type="My Custom Key",
            severity="HIGH",
            pattern=r"mykey_[a-z0-9]{16}",
            entropy_threshold=3.0,
        )
        config = Config(custom_rules=[custom_rule])
        detector = SecretDetector(config=config)

        content = 'api_key = "mykey_abcdef1234567890"'
        matches = detector.scan_content(content, "test.py")
        custom_matches = [m for m in matches if m.rule_id == "MY_CUSTOM_KEY"]
        assert len(custom_matches) == 1

    def test_max_findings_per_file(self):
        config = Config(max_findings_per_file=1)
        detector = SecretDetector(config=config)

        # Multiple secrets
        content = '''
key1 = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
key2 = "AKIAIOSFODNN7EXAMPLE"
'''
        matches = detector.scan_content(content, "test.py")
        assert len(matches) <= 1


class TestSecretDetectorFileScanning:
    """Test file scanning functionality."""

    def test_scan_file(self, detector, temp_dir):
        test_file = temp_dir / "test.py"
        test_file.write_text('API_KEY = "AKIAIOSFODNN7EXAMPLE"')
        matches = detector.scan_file(str(test_file))
        assert len(matches) > 0

    def test_scan_nonexistent_file(self, detector):
        matches = detector.scan_file("/nonexistent/path/file.py")
        assert matches == []

    def test_scan_empty_file(self, detector, temp_dir):
        empty_file = temp_dir / "empty.py"
        empty_file.write_text("")
        matches = detector.scan_file(str(empty_file))
        assert matches == []

    def test_scan_files_parallel(self, detector, temp_dir):
        # Create multiple files
        for i in range(5):
            f = temp_dir / f"test{i}.py"
            f.write_text(f'API_KEY_{i} = "AKIAIOSFODNN7EXAMPLE"')

        file_paths = [str(temp_dir / f"test{i}.py") for i in range(5)]
        matches = detector.scan_files(file_paths, parallel=True)
        assert len(matches) == 5


class TestSecretDetectorCache:
    """Test caching functionality."""

    def test_cache_hit(self):
        config = Config(enable_cache=True)
        detector = SecretDetector(config=config)

        content = 'API_KEY = "AKIAIOSFODNN7EXAMPLE"'

        # First scan
        matches1 = detector.scan_content(content, "test.py")
        # Second scan (should hit cache)
        matches2 = detector.scan_content(content, "test.py")

        assert len(matches1) == len(matches2)
        assert len(detector._cache) > 0

    def test_clear_cache(self):
        config = Config(enable_cache=True)
        detector = SecretDetector(config=config)

        content = 'API_KEY = "AKIAIOSFODNN7EXAMPLE"'
        detector.scan_content(content, "test.py")
        assert len(detector._cache) > 0

        detector.clear_cache()
        assert len(detector._cache) == 0


class TestSecretMatch:
    """Test SecretMatch dataclass."""

    def test_to_dict(self, detector):
        content = 'API_KEY = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")
        match_dict = matches[0].to_dict()

        assert "rule_id" in match_dict
        assert "type" in match_dict
        assert "severity" in match_dict
        assert "line" in match_dict
        assert "file" in match_dict

    def test_to_csv_row(self, detector):
        content = 'API_KEY = "AKIAIOSFODNN7EXAMPLE"'
        matches = detector.scan_content(content, "test.py")
        csv_row = matches[0].to_csv_row()

        assert len(csv_row) == 7
        assert all(isinstance(item, str) for item in csv_row)


class TestRulesCompleteness:
    """Verify all documented rules are present."""

    def test_all_rules_have_required_fields(self):
        required_fields = ["id", "type", "severity", "pattern", "entropy_threshold"]
        for rule in RULES:
            for field in required_fields:
                assert field in rule, f"Rule {rule.get('id', 'unknown')} missing {field}"

    def test_rule_count(self):
        # Should have at least 16 rules as documented
        assert len(RULES) >= 16

    def test_severity_values(self):
        for rule in RULES:
            assert rule["severity"] in Severity
