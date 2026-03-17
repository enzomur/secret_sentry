"""Tests for SecretSentry configuration system."""

from pathlib import Path
from unittest.mock import patch

import pytest

from secretsentry.config import (
    Config,
    ConfigError,
    CustomRule,
    OutputFormat,
    create_example_config,
    find_config_file,
    load_config,
)


class TestConfig:
    """Test Config dataclass."""

    def test_default_values(self):
        """Test default configuration values."""
        config = Config()

        assert config.ignore_paths == []
        assert config.ignore_rules == []
        assert config.min_severity == "LOW"
        assert config.custom_rules == []
        assert config.output_format == OutputFormat.TEXT
        assert config.color is True
        assert config.max_file_size == 1_000_000
        assert config.max_findings_per_file == 100
        assert config.parallel_workers == 4
        assert config.enable_cache is True

    def test_should_ignore_path_glob(self):
        """Test path ignoring with glob patterns."""
        config = Config(ignore_paths=["*.test.js", "vendor/**", "node_modules/**"])

        assert config.should_ignore_path("foo.test.js")
        assert config.should_ignore_path("bar.test.js")
        assert config.should_ignore_path("vendor/lib/file.py")
        assert config.should_ignore_path("node_modules/pkg/index.js")

        assert not config.should_ignore_path("foo.js")
        assert not config.should_ignore_path("src/main.py")

    def test_should_ignore_path_basename(self):
        """Test path ignoring matches basename."""
        config = Config(ignore_paths=["*.lock", "package-lock.json"])

        assert config.should_ignore_path("package-lock.json")
        # The pattern *.lock matches the basename
        assert config.should_ignore_path("poetry.lock")

    def test_should_ignore_rule(self):
        """Test rule ignoring."""
        config = Config(ignore_rules=["GENERIC_HIGH_ENTROPY", "JWT_TOKEN"])

        assert config.should_ignore_rule("GENERIC_HIGH_ENTROPY")
        assert config.should_ignore_rule("JWT_TOKEN")
        assert not config.should_ignore_rule("AWS_ACCESS_KEY")


class TestOutputFormat:
    """Test OutputFormat enum."""

    def test_values(self):
        """Test enum values."""
        assert OutputFormat.TEXT.value == "text"
        assert OutputFormat.JSON.value == "json"
        assert OutputFormat.CSV.value == "csv"

    def test_from_string(self):
        """Test creating from string."""
        assert OutputFormat("text") == OutputFormat.TEXT
        assert OutputFormat("json") == OutputFormat.JSON
        assert OutputFormat("csv") == OutputFormat.CSV


class TestCustomRule:
    """Test CustomRule dataclass."""

    def test_required_fields(self):
        """Test required fields."""
        rule = CustomRule(
            id="MY_RULE",
            type="My Rule Type",
            severity="HIGH",
            pattern=r"mypattern_[a-z]+",
        )

        assert rule.id == "MY_RULE"
        assert rule.type == "My Rule Type"
        assert rule.severity == "HIGH"
        assert rule.pattern == r"mypattern_[a-z]+"

    def test_default_values(self):
        """Test default values."""
        rule = CustomRule(
            id="MY_RULE",
            type="My Rule",
            severity="HIGH",
            pattern="pattern",
        )

        assert rule.entropy_threshold == 3.0
        assert rule.group == 0


class TestFindConfigFile:
    """Test config file discovery."""

    def test_find_in_current_dir(self, temp_dir, monkeypatch):
        """Test finding config in current directory."""
        monkeypatch.chdir(temp_dir)

        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("min_severity: HIGH")

        found = find_config_file()
        # Resolve both paths to handle symlinks (e.g., /var -> /private/var on macOS)
        assert found.resolve() == config_file.resolve()

    def test_find_alternative_names(self, temp_dir, monkeypatch):
        """Test finding config with alternative names."""
        monkeypatch.chdir(temp_dir)

        # Test .yml extension
        config_file = temp_dir / ".secretsentry.yml"
        config_file.write_text("min_severity: HIGH")

        found = find_config_file()
        assert found.resolve() == config_file.resolve()

    def test_find_in_git_root(self, git_repo, monkeypatch):
        """Test finding config in git root."""
        subdir = git_repo / "src" / "app"
        subdir.mkdir(parents=True)
        monkeypatch.chdir(subdir)

        config_file = git_repo / ".secretsentry.yaml"
        config_file.write_text("min_severity: HIGH")

        found = find_config_file()
        assert found.resolve() == config_file.resolve()

    def test_find_in_global_config(self, temp_dir, monkeypatch):
        """Test finding config in global directory."""
        monkeypatch.chdir(temp_dir)

        global_config_dir = temp_dir / ".config" / "secretsentry"
        global_config_dir.mkdir(parents=True)
        config_file = global_config_dir / "config.yaml"
        config_file.write_text("min_severity: HIGH")

        with patch("secretsentry.config.Path.home", return_value=temp_dir):
            found = find_config_file()

        assert found == config_file

    def test_no_config_found(self, temp_dir, monkeypatch):
        """Test when no config is found."""
        monkeypatch.chdir(temp_dir)

        found = find_config_file()
        assert found is None


class TestLoadConfig:
    """Test config loading."""

    def test_load_minimal_config(self, temp_dir):
        """Test loading minimal config."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("min_severity: HIGH")

        config = load_config(config_file)

        assert config.min_severity == "HIGH"

    def test_load_full_config(self, temp_dir):
        """Test loading full config."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("""
ignore_paths:
  - "*.test.js"
  - "vendor/**"

ignore_rules:
  - GENERIC_HIGH_ENTROPY

min_severity: MEDIUM

custom_rules:
  - id: MY_KEY
    type: My Key
    severity: HIGH
    pattern: "mykey_[a-z0-9]{16}"
    entropy_threshold: 4.0

output:
  format: json
  color: false

performance:
  max_file_size: 500000
  max_findings_per_file: 50
  parallel_workers: 8

cache:
  enabled: true
""")

        config = load_config(config_file)

        assert config.ignore_paths == ["*.test.js", "vendor/**"]
        assert config.ignore_rules == ["GENERIC_HIGH_ENTROPY"]
        assert config.min_severity == "MEDIUM"
        assert len(config.custom_rules) == 1
        assert config.custom_rules[0].id == "MY_KEY"
        assert config.output_format == OutputFormat.JSON
        assert config.color is False
        assert config.max_file_size == 500000
        assert config.max_findings_per_file == 50
        assert config.parallel_workers == 8
        assert config.enable_cache is True

    def test_load_nonexistent_file(self):
        """Test loading nonexistent file returns default config."""
        config = load_config(None)

        assert config.min_severity == "LOW"
        assert config.ignore_paths == []

    def test_load_empty_file(self, temp_dir):
        """Test loading empty file returns default config."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("")

        config = load_config(config_file)

        assert config.min_severity == "LOW"

    def test_load_invalid_yaml(self, temp_dir):
        """Test loading invalid YAML raises error."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("invalid: yaml: syntax:")

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)

        assert "Invalid YAML" in str(exc_info.value)

    def test_load_invalid_min_severity(self, temp_dir):
        """Test loading invalid min_severity raises error."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("min_severity: INVALID")

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)

        assert "min_severity" in str(exc_info.value)

    def test_load_invalid_output_format(self, temp_dir):
        """Test loading invalid output format raises error."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("""
output:
  format: invalid
""")

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)

        assert "output format" in str(exc_info.value).lower()

    def test_load_invalid_custom_rule(self, temp_dir):
        """Test loading invalid custom rule raises error."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("""
custom_rules:
  - id: MY_RULE
    # missing required fields
""")

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)

        assert "missing required field" in str(exc_info.value).lower()

    def test_load_invalid_custom_rule_severity(self, temp_dir):
        """Test loading custom rule with invalid severity."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("""
custom_rules:
  - id: MY_RULE
    type: My Rule
    severity: INVALID
    pattern: "pattern"
""")

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)

        assert "severity" in str(exc_info.value).lower()

    def test_load_ignore_paths_not_list(self, temp_dir):
        """Test loading ignore_paths as non-list raises error."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("ignore_paths: not_a_list")

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)

        assert "ignore_paths must be a list" in str(exc_info.value)


class TestCreateExampleConfig:
    """Test example config creation."""

    def test_create_example(self, temp_dir):
        """Test creating example config."""
        config_file = temp_dir / ".secretsentry.yaml"

        create_example_config(config_file)

        assert config_file.exists()
        content = config_file.read_text()

        # Check for expected sections
        assert "ignore_paths" in content
        assert "ignore_rules" in content
        assert "min_severity" in content
        assert "custom_rules" in content
        assert "output" in content
        assert "performance" in content
        assert "cache" in content

    def test_example_is_valid_yaml(self, temp_dir):
        """Test that example config is valid YAML."""
        config_file = temp_dir / ".secretsentry.yaml"

        create_example_config(config_file)

        # Should load without error
        config = load_config(config_file)
        assert config is not None


class TestConfigError:
    """Test ConfigError exception."""

    def test_error_message(self):
        """Test error message."""
        error = ConfigError("Test error message")
        assert str(error) == "Test error message"

    def test_inheritance(self):
        """Test ConfigError inherits from Exception."""
        error = ConfigError("Test")
        assert isinstance(error, Exception)


class TestYAMLNotAvailable:
    """Test behavior when PyYAML is not installed."""

    def test_load_without_yaml(self, temp_dir):
        """Test loading config when PyYAML is not available."""
        config_file = temp_dir / ".secretsentry.yaml"
        config_file.write_text("min_severity: HIGH")

        with patch("secretsentry.config.YAML_AVAILABLE", False):
            config = load_config(config_file)

        # Should return default config
        assert config.min_severity == "LOW"
