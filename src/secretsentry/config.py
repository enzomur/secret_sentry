"""
SecretSentry - Configuration system
Supports YAML configuration files with custom rules, ignored paths, and output options.
"""

import os
from dataclasses import dataclass, field
from enum import Enum
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Optional

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


class OutputFormat(Enum):
    TEXT = "text"
    JSON = "json"
    CSV = "csv"


@dataclass
class CustomRule:
    """A custom secret detection rule from configuration."""
    id: str
    type: str
    severity: str
    pattern: str
    entropy_threshold: float = 3.0
    group: int = 0


@dataclass
class Config:
    """SecretSentry configuration."""
    # Paths to ignore (glob patterns)
    ignore_paths: list[str] = field(default_factory=list)

    # Rule IDs to ignore
    ignore_rules: list[str] = field(default_factory=list)

    # Minimum severity to report (LOW, MEDIUM, HIGH, CRITICAL)
    min_severity: str = "LOW"

    # Custom rules to add
    custom_rules: list[CustomRule] = field(default_factory=list)

    # Output settings
    output_format: OutputFormat = OutputFormat.TEXT
    color: bool = True

    # Performance settings
    max_file_size: int = 1_000_000  # 1MB default
    max_findings_per_file: int = 100
    parallel_workers: int = 4

    # Cache settings
    enable_cache: bool = True
    cache_dir: Optional[Path] = None

    def should_ignore_path(self, path: str) -> bool:
        """Check if a path should be ignored based on ignore_paths patterns."""
        for pattern in self.ignore_paths:
            if fnmatch(path, pattern):
                return True
            # Also check the basename
            if fnmatch(os.path.basename(path), pattern):
                return True
        return False

    def should_ignore_rule(self, rule_id: str) -> bool:
        """Check if a rule should be ignored based on ignore_rules."""
        return rule_id in self.ignore_rules


# Configuration file names in order of precedence
CONFIG_FILENAMES = [
    ".secretsentry.yaml",
    ".secretsentry.yml",
    "secretsentry.yaml",
    "secretsentry.yml",
]

# Global config filenames (without leading dot)
GLOBAL_CONFIG_FILENAMES = [
    "config.yaml",
    "config.yml",
]


def find_config_file(start_path: Optional[Path] = None) -> Optional[Path]:
    """
    Find configuration file by searching:
    1. Current directory
    2. Git root directory
    3. User's global config directory

    Args:
        start_path: Starting directory for search (defaults to cwd)

    Returns:
        Path to config file if found, None otherwise
    """
    search_locations: list[tuple[Path, list[str]]] = []

    # Start from specified path or cwd
    start = Path(start_path) if start_path else Path.cwd()
    search_locations.append((start, CONFIG_FILENAMES))

    # Add git root if different from start
    git_root = _find_git_root(start)
    if git_root and git_root != start:
        search_locations.append((git_root, CONFIG_FILENAMES))

    # Add global config directory with different filenames
    global_config = Path.home() / ".config" / "secretsentry"
    search_locations.append((global_config, GLOBAL_CONFIG_FILENAMES))

    # Search for config files
    for search_dir, filenames in search_locations:
        for filename in filenames:
            config_path = search_dir / filename
            try:
                if config_path.exists() and config_path.is_file():
                    return config_path
            except (OSError, PermissionError):
                # Skip paths we can't access
                continue

    return None


def _find_git_root(start: Path) -> Optional[Path]:
    """Find the git repository root from a starting path."""
    current = start.resolve()
    while current != current.parent:
        if (current / ".git").exists():
            return current
        current = current.parent
    return None


def load_config(config_path: Optional[Path] = None) -> Config:
    """
    Load configuration from a YAML file.

    Args:
        config_path: Explicit path to config file, or None to auto-discover

    Returns:
        Config object with loaded settings
    """
    if config_path is None:
        config_path = find_config_file()

    if config_path is None:
        return Config()

    if not YAML_AVAILABLE:
        # Return default config if PyYAML not installed
        return Config()

    try:
        content = config_path.read_text(encoding="utf-8")
        data = yaml.safe_load(content)

        if data is None:
            return Config()

        return _parse_config(data)
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML in {config_path}: {e}") from e
    except OSError as e:
        raise ConfigError(f"Cannot read config file {config_path}: {e}") from e


def _parse_config(data: dict[str, Any]) -> Config:
    """Parse configuration dictionary into Config object."""
    config = Config()

    # Parse ignore_paths
    if "ignore_paths" in data:
        if not isinstance(data["ignore_paths"], list):
            raise ConfigError("ignore_paths must be a list")
        config.ignore_paths = [str(p) for p in data["ignore_paths"]]

    # Parse ignore_rules
    if "ignore_rules" in data:
        if not isinstance(data["ignore_rules"], list):
            raise ConfigError("ignore_rules must be a list")
        config.ignore_rules = [str(r) for r in data["ignore_rules"]]

    # Parse min_severity
    if "min_severity" in data:
        severity = str(data["min_severity"]).upper()
        if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise ConfigError(
                f"Invalid min_severity: {data['min_severity']}. "
                "Must be LOW, MEDIUM, HIGH, or CRITICAL"
            )
        config.min_severity = severity

    # Parse custom_rules
    if "custom_rules" in data:
        if not isinstance(data["custom_rules"], list):
            raise ConfigError("custom_rules must be a list")
        config.custom_rules = [_parse_custom_rule(r) for r in data["custom_rules"]]

    # Parse output settings
    if "output" in data:
        output = data["output"]
        if isinstance(output, dict):
            if "format" in output:
                fmt = str(output["format"]).lower()
                try:
                    config.output_format = OutputFormat(fmt)
                except ValueError:
                    raise ConfigError(
                        f"Invalid output format: {fmt}. Must be text, json, or csv"
                    )
            if "color" in output:
                config.color = bool(output["color"])

    # Parse performance settings
    if "performance" in data:
        perf = data["performance"]
        if isinstance(perf, dict):
            if "max_file_size" in perf:
                config.max_file_size = int(perf["max_file_size"])
            if "max_findings_per_file" in perf:
                config.max_findings_per_file = int(perf["max_findings_per_file"])
            if "parallel_workers" in perf:
                config.parallel_workers = int(perf["parallel_workers"])

    # Parse cache settings
    if "cache" in data:
        cache = data["cache"]
        if isinstance(cache, dict):
            if "enabled" in cache:
                config.enable_cache = bool(cache["enabled"])
            if "directory" in cache:
                config.cache_dir = Path(cache["directory"])

    return config


def _parse_custom_rule(data: dict[str, Any]) -> CustomRule:
    """Parse a custom rule from configuration."""
    required_fields = ["id", "type", "severity", "pattern"]
    for field_name in required_fields:
        if field_name not in data:
            raise ConfigError(f"Custom rule missing required field: {field_name}")

    severity = str(data["severity"]).upper()
    if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        raise ConfigError(
            f"Invalid custom rule severity: {data['severity']}. "
            "Must be LOW, MEDIUM, HIGH, or CRITICAL"
        )

    return CustomRule(
        id=str(data["id"]),
        type=str(data["type"]),
        severity=severity,
        pattern=str(data["pattern"]),
        entropy_threshold=float(data.get("entropy_threshold", 3.0)),
        group=int(data.get("group", 0)),
    )


def create_example_config(path: Path) -> None:
    """Create an example configuration file."""
    example = """\
# SecretSentry Configuration
# https://github.com/yourusername/secretsentry

# Paths to ignore (glob patterns)
ignore_paths:
  - "*.test.js"
  - "*.spec.ts"
  - "vendor/**"
  - "node_modules/**"
  - ".git/**"
  - "*.lock"
  - "package-lock.json"
  - "poetry.lock"

# Rule IDs to ignore (use with caution)
ignore_rules: []
  # - GENERIC_HIGH_ENTROPY  # Uncomment to disable high-entropy detection

# Minimum severity to report: LOW, MEDIUM, HIGH, CRITICAL
min_severity: LOW

# Custom rules (in addition to built-in rules)
custom_rules: []
  # - id: MY_INTERNAL_KEY
  #   type: Internal API Key
  #   severity: HIGH
  #   pattern: "int_[a-z0-9]{32}"
  #   entropy_threshold: 4.0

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
  # directory: ~/.cache/secretsentry  # Custom cache directory
"""
    path.write_text(example, encoding="utf-8")


class ConfigError(Exception):
    """Raised when configuration is invalid."""
    pass
