# Changelog

All notable changes to SecretSentry will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2024-01-15

### Added
- **Configuration System**: YAML-based configuration with `.secretsentry.yaml`
  - Custom rules support
  - Path and rule ignore patterns
  - Minimum severity filtering
  - Output format configuration
  - Performance tuning options
  - Cache settings

- **New CLI Commands**:
  - `secretsentry uninstall-hook` - Remove pre-commit hook
  - `secretsentry init` - Create example configuration file
  - `secretsentry version` - Show version information

- **New CLI Flags**:
  - `--format json|csv|text` - Output format selection
  - `--min-severity LEVEL` - Filter results by severity
  - `--no-color` - Disable ANSI colors
  - `--config PATH` - Custom configuration file
  - `--quiet` - Suppress non-essential output
  - `--verbose` - Show detailed output
  - `--export PATH` - Save results to file

- **Output Formats**:
  - JSON output with structured scan results
  - CSV output for spreadsheet/pipeline integration

- **Performance Improvements**:
  - Parallel file scanning with ThreadPoolExecutor
  - Result caching by content hash
  - Early termination for large findings
  - Configurable file size limits

- **CI/CD Integration**:
  - GitHub Actions workflow for testing
  - pre-commit.com hook configuration

- **Comprehensive Testing**:
  - Expanded detector tests
  - CLI command tests
  - Git integration tests
  - Configuration tests
  - Score calculation tests

### Changed
- Restructured package layout to `src/secretsentry/`
- Replaced `setup.py` with modern `pyproject.toml`
- Improved error messages with actionable suggestions
- Enhanced git validation with clear error types
- Type hints added throughout codebase

### Fixed
- Proper handling of permission errors on file access
- Git command failures now handled gracefully
- Configuration file syntax validation

## [0.1.0] - 2024-01-01

### Added
- Initial release
- Core detection engine with 16+ secret patterns
- Shannon entropy analysis
- False-positive filtering
- Git pre-commit hook integration
- Watch mode for real-time monitoring
- Hygiene score tracking
- Zero runtime dependencies (stdlib only)

### Secret Patterns Supported
- AWS Access Key / Secret Key
- GitHub Tokens (classic and fine-grained)
- Stripe Secret / Publishable Keys
- OpenAI API Keys (v1 and v2)
- Anthropic API Keys
- Google API Keys
- Slack Tokens / Webhooks
- PEM Private Keys
- JWT Tokens
- Generic secret assignments
- High-entropy strings
