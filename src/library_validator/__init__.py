"""
Library Validator - Security validation pipeline for Git repositories.

A comprehensive security scanning tool that runs multiple scanners in parallel
to detect vulnerabilities, secrets, and security issues.
"""

__version__ = "0.1.0"

from .scanner import SecurityScanner
from .aggregator import ReportAggregator

__all__ = ["SecurityScanner", "ReportAggregator", "__version__"]
