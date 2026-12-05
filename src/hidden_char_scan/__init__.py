"""Scan text files for hidden or confusable Unicode characters."""

__version__ = "0.1.1"

from hidden_char_scan.detect import Finding, analyze_text

__all__ = ["Finding", "analyze_text", "__version__"]
