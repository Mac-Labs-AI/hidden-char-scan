---
title: hidden-char-scan
emoji: 🔦
colorFrom: gray
colorTo: yellow
sdk: gradio
sdk_version: 6.33.0
app_file: app.py
python_version: "3.12"
short_description: Detector for hidden and lookalike Unicode
license: mit
---

# hidden-char-scan

A detector for hidden format characters, bidirectional controls, and
lookalike letters already present in text.

This Space is the live demo of `hidden-char-scan`. It runs the real library
on a free CPU (`cpu-basic`) and does not use a GPU. Paste text, upload a
small file, or choose a prepared sample. Findings are shown as `U+XXXX` or
`0xFF`; the raw flagged character is never rendered in the results.

This demo only reports characters already in the input. It does not
rewrite files, and it is not a general security auditor. There is no
control that inserts or generates hidden characters.

A command-line tool, a portable agent skill, and an optional MCP server
ship in the package. This Space is only the interactive demo. To run the same
scanner yourself (Python 3.11+): `pip install hidden-char-scan==0.1.1`.

The Python package is vendored in this Space as `hidden_char_scan/` and
matches package 0.1.1 (standard library only) so the Space does not depend
on a GitHub URL or a package install. The project icon is `brand/logo-icon.svg`.

- PyPI: https://pypi.org/project/hidden-char-scan/
- Source code: https://github.com/Mac-Labs-AI/hidden-char-scan
- Project page: https://mac-labs-ai.github.io/hidden-char-scan/
- openSUSE Hack Week 26: https://hackweek.opensuse.org/26/projects/hidden-char-scan

Author: Mackenzie O'Brien, Mac Labs AI.

License: MIT.
