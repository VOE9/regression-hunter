"""
regression-hunter: finds candidate locations where a project's own
previously-published security fix may not have been applied to a
structurally similar ("sibling") piece of code.

This tool does not find vulnerabilities. It finds CANDIDATES for a human
researcher to manually review. See README.md for the methodology and its
grounding in published research on incomplete security fixes.
"""

__version__ = "0.2.0"
