"""Security engine (architecture layer 3). Pure functions, no web or database code."""
from .pipeline import analyze_eml, score  # noqa: F401
