
"""
Backward-compatible import location.

The unified FastAPI application now lives in backend.api.
"""

from backend.api import app

__all__ = ["app"]
