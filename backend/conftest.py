"""Test-only isolation of shared FastAPI middleware state."""

import sys

import pytest


@pytest.fixture(autouse=True)
def isolate_shared_api_middleware():
    """Prevent middleware state leaking between independent tests."""

    module = sys.modules.get("backend.api")

    app = getattr(module, "app", None)

    if app is not None:
        app.middleware_stack = None

    try:
        yield
    finally:
        module = sys.modules.get("backend.api")
        app = getattr(module, "app", None)

        if app is not None:
            app.middleware_stack = None
