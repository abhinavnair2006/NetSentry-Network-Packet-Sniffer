"""Smoke test: verify the NetSentry app loads without exceptions."""

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parent.parent / "app.py"


def test_app_loads_without_exception() -> None:
    """Verify the app starts cleanly in its default state (no page navigation required)."""
    at = AppTest.from_file(APP_PATH, default_timeout=30)
    at.run()
    assert not at.exception, f"App raised exception on initial load: {at.exception}"
