"""Run each attack against the vulnerable app, then against the defended one."""
import runpy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def lab(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # the database and the log stay out of the project
    runpy.run_path(str(ROOT / "setup_db.py"))


def guess(app, password):
    return app.test_client().post("/", data={"username": "admin", "password": password}).text


def search(app, text):
    return app.test_client().get("/", query_string={"id": text}).text


def test_unlimited_guesses_find_the_password():
    from vulnerable_login import app
    assert all("Invalid credentials" in guess(app, f"wrong{i}") for i in range(20))
    assert "Login successful!" in guess(app, "password123")


def test_lockout_blocks_even_the_right_password():
    import defended_login
    defended_login.failed_attempts.clear()
    assert all("Invalid credentials" in guess(defended_login.app, f"wrong{i}") for i in range(5))
    assert "locked" in guess(defended_login.app, "password123")


def test_injection_exposes_every_user():
    from vulnerable_lookup import app
    assert "admin@example.com" not in search(app, "1")
    assert "admin@example.com" in search(app, "1 OR 1=1")


def test_bound_parameter_stops_the_injection():
    from defended_lookup import app
    assert "alice@example.com" in search(app, "1")
    assert "@example.com" not in search(app, "1 OR 1=1")
