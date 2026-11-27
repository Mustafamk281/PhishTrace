"""Shared test fixtures + the evidence recorder required by the proposal:
"record input, expected result, actual result, evidence, and pass/fail status"."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

FIX = ROOT / "fixtures"
PASSWORDS = {"admin": "AdminPass123", "analyst": "AnalystPass123", "viewer": "ViewerPass123"}
_RECORDS: list[dict] = []
_OUTCOMES: dict[str, str] = {}


def fixture_bytes(name: str) -> bytes:
    return (FIX / name).read_bytes()


@pytest.fixture
def settings(tmp_path, monkeypatch) -> Settings:
    for role, pw in PASSWORDS.items():
        monkeypatch.setenv(f"MF_{role.upper()}_PASSWORD", pw)
    return Settings(data_dir=tmp_path / "instance", pbkdf2_iterations=1000, max_upload_bytes=256 * 1024,
                    login_rate_per_minute=50, upload_rate_per_minute=200)


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def client_for(app):
    """client_for('analyst') -> logged-in TestClient that sends the CSRF header automatically."""
    def make(role: str | None = None) -> TestClient:
        c = TestClient(app, raise_server_exceptions=False)
        if role:
            r = c.post("/api/auth/login", json={"username": role, "password": PASSWORDS[role]})
            assert r.status_code == 200, r.text
            c.headers.update({"X-CSRF-Token": r.json()["csrf_token"]})
        return c
    return make


def upload(client: TestClient, name: str, data: bytes | None = None):
    return client.post("/api/cases", files={"file": (name, data if data is not None else fixture_bytes(name))})


@pytest.fixture
def record(request):
    """record(test_case, input, expected, actual, evidence) — written to reports/test_results.md."""
    def _rec(case: str, input: str, expected: str, actual: str, evidence: str) -> None:
        _RECORDS.append({"case": case, "test": request.node.nodeid, "input": input, "expected": expected,
                         "actual": actual, "evidence": evidence})
    return _rec


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.outcome != "passed"):
        _OUTCOMES[item.nodeid] = rep.outcome


def pytest_sessionfinish(session, exitstatus):
    if not _OUTCOMES:
        return
    out = ROOT / "reports"
    out.mkdir(exist_ok=True)
    total = len(_OUTCOMES)
    passed = sum(1 for o in _OUTCOMES.values() if o == "passed")
    for r in _RECORDS:
        r["status"] = "PASS" if _OUTCOMES.get(r["test"]) == "passed" else "FAIL"
    (out / "test_results.json").write_text(json.dumps({"total": total, "passed": passed, "records": _RECORDS,
                                                         "outcomes": _OUTCOMES}, indent=2))
    order = ["T1", "T2", "T3", "T4", "T5", "T6", "T-final"]
    lines = ["# Test results (generated automatically by `pytest`)", "",
             f"Run at {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · "
             f"**{passed}/{total} automated tests passed ({100 * passed / total:.1f}%)** · acceptance threshold 80%.", ""]
    for case in order + sorted({r['case'] for r in _RECORDS} - set(order)):
        recs = [r for r in _RECORDS if r["case"] == case]
        if not recs:
            continue
        lines += [f"## {case}", "", "| Input | Expected | Actual | Evidence | Status |", "|---|---|---|---|---|"]
        for r in recs:
            cells = [r[k].replace("|", "\\|").replace("\n", " ") for k in ("input", "expected", "actual", "evidence")]
            lines.append(f"| {cells[0]} | {cells[1]} | {cells[2]} | {cells[3]} | **{r['status']}** |")
        lines.append("")
    lines += ["## All automated tests", "", "| Test | Outcome |", "|---|---|"]
    lines += [f"| `{k}` | {v} |" for k, v in sorted(_OUTCOMES.items())]
    (out / "test_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
