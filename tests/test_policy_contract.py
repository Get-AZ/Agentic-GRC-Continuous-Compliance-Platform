from pathlib import Path
import re

from app.config import DEFAULT_EXCEPTION_TTL_DAYS, MAX_EXCEPTION_TTL_DAYS


def test_rego_ttl_policy_matches_runtime_constants() -> None:
    rego_path = Path("policies/exceptions_ttl.rego")
    assert rego_path.exists(), "policies/exceptions_ttl.rego is missing"
    rego_text = rego_path.read_text(encoding="utf-8")

    match = re.search(r'object\.get\([^,]+,\s*"max_ttl_days",\s*(\d+)\)', rego_text)
    assert match is not None, "Expected max_ttl_days default in policies/exceptions_ttl.rego"
    assert int(match.group(1)) == DEFAULT_EXCEPTION_TTL_DAYS

    assert "APPROVED" in rego_text
    assert MAX_EXCEPTION_TTL_DAYS == 365

    workflows_text = Path("app/workflows.py").read_text(encoding="utf-8")
    sweeps_text = Path("app/sweeps.py").read_text(encoding="utf-8")
    assert "EXPIRED" in sweeps_text
    assert "DEFAULT_EXCEPTION_TTL_DAYS" in workflows_text
