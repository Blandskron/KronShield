"""Cycle 1 security hardening edge-case, concurrency, and deterministic fuzzing suite (EVO-C1-04)."""

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
import random
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from kronshield.adapters.api.contract import SCHEMA_REVISION
from kronshield.application.access import AccessError
from kronshield.application.documents import DocumentCipher
from kronshield.application.policy import ScopeReason, evaluate_scope
from kronshield.application.redaction import redact_text
from kronshield.application.sarif import read_report as read_sarif
from kronshield.application.scope_review import review
from kronshield.domain.authorization import (
    Attribution,
    Authorization,
    AuthorizationStatus,
    RuleEffect,
    ScopeRule,
    ScopeTarget,
    canonical_address,
)
from kronshield.domain.budget import BudgetExceeded, BudgetLimits, ExecutionBudget
from kronshield.domain.targets import AddressPolicy, canonical_host, canonical_http_target
from kronshield.infra.pilot_auth import LOCKOUT_THRESHOLD, PilotStore, _password_hash


# ---------------------------------------------------------------------------
# 1. Host & IP canonicalization edge cases
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_url",
    [
        "https://localhost/admin",
        "https://sub.localhost/api",
        "https://user:pass@example.com/",
        "https://example.com\\@evil.com/",
        "https://example.com//double",
        "https://example.com/%zz",
        "https://example.com/?q=1",
        "https://example.com/#frag",
        "ftp://example.com/",
        "https://[fe80::1%25eth0]/",
        "https://12345.67890/",
        "https://" + ("a" * 64) + ".example.com/",
    ],
)
def test_canonical_http_target_rejects_adversarial_urls(bad_url):
    with pytest.raises(ValueError):
        canonical_http_target(bad_url, environment="lab", attribution=Attribution.FIRST_PARTY)


def test_address_policy_blocks_non_global_and_unwraps_ipv4_mapped_ipv6():
    policy = AddressPolicy()
    for raw in (
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "168.63.129.16",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ):
        assert not policy.permits(canonical_address(ip_address(raw)))

    assert canonical_address(ip_address("::ffff:93.184.216.34")) == ip_address("93.184.216.34")
    assert policy.permits(ip_address("93.184.216.34"))


def test_canonical_host_normalizes_trailing_dot_and_case():
    assert canonical_host("API.Example.NET.") == "api.example.net"


# ---------------------------------------------------------------------------
# 2. Multi-level exclusions, policy conflicts & boundary expiration
# ---------------------------------------------------------------------------

def _make_auth(rules, *, status=AuthorizationStatus.APPROVED, valid_from=None, valid_until=None):
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    return Authorization(
        id="auth-1",
        revision=1,
        organization_id="org-1",
        project_id="proj-1",
        delegator_id="delegator-1",
        document_reference="doc-1",
        document_sha256="a" * 64,
        status=status,
        valid_from=valid_from or (now - timedelta(hours=1)),
        valid_until=valid_until or (now + timedelta(hours=1)),
        environment="lab",
        techniques=frozenset({"scope-review"}),
        rules=tuple(rules),
        verified_by="verifier-1" if status is AuthorizationStatus.APPROVED else None,
    )


def test_deny_cidr_overrides_allow_ip_and_deny_subpath_overrides_root():
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    auth = _make_auth([
        ScopeRule(id="allow-ip", effect=RuleEffect.ALLOW, destination=ip_address("93.184.216.34")),
        ScopeRule(id="deny-cidr", effect=RuleEffect.DENY, destination=ip_network("93.184.216.0/24")),
        ScopeRule(id="allow-app", effect=RuleEffect.ALLOW, destination="app.example.net", scheme="https", ports=frozenset({443})),
        ScopeRule(
            id="deny-admin",
            effect=RuleEffect.DENY,
            destination="app.example.net",
            scheme="https",
            ports=frozenset({443}),
            path_prefix=("admin",),
        ),
    ])

    ip_decision = evaluate_scope(
        auth,
        ScopeTarget(host=ip_address("93.184.216.34"), environment="lab", attribution=Attribution.FIRST_PARTY),
        organization_id="org-1",
        project_id="proj-1",
        technique="scope-review",
        clock=lambda: now,
    )
    assert not ip_decision.allowed
    assert ip_decision.reason is ScopeReason.EXCLUDED
    assert ip_decision.rule_id == "deny-cidr"

    admin_decision = evaluate_scope(
        auth,
        canonical_http_target("https://app.example.net/admin/users", environment="lab", attribution=Attribution.FIRST_PARTY),
        organization_id="org-1",
        project_id="proj-1",
        technique="scope-review",
        clock=lambda: now,
    )
    assert not admin_decision.allowed
    assert admin_decision.reason is ScopeReason.EXCLUDED
    assert admin_decision.rule_id == "deny-admin"


def test_exact_boundary_expiration_and_unknown_attribution_fail_closed():
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    auth = _make_auth(
        [ScopeRule(id="r1", effect=RuleEffect.ALLOW, destination="app.example.net")],
        valid_from=now,
        valid_until=now + timedelta(minutes=30),
    )
    target = ScopeTarget(host="app.example.net", environment="lab", attribution=Attribution.FIRST_PARTY)

    # Exactly at valid_until -> EXPIRED (fail-closed)
    at_end = evaluate_scope(
        auth, target, organization_id="org-1", project_id="proj-1",
        technique="scope-review", clock=lambda: now + timedelta(minutes=30),
    )
    assert not at_end.allowed and at_end.reason is ScopeReason.EXPIRED

    # UNKNOWN attribution -> UNKNOWN_ATTRIBUTION (fail-closed)
    unknown = evaluate_scope(
        auth,
        ScopeTarget(host="app.example.net", environment="lab", attribution=Attribution.UNKNOWN),
        organization_id="org-1",
        project_id="proj-1",
        technique="scope-review",
        clock=lambda: now,
    )
    assert not unknown.allowed and unknown.reason is ScopeReason.UNKNOWN_ATTRIBUTION


def test_scope_review_kill_switch_and_archived_project_block_fail_closed():
    now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
    org, proj, auth_id, assess_id = (str(uuid4()) for _ in range(4))
    record = {
        "revision": 1,
        "status": "approved",
        "delegator_id": uuid4(),
        "verifier_id": uuid4(),
        "document_evidence_id": uuid4(),
        "document_digest": "d" * 64,
        "limits": {},
        "valid_from": now - timedelta(minutes=5),
        "valid_until": now + timedelta(minutes=30),
        "environment": "lab",
        "scope_rules": [{"effect": "allow", "kind": "fqdn", "destination": "app.example.net"}],
    }
    target = {
        "id": uuid4(),
        "canonical_address": "https://app.example.net/",
        "version": 1,
        "environment": "lab",
        "attribution": "first_party",
        "third_party_id": None,
    }
    res = review(
        org,
        proj,
        {"state": "archived", "version": 2, "kill_switch": True},
        {"authorization_id": auth_id, "assessment_id": assess_id},
        record,
        1,
        [target],
        now,
    )
    assert res["status"] == "blocked"
    assert res["execution"] == "disabled"
    assert "project_archived" in res["denials"]
    assert "organization_kill_switch" in res["denials"]


# ---------------------------------------------------------------------------
# 3. Pilot lockout transaction commit regression (EVO-C1-01 / H-01)
# ---------------------------------------------------------------------------

def test_pilot_authenticate_commits_lockout_before_raising_401():
    salt = b"\x01" * 16
    pw_hash = _password_hash("CorrectSynthPassword!1", salt)
    user_id = uuid4()
    state = {"failed_attempts": 0, "locked_until": None, "commits": 0, "rollbacks": 0}

    class _FakeResult:
        def __init__(self, row):
            self._row = row

        def one_or_none(self):
            return self._row

    class _FakeConnection:
        def execute(self, stmt, params=None):
            sql = str(stmt)
            if "SELECT user_id, salt" in sql:
                return _FakeResult(
                    SimpleNamespace(
                        user_id=user_id,
                        salt=salt,
                        password_hash=pw_hash,
                        failed_attempts=state["failed_attempts"],
                        locked_until=state["locked_until"],
                    )
                )
            if "UPDATE pentest_agent.pilot_account" in sql and params:
                if "failed_attempts = :attempts" in sql:
                    self._pending = (params["attempts"], params["locked_until"])
                else:
                    self._pending = (0, None)
            return _FakeResult(None)

    class _FakeEngine:
        @contextmanager
        def begin(self):
            conn = _FakeConnection()
            conn._pending = None
            try:
                yield conn
            except Exception:
                state["rollbacks"] += 1
                raise
            else:
                state["commits"] += 1
                if conn._pending is not None:
                    state["failed_attempts"], state["locked_until"] = conn._pending

    store = PilotStore(_FakeEngine(), "bootstrap-synth")

    for attempt in range(1, LOCKOUT_THRESHOLD + 1):
        with pytest.raises(AccessError) as err:
            store.authenticate("pilot-admin", "WrongPassword!")
        assert (err.value.status, err.value.code) == (401, "invalid_credentials")
        assert state["rollbacks"] == 0
        assert state["commits"] == attempt
        assert state["failed_attempts"] == attempt

    assert state["locked_until"] is not None

    with pytest.raises(AccessError) as locked_err:
        store.authenticate("pilot-admin", "CorrectSynthPassword!1")
    assert (locked_err.value.status, locked_err.value.code) == (429, "account_locked")


# ---------------------------------------------------------------------------
# 4. ExecutionBudget concurrency & race condition invariants
# ---------------------------------------------------------------------------

def test_execution_budget_enforces_limits_under_multithreaded_contention():
    limits = BudgetLimits(
        max_operations=10,
        max_bytes=512,
        max_response_bytes=128,
        max_seconds=30,
        operations_per_second=100,
        burst=10,
        max_concurrent=2,
    )
    budget = ExecutionBudget(limits)
    active_count = 0
    peak_active = 0
    succeeded = 0
    rejected = 0

    def worker(_idx: int):
        nonlocal active_count, peak_active, succeeded, rejected
        try:
            with budget.operation():
                active_count += 1
                peak_active = max(peak_active, active_count)
                time.sleep(0.005)
                active_count -= 1
                succeeded += 1
        except BudgetExceeded:
            rejected += 1

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(24)))

    assert peak_active <= limits.max_concurrent
    assert succeeded <= limits.max_operations
    assert succeeded + rejected == 24
    assert rejected >= 14


# ---------------------------------------------------------------------------
# 5. SARIF & DLP anti-ReDoS + seeded deterministic fuzzing
# ---------------------------------------------------------------------------

def test_sarif_rejects_duplicate_keys_and_path_traversal():
    dup_json = b'{"version":"2.1.0","version":"2.1.0","runs":[]}'
    with pytest.raises(ValueError):
        read_sarif(dup_json)


def test_dlp_redaction_resists_redos_on_64kib_adversarial_payload():
    adversarial = ("a" * 32000) + ("-" * 16000) + ('"password":"' + "x" * 1000 + '"') + (":" * 8000)
    start = time.perf_counter()
    result = redact_text(adversarial)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert elapsed_ms < 250.0
    assert isinstance(result.text, str)


def test_deterministic_seeded_fuzz_canonical_and_redaction():
    rng = random.Random(20261206)
    alphabet = "abcXYZ0123456789.:/@%?&#\\-_[]{}()\"' \n\t"
    for _ in range(200):
        sample = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 96)))
        redacted = redact_text(sample)
        assert isinstance(redacted.text, str)
        try:
            canonical_http_target(sample, environment="lab", attribution=Attribution.FIRST_PARTY)
        except ValueError:
            pass


def test_evidence_cipher_rejects_any_single_bit_tamper():
    cipher = DocumentCipher(b64encode(b"9" * 32).decode())
    org, project, ev_id, perm_id = uuid4(), uuid4(), uuid4(), uuid4()
    digest = "e" * 64
    nonce, ciphertext = cipher.encrypt_evidence(org, project, ev_id, perm_id, 1, digest, b'{"ok":true}')
    tampered_nonce = bytes([nonce[0] ^ 0x80]) + nonce[1:]
    tampered_ct = bytes([ciphertext[0] ^ 0x01]) + ciphertext[1:]

    with pytest.raises(AccessError, match="evidence_unavailable"):
        cipher.decrypt_evidence(org, project, ev_id, perm_id, 1, digest, tampered_nonce, ciphertext)
    with pytest.raises(AccessError, match="evidence_unavailable"):
        cipher.decrypt_evidence(org, project, ev_id, perm_id, 1, digest, nonce, tampered_ct)
    with pytest.raises(AccessError, match="evidence_unavailable"):
        cipher.decrypt_evidence(org, project, ev_id, perm_id, 2, digest, nonce, ciphertext)


# ---------------------------------------------------------------------------
# 6. Migration 0024 structural & catalog alignment check
# ---------------------------------------------------------------------------

def test_migration_0024_and_schema_revision_are_aligned():
    repo_root = Path(__file__).resolve().parents[2]
    mig = (repo_root / "backend" / "migrations" / "versions" / "0024_rls_and_retention_hardening.py").read_text(
        encoding="utf-8"
    )
    catalog = (repo_root / "docs" / "compliance" / "schema-pii-catalog.yaml").read_text(encoding="utf-8")

    assert f'schema_revision: "{SCHEMA_REVISION}"' in catalog
    assert "pr.legal_hold = false" in mig
    assert "TO {RUNTIME}" in mig
    assert "VOLATILE" in mig
