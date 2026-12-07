"""Reproducible offline performance benchmark for KronShield (KF-T09 / F03).

Measures deterministic offline pipelines (event_review, coverage_review,
code_review, capture_review, render_analysis_report) across 1, 5, and 20
synthetic sessions with zero network I/O and synthetic data only.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import platform
import sys
import time
import tracemalloc
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kronshield.application.analyses import CoverageScenario
from kronshield.application.analysis_dispatch import (
    OfflineInput,
    capture_review,
    code_review,
    coverage_review,
    event_review,
)
from kronshield.reports.report_html import render_analysis_report


SLO_P95_MS = 500.0


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[index]


def _synthetic_session(session_idx: int) -> dict:
    target = uuid4()
    scope = {
        "plan_id": uuid4(),
        "plan_hash": f"{session_idx:064x}",
        "status": "reviewed",
        "authorization_revision": 1,
        "target_id": target,
        "target_version": 1,
        "attribution": "first_party",
        "outcome": "allowed",
    }
    events = [
        {
            "event_id": str(uuid4()),
            "occurred_at": f"2026-01-01T14:{i % 50:02d}:00Z",
            "kind": "login-failure" if i % 5 == 0 else "login-success",
        }
        for i in range(40)
    ]
    event_input = OfflineInput(
        digest=f"{session_idx + 1000:064x}",
        scope=scope,
        source={
            "target_id": str(target),
            "producer": "identity-audit",
            "window_start": "2026-01-01T14:00:00Z",
            "window_end": "2026-01-01T15:00:00Z",
            "events": events,
        },
    )
    scenario = CoverageScenario(
        scenario_id=uuid4(),
        target_id=target,
        checks=[
            {
                "control_id": f"ctrl-{k}",
                "rule_id": "identity-login-failure-v1",
                "window_start": f"2026-01-01T14:{k * 10:02d}:00Z",
                "window_end": f"2026-01-01T14:{(k + 1) * 10:02d}:00Z",
            }
            for k in range(5)
        ],
    )
    sarif_input = OfflineInput(
        digest=f"{session_idx + 2000:064x}",
        scope=scope,
        source={
            "target_id": str(target),
            "provenance": {
                "repository_uri": "https://git.example/org/app",
                "revision_id": "a" * 40,
                "producer": "semgrep",
                "producer_version": "1.99.0",
            },
            "locations": [
                {"rule_id": "python.lang.sqli.raw-query", "path": f"app/m{k}.py", "start_line": k + 10, "end_line": k + 10}
                for k in range(10)
            ],
        },
    )
    capture_input = OfflineInput(
        digest=f"{session_idx + 3000:064x}",
        scope=scope,
        source={
            "target_id": str(target),
            "check": "xss",
            "captured_at": "2026-01-01T14:00:00Z",
            "content_type": "text/html",
            "marker": "probe-marker-42",
            "response_body": "<html><body>probe-marker-42</body></html>",
            "baseline_body": "<html><body>clean</body></html>",
        },
    )
    return {
        "scope": scope,
        "event_input": event_input,
        "scenario": scenario,
        "sarif_input": sarif_input,
        "capture_input": capture_input,
    }


def _run_session(bundle: dict) -> None:
    event_review((bundle["event_input"],))
    coverage_review((bundle["event_input"],), bundle["scenario"])
    code_out = code_review((bundle["sarif_input"],))
    capture_review((bundle["capture_input"],))
    scope = bundle["scope"]
    render_analysis_report({
        "analysis_id": str(uuid4()),
        "plan_id": str(scope["plan_id"]),
        "plan_hash": scope["plan_hash"],
        "snapshot_digest": "f" * 64,
        "author_id": str(uuid4()),
        "publisher_id": str(uuid4()),
        "published_at": "2026-01-01T15:00:00Z",
        "mode_id": "yellow",
        "mode_version": 1,
        "selection_version": 1,
        "template_version": "offline-analysis-html-v1",
        "rejected": 0,
        "approved": [{
            "id": "code-review.observation",
            "status": code_out.status,
            "citations": list(code_out.citations),
            "observation": None,
            "code_review": code_out.code_review.model_dump(mode="json"),
            "provenance": {"tool": "code-review", "mode_id": "yellow", "mode_version": 1},
            "reviewer_id": str(uuid4()),
            "reason": "Synthetic benchmark approval",
            "decided_at": "2026-01-01T14:55:00Z",
        }],
    })


def run_benchmark(session_counts: tuple[int, ...] = (1, 5, 20), iterations: int = 5) -> dict:
    results = []
    for count in session_counts:
        bundles = [_synthetic_session(i) for i in range(count)]
        batch_ms: list[float] = []
        per_session_ms: list[float] = []
        tracemalloc.start()
        for _ in range(iterations):
            batch_start = time.perf_counter()
            for bundle in bundles:
                t0 = time.perf_counter()
                _run_session(bundle)
                per_session_ms.append((time.perf_counter() - t0) * 1000.0)
            batch_ms.append((time.perf_counter() - batch_start) * 1000.0)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        p50_session = round(_percentile(per_session_ms, 50), 2)
        p95_session = round(_percentile(per_session_ms, 95), 2)
        p95_batch = round(_percentile(batch_ms, 95), 2)
        results.append({
            "sessions": count,
            "iterations": iterations,
            "per_session_p50_ms": p50_session,
            "per_session_p95_ms": p95_session,
            "batch_p95_ms": p95_batch,
            "peak_memory_mib": round(peak_bytes / (1024 * 1024), 2),
            "slo_pass": p95_session < SLO_P95_MS,
        })
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "slo_p95_ms": SLO_P95_MS,
        "results": results,
    }


if __name__ == "__main__":
    report = run_benchmark()
    print(json.dumps(report, indent=2))
    if not all(row["slo_pass"] for row in report["results"]):
        sys.exit(1)
