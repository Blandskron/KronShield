import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from html import escape
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID

import httpx
import pytest

from kronshield.application.report_input import SavedAudit
from kronshield.core import report
from kronshield.gpt import client
from kronshield.infra import artifacts
from kronshield.reports.report_html import generate_audit_html_report, generate_html_report, render_analysis_report


def test_groq_summary_client_uses_mock_transport(monkeypatch):
    groq_cls = pytest.importorskip("groq").Groq
    response = httpx.Response(200, json={
        "choices": [{"message": {"role": "assistant", "content": "  Resumen simulado  "}}],
    })
    reply = Mock(return_value=response)
    messages = [{"role": "user", "content": "fixture prompt"}]

    with httpx.Client(transport=httpx.MockTransport(reply)) as transport:
        monkeypatch.setattr(client, "_client", groq_cls(
            api_key="fixture-key",
            base_url="https://fixture.invalid",
            http_client=transport,
            max_retries=0,
        ))
        assert client.chat(messages, max_tokens=512) == "Resumen simulado"

    reply.assert_called_once()
    request = reply.call_args.args[0]
    assert request.method == "POST"
    assert request.url.path == "/openai/v1/chat/completions"
    body = json.loads(request.content)
    assert body["messages"] == messages


def test_html_report_renders_sections(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    md = "## Resumen Ejecutivo\nTexto intro\n\n## Hallazgos\n### Uno\n- item **a**\n- item b"
    out = generate_html_report(md, "example.com")
    html = open(out, encoding="utf-8").read()
    assert "<h2>Resumen Ejecutivo</h2>" in html
    assert "<h3>Uno</h3>" in html
    assert "<li>item <strong>a</strong></li>" in html


def test_report_escapes_markup_in_every_dynamic_html_context(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    hostile = '</title><script>x</script><img src=x onerror=x>&"\''
    audit = SavedAudit.model_validate_json(json.dumps({
        "url": hostile,
        "findings": [{
            "type": hostile, "detail": hostile, "url": hostile, "payload": hostile,
            "extra": {"missing_security_headers": [hostile]},
        }],
    }))

    output = Path(generate_audit_html_report(audit, f"### {hostile}\n- **{hostile}**"))
    html = output.read_text(encoding="utf8")
    assert output.resolve().parent == tmp_path / "results"
    assert re.fullmatch(r"report-[0-9a-f]{32}\.html", output.name)
    assert f"<title>Informe de Auditoría - {escape(hostile)}</title>" in html
    assert html.count(escape(hostile)) == 9
    assert "default-src 'none'" in html

    class Markup(HTMLParser):
        def handle_starttag(self, tag, attrs):
            assert tag not in {"script", "img", "iframe", "a", "link", "base"}
            assert not any(name.startswith("on") for name, _ in attrs)

    Markup().feed(html)


@pytest.mark.parametrize("label", ["../../outside", "..\\..\\outside", "C:\\outside\\CON", "/etc/report", "NUL"])
def test_html_and_json_names_do_not_depend_on_untrusted_url_or_label(tmp_path, monkeypatch, label):
    monkeypatch.chdir(tmp_path)
    html = Path(generate_html_report("## Informe", label))
    snapshot = Path(report.generate(label, []))

    assert html.resolve().parent == snapshot.resolve().parent == tmp_path / "results"
    assert re.fullmatch(r"report-[0-9a-f]{32}\.html", html.name)
    assert re.fullmatch(r"report-[0-9a-f]{32}\.json", snapshot.name)
    assert json.loads(snapshot.read_text(encoding="utf8"))["url"] == label


def test_repeated_and_concurrent_reports_have_deterministic_contents_and_distinct_names(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    audit = SavedAudit(url="https://scope.example", findings=())

    with ThreadPoolExecutor(max_workers=4) as workers:
        paths = list(workers.map(lambda _: Path(generate_audit_html_report(audit)), range(8)))

    assert len(set(paths)) == 8
    assert len({path.read_bytes() for path in paths}) == 1
    assert set(Path("results").iterdir()) == set(paths)


def test_publication_retries_collisions_and_exposes_only_complete_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    directory = Path("results")
    directory.mkdir()
    collision, available = UUID(int=1), UUID(int=2)
    existing = directory / f"report-{collision.hex}.html"
    existing.write_text("prior report", encoding="utf8")
    monkeypatch.setattr(artifacts, "uuid4", Mock(side_effect=[collision, available]))
    link = os.link

    def observe(source, destination):
        assert source.read_text(encoding="utf8").rstrip().endswith("</html>")
        link(source, destination)

    monkeypatch.setattr(artifacts.os, "link", observe)
    path = Path(generate_html_report("Cuerpo", "example.com"))

    assert path == directory / f"report-{available.hex}.html"
    assert existing.read_text(encoding="utf8") == "prior report"
    assert set(directory.iterdir()) == {existing, path}


def test_failed_atomic_publication_leaves_no_artifacts(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(artifacts.os, "link", Mock(side_effect=OSError("fixture write error")))
    with pytest.raises(OSError):
        generate_html_report("Report", "example.com")
    assert list(Path("results").iterdir()) == []


def test_results_directory_symlink_cannot_route_reports_outside_workspace(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (workspace / "results").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlinks are unavailable for this test user")
    monkeypatch.chdir(workspace)

    with pytest.raises(ValueError, match="results directory"):
        generate_html_report("Report", "example.com")
    assert list(outside.iterdir()) == []



def test_deterministic_audit_report_omits_ai_generated_metadata(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    audit = SavedAudit(url="https://scope.example", findings=())
    html = Path(generate_audit_html_report(audit)).read_text(encoding="utf8")
    assert 'name="ai-generated"' not in html
    assert "Aviso de transparencia IA" not in html


def test_ai_assisted_audit_report_includes_eu_ai_act_art50_metadata(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    audit = SavedAudit(url="https://scope.example", findings=())
    html = Path(generate_audit_html_report(
        audit,
        "## Resumen\nTexto generado",
        ai_metadata={"provider": "groq", "model": "openai/gpt-oss-120b", "human_oversight": "unreviewed-draft"},
    )).read_text(encoding="utf8")
    assert '<meta name="ai-generated" content="true">' in html
    assert '<meta name="ai-provider" content="groq">' in html
    assert '<meta name="ai-model" content="openai/gpt-oss-120b">' in html
    assert '<meta name="ai-human-oversight" content="unreviewed-draft">' in html
    assert "Aviso de transparencia IA (EU AI Act Art. 50)" in html


def test_analysis_report_tags_local_inference_as_human_approved_ai():
    publication = {
        "analysis_id": "11111111-1111-4111-8111-111111111111",
        "plan_id": "22222222-2222-4222-8222-222222222222",
        "plan_hash": "a" * 64,
        "snapshot_digest": "b" * 64,
        "author_id": "33333333-3333-4333-8333-333333333333",
        "publisher_id": "44444444-4444-4444-8444-444444444444",
        "published_at": "2026-11-29T12:00:00Z",
        "mode_id": "white",
        "mode_version": 1,
        "selection_version": 1,
        "template_version": "v1",
        "rejected": 0,
        "approved": [
            {
                "id": "step.draft",
                "status": "observed",
                "reviewer_id": "44444444-4444-4444-8444-444444444444",
                "reason": "Aprobado tras revisión",
                "decided_at": "2026-11-29T12:05:00Z",
                "observation": None,
                "citations": ["c" * 64],
                "provenance": {
                    "tool": "scope-review",
                    "mode_id": "white",
                    "mode_version": 1,
                    "policy_version": "v1",
                    "prompt_version": "v1",
                    "model": {"id": "qwen2.5-1.5b-instruct-q4_k_m", "digest": "d" * 64},
                },
            }
        ],
    }
    html = render_analysis_report(publication)
    assert '<meta name="ai-generated" content="true">' in html
    assert '<meta name="ai-provider" content="local-inference">' in html
    assert '<meta name="ai-model" content="qwen2.5-1.5b-instruct-q4_k_m">' in html
    assert '<meta name="ai-human-oversight" content="approved-by-reviewer">' in html
    assert "Revisado y aprobado por un revisor humano" in html


def test_summary_prompt_redacts_pii_and_excludes_raw_payload():
    from kronshield.gpt.prompts import summary_prompt

    prompt = summary_prompt({
        "url": "https://scope.example/app?token=topsecret123",
        "findings": [{
            "type": "sqli",
            "detail": "Fallo con alice@example.invalid y RUT 11.111.111-1",
            "payload": "' OR 1=1 -- raw-payload-must-not-leave",
        }],
    })
    assert "topsecret123" not in prompt
    assert "alice@example.invalid" not in prompt
    assert "11.111.111-1" not in prompt
    assert "raw-payload-must-not-leave" not in prompt
    assert "[REDACTED:EMAIL]" in prompt
    assert "[REDACTED:CHILEAN_RUT]" in prompt
