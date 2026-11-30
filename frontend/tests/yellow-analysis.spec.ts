import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const accessibilityTags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"];
const orgId = "11111111-1111-4111-8111-111111111111";
const projectId = "22222222-2222-4222-8222-222222222222";
const planId = "33333333-3333-4333-8333-333333333333";
const analysisId = "44444444-4444-4444-8444-444444444444";
const targetId = "55555555-5555-4555-8555-555555555555";
const digest = "b".repeat(64);

test("Yellow Team code_review (ASVS/SSDF) renders cleanly with 0 WCAG 2.2 AA violations across viewports", async ({ page }) => {
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.slice("/api/v1".length);
    if (path === "/auth/mode") return route.fulfill({ json: { mode: "oidc" } });
    if (path === "/me") {
      return route.fulfill({
        json: {
          user_id: "66666666-6666-4666-8666-666666666666",
          source: "web",
          csrf_token: "test-csrf",
          platform_admin: false,
          permissions: ["project:read", "analyses:publish"],
        },
      });
    }
    if (path === "/organizations") {
      return route.fulfill({ json: { items: [{ id: orgId, slug: "equipo-a", state: "active", version: 1 }], next_cursor: null } });
    }
    if (path === "/projects") {
      return route.fulfill({
        json: {
          items: [{ id: projectId, slug: "portal-interno", org_id: orgId, customer_id: "c", environment: "lab", state: "active", version: 1 }],
          next_cursor: null,
        },
      });
    }
    if (path === `/projects/${projectId}/plans` || path === `/projects/${projectId}/targets`
      || path === `/projects/${projectId}/assessments` || path === `/projects/${projectId}/authorizations`) {
      return route.fulfill({ json: { items: [], next_cursor: null } });
    }
    if (path === `/projects/${projectId}/team-modes`) {
      return route.fulfill({ json: { items: [] } });
    }
    if (path === `/projects/${projectId}/team-selection`) {
      return route.fulfill({ json: { version: 1, selection: null } });
    }
    if (path === `/projects/${projectId}/analyses/${analysisId}/review`) {
      return route.fulfill({
        json: {
          analysis_id: analysisId,
          author_id: "77777777-7777-4777-8777-777777777777",
          snapshot_digest: "c".repeat(64),
          conclusions: [
            {
              id: "code-review.observation",
              status: "observed",
              citations: [digest],
              observation: null,
              code_review: {
                target_id: targetId,
                mapping_version: "asvs-5.0.0-ssdf-1.1-v1",
                repository: "https://git.example/org/app",
                revision: "a".repeat(40),
                items: [
                  {
                    rule_id: "python.lang.sqli.raw-query",
                    path: "app/db.py",
                    start_line: 42,
                    asvs_id: "ASVS-5.0-V5.3.4",
                    ssdf_id: "SSDF-PW.7",
                    mapping_status: "mapped",
                    review_criterion: "Validar consultas parametrizadas y evitar concatenación SQL.",
                    limitation: "Sin fragmento de código adjunto.",
                  },
                ],
                citations: [digest],
              },
              provenance: { tool: "code-review", mode_id: "yellow", mode_version: 1 },
            },
            {
              id: "risk-summary.observation",
              status: "observed",
              citations: [digest],
              observation: null,
              risk_brief: {
                cutoff_date: "2026-11-30T12:00:00Z",
                reviewed_total: 3,
                excluded_drafts: 1,
                pending_criticality_count: 0,
                by_csf_function: { PR: 2, DE: 1 },
                by_criticality: { high: 1, medium: 2, low: 0, pending: 0 },
                owners: ["CISO"],
                citations: [digest],
              },
              provenance: { tool: "risk-summary", mode_id: "gold", mode_version: 1 },
            },
          ],
          decisions: [],
          publication: null,
        },
      });
    }
    return route.fulfill({ status: 404, json: { code: "not_found" } });
  });

  const targetHash = `/#plan?org=${orgId}&project=${projectId}&analysis=${analysisId}`;
  for (const viewport of [
    { width: 360, height: 800 },
    { width: 768, height: 1024 },
    { width: 1440, height: 900 },
  ]) {
    await page.setViewportSize(viewport);
    await page.goto(targetHash);
    await expect(page.getByRole("heading", { name: "Revisión de código (ASVS / SSDF)" })).toBeVisible();
    await expect(page.getByText("ASVS-5.0-V5.3.4")).toBeVisible();
    await expect(page.getByText("SSDF-PW.7")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Resumen ejecutivo de riesgo (Gold Team · NIST CSF 2.0)" })).toBeVisible();
    await expect(page.getByText("PR: 2 · DE: 1")).toBeVisible();

    const axe = await new AxeBuilder({ page }).withTags(accessibilityTags).analyze();
    expect(axe.violations, `WCAG violations at ${viewport.width}px`).toEqual([]);
  }
});
