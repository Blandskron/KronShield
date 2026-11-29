import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const accessibilityTags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"];
const org = { id: "org-a", slug: "equipo-a", state: "active", version: 1 };
const project = { id: "proj-a", slug: "portal-interno", org_id: org.id, customer_id: "c", environment: "lab", state: "active", version: 1 };

const noticeFixture = {
  version: "v1",
  locale: "es",
  content_sha256: "a".repeat(64),
  effective_from: "2026-11-29T00:00:00Z",
  summary: {
    standard: "ISO/IEC 29184:2020",
    audience: "Uso profesional B2B exclusivamente para mayores de 18 años.",
    controller_note: "Responsable del tratamiento: organización operadora.",
    purposes: [
      { id: "auth", title: "Autenticación", legal_basis: "Contrato", retention: "Vigencia de cuenta" },
    ],
    cookies: "Solo cookies estrictamente necesarias.",
    transfers: "Sin transferencias por defecto.",
    rights: ["Acceso y portabilidad", "Supresión"],
  },
};

async function setupPrivacyFixture(page: Page, authenticated: boolean) {
  let consents: Array<{
    id: string;
    user_id: string;
    org_id: string | null;
    purpose: "external-ai-summary" | "local-inference-assistance";
    notice_version: string;
    notice_sha256: string;
    status: "granted" | "revoked";
    granted_at: string;
    revoked_at: string | null;
    proof_digest: string;
  }> = [];
  const dsars: Array<{
    id: string;
    user_id: string;
    kind: string;
    status: string;
    reason: string;
    requested_at: string;
    due_at: string;
    completed_at: string | null;
  }> = [];

  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname.slice("/api/v1".length);
    if (path === "/auth/mode") return route.fulfill({ json: { mode: "oidc" } });
    if (path === "/privacy/notice") return route.fulfill({ json: noticeFixture });
    if (path === "/me") {
      return authenticated
        ? route.fulfill({ json: { user_id: "user-a", source: "web", csrf_token: "test-csrf", platform_admin: false, permissions: ["project:read"] } })
        : route.fulfill({ status: 401, json: { code: "authentication_required" } });
    }
    if (path === "/organizations") return route.fulfill({ json: { items: [org], next_cursor: null } });
    if (path === "/projects") return route.fulfill({ json: { items: [project], next_cursor: null } });
    if (path === "/privacy/consents") {
      if (route.request().method() === "POST") {
        expect(route.request().headers()["x-csrf-token"]).toBe("test-csrf");
        const body = route.request().postDataJSON();
        const created = {
          id: "11111111-1111-4111-8111-111111111111",
          user_id: "user-a",
          org_id: body.org_id ?? null,
          purpose: body.purpose,
          notice_version: body.notice_version,
          notice_sha256: noticeFixture.content_sha256,
          status: "granted" as const,
          granted_at: "2026-11-29T18:00:00Z",
          revoked_at: null,
          proof_digest: "b".repeat(64),
        };
        consents = [created, ...consents];
        return route.fulfill({
          status: 201,
          json: {
            schema_version: "iso-ts-27560-v1",
            consent_record_id: created.id,
            pii_principal_id: created.user_id,
            org_id: created.org_id,
            purpose: created.purpose,
            notice_version: created.notice_version,
            notice_sha256: created.notice_sha256,
            status: created.status,
            granted_at: created.granted_at,
            revoked_at: null,
            proof_digest: created.proof_digest,
          },
        });
      }
      return route.fulfill({ json: { items: consents } });
    }
    if (path.startsWith("/privacy/consents/") && route.request().method() === "DELETE") {
      expect(route.request().headers()["x-csrf-token"]).toBe("test-csrf");
      const purpose = path.split("/").pop();
      consents = consents.map((item) =>
        item.purpose === purpose ? { ...item, status: "revoked" as const, revoked_at: "2026-11-29T18:05:00Z" } : item,
      );
      const updated = consents[0];
      return route.fulfill({
        json: {
          schema_version: "iso-ts-27560-v1",
          consent_record_id: updated.id,
          pii_principal_id: updated.user_id,
          org_id: updated.org_id,
          purpose: updated.purpose,
          notice_version: updated.notice_version,
          notice_sha256: updated.notice_sha256,
          status: "revoked",
          granted_at: updated.granted_at,
          revoked_at: updated.revoked_at,
          proof_digest: updated.proof_digest,
        },
      });
    }
    if (path === "/privacy/dsar") {
      if (route.request().method() === "POST") {
        expect(route.request().headers()["x-csrf-token"]).toBe("test-csrf");
        const body = route.request().postDataJSON();
        const entry = {
          id: "22222222-2222-4222-8222-222222222222",
          user_id: "user-a",
          kind: body.kind,
          status: "open",
          reason: body.reason,
          requested_at: "2026-11-29T18:00:00Z",
          due_at: "2026-12-29T18:00:00Z",
          completed_at: null,
        };
        dsars.unshift(entry);
        return route.fulfill({ status: 201, json: entry });
      }
      return route.fulfill({ json: { items: dsars } });
    }
    return route.fulfill({ json: { items: [], next_cursor: null } });
  });
}

test("unauthenticated sign-in exposes accessible ISO 29184 privacy notice", async ({ page }) => {
  await setupPrivacyFixture(page, false);
  await page.goto("/");
  await page.getByRole("button", { name: "Aviso de privacidad" }).click();
  await expect(page.getByRole("heading", { name: /Aviso de privacidad \(v1\)/ })).toBeVisible();
  const audit = await new AxeBuilder({ page }).withTags(accessibilityTags).analyze();
  expect(audit.violations).toEqual([]);
});

test("authenticated privacy center manages TS 27560 consents and DSAR requests accessibly", async ({ page }) => {
  await setupPrivacyFixture(page, true);
  await page.goto("/#privacidad");
  await expect(page.getByRole("heading", { name: /Preferencias de consentimiento/ })).toBeVisible();

  await page.getByRole("button", { name: "Otorgar consentimiento" }).first().click();
  await expect(page.getByRole("link", { name: "Descargar recibo JSON" })).toBeVisible();
  await page.getByRole("button", { name: "Revocar consentimiento" }).click();
  await expect(page.getByText(/Consentimiento revocado/)).toBeVisible();

  await page.getByRole("button", { name: "Enviar solicitud" }).click();
  await expect(page.getByText(/Solicitud DSAR/)).toBeVisible();

  const audit = await new AxeBuilder({ page }).withTags(accessibilityTags).analyze();
  expect(audit.violations).toEqual([]);
});
