import { describe, expect, it } from "vitest";
import { analysisError, analysisPath, plannerLink, sha256 } from "./analysis-links";
import type { ViewContext } from "./administration";

const ctx: ViewContext = {
  user: "user-synth-1",
  org: "org-synth-1",
  project: "proj-synth-1",
  csrf: "csrf-synth",
  permissions: ["project:read"],
  orgAdmin: false,
  platformAdmin: false,
  pilot: false,
};

describe("analysis-links helpers", () => {
  it("builds deterministic planner hash links", () => {
    expect(plannerLink(ctx, { id: "plan-1", analysis: "an-1" })).toBe(
      "#plan?org=org-synth-1&project=proj-synth-1&id=plan-1&analysis=an-1",
    );
  });

  it("builds tenant-scoped analysis paths", () => {
    expect(analysisPath(ctx, "analyses")).toContain("/projects/proj-synth-1/analyses");
    expect(analysisPath(ctx, "analyses")).toContain("org-synth-1");
  });

  it("computes deterministic SHA-256 digests", async () => {
    const digest = await sha256(new TextEncoder().encode("kronshield").buffer);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    expect(digest).toBe("72f8e39eb6851a392a333f291b6a4681643792c8298cffb0ded42169965a5875");
  });

  it("maps known and unknown analysis error codes cleanly", () => {
    expect(analysisError("analysis_budget_exceeded")).toContain("presupuesto");
    expect(analysisError("unknown_code")).toContain("rechazó");
  });
});
