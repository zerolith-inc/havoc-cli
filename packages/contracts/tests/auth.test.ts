import {
  OrganizationNameSchema,
  SettingsResponseSchema,
  AuthProvidersResponseSchema,
} from "../src/index.js";
import { describe, expect, test } from "vitest";

describe("AuthProvidersResponseSchema", () => {
  test("accepts boolean github and google provider flags", () => {
    expect(AuthProvidersResponseSchema.parse({ github: true, google: false })).toEqual({
      github: true,
      google: false,
    });
    expect(AuthProvidersResponseSchema.parse({ github: false, google: true })).toEqual({
      github: false,
      google: true,
    });
  });

  test("rejects incomplete or non-boolean provider payloads", () => {
    expect(AuthProvidersResponseSchema.safeParse({ github: true }).success).toBe(false);
    expect(AuthProvidersResponseSchema.safeParse({ google: true }).success).toBe(false);
    expect(AuthProvidersResponseSchema.safeParse({ github: "yes", google: false }).success).toBe(
      false,
    );
  });
});

test("organization names are trimmed and bounded", () => {
  expect(OrganizationNameSchema.parse({ name: "  Team  " })).toEqual({ name: "Team" });
  for (const name of ["   ", "x".repeat(81)])
    expect(OrganizationNameSchema.safeParse({ name }).success).toBe(false);
});

test("settings expose only membership summaries", () => {
  const org = { id: "org_1", name: "Team", role: "member" };
  expect(
    SettingsResponseSchema.parse({
      organizations: [{ ...org, attestationSecret: "hidden" }],
      providers: ["github"],
      defaultOrgId: org.id,
    }).organizations,
  ).toEqual([org]);
});
