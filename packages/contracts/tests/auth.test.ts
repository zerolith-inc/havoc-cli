import { AuthProvidersResponseSchema } from "../src/index.js";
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
