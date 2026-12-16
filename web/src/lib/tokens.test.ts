import { describe, expect, it } from "vitest";
import { expiryLabel, scopeLabel } from "./tokens";

const DAY = 24 * 60 * 60 * 1000;
const now = Date.parse("2026-06-01T00:00:00.000Z");

describe("expiryLabel", () => {
  it("counts whole days of 24 hours", () => {
    expect(expiryLabel(new Date(now + 3 * DAY).toISOString(), now)).toBe("expires in 3 days");
    expect(expiryLabel(new Date(now + 2 * DAY).toISOString(), now)).toBe("expires in 2 days");
    expect(expiryLabel(new Date(now + DAY).toISOString(), now)).toBe("expires in 1 day");
  });

  it("says today when less than one day remains, including the exact instant", () => {
    expect(expiryLabel(new Date(now + 12 * 60 * 60 * 1000).toISOString(), now)).toBe(
      "expires today",
    );
    expect(expiryLabel(new Date(now + DAY - 1).toISOString(), now)).toBe("expires today");
    expect(expiryLabel(new Date(now).toISOString(), now)).toBe("expires today");
  });

  it("says expired for a past time or a date that cannot be parsed", () => {
    expect(expiryLabel(new Date(now - 1).toISOString(), now)).toBe("expired");
    expect(expiryLabel(new Date(now - 3 * DAY).toISOString(), now)).toBe("expired");
    expect(expiryLabel("not-a-date", now)).toBe("expired");
    expect(expiryLabel("", now)).toBe("expired");
  });
});

describe("scopeLabel", () => {
  it("gives one sentence per scope", () => {
    expect(scopeLabel("read")).toBe("Read everything, change nothing.");
    expect(scopeLabel("restart")).toBe("Read, and restart containers.");
    expect(scopeLabel("update")).toBe("Read, and apply image updates.");
    expect(scopeLabel("admin")).toBe("Every administrator route except managing tokens, signing out and changing a password.");
  });

  it("does not invent a capability for an unknown scope", () => {
    expect(scopeLabel("owner")).toBe("This scope is not recognised.");
  });
});
