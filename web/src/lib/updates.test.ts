import { describe, expect, it } from "vitest";
import { changelogLink } from "./updates";

describe("changelogLink", () => {
  it("points a GitHub source with a version at the release", () => {
    expect(changelogLink("https://github.com/acme/app", "1.2.3")).toBe(
      "https://github.com/acme/app/releases/tag/1.2.3",
    );
    expect(changelogLink("https://github.com/acme/app/", "1.2.3")).toBe(
      "https://github.com/acme/app/releases/tag/1.2.3",
    );
    expect(changelogLink("https://github.com/acme/app.git", "1.2.3")).toBe(
      "https://github.com/acme/app/releases/tag/1.2.3",
    );
  });

  it("keeps a GitHub source that has no version", () => {
    expect(changelogLink("https://github.com/acme/app", "")).toBe("https://github.com/acme/app");
    expect(changelogLink("https://github.com/acme/app", null)).toBe("https://github.com/acme/app");
  });

  it("keeps a non-GitHub https source", () => {
    expect(changelogLink("https://gitlab.com/acme/app", "1.2.3")).toBe("https://gitlab.com/acme/app");
  });

  it("returns no link for javascript, data, or http", () => {
    expect(changelogLink("javascript:alert(1)", "1")).toBeNull();
    expect(changelogLink("data:text/html,hi", "1")).toBeNull();
    expect(changelogLink("http://github.com/acme/app", "1.2.3")).toBeNull();
    expect(changelogLink("", "1.2.3")).toBeNull();
    expect(changelogLink(null, "1.2.3")).toBeNull();
  });

  it("percent-encodes a version that contains a slash", () => {
    expect(changelogLink("https://github.com/acme/app", "1.2.3/evil")).toBe(
      "https://github.com/acme/app/releases/tag/1.2.3%2Fevil",
    );
  });

  it("gives no link for a source with credentials", () => {
    expect(changelogLink("https://user:secret@github.com/acme/app", "1.0.0")).toBeNull();
    expect(changelogLink("https://user@example.com/app", null)).toBeNull();
  });
});
