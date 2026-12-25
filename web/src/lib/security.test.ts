import { describe, expect, it } from "vitest";
import type { ContainerVuln } from "../api/securityTypes";
import {
  acceptedBadgeText,
  containerScanStatusLine,
  hostSecurityBadgeText,
  imageUpdateDecisionLabel,
  isMatchFailedStatus,
  isScanFailedStatus,
  misconfigKindLabel,
  noKnownVulnerabilitiesText,
  scanUnreadableCount,
  scanUnreadableFiles,
  unreadableFilesMoreText,
  unreadableFilesSentence,
  vulnIdHref,
} from "./security";

function baseContainer(over: Partial<ContainerVuln> = {}): ContainerVuln {
  return {
    containerId: "c1",
    name: "web",
    image: "nginx:1",
    imageId: "",
    scan: { status: "none", error: "", at: null, tool: "", unreadableCount: 0, unreadableFiles: [] },
    match: { status: "none", error: "", dbBuiltAt: null },
    counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    findings: [],
    ...over,
  };
}

describe("security helpers", () => {
  it("labels misconfigs and update decisions in plain words", () => {
    expect(misconfigKindLabel("docker_socket")).toBe("Docker socket mounted");
    expect(misconfigKindLabel("privileged")).toBe("privileged");
    expect(imageUpdateDecisionLabel("current")).toBe("up to date");
    expect(imageUpdateDecisionLabel("wait")).toBe("waiting 48 h");
    expect(imageUpdateDecisionLabel("eligible_critical_fix")).toBe(
      "eligible because it fixes a critical CVE",
    );
  });

  it("distinguishes none vs failed scan wording", () => {
    expect(containerScanStatusLine(baseContainer(), () => "x", () => "y")).toBe(
      "Not scanned yet",
    );
    expect(
      containerScanStatusLine(
        baseContainer({
          scan: { status: "failed", error: "oom killed", at: null, tool: "", unreadableCount: 0, unreadableFiles: [] },
        }),
        () => "x",
        () => "y",
      ),
    ).toBe("Scan failed: oom killed");
    expect(
      containerScanStatusLine(
        baseContainer({
          scan: { status: "timeout", error: "deadline", at: null, tool: "", unreadableCount: 0, unreadableFiles: [] },
        }),
        () => "x",
        () => "y",
      ),
    ).toBe("Scan failed: deadline");
    expect(
      containerScanStatusLine(
        baseContainer({
          scan: { status: "ok", error: "", at: "2026-01-01T00:00:00Z", tool: "syft", unreadableCount: 0, unreadableFiles: [] },
          match: { status: "failed", error: "db missing", dbBuiltAt: null },
        }),
        () => "1 hr ago",
        () => "d",
      ),
    ).toBe("Scan failed: db missing");
    expect(
      containerScanStatusLine(
        baseContainer({
          scan: { status: "ok", error: "", at: "2026-01-01T00:00:00Z", tool: "syft", unreadableCount: 0, unreadableFiles: [] },
          match: {
            status: "ok",
            error: "",
            dbBuiltAt: "2026-01-01T00:00:00Z",
          },
        }),
        () => "1 hr ago",
        () => "1 Jan 2026",
      ),
    ).toBe("Scanned 1 hr ago (database 1 Jan 2026)");
  });

  it("treats timeout/oom/unsupported as failed", () => {
    expect(isScanFailedStatus("timeout")).toBe(true);
    expect(isScanFailedStatus("oom")).toBe(true);
    expect(isScanFailedStatus("unsupported")).toBe(true);
    expect(isScanFailedStatus("ok")).toBe(false);
    expect(isScanFailedStatus("none")).toBe(false);
    expect(isMatchFailedStatus("failed")).toBe(true);
    expect(isMatchFailedStatus("unsupported")).toBe(true);
    expect(isMatchFailedStatus("ok")).toBe(false);
  });

  it("shows unsupported distro match reason", () => {
    expect(
      containerScanStatusLine(
        baseContainer({
          scan: { status: "ok", error: "", at: "2026-01-01T00:00:00Z", tool: "syft", unreadableCount: 0, unreadableFiles: [] },
          match: {
            status: "unsupported",
            error: "unsupported distro: notadistribution 1.0",
            dbBuiltAt: null,
          },
        }),
        () => "x",
        () => "y",
      ),
    ).toBe("Scan failed: unsupported distro: notadistribution 1.0");
  });

  it("shows empty SBOM match failure, not Scanned", () => {
    expect(
      containerScanStatusLine(
        baseContainer({
          scan: { status: "ok", error: "", at: "2026-01-01T00:00:00Z", tool: "syft", unreadableCount: 0, unreadableFiles: [] },
          match: {
            status: "failed",
            error: "empty SBOM: no packages found",
            dbBuiltAt: null,
          },
          counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
        }),
        () => "1 hr ago",
        () => "d",
      ),
    ).toBe("Scan failed: empty SBOM: no packages found");
  });

  it("links CVE ids only via https URLs", () => {
    expect(
      vulnIdHref("CVE-1", ["http://evil.example/x", "https://nvd.nist.gov/vuln/detail/CVE-1"]),
    ).toMatch(/^https:\/\/nvd\.nist\.gov\//);
    expect(vulnIdHref("CVE-1", ["http://evil.example/x"])).toBeNull();
    expect(vulnIdHref("CVE-1", [])).toBeNull();
  });

  it("builds host badge text", () => {
    expect(hostSecurityBadgeText(true, { critical: 0, high: 0 })).toBe("scan failed");
    expect(hostSecurityBadgeText(false, { critical: 2, high: 3 })).toBe("5");
    expect(hostSecurityBadgeText(false, { critical: 0, high: 0 })).toBeNull();
  });

  it("shows the accepted risk badge until its expiry", () => {
    const fmt = (iso: string | null) => (iso ? "1 Jan 2027" : "");
    expect(acceptedBadgeText("2027-01-01T00:00:00Z", fmt)).toBe("accepted until 1 Jan 2027");
    expect(acceptedBadgeText(null, fmt)).toBe("accepted");
  });

  it("words unreadable files and treats missing fields as none", () => {
    expect(scanUnreadableCount({})).toBe(0);
    expect(scanUnreadableFiles({})).toEqual([]);
    expect(unreadableFilesSentence(1)).toBe(
      "1 file could not be read fully. Vulnerabilities can be missing.",
    );
    expect(unreadableFilesSentence(3)).toBe(
      "3 files could not be read fully. Vulnerabilities can be missing.",
    );
    expect(noKnownVulnerabilitiesText(0)).toBe(
      "No known vulnerabilities found in the last completed scan.",
    );
    expect(noKnownVulnerabilitiesText(2)).toBe(
      "No known vulnerabilities found in the files that could be read.",
    );
    expect(unreadableFilesMoreText(25, 20)).toBe("and 5 more");
    expect(unreadableFilesMoreText(2, 2)).toBeNull();
  });
});
