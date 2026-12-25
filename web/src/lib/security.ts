import { safeHttpsHref } from "./deploy";
import type { ContainerVuln, MatchStatus, ScanStatus } from "../api/securityTypes";

/** Plain-words misconfiguration kind labels. */
export function misconfigKindLabel(kind: string): string {
  switch (kind) {
    case "published_port":
      return "published port";
    case "docker_socket":
      return "Docker socket mounted";
    case "root_user":
      return "runs as root";
    case "privileged":
      return "privileged";
    case "host_network":
      return "host network";
    case "host_pid":
      return "host PID namespace";
    case "dangerous_capability":
      return "dangerous capability";
    case "cert_expiring":
      return "certificate expiring";
    default:
      return kind;
  }
}

/** Plain-words image update decision labels. */
export function imageUpdateDecisionLabel(decision: string): string {
  switch (decision) {
    case "current":
      return "up to date";
    case "wait":
      return "waiting 48 h";
    case "eligible":
      return "eligible";
    case "eligible_critical_fix":
      return "eligible because it fixes a critical CVE";
    case "unknown":
      return "unknown";
    default:
      return decision || "unknown";
  }
}

export function isScanFailedStatus(status: ScanStatus | string): boolean {
  return (
    status === "failed" ||
    status === "timeout" ||
    status === "oom" ||
    status === "unsupported"
  );
}

export function isMatchFailedStatus(status: MatchStatus | string): boolean {
  return status === "failed" || status === "unsupported";
}

/** Status line for a container vulnerability card. */
export function containerScanStatusLine(
  c: ContainerVuln,
  formatRelative: (iso: string | null) => string,
  formatDate: (iso: string | null) => string,
): string {
  if (isScanFailedStatus(c.scan.status)) {
    const reason = c.scan.error || c.scan.status;
    return `Scan failed: ${reason}`;
  }
  if (isMatchFailedStatus(c.match.status)) {
    const reason = c.match.error || c.match.status || "match failed";
    return `Scan failed: ${reason}`;
  }
  if (c.scan.status === "none" || c.scan.status === "pending") {
    if (c.scan.status === "pending") return "Scan pending…";
    return "Not scanned yet";
  }
  if (c.scan.status === "ok" && c.match.status !== "ok") {
    return "Matching pending";
  }
  if (c.scan.status === "ok") {
    const when = formatRelative(c.scan.at);
    const db = c.match.dbBuiltAt ? formatDate(c.match.dbBuiltAt) : null;
    if (db) return `Scanned ${when} (database ${db})`;
    return `Scanned ${when}`;
  }
  return c.scan.status;
}

/** Unreadable-file count from a scan, treating a missing field as 0. */
export function scanUnreadableCount(scan: {
  unreadableCount?: number;
}): number {
  const n = scan.unreadableCount;
  return typeof n === "number" && Number.isFinite(n) && n > 0 ? n : 0;
}

/** Unreadable-file paths from a scan, treating a missing field as []. */
export function scanUnreadableFiles(scan: {
  unreadableFiles?: string[] | null;
}): string[] {
  return Array.isArray(scan.unreadableFiles) ? scan.unreadableFiles : [];
}

/** Warning shown when a completed scan could not read every file. */
export function unreadableFilesSentence(count: number): string {
  if (count === 1) {
    return "1 file could not be read fully. Vulnerabilities can be missing.";
  }
  return `${count} files could not be read fully. Vulnerabilities can be missing.`;
}

/** Empty-findings line; incomplete scans must not sound complete. */
export function noKnownVulnerabilitiesText(unreadableCount: number): string {
  if (unreadableCount > 0) {
    return "No known vulnerabilities found in the files that could be read.";
  }
  return "No known vulnerabilities found in the last completed scan.";
}

/** Extra line when the stored path list is shorter than the full count. */
export function unreadableFilesMoreText(
  count: number,
  listed: number,
): string | null {
  if (count > listed) return `and ${count - listed} more`;
  return null;
}

/** CVE id as a link only when a https URL is available. */
export function vulnIdHref(vulnId: string, urls: string[]): string | null {
  for (const u of urls) {
    const href = safeHttpsHref(u);
    if (href) return href;
  }
  void vulnId;
  return null;
}

export function hostSecurityBadgeText(
  scanFailed: boolean | undefined,
  summary: { critical: number; high: number } | null,
  matchPending?: number,
): string | null {
  if (scanFailed) return "scan failed";
  if (!summary) return null;
  const n = summary.critical + summary.high;
  if (n <= 0) return matchPending && matchPending > 0 ? "matching pending" : null;
  return String(n);
}

/** Badge text for a finding covered by an accepted risk (#65). */
export function acceptedBadgeText(
  acceptedUntil: string | null,
  formatDate: (iso: string | null) => string,
): string {
  return acceptedUntil ? `accepted until ${formatDate(acceptedUntil)}` : "accepted";
}
