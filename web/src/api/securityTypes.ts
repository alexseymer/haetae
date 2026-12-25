export type ScanStatus =
  | "ok"
  | "failed"
  | "timeout"
  | "oom"
  | "unsupported"
  | "pending"
  | "none";

export type MatchStatus = "ok" | "failed" | "unsupported" | "pending" | "none";

export interface SeveritySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ConntrackState {
  state: string;
  reason: string;
  notMonitored: string[];
}

export interface MisconfigFinding {
  containerId: string;
  containerName: string;
  kind: string;
  severity: string;
  detail: string;
  firstSeen: string;
  lastSeen: string;
}

export interface HostSecurityResponse {
  conntrack: ConntrackState;
  misconfigs: MisconfigFinding[];
  summary: SeveritySummary;
  scanFailed?: boolean;
  /** Containers scanned but not yet matched (not "clean"). */
  matchPending?: number;
}

export interface VulnFinding {
  vulnId: string;
  package: string;
  version: string;
  fixedVersion: string;
  severity: string;
  description: string;
  urls: string[];
  /** An accepted risk covers this finding (#65). */
  accepted: boolean;
  exceptionId: string | null;
  acceptedUntil: string | null;
}

export type RiskScope = "everywhere" | "host" | "image" | "image_host";

/** An accepted risk (#65): one vulnerability accepted for an image, a Host or everywhere. */
export interface VulnException {
  id: string;
  vulnId: string;
  imageId: string | null;
  hostId: string | null;
  scope: RiskScope;
  reason: string;
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  active: boolean;
}

export interface CreateVulnExceptionRequest {
  vulnId: string;
  imageId?: string;
  hostId?: string;
  reason: string;
  expiresInDays: number;
}

export interface ContainerVuln {
  containerId: string;
  name: string;
  image: string;
  imageId: string;
  scan: {
    status: ScanStatus;
    error: string;
    at: string | null;
    tool: string;
    unreadableCount: number;
    unreadableFiles: string[];
  };
  match: {
    status: MatchStatus;
    error: string;
    dbBuiltAt: string | null;
  };
  counts: SeveritySummary & { unknown: number };
  findings: VulnFinding[];
}

export interface VulnDBState {
  status: string;
  builtAt: string | null;
  checkedAt: string | null;
  error: string;
  configured: boolean;
}

export interface HostVulnerabilitiesResponse {
  containers: ContainerVuln[];
  db: VulnDBState;
}

export interface OutboundConn {
  containerId: string;
  containerName: string;
  dstIp: string;
  dstPort: number;
  proto: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface HostOutboundResponse {
  conns: OutboundConn[];
}

export interface ImageUpdate {
  containerId: string;
  containerName: string;
  image: string;
  runningDigest: string;
  candidateDigest: string;
  candidateCreated: string | null;
  decision: string;
  reason: string;
  decidedAt: string;
  sourceUrl: string;
  version: string;
}

export interface HostImageUpdatesResponse {
  updates: ImageUpdate[];
}

export interface UpdateRun {
  id: string;
  containerId: string;
  imageRef: string;
  fromDigest: string;
  toDigest: string;
  status: string;
  detail: string;
  trigger: string;
  createdAt: string;
  updatedAt: string;
}

export interface UpdateRunsResponse {
  runs: UpdateRun[];
}

export interface UpdateSettings {
  autoPull: boolean;
}

export type UpdatePolicyMode = "manual" | "auto";

/** GET /api/hosts/{id}/update-policies and PUT .../update-policy. */
export interface UpdatePolicy {
  stack: string;
  mode: UpdatePolicyMode | string;
  window: string;
  patchOnly: boolean;
  paused: boolean;
  pausedReason: string;
  pausedAt: string;
  updatedAt: string;
}

export interface UpdatePoliciesResponse {
  policies: UpdatePolicy[];
}

export interface PutUpdatePolicyRequest {
  mode: UpdatePolicyMode;
  window: string;
  patchOnly: boolean;
  resume?: boolean;
}
