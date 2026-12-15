// Mirrors GET /api/hosts/{id}/changes (internal/api/changes.go) and the
// Change struct in internal/changes/changes.go.

export type ChangeKind =
  | "container_new"
  | "container_gone"
  | "image_changed"
  | "image_ref_changed"
  | "state_changed"
  | "port_published"
  | "port_removed"
  | "disk_step"
  | "finding_new"
  | "finding_fixed"
  | "privileged_added"
  | "docker_socket_added";

export interface Change {
  kind: ChangeKind | string;
  /** Omitted by the API when empty. */
  stack?: string;
  /** Omitted by the API when empty. */
  container?: string;
  detail: string;
  /** Caused by a Haetae deploy in the same window. */
  deployed: boolean;
}

export interface HostChangesBaseline {
  baseline: true;
  changes: Change[];
}

export interface HostChangesReport {
  host_id: string;
  from: string;
  to: string;
  baseline: false;
  changes: Change[];
}

export type HostChangesResponse = HostChangesBaseline | HostChangesReport;
