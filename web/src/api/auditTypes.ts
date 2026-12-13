/** Append-only audit log (GET /api/audit). */

export type AuditActorKind = "user" | "operator" | "system";
export type AuditTrigger = "chat" | "ui" | "api" | "rule" | "auto";

export interface AuditEntry {
  id: string;
  at: string;
  actorKind: AuditActorKind;
  actorId: string | null;
  trigger: AuditTrigger;
  actionKind: string;
  target: string;
  result: string;
  detail: Record<string, unknown>;
}

export interface AuditCursor {
  at: string;
  id: string;
}

export interface AuditListResponse {
  entries: AuditEntry[];
  next?: AuditCursor;
}

export interface AuditListQuery {
  actionKind?: string;
  actorKind?: string;
  actorId?: string;
  from?: string;
  to?: string;
  before?: string;
  beforeId?: string;
  limit?: number;
}
