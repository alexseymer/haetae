// Package audit records append-only Organisation actions with actor and trigger.
// Callers use Record; SQL stays in the store. Detail must not hold secrets or
// Log-Event text — Record redacts detail before insert and drops it on failure.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/redact"
	"github.com/alexseymer/haetae/internal/store"
)

// Actor kinds and triggers match the audit_log CHECK constraints.
const (
	ActorUser     = "user"
	ActorOperator = "operator"
	ActorSystem   = "system"

	TriggerChat = "chat"
	TriggerUI   = "ui"
	TriggerAPI  = "api"
	TriggerRule = "rule"
	TriggerAuto = "auto"

	ActionDeploy        = "deploy"
	ActionRollback      = "rollback"
	ActionRestart       = "restart"
	ActionApproval      = "approval"
	ActionSettingChange = "setting_change"
)

// Entry is one audit row before insert. At must come from the caller's clock
// (one source of timestamps). Detail is optional structured data without
// secrets or log text; Record redacts it.
type Entry struct {
	OrgID      uuid.UUID
	At         time.Time
	ActorKind  string
	ActorID    *uuid.UUID
	Trigger    string
	ActionKind string
	Target     string
	Result     string
	Detail     map[string]any
}

// Inserter persists a sanitized audit row.
type Inserter interface {
	InsertAuditLog(ctx context.Context, e store.AuditLog) (store.AuditLog, error)
}

// Record appends one audit row. A nil Inserter is a no-op. Redaction failure
// clears detail rather than writing secrets; the insert still proceeds.
func Record(ctx context.Context, in Inserter, e Entry) error {
	if in == nil {
		return nil
	}
	if e.OrgID == uuid.Nil {
		return errors.New("audit: organisation required")
	}
	if e.At.IsZero() {
		return errors.New("audit: timestamp required")
	}
	if err := validActor(e.ActorKind); err != nil {
		return err
	}
	if err := validTrigger(e.Trigger); err != nil {
		return err
	}
	if e.ActionKind == "" {
		return errors.New("audit: action kind required")
	}
	detail, err := sanitizeDetail(e.Detail)
	if err != nil {
		detail = []byte("{}")
	}
	_, err = in.InsertAuditLog(ctx, store.AuditLog{
		OrgID:      e.OrgID,
		At:         e.At.UTC(),
		ActorKind:  e.ActorKind,
		ActorID:    e.ActorID,
		Trigger:    e.Trigger,
		ActionKind: e.ActionKind,
		Target:     truncate(e.Target, 256),
		Result:     truncate(e.Result, 128),
		Detail:     detail,
	})
	if err != nil {
		return fmt.Errorf("audit: record: %w", err)
	}
	return nil
}

func validActor(k string) error {
	switch k {
	case ActorUser, ActorOperator, ActorSystem:
		return nil
	default:
		return fmt.Errorf("audit: unknown actor kind %q", k)
	}
}

func validTrigger(t string) error {
	switch t {
	case TriggerChat, TriggerUI, TriggerAPI, TriggerRule, TriggerAuto:
		return nil
	default:
		return fmt.Errorf("audit: unknown trigger %q", t)
	}
}

func sanitizeDetail(d map[string]any) ([]byte, error) {
	if len(d) == 0 {
		return []byte("{}"), nil
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	// Bound size so a caller cannot park log dumps in detail.
	if len(raw) > 4<<10 {
		return nil, errors.New("audit: detail too large")
	}
	cleaned, err := redact.New().Redact(string(raw))
	if err != nil {
		return nil, err
	}
	if !json.Valid([]byte(cleaned)) {
		// Redaction may break JSON; prefer empty over leaking material.
		return []byte("{}"), nil
	}
	return []byte(cleaned), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
