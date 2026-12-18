// Package audit records append-only Organisation actions with actor and trigger.
// Callers use Record; SQL stays in the store. Detail, Target and Result are
// redacted before insert; if redaction fails for a field it is replaced with
// "[redaction failed]" (or "{}" for detail) and the row is still written.
//
// Failure policy: Record returns an error when the inserter is nil or the
// insert fails, and increments WriteFailures. Deploy, restart and settings
// callers stay fail-open (the action already happened); they log at Error with
// a stable "audit: record" prefix and continue. Missing wiring must not
// silently drop rows.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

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

	ActionDeploy          = "deploy"
	ActionRollback        = "rollback"
	ActionRestart         = "restart"
	ActionRestartResult   = "restart_result"
	ActionUpdateService   = "update_service"
	ActionUpdateRollback  = "update_rollback"
	ActionApproval        = "approval"
	ActionSettingChange   = "setting_change"
	ActionProjectCreate   = "project_create"
	ActionProjectDelete   = "project_delete"
	ActionUserCreate      = "user_create"
	ActionUserUpdate      = "user_update"
	ActionChatLink        = "chat_link"
	ActionChatLinkConfirm = "chat_link_confirm"
	ActionChatUnlink      = "chat_unlink"
	ActionHostRevoke      = "host_revoke"
	ActionHostModeChange  = "host_mode_change"
	ActionEnrollmentToken = "enrollment_token"
	ActionRiskAccept      = "risk_accept"
	ActionRiskRevoke      = "risk_revoke"
	ActionTokenCreate     = "token_create"
	ActionTokenRevoke     = "token_revoke"

	redactionFailed = "[redaction failed]"
)

// writeFailures counts Record failures (nil inserter or insert error).
var writeFailures atomic.Uint64

// WriteFailures returns how many audit writes have failed process-wide.
func WriteFailures() uint64 { return writeFailures.Load() }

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

// Record appends one audit row. A nil Inserter returns an error (missing
// wiring must not silently drop rows). Redaction failure clears or replaces
// fields rather than writing secrets; the insert still proceeds.
func Record(ctx context.Context, in Inserter, e Entry) error {
	if in == nil {
		writeFailures.Add(1)
		return errors.New("audit: inserter required")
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
	target := sanitizeField(e.Target, 256)
	result := sanitizeField(e.Result, 128)
	_, err = in.InsertAuditLog(ctx, store.AuditLog{
		OrgID:      e.OrgID,
		At:         e.At.UTC(),
		ActorKind:  e.ActorKind,
		ActorID:    e.ActorID,
		Trigger:    e.Trigger,
		ActionKind: e.ActionKind,
		Target:     target,
		Result:     result,
		Detail:     detail,
	})
	if err != nil {
		writeFailures.Add(1)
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

// sanitizeField strips NULs, redacts secrets, and truncates on a rune boundary.
// Redaction failure yields the fixed marker so the row can still be written.
func sanitizeField(s string, maxBytes int) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if s == "" {
		return ""
	}
	cleaned, err := redact.New().Redact(s)
	if err != nil {
		return redactionFailed
	}
	return truncate(cleaned, maxBytes)
}

func truncate(s string, n int) string {
	if n <= 0 || len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
