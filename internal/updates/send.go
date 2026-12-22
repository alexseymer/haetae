package updates

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"

	"github.com/alexseymer/haetae/internal/deploys"
	agentv1 "github.com/alexseymer/haetae/internal/gen/haetae/agent/v1"
	"github.com/alexseymer/haetae/internal/store"
)

// Send kinds returned by SendRun.
const (
	SendStarted      = "started"
	SendNotDelivered = "not_delivered"
	SendTerminal     = "terminal"
	SendCommandError = "command_error"
	SendError        = "send_error"
)

// SendOutcome is the result of delivering one UpdateService command.
type SendOutcome struct {
	Kind   string
	Status string
	Result string
	Detail string
	Err    error
}

// SendRequest is one UpdateService delivery.
type SendRequest struct {
	HostID             uuid.UUID
	Run                store.UpdateRun
	Authorization      agentv1.Authorization
	RequireHealthCheck bool
}

// SendRun builds and sends the UpdateService command for an already created run.
func SendRun(ctx context.Context, sender Sender, req SendRequest) SendOutcome {
	if sender == nil {
		return SendOutcome{Kind: SendNotDelivered, Detail: "host not connected"}
	}
	res, err := sender.Send(ctx, req.HostID, &agentv1.Command{
		Id:            uuid.NewString(),
		Authorization: req.Authorization,
		Kind: &agentv1.Command_UpdateService{
			UpdateService: &agentv1.UpdateService{
				RunId:              req.Run.ID.String(),
				ContainerId:        req.Run.ContainerID,
				ImageRef:           req.Run.ImageRef,
				RunningDigest:      req.Run.FromDigest,
				CandidateDigest:    req.Run.ToDigest,
				HealthSeconds:      0,
				RequireHealthCheck: req.RequireHealthCheck,
			},
		},
	})
	switch {
	case errors.Is(err, deploys.ErrNotDelivered):
		return SendOutcome{Kind: SendNotDelivered, Detail: "host not connected", Err: err}
	case err != nil:
		return SendOutcome{Kind: SendError, Err: err}
	case res != nil && res.GetError() != "":
		msg := res.GetError()
		if status, result, ok := TerminalUpdateResult(msg); ok {
			return SendOutcome{Kind: SendTerminal, Status: status, Result: result, Detail: msg}
		}
		return SendOutcome{Kind: SendCommandError, Detail: msg}
	default:
		return SendOutcome{Kind: SendStarted}
	}
}

// TerminalUpdateResult is a command error that will not be followed by an
// UpdateEvent: the agent refused before it ran any update logic, or the
// command is not implemented. Text that starts with "refused" is a policy
// refusal; "unsupported command" is exact.
func TerminalUpdateResult(errText string) (status, result string, ok bool) {
	switch {
	case strings.HasPrefix(errText, "refused"):
		return store.UpdateRefused, "refused", true
	case errText == "unsupported command":
		return store.UpdateFailed, "failed", true
	default:
		return "", "", false
	}
}
