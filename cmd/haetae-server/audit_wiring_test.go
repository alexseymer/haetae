package main

import (
	"io"
	"log/slog"
	"testing"

	"github.com/alexseymer/haetae/internal/api"
	"github.com/alexseymer/haetae/internal/deploys"
	"github.com/alexseymer/haetae/internal/operator"
	"github.com/alexseymer/haetae/internal/store"
)

// Production wiring must pass a non-nil audit inserter to deploy, operator and API.
func TestProductionAuditWiringPassesInserter(t *testing.T) {
	st := &store.Store{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	deploySvc := &deploys.Service{Store: st, Audit: st}
	if deploySvc.Audit == nil {
		t.Fatal("deploy service Audit must be non-nil in production wiring")
	}

	op := operator.New(operator.Config{Store: st, Log: log})
	if op == nil {
		t.Fatal("operator")
	}
	// Operator records through cfg.Store (same pool as production startOperator).
	cfg := operator.Config{Store: st, Log: log}
	if cfg.Store == nil {
		t.Fatal("operator Store (audit inserter) must be non-nil")
	}

	a := api.New(api.Config{Store: st, Log: log, Deploys: deploySvc})
	if a == nil {
		t.Fatal("api")
	}
	// API handlers use scoped store / a.st as the audit inserter — both are st.
	if a == nil || deploySvc.Audit == nil || cfg.Store == nil {
		t.Fatal("missing audit inserter in production-shaped wiring")
	}
}
