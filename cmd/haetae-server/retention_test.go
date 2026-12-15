package main

import (
	"testing"

	"github.com/alexseymer/haetae/internal/server"
)

func TestEnvDays(t *testing.T) {
	const key = "HAETAE_RETENTION_TEST_DAYS"
	cases := []struct {
		name    string
		set     bool
		value   string
		want    int
		wantErr bool
	}{
		{name: "unset gives the default", set: false, want: 30},
		{name: "empty gives the default", set: true, value: "", want: 30},
		{name: "zero is refused", set: true, value: "0", wantErr: true},
		{name: "3651 is refused", set: true, value: "3651", wantErr: true},
		{name: "text is refused", set: true, value: "abc", wantErr: true},
		{name: "7 is accepted", set: true, value: "7", want: 7},
		{name: "3650 is accepted", set: true, value: "3650", want: 3650},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.set {
				t.Setenv(key, c.value)
			} else {
				t.Setenv(key, "")
			}
			got, err := envDays(key, 30)
			if (err != nil) != c.wantErr {
				t.Fatalf("envDays err = %v, wantErr %v", err, c.wantErr)
			}
			if !c.wantErr && got != c.want {
				t.Fatalf("envDays = %d, want %d", got, c.want)
			}
		})
	}
}

func TestRetentionFromEnvDefaultsAndRefusals(t *testing.T) {
	for _, k := range []string{
		"HAETAE_RETENTION_LOGS_DAYS", "HAETAE_RETENTION_LOG_TEMPLATES_DAYS",
		"HAETAE_RETENTION_METRICS_1M_DAYS", "HAETAE_RETENTION_METRICS_1H_DAYS",
		"HAETAE_RETENTION_OUTBOUND_DAYS",
	} {
		t.Setenv(k, "")
	}
	r, err := retentionFromEnv()
	if err != nil {
		t.Fatalf("retentionFromEnv: %v", err)
	}
	if want := server.DefaultRetention(); r != want {
		t.Fatalf("unset retention = %+v, want %+v", r, want)
	}

	t.Setenv("HAETAE_RETENTION_METRICS_1M_DAYS", "90")
	t.Setenv("HAETAE_RETENTION_METRICS_1H_DAYS", "60")
	if _, err := retentionFromEnv(); err == nil {
		t.Fatal("metrics 1h shorter than 1m was accepted")
	}
}
