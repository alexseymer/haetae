//go:build providerrun

// Package providerrun is the H9 harness for one manual, recorded run of the
// operator against a real OpenAI-compatible provider (OpenRouter), plus a
// self-test against a built-in fake upstream. It is gated by the providerrun
// build tag so it never runs under make test. See docs/contributors/provider-run.md.
package providerrun
