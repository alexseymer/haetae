# Digest evaluation set (H11)

Small labelled fixtures for comparing Digest models: log excerpts and Findings
with expected facts (must-mention, must-not-claim, must-cite). The scorer is a
plain filter (JSON in, JSON score out). The runner uses the fake provider in CI
and, when `HAETAE_PROVIDER_*` is set, a real OpenAI-compatible endpoint (same
env names as the H9 harness).

## Layout

| Path | Role |
|---|---|
| `cases/*.json` | One case per file |
| `cmd/score` | Scorer filter (`stdin` → score JSON on `stdout`) |
| `cmd/run` | Runs every case (`make eval-digests`) |

## Add a case

1. Copy an existing file under `cases/` (e.g. `logs-spike.json`).
2. Set a unique `id`, `kind` (`logs` or `security`), `task`, and `evidence`
   (each record needs an `evidence_id` such as `ev_2`).
3. Fill `expected` (both `must_mention` and `must_cite` must be non-empty):
   - `must_mention`: phrases that must appear (case-insensitive word boundaries)
   - `must_not_claim`: phrases that must not appear as claims (word boundaries;
     a phrase preceded by no/not/never/without/kein/nicht does not count).
     Generic empty claims (`no issues`, `nothing to report`, `looks good`,
     `all clear`, `no vulnerabilities`) are always added when the case loads.
   - `must_cite`: evidence ids that must be cited
4. Set `fake_response` to a schema-valid JSON Digest that passes the expected
   facts (used by the fake provider in CI). The runner always validates it
   with the production Digest parser before scoring. For a negative fixture,
   set `"expect_fail": true` and an invalid or claiming `fake_response`.
5. Run `make eval-digests` and confirm the new case meets its expectation.

Schema validity is decided only by the Digest parser / `CheckDigestOutput`.
There is no `schema_valid` input override: a caller cannot revive invalid
output by forcing `schema_valid: true`.

### Case shape

```json
{
  "id": "logs-example",
  "kind": "logs",
  "task": "Summarise these log groups…",
  "evidence": [
    { "evidence_id": "ev_1", "kind": "logs", "title": "totals", "data": {} },
    { "evidence_id": "ev_2", "kind": "logs", "title": "…", "data": { "spike": true } }
  ],
  "expected": {
    "must_mention": ["spike"],
    "must_not_claim": ["all clear"],
    "must_cite": ["ev_2"]
  },
  "fake_response": "{\"statements\":[{\"text\":\"…\",\"evidence\":[\"ev_2\"]}]}"
}
```

## Scorer (filter)

```bash
echo '{"id":"t","expected":{"must_cite":["ev_1"]},"evidence_ids":["ev_1"],"model_output":"{\"statements\":[{\"text\":\"ok\",\"evidence\":[\"ev_1\"]}]}"}' \
  | go run ./test/evalset/cmd/score
```

## Runner

```bash
make eval-digests          # fake provider; deterministic; for CI
# Live (key never logged):
export HAETAE_PROVIDER_BASE_URL=https://openrouter.ai/api/v1
export HAETAE_PROVIDER_MODEL=openai/gpt-4o-mini
export HAETAE_PROVIDER_KEY=…   # from a password manager; never commit
make eval-digests
```

## Record a score in acceptance.md

After a live run, add a short row under **Digest evaluation (H11)** in
`docs/contributors/acceptance.md`: date (UTC), model id, mode `live`,
pass/fail counts, and per-case pass/fail. Fake-provider CI scores stay the
baseline; live rows are the comparison point for later models (including Laya).
