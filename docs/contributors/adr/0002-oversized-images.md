# ADR 0002: Images that exceed the inventory memory cap

Status: Accepted · 2026-12-15 (option B)

## Context

The inventory helper (`haetae-inventory`, Syft) runs in its own cgroup with a hard memory limit (default **256 MiB**, `HAETAE_INVENTORY_MEM`). The resident agent stays under 50 MB RSS only because that work is separate (ADR 0001 risk 2).

Acceptance and benchmarks show common base images exceed the default cap: `node:22-bookworm` and `python:3.12` report scan status `oom` under 256 MiB. A host-side inventory of the same `node:22-bookworm` image peaked around **456 MiB**. Alpine fits with margin (~180 MiB). On a 1 GiB VPS, a successful large-image inventory plus the agent and workload is tight.

Hard constraint: a failed scan must show an explicit failure state with a reason (never zero Findings / "no vulnerabilities"). This ADR does **not** choose the product behaviour; it records options for the maintainer.

## Options

### A. Raise the default cap (512 MiB–1 GiB) when the host has enough RAM

Detect host memory (or a configured profile) and set a higher helper `memory.max` / `HAETAE_INVENTORY_MEM` default on larger hosts; keep 256 MiB on small ones.

| | |
|---|---|
| Memory cost | Helper peak up to the new cap per concurrent scan. On a 1 GiB host, 512 MiB–1 GiB risks starving the workload; on 2–4 GiB hosts it is usually acceptable for a short-lived helper. Agent RSS target unchanged. |
| Pros | Covers node/python out of the box on typical VPSes; simple operationally. |
| Cons | Still fails on multi-GB / ML images; needs a clear small-host policy so the agent never takes the whole box. |

### B. Retry once with a bigger limit after OOM

First attempt at the configured cap; on `oom`, one retry at e.g. 2× (bounded by a hard ceiling and free host RAM).

| | |
|---|---|
| Memory cost | Worst case ≈ first attempt (failed) + second attempt at the higher cap. Peak still bounded by the ceiling; duration longer. |
| Pros | Keeps the default low for small images; recovers many node/python cases without a permanent high default. |
| Cons | Doubles wall time on failures; still fails for images above the ceiling; more moving parts (retry policy, observability). |

### C. Lighter catalogers / narrower inventory

Reduce Syft catalogers or package types for large images so peak RSS stays under 256 MiB.

| | |
|---|---|
| Memory cost | Lowest of the options if it works; may still need a higher cap for some images. |
| Pros | Preserves the small-host default; fewer OOMs without raising memory. |
| Cons | Incomplete SBOMs → missed Findings (must still be an explicit degraded/unsupported state, never silent clean); accuracy vs ADR 0001 risk 3 (matcher agreement) needs re-measurement. |

### D. Skip oversized images with an explicit state (no retry, no higher default)

Leave the 256 MiB default; continue reporting a distinct failure (status `oom`, reason includes the cap). Operators raise `HAETAE_INVENTORY_MEM` when they need those images scanned.

| | |
|---|---|
| Memory cost | Unchanged from today (helper capped; agent under 50 MB). |
| Pros | Safest on small hosts; already implemented as an explicit state. |
| Cons | node/python and similar stay unscanned until the operator tunes the host; S8 "every running container is inventoried" is unmet for those images until then. |

## Recommendation

**Prefer B (one bounded retry) with a documented ceiling, and keep D's explicit failure wording when both attempts fail.** Raising the default globally (A) without a small-host guard conflicts with ADR 0001 risk 2 on 1 GiB VPSes. Lighter catalogers (C) are worth a spike later but must not look like a clean scan. Until a decision is accepted, the code path must keep reporting `oom` with the cap in the reason (never zero Findings).

## Decision

Option B, chosen by the maintainer (D-53).

- After an `oom` kill the agent runs the inventory helper once more for the same image, with the limit `min(2 × first, 1 GiB, MemAvailable / 2)`. The retry happens only when that value is above the first limit, and only when `MemAvailable` can be read from `/proc/meminfo`.
- The first limit is the configured cap (256 MiB by default, `HAETAE_INVENTORY_MEM`). There is never more than one retry per image per scan.
- If the retry succeeds, the result is the normal success. If it fails for any reason, the scan keeps the first failure: `scan failed: oom` with the cap in the reason. A failed scan is never reported as clean.
- The default cap does not change (option A is not taken), and catalogers (option C) are not changed.
