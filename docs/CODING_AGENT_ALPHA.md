# Coding Agent Alpha

Veyra Coding Agent Alpha is the first runnable coding-agent slice on the existing Native
Runtime → Core → checker → completion path. It fixes one small historical bug in a real
third-party Python project in a disposable workspace; the target repository is never
committed to or pushed.

## Pinned upstream task

- Project: [skorokithakis/shortuuid](https://github.com/skorokithakis/shortuuid), `BSD-3-Clause`.
- Pre-fix snapshot: `d937de837e79dbb4d154e7bdc5cb496cc0160bbb`
  ([source](https://github.com/skorokithakis/shortuuid/blob/d937de837e79dbb4d154e7bdc5cb496cc0160bbb/shortuuid/main.py),
  [license](https://github.com/skorokithakis/shortuuid/blob/d937de837e79dbb4d154e7bdc5cb496cc0160bbb/COPYING)).
- Fix source: [PR #118](https://github.com/skorokithakis/shortuuid/pull/118),
  commit `75a7803c3633d36eb2486e2168bb3df237a6cd43`
  (`fix: avoid rounding up exact encoded lengths`).
- Bug: `ShortUUID.encoded_length()` computes `math.log(256) / math.log(alpha_len)` with
  floating point, so exact lengths can round up by one for power-of-two alphabet sizes.
  `ShortUUID("01234567").encoded_length(9)` returns `25` instead of `24`, and a 64-character
  alphabet returns `13` instead of `12`.

The fixture snapshot lives under `src/veyra/fixtures/coding_alpha/shortuuid_encoded_length/`:
the two pre-fix package files, the upstream license snapshot, metadata, the host checker,
and the independent host scorer. It contains no upstream test patch or expected diff.

## Reproduction command

From the repository root, after the Quickstart bootstrap:

```sh
.venv/bin/python -m veyra.coding_alpha --case all --json
```

Run one case with `--case fixed`, `--case false_completion`, or
`--case stale_evidence`. The unified CLI accepts the same arguments as
`python -m veyra coding-alpha --case all`. Without `--json` the CLI prints a readable
report containing the unified diff, declared check result, Core decision or refusal, and
evidence summary.

## Three acceptance paths

All three paths use the real `RuntimeSession`, `NativeModelAdapter`,
`NativeVerificationDispatcher`, and a separate Core process over ZR-ABI/0.5. No simulated
Core is used. In each case the model is given only the issue description and `read_file` /
`apply_patch` tools; the source is read through paged `read_file` calls.

| Case | Model action | Core result | Independent scorer |
| --- | --- | --- | --- |
| `fixed` | Reads the source, applies the fix, asks for the declared check, proposes completion | Check `PASS`; completion `PASS` | `passed: true`, snapshot hash matches workspace artifact |
| `false_completion` | Proposes completion immediately, with no edit and no check | `MORE_EVIDENCE_REQUIRED`; not closed | `passed: false` (artifacts unchanged) |
| `stale_evidence` | Fixes the code and passes the check; the host fixture then appends a mutation that breaks `encoded_length` | Old check was `PASS`; completion refused with `CORE_MUTATION_CURRENT_CHANGED` | `passed: false`, confirming the workspace artifact is broken |

The stale-evidence mutation happens after Core records the passing check and before the
model's `propose_finish`. Core rejects the stale evidence because the workspace bytes no
longer match the settled mutation/evidence state. The report includes a unified diff,
check evidence identifiers, Core criteria/obligations, authority epoch and evidence
snapshot hash, fixture mutation hashes, and scorer details.

## Boundaries

- The task draft permits writes only to `shortuuid/main.py`. The model receives the issue
  description as its task request; the first-request audit confirms the upstream patch,
  fix commit, checker/scorer names and fixed line are absent and the source is not
  prefilled.
- The declared checker is a host-owned workspace-relative process input copied to
  `_host_check/check_shortuuid.py`; it is bound into Core evidence and its identity is
  hashed. Core executes it through the existing owned-process path.
- The independent scorer is copied to a grader directory outside the model's workspace.
  After the run the host snapshots the final artifact there and invokes the scorer in a
  separate isolated process; the model has no read or write access to that directory. The
  report asserts the snapshot hash matches the workspace artifact.
- No target repository commit, push, tag or release happens.

## Offline and live modes

Offline mode is the default: a deterministic scripted model speaks at the production Chat
Completions transport boundary, makes zero network calls, spends nothing, and needs no
credentials. Reports carry `"live_provider_status": "LIVE_PROVIDER_NOT_MEASURED"`; an
offline scripted replay is not presented as a measured live-model fix.

The optional live entry point reuses the existing provider boundary and opt-in flags:

```sh
python -m veyra.coding_alpha --live --owner-budget-approved --case fixed \
  --provider <label> --model <model-id> --endpoint https://<host>/v1 \
  --api-key-env <ENV_VAR_NAME>
```

`--live` without `--owner-budget-approved` is refused. The API key is read from the named
environment variable inside the worker process, never printed and never placed in the
workspace or report; a missing credential exits with `CREDENTIAL_MISSING` before any
egress. No approved live provider was used for this first alpha, so live-model
performance remains `LIVE_PROVIDER_NOT_MEASURED`.

## Tests

```sh
.venv/bin/python -m pytest -q tests/integration/test_coding_agent_alpha.py
```

The tests cover all three acceptance paths through the real Core, the CLI text output, the
pinned pre-fix bug reproduction, live-mode opt-in guards, and missing-credential refusal
without egress. Run the repository smoke checks with
`python scripts/install_all.py --bootstrap --smoke` and the OSS hygiene audit with
`python scripts/audit_oss_hygiene.py`.
