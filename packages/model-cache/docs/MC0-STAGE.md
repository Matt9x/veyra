# MC0 STAGE SKELETON

Status: SKELETON — NOT READY
Stage: MC0

This document is the MC0 skeleton permitted while the Runtime frontier is
dirty. It tracks which MC0 obligations are satisfied and which are BLOCKED on
the clean committed Runtime frontier.

Owner ruling: docs-only MC0 skeleton, threat-model structure, and
provider-field-name-independent invariants are permitted. Freezing the
ModelRequest canonical schema, key-material field set, provider disposition
table, streaming policy, Runtime adapter interface, and provider-specific
cacheability is FORBIDDEN until the frontier is clean.

---

## 1. MC0 REQUIRED DELIVERABLES — STATUS

| Deliverable | Status | Blocker |
|---|---|---|
| docs/MC0-ARCHITECTURE.md | **BLOCKED** | needs provider boundary |
| docs/MC0-CACHE-CONTRACT.md | **BLOCKED** | needs canonical schema |
| docs/MC0-THREAT-MODEL.md | **WRITTEN** | none (field-independent) |
| docs/MC0-KEY-MATERIAL.md | **BLOCKED** | needs provider census |
| docs/MC0-BENCHMARK-PLAN.md | **BLOCKED** (design can proceed, must not bind fields) | needs census for field-level scenario binding |
| docs/MC0-RUNTIME-PROVIDER-CENSUS.md | **BLOCKED** | needs clean frontier |
| docs/MC0-PROVENANCE.md | **WRITTEN** | none |
| docs/MC0-INVARIANTS.md | **WRITTEN** | none |
| docs/MC0-BLOCKER-STATE.json | **WRITTEN** | none |

---

## 2. THE FIVE BLOCKED ITEMS AND WHY

Each item below requires field names, types, and semantics taken from the REAL
Runtime at a COMMITTED, CLEAN frontier. Freezing any of them against
uncommitted provider code would produce a contract that is invalidated by the
very next writer commit.

1. **ModelRequest canonical schema** — requires the actual request model shape
   (sync/async, streaming representation, content-part union, nullability).
2. **Key-material field set** — requires the measured set of output-affecting
   fields, including provider-specific options.
3. **Provider disposition table** — requires enumerating the providers actually
   shipped by Runtime and reading each adapter's capability surface.
4. **Streaming policy** — requires measuring Runtime's real streaming
   semantics to decide replay vs BYPASS.
5. **Runtime adapter interface** — requires the real provider adapter boundary
   so the cache can be the thinnest possible layer.

---

## 3. MC0 GATE — CURRENT EVALUATION

MC0 = READY requires ALL of:

| Gate condition | Status |
|---|---|
| real Runtime provider boundary measured | **NOT MET** (blocked) |
| canonical request definition frozen | **NOT MET** (blocked) |
| key-material set explicit | **NOT MET** (blocked) |
| privacy namespace explicit | **NOT MET** (blocked) |
| cacheability policy explicit | **NOT MET** (blocked) |
| response contract explicit | **NOT MET** (blocked) |
| usage-accounting semantics explicit | **NOT MET** (blocked) |
| crash-safety limits explicit | PARTIAL (threat model section 6 written) |
| semantic caching explicitly excluded | **MET** (invariants I-I1/I-I2) |
| negative controls specified | **NOT MET** (blocked — controls bind to fields) |
| project tests/docs green | N/A (no code yet) |
| tree clean | pending first commit |

    MC0 = NOT_READY
    Reason: RUNTIME_INTEGRATION_BOUNDARY_GAP =
            WAITING_FOR_CLEAN_RUNTIME_FRONTIER

---

## 4. MC1–MC5 GATES (FORWARD DECLARATION)

Frozen exactly as specified by the goal. No stage may begin before its
predecessor is READY.

### MC1 — IN-PROCESS SINGLE-FLIGHT — GATE
- single-flight implementation
- race-free cleanup
- cancellation semantics tested
- no cross-key global serialization
- all controls discriminate (SF-N1..SF-N6)
- full project suite green
- no persistence yet
- tree clean
Commit before MC2.

### MC2 — EXACT PERSISTENT RESPONSE CACHE — GATE
- exact persistence works across process restart
- workspace isolation proven
- provider/model isolation proven
- atomic commit proven
- corrupt cache cannot fabricate success
- expiry explicit
- response revalidation proven
- single-flight still green
- tree clean
Commit before MC3.

### MC3 — CRASH-SAFE / MULTI-PROCESS — GATE
- cross-process single-flight proven
- CR1–CR7 measured
- post-commit recovery proven
- unknown external-call window honestly represented
- no corrupt HIT
- no permanent lease poison
- MC1/MC2 regressions green
- tree clean
Commit before MC4.

### MC4 — MULTI-PROVIDER + RUNTIME INTEGRATION — GATE
- all shipped providers classified
- multi-provider key isolation proven
- Runtime production path reaches cache
- MISS path reaches original provider implementation
- HIT path does not call provider
- tool calls round-trip
- structured output round-trips
- streaming explicitly supported or explicitly BYPASS
- provider prompt-cache telemetry separated
- Core unchanged
- Runtime full offline suite green
- model-cache suite green
- trees clean
Commit Runtime and model-cache changes separately.

### MC5 — BENCHMARK / FINAL QUALIFICATION — GATE
- MODEL_CACHE_REPO full suite, 0 failures
- RUNTIME_REPO full offline suite, 0 cache-related XFAIL/XPASS
- CORE_REPO no tracked changes
- crash matrix run
- concurrency matrix run
- benchmark run
- no writer during final qualification
- benchmarks/results/MC5-BENCHMARK.json
- docs/MC5-BENCHMARK-REPORT.md
- docs/MC5-OWNER-ENABLEMENT.md

---

## 5. NEGATIVE CONTROLS — SPECIFIED, NOT YET IMPLEMENTABLE

The MC0 negative controls are frozen in intent but cannot be implemented until
the key material is bound to real fields. Recording them here prevents silent
weakening later.

    K-N1  system prompt one-byte change        -> MISS
    K-N2  model id change                      -> MISS
    K-N3  provider change                      -> MISS
    K-N4  tool schema change                   -> MISS
    K-N5  response schema change               -> MISS
    K-N6  temperature change                   -> MISS
    K-N7  message order change                 -> MISS
    K-N8  workspace namespace change           -> MISS
    K-N9  identical request                    -> same key
    K-N10 unsupported key field                -> BYPASS, not partial key

These are declared here so that no implementation may later weaken them
silently. A change to any of these requires an explicit owner ruling.

---

## 6. RESUME CHECKLIST

When the Runtime owner reports a clean committed frontier:

    [ ] 1. verify the frontier yourself (do not trust the report)
    [ ] 2. prove no active writer remains
    [ ] 3. rerun the provider-boundary census FROM SCRATCH
    [ ] 4. bind MC0 docs to that Runtime HEAD and relevant file digests
    [ ] 5. run targeted provider-boundary tests
    [ ] 6. complete MC0-RUNTIME-PROVIDER-CENSUS.md
    [ ] 7. complete MC0-ARCHITECTURE.md
    [ ] 8. complete MC0-CACHE-CONTRACT.md
    [ ] 9. complete MC0-KEY-MATERIAL.md
    [ ] 10. complete MC0-BENCHMARK-PLAN.md
    [ ] 11. record coverage gaps for load-bearing fields with no test
    [ ] 12. only then evaluate MC0 READY

Do NOT inherit the dirty-tree census as authoritative.

---

## 7. AUTHORITY BOUNDARY

CORE_REPO remains READ-ONLY throughout. Zero Core changes.
Cache state is never an authority input.

CACHE HIT != EVIDENCE != VERIFICATION != PASS != DONE
