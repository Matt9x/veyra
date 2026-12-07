# Offline test qualification

## Maintenance workflows

| Workflow | Trigger and scope |
|---|---|
| [Core CI](../../.github/workflows/core-ci.yml) | Push and pull request on Ubuntu with Python 3.12 and 3.14. Checks clean installation, `pip check`, `veyra doctor`, Core–Runtime ABI, selected authority and security controls, representative standalone modules, the 20-run mechanism study, 40-run ablation, four Native Runtime cases, and open-source hygiene. |
| [Extended Qualification](../../.github/workflows/ci.yml) | Manual dispatch. Runs the full offline and extended Runtime groups across the supported qualification matrix and exercises non-editable wheels in fresh environments. Windows-native isolation cases have their own workflow. |
| [Windows Isolation Qualification](../../.github/workflows/windows-isolation.yml) | Manual dispatch on Windows. Exercises AppContainer, Job Object and related process lifecycle controls. |

Use `python scripts/test_all.py --core-ci` for the daily test selection. The existing
`--fast` option skips Model Cache and Core–Runtime seam batches. It still runs the
full offline Core suite, the quick Runtime contracts, and other default groups.
Core CI covers the daily Linux checks. The manual workflows provide separate
qualification evidence.

For full local offline qualification use
`python scripts/test_all.py --full-runtime --log-dir PATH --json-out PATH`.
Core, Core–Runtime seams and extended Runtime contracts have bounded batches.
Core batches contain up to 12 files on Windows and 25 on POSIX, with the same 420-second limit.
Commands run in separate processes. The full entry point continues through failed batches and
records their exit codes. Logs are local output and may contain temporary paths.
Run python scripts/run_runtime_tests.py --mode inventory to inspect file ownership.

The migration baseline had 8 structural and 314 Runtime contract test files. The release
partition assigns all 322 paths once: 8 structural, 134 quick contracts, 18 Core–Runtime seams,
and 162 extended contracts. New contract files enter the extended group until explicitly added
to the quick manifest. The crashpoints and fakecore directories provide fixtures, without
test modules. Marker deselections and capability skips still appear in pytest results. The
four real-provider Runtime modules and historical SkillForge and Model Cache data checks are
outside the offline experiment. Some Memory Graph cases intentionally run via both unittest and
pytest. Their totals should not be added to estimate unique coverage.

## RC2 Research Preview status

The technical qualification baseline is `f850a2340e258750f8a561f7b44b43f75703f992`.
Its verdict was `CONDITIONAL_READY`. ZR-ABI/0.5 retains schema digest
`b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756`.
Qualification reproduced the 20-run synthetic study and 40-run preregistered ablation,
executed all four [Native Runtime demo cases](../NATIVE_RUNTIME_DEMO.md), and passed 22
selected local safety negative controls. The studies and demo use deterministic model
adapters. Real LLM task performance is unmeasured.

The [final hosted RC2 CI run](https://github.com/Matt9x/veyra/actions/runs/47528004134)
recorded three passing jobs and eight cancelled jobs. The
complete cross-platform matrix and Windows wheel checks at the fixed commit remain
incomplete. Two hosted Windows extended batches timed out during the initial Core
handshake before their business assertions. Three related assertions passed in a
targeted local rerun, after which Python exited with Windows access violation
`0xC0000005`. The causes of the handshake timeouts and the exit failure remain open.

Local AppContainer checks exercised normal startup, Hook and isolated stdio. Hosted
Windows checks exercised safe refusal and process cleanup for a specific CPython
startup warning. Normal AppContainer execution on the hosted runner remains unverified.

Windows stability remains a maintenance item. Investigate the initial handshake timeouts
and interpreter exit, then complete qualification and wheel checks with approved CI budget.

## Platform controls

Cross-platform pure Python contracts remain in the normal groups. On Linux the Core suite
exercises refusal when a Windows Job Object is required and unavailable. Assertions that
require an actual Windows-owned process, a post-execution crash in that process or an NTFS
junction run only where the corresponding primitive exists. The Linux Native Runtime
example exercises its separately qualified disposable workspace and trusted checker path.

## Legacy exclusions

The review compared the migrated files with the source commits recorded in the
[asset migration record](../provenance/ASSET-MIGRATION-RECORD.md). The exclusions below
identify the surviving individual markers or class-level selectors.

| File and excluded cases | Disposition |
| --- | --- |
| Core ADR0040 P4A, three product-wiring cases for DONE, persisted authority and edited spec | The historical Daily Driver returns PRODUCTION_ACTOR_REFUSED on production entry. The active same-file supersession probes and the Native task-authority and acceptance cases cover live authority. |
| Core ADR0040 P4B, ProductAcceptanceTests | The historical product class starts the retired Daily Driver. Active same-file replay tests retain duplicate acceptance, stale revision, unauthorized principal, and forged identity checks at the mechanism. The Native dispatch and admission paths are covered in Runtime. |
| Core ADR0040 P4C, C-NC12 process-level monotonicity harness | Invokes a withheld historical script. The active P4C policy and obligation checks remain. The original double-run script is excluded from the public qualification. |
| Core ADR0040 P4F, three superseded flag or pause tests | Require the old Daily Driver's product records and surface. Current task-authority and replay probes exercise stale authority denial separately. |
| Core ADR0054, frozen history key set | Imports the removed Desktop D2 test inventory. Current metrics tests in the same module remain. |
| Core CLI glossary, packaged zonghe exit-code references | The historical command-module map it inspects was not migrated. Veyra's current CLI smoke and refusal controls are active. |
| Core command parser, two mapped or unmapped node-id cases | Both cases use the retired production Daily Driver. The parser's structured argument tests still run. |
| Core experience, CandidateLessonFileTests | Requires the withheld historical lesson ledger. Synthetic promotion, scope and context-admission tests in the same file continue to run. |
| Core P1, store path through the historical CLI | Exercises the removed legacy execution option. The adjacent containment tests call the live guard with in-repository and external paths. |
| Core P5G, Desktop authority pane test | Requires the excluded Desktop UI. The textual refusal tests continue to run. |
| Core timing, ensure-result trace and no-overwrite case | Drives the retired product run loop and its presentation records. Current timing and Native durable recovery have separate tests. |
| Core UPG0, archived result-match vector sweep | Requires frozen historical fixtures. The public module retains synthetic matcher controls. |
| Runtime G18, three Phase 2B cases for advisory pass, cancellation and child exhaustion | Requires the withheld AppContainer campaign harness and fixtures. Active G18 controls retain Windows publication, crash and preimage checks. Native budget and scheduler controls cover delegation separately. The full three historical combined executions are excluded. |
| Runtime R7.1, original environment-reader exact set | The static list predates the configured credential resolver, subprocess environment boundaries and the Windows credential store. Active provider and Native configuration tests exercise missing credentials, redaction, protocol-admission before credential reads, and source-level HTTP and response-protocol confinement. |
| Runtime R7 qualification, six D11 and historical report checks | Assert unpublished register facts and historical campaign report text. Other offline qualification mechanism checks in the same file run. |
| Runtime R8.4, D11 historical register count | Checks an unpublished register. The active scheduling control checks the real result and log for false completion. |
| Runtime R9 conformance, three D11 count or register-classification cases | Check the unpublished mechanism register. Active R9 conformance and negative controls remain selected. |
| Runtime R9 C2-R1, historical observation-origin register contract | The recorded source commit contains the register document, which was not migrated. The live observation and settlement controls in the same test module still run. |
| Runtime R9 ABI, historical authority mapping table | Checks the unpublished R9 explanatory table. The fixed ABI schema, protocol compatibility and boundary authority tests run. |

The current suite restores the Native Client subprocess checks for admission, approval, response
contracts, environment filtering, read capture, budget replay and child accounting. It also restores
the R9 C3 RuleVerifier controls in a disposable Core workspace with separate state and a scripted provider.
The suite retains
the Core–Runtime import control with an exact exception for the Core compatibility CLI shim,
applies the model schema check to the supported authenticated splice fields, and selects the protocol
confinement tests for the current adapter and configured-model probe.

## Migration differences

| Area | Evidence |
| --- | --- |
| Runtime | The pinned tests mostly changed sibling project paths or added legacy markers. The ABI import scan now parses imports and requires Core source. The SSE fixture binds the numeric loopback endpoint policy. The old entry-point check asserted shipping the excluded Desktop CLI. One R8 false-completion assertion lost its historical harness import. The public test checks the result and log directly. Extension mutation runs in an isolated module so qualification does not rewrite a checkout file. |
| SkillForge S7 | The original input trajectories and ledgers were withheld. Public fixtures bear synthetic IDs. The original external digest assertions had been removed or replaced by a self-comparison. The public suite pins synthetic V1 and V2 candidate hashes and still tests causal mutation, provenance, non-leakage and differentiation. The pins cover the synthetic trajectories. |
| ToolBridge | Against the recorded source commit, test deltas replaced synthetic secret-shaped placeholders. No test timeout or sleep changed in that comparison. The deadline controls still launch a deliberately unresponsive local fixture and assert bounded refusal. |
| Model Cache | The live compatibility test uses the sibling Runtime checkout and synthetic provider specs, while the canonical digest vectors remain pinned. It still tests the request-body vocabulary and rejects unrecognized fields. Optional VEYRA_PINNED_RUNTIME_HEAD checks the recorded SHA and the test snapshots source before and after execution. Historical amendment manifests are separate from offline qualification. |
