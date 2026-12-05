# Asset Migration Record (`Matt9x/zonghe-veritas-archive` -> `veyra`)

Source Archive: `Matt9x/zonghe-veritas-archive` (private read-only snapshot, archive date
`2026-12-02`, metadata in archive `provenance/sources.json`).

Withheld archive datasets (`withheld_benchmark_files`: `bench-g01-g22` = 117 files,
`runtime-phase2a` = 72 files) and 24 frozen protocol records remain outside the public
release candidate; synthetic replacements are explicitly labeled.

## Migration Disposition Matrix

| Archive Project | Branch | Archive Commit SHA | Archive Selected Files | Disposition | Target Location & Notes |
|---|---|---|---|---|---|
| `project-0010-Veritas` | `codex/zonghe-harness-upgrade-20261013` | `064fc87f053754f845fde4681f2c6b78a2ce4820` | 680 | **ADAPT** | Migrated to `packages/core` (`veyra-core`, `veritas` namespace): kept 122 headless Core `.py` modules + `resources/system-v0.{2,3}.md` + `config/default.json`; excluded PySide6 Desktop & Textual TUI; aligned `qualification_sources.py`; kept Qt-free `projections_v2.py` & `timeline.py`. |
| `project-0017-zonghe-runtime` | `codex/zonghe-harness-upgrade-20261013` | `3b924722dc4f35006cd61b20859921afe60ea651` | 699 | **ADAPT** | Migrated to `packages/runtime` (`veyra-runtime`, `zonghe_runtime` namespace): kept 125 headless Runtime `.py` modules + `core_schema.json` + Qt-free `desktop/{facade,backend,native_config,native_settings,service,...}`; fixed wheel/Linux portability; excluded `bridge/`, PySide6 UI, withheld `runtime-phase2a` tests. |
| `project-0011-veritasbench` | `main` | `c6ee4ff279440bc1249a00886c60179e04e21aea` | 75 | **ADOPT** | Migrated to `packages/benchmark` (`veritasbench`): full fault injector, preregistration, paired harness, and offline Verifier scorer preserved cleanly (`g01-g22-protocol-v1` registry metadata retained; fixed single broken `AGENTS.md` doc link). |
| `project-0012-veritas-memory-graph` | `main` | `fb544027ce65a123999f6dd1ec037e562912ddf9` | 57 | **ADOPT** | Migrated verbatim to `packages/memory-graph` (`veritas-memory-graph`). |
| `project-0014-veritas-retrieval-policy` | `main` | `4d8967152b652445893a01b1fef004969dd2fbac` | 77 | **ADOPT** | Migrated verbatim to `packages/retrieval-policy` (`veritas-retrieval-policy`). |
| `project-0013-veritas-skillforge` | `main` | `0f210e9e65d4db8ed50558c8069adb11b1a98b58` | 59 | **ADAPT** | Migrated to `packages/skillforge` (`veritas-skillforge`): added synthetic `S7` fixture (`tests/fixtures/synthetic_s7.py`) for unarchived session trajectory logs and updated package-data `_data/fixtures.json` for wheel portability. |
| `project-0015-veritas-toolbridge` | `main` | `5584258d6b1868ae4060b8add2b1fea194e552b1` | 56 | **ADAPT** | Migrated to `packages/toolbridge` (`veritas-toolbridge`): adapted slow probe test sleep timings so CI runs cleanly under Python 3.12+/3.14 without timeouts. |
| `project-0019-model-cache` | `main` | `259ccfba4c070c3cdd201a191157bee856facfad` | 130 | **ADAPT** | Migrated to `packages/model-cache` (`zonghe-model-cache`): added canonical schema fixture JSONs under package data and updated `test_runtime_compatibility.py` to test live against migrated Runtime using synthetic `ProviderSpec` fixtures (`PROVIDER_CATALOGUE` removed upstream). |
| `project-0035-zonghe-release` | `codex/zonghe-harness-upgrade-20261013` | `a7699a08c616a15717a8df9248bf0fba49b24cca` | 45 | **EXCLUDE** | Commercial installer / Windows signing / release FLIP-PACK scripts excluded; root `LICENSE` hold respected per owner governance. |
| `research/harness` | (archive snapshot `2026-12-02`) | — | 11 | **ADAPT** | Three general architectural synthesis reports sanitized and published in [research/](../../research/README.md); internal host paths and legacy project-management ledgers excluded. |
