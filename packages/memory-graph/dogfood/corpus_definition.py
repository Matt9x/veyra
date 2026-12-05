"""M5 dogfood corpus definition — pure data, single source of truth.

Claims are remembered in listed order (the stepped clock makes later list
positions strictly newer). Operations run after all claims exist, in listed
order. Interval literals are absolute UTC strings.

Corpus design (required elements):
  A explicit migration          mc_entry_new SUPERSEDES mc_entry_old
  B contextual coexistence      pytest (project:alpha) vs unittest
                                (project:alpha.legacy) — NO edge between them
  C unresolved contradiction    timeout 30 vs 60, explicit CONTRADICTS
  D stale documentation         mc_entry_old's provenance IS the stale doc;
                                docs are NOT auto-downgraded
  E causal memory               build fail CAUSED_BY missing wheel
  F derived memory              parser claim DERIVED_FROM tool observation
  G temporal claim              mc_flag / mc_beta_flag validity intervals
  H superseded high-confidence  mc_entry_old conf 0.9 superseded by conf 0.5
  I newer unresolved rival      mc_timeout_90 (newest) contradicts, no
                                supersession; older claims stay ACTIVE
  J sibling isolation           project:beta claims invisible from alpha
"""

CLOCK = {"base": "2026-01-01T00:00:00Z", "step_seconds": 60}

PROV_MIG = {"source": "agent", "source_ref": "commit:9f2e1a",
            "note": "migration PR merged"}
PROV_DOCS = {"source": "file", "source_ref": "docs/architecture.md@r120"}
PROV_TOOL = {"source": "tool", "source_ref": "ci-run-881"}
PROV_REVIEW = {"source": "user", "source_ref": "chat:alice#conflict-review"}
PROV_ANALYSIS = {"source": "agent", "source_ref": "analysis-run-12"}
PROV_SUMMARY = {"source": "agent", "source_ref": "summarizer-run-7"}
PROV_INFRA = {"source": "tool", "source_ref": "infra-audit-41"}
PROV_RECHECK = {"source": "tool", "source_ref": "config-recheck-job"}
PROV_FILE = {"source": "file", "source_ref": "pyproject.toml"}
PROV_USER = {"source": "user", "source_ref": "handbook"}

CORPUS = {
    "corpus_version": "m5-dogfood-1",
    "clock": CLOCK,
    "claims": [
        # A + D + H: migration chain; old claim provenance = stale doc, high confidence
        {"id": "mc_entry_old", "content": "the api entry point is app.py",
         "scope": "project:alpha", "source": "file",
         "source_ref": "docs/architecture.md@r120", "confidence": 0.9},
        {"id": "mc_entry_new", "content": "the api entry point is cli.py",
         "scope": "project:alpha", "source": "tool",
         "source_ref": "commit:9f2e1a", "confidence": 0.5},
        # B: contextual coexistence (different scopes, NO contradiction edge)
        {"id": "mc_test_pytest", "content": "the project test runner is pytest",
         "scope": "project:alpha", "source": "file",
         "source_ref": "pyproject.toml", "confidence": 0.8},
        {"id": "mc_test_unittest",
         "content": "the legacy billing module test runner is unittest",
         "scope": "project:alpha.legacy", "source": "file",
         "source_ref": "legacy/billing/tests.txt", "confidence": 0.8},
        # C: unresolved contradiction (both ACTIVE, explicit edge)
        {"id": "mc_timeout_30", "content": "the command timeout is 30 seconds",
         "scope": "project:alpha", "source": "user",
         "source_ref": "chat:alice", "confidence": 0.6},
        {"id": "mc_timeout_60", "content": "the command timeout is 60 seconds",
         "scope": "project:alpha", "source": "file",
         "source_ref": "scripts/config.sh", "confidence": 0.6},
        # D (continued): stale doc claim, honestly provenanced, stays ACTIVE
        {"id": "mc_doc_deploy", "content": "deploy by running app.py directly",
         "scope": "project:alpha", "source": "file",
         "source_ref": "docs/quickstart.md@r98", "confidence": 0.4},
        # E: causal memory
        {"id": "mc_build_fail", "content": "the nightly build failed on runner 7",
         "scope": "project:alpha", "source": "tool",
         "source_ref": "ci-run-881", "confidence": 0.9},
        {"id": "mc_missing_dep",
         "content": "the cryptography wheel was absent from the runner image",
         "scope": "project:alpha", "source": "tool",
         "source_ref": "ci-run-881", "confidence": 0.9},
        # F: derived memory
        {"id": "mc_parser", "content": "module indexer uses parser tree-sitter",
         "scope": "project:alpha", "source": "agent",
         "source_ref": "analysis-run-12", "confidence": 0.7},
        {"id": "mc_parser_obs",
         "content": "the indexer source imports tree_sitter at parser construction",
         "scope": "project:alpha", "source": "tool",
         "source_ref": "grep:indexer.py", "confidence": 0.9},
        # I: newer unresolved rival (created AFTER 30/60, no supersession)
        {"id": "mc_timeout_90", "content": "the command timeout is 90 seconds",
         "scope": "project:alpha", "source": "user",
         "source_ref": "chat:bob", "confidence": 0.6},
        # J: sibling project
        {"id": "mc_beta_db", "content": "the beta project uses postgres version 16",
         "scope": "project:beta", "source": "file",
         "source_ref": "beta/infra.md", "confidence": 0.8},
        {"id": "mc_beta_cache", "content": "beta staging cache uses redis",
         "scope": "project:beta", "source": "file",
         "source_ref": "beta/infra.md", "confidence": 0.8},
        # global context
        {"id": "mc_lang", "content": "the organisation standard language is python",
         "scope": "global", "source": "user", "source_ref": "handbook",
         "confidence": 0.9},
        {"id": "mc_ci", "content": "the organisation requires green pipelines before merge",
         "scope": "global", "source": "user", "source_ref": "handbook",
         "confidence": 0.9},
        {"id": "mc_lint", "content": "the project lint tool is ruff",
         "scope": "project:alpha", "source": "file",
         "source_ref": "pyproject.toml", "confidence": 0.8},
        {"id": "mc_legacy_ownership",
         "content": "the legacy billing module is frozen except security fixes",
         "scope": "project:alpha.legacy", "source": "file",
         "source_ref": "legacy/README.md", "confidence": 0.7},
        {"id": "mc_task_note", "content": "task 42 must not touch the billing parser",
         "scope": "project:alpha.task:42", "source": "user",
         "source_ref": "chat:alice", "confidence": 0.6},
        # G: temporal claims (absolute validity intervals)
        {"id": "mc_flag",
         "content": "the feature flag beta_mode is enabled for the migration window",
         "scope": "project:alpha", "source": "tool",
         "source_ref": "flags-cli", "confidence": 0.8,
         "valid_from": "2026-01-01T00:18:00Z",
         "valid_until": "2026-01-01T00:22:00Z"},
        {"id": "mc_beta_flag",
         "content": "beta project feature flag legacy_bridge enabled",
         "scope": "project:beta", "source": "tool", "source_ref": "flags-cli",
         "confidence": 0.8,
         "valid_from": "2026-01-01T00:28:00Z",
         "valid_until": "2026-01-01T00:31:00Z"},
        # E (continued): confirm / expire lifecycle usage
        {"id": "mc_expire_demo",
         "content": "the old cache server redis-1 is deprecated",
         "scope": "project:alpha", "source": "file",
         "source_ref": "infra.md", "confidence": 0.7},
        {"id": "mc_api_auth",
         "content": "the api requires bearer token authentication",
         "scope": "project:alpha", "source": "file",
         "source_ref": "docs/auth.md", "confidence": 0.8},
        {"id": "mc_api_rate",
         "content": "the api rate limit is 100 requests per minute",
         "scope": "project:alpha", "source": "file",
         "source_ref": "docs/auth.md", "confidence": 0.8},
        {"id": "mc_index_perf",
         "content": "indexer latency improved after parser upgrade",
         "scope": "project:alpha", "source": "agent",
         "source_ref": "summarizer-run-7", "confidence": 0.5},
        {"id": "mc_legacy_entry",
         "content": "the legacy billing module entry point is billing/__main__.py",
         "scope": "project:alpha.legacy", "source": "file",
         "source_ref": "legacy/billing/README.md", "confidence": 0.7},
    ],
    "operations": [
        {"op": "relate", "kind": "SUPERSEDES",
         "src": "mc_entry_new", "dst": "mc_entry_old",
         "provenance": PROV_MIG},
        {"op": "relate", "kind": "CONTRADICTS",
         "src": "mc_timeout_30", "dst": "mc_timeout_60",
         "provenance": PROV_REVIEW},
        {"op": "relate", "kind": "CAUSED_BY",
         "src": "mc_build_fail", "dst": "mc_missing_dep",
         "provenance": PROV_TOOL},
        {"op": "relate", "kind": "DERIVED_FROM",
         "src": "mc_parser", "dst": "mc_parser_obs",
         "provenance": PROV_ANALYSIS},
        {"op": "relate", "kind": "CONTRADICTS",
         "src": "mc_timeout_30", "dst": "mc_timeout_90",
         "provenance": PROV_REVIEW},
        {"op": "relate", "kind": "CONTRADICTS",
         "src": "mc_timeout_60", "dst": "mc_timeout_90",
         "provenance": PROV_REVIEW},
        {"op": "relate", "kind": "DERIVED_FROM",
         "src": "mc_index_perf", "dst": "mc_parser",
         "provenance": PROV_SUMMARY},
        {"op": "confirm", "claim": "mc_timeout_30",
         "at": "2026-01-01T00:26:00Z", "provenance": PROV_RECHECK},
        {"op": "expire", "claim": "mc_expire_demo",
         "at": "2026-01-01T00:30:00Z", "provenance": PROV_INFRA},
    ],
}

# Adversarial variants for the confidence non-authority check (§7 E):
# same corpus, confidence values deliberately inverted on competing claims.
CONFIDENCE_VARIANT = {
    "mc_entry_old": 0.01,   # superseded claim made LOW-confidence
    "mc_entry_new": 0.99,   # superseding claim made HIGH-confidence
    "mc_timeout_30": 0.99,  # one side of each conflict maximally trusted
    "mc_timeout_60": 0.01,
    "mc_timeout_90": 0.5,
}
