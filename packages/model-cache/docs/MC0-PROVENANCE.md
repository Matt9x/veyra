# MC0 PROVENANCE AND OWNER RULINGS

Status: ACTIVE
Stage: MC0 (CONTRACT / THREAT MODEL / BASELINE)
Recorded: 2026-09-28

This document is the authoritative record of provenance and owner adjudication
for the MC0 stage. It exists so that no later reader has to infer authority
from conversation history.

---

## 1. PROJECT DISCOVERY RESULT

Discovery pattern applied to `<ARCHIVE_PROJECTS_DIR>`:

    project-*-model-cache

Matches found: EXACTLY ONE

    MODEL_CACHE_REPO = <ARCHIVE_PROJECTS_DIR>/project-0019-model-cache

No MODEL_CACHE_PROJECT_NOT_REGISTERED stop occurred.
No AMBIGUOUS_MODEL_CACHE_PROJECT stop occurred.

Note on naming (recorded to prevent future confusion):
The runtime repository is named `project-0017-zonghe-runtime`. Its directory
name does NOT contain the `-model-cache` suffix, so it is not and never was a
discovery candidate for the pattern above. It is a separate, explicitly named
repository:

    RUNTIME_REPO = <ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime
    CORE_REPO    = <ARCHIVE_PROJECTS_DIR>/project-0010-Veritas

---

## 2. GIT BASELINE PROVENANCE — HONEST RECORD

The following is recorded exactly as it happened, including the sequencing
error, per owner instruction to "record honestly".

    Before explicit owner approval of a Git baseline:
        - `git init -b main` WAS executed in MODEL_CACHE_REPO.
        - ZERO commits were created (no identity was configured, and no
          commit command was run).
        - The repository was left in a state equivalent to a fresh init:
          all project files untracked, no history, no remote.

    Owner ratification (subsequent, explicit):
        - The following was adjudicated by explicit owner ruling.
        - The existing .git directory may remain. It must NOT be removed.
        - The owner has ratified the local Git baseline retroactively.
        - MC0->MC5 local checkpoint commits are AUTHORIZED in MODEL_CACHE_REPO.

Reason the init occurred before approval:
The goal text of section 1 granted `git init -b main` for an empty,
non-Git repository. The project-local AGENTS.md (rule 5) and PROJECT_GOALS.md
withheld Git initialization pending separate confirmation. The narrower,
fully reversible step (init with zero commits) was taken, and the conflict was
escalated to the owner rather than resolved unilaterally. The owner has now
resolved it in favor of the baseline.

Rollback note (for the record, NOT to be executed):
Removing .git would restore the pre-init state. The owner has explicitly
forbidden this removal.

---

## 3. PROJECT-LOCAL INSTRUCTIONS — PROVENANCE AND STATUS

Owner ruling: do not overwrite these files. Their current contents remain
project-local instructions unless contradicted by the explicit owner ruling.

### AGENTS.md — project-local

    Provenance: created during the earlier project REGISTRATION phase, before
                this goal. Authored under the registration-only mandate.
    Content:    "project goal and use case await user clarification... this
                phase only completed registration; registration itself does
                not authorize feature implementation, technology selection,
                dependency installation, or external service integration."

    Status after ruling:
        - The owner ruling EXPLICITLY authorizes normal MC0->MC5 implementation
          inside MODEL_CACHE_REPO. That supersedes the registration-only
          restriction for THIS repository and THIS goal.
        - Rule 4 (no secrets / no real .env / no private data in repo or
          conversation) REMAINS IN FORCE and is reinforced by the MC0
          storage-privacy contract.
        - Rule 6 ("do not start product implementation before goals and
          acceptance criteria are determined") is now SATISFIED: the owner
          supplied the MC0-MC5 goal, gates, and acceptance criteria.
        - This file was NOT modified.

### PROJECT_GOALS.md — project-local

    Provenance: created during the registration phase, before this goal.
    Content:    registration-phase scope; explicitly lists "does not implement
                features, does not select a technology stack or cache backend,
                does not install dependencies, does not connect to models or
                external services, does not initialize or write Git, does not
                publish the project."
    Status after ruling:
        - The owner ruling supersedes every clause relied upon above that would
          conflict with MC0->MC5 implementation in this repository.
        - The ruling's Git authorization supersedes the "does not initialize or
          write Git" clause.
        - This file was NOT modified.
        - Superseding scope for this goal is captured in this document and in
          the MC0 stage documents, rather than by rewriting the registration
          artifact.

### README.md — project-local

    Provenance: registration phase. States goals, tech stack, and validation
    method are all undetermined, and that the project is Sandbox-classified.
    Status: NOT modified. Its "pending clarification" statements are now
    superseded for this goal by the owner ruling; the registration record is
    preserved rather than rewritten.

### .gitignore / .gitattributes / .zcodeignore

    Provenance: registration phase. Pre-existing tool-generated ignore files.
    Relevant observation: `.gitignore` already ignores `*.db`, `*.sqlite`,
    `*.sqlite3`, `*.log`, `.env*`, `__pycache__/`, `.pytest_cache/`.
    Consequence for MC2/MC3: SQLite cache databases are ALREADY ignored by the
    repository ignore rules. This is consistent with the MC0 storage-privacy
    contract (no committed cache artifacts) and requires no modification.
    Status: NOT modified.

---

## 4. GIT IDENTITY — REPOSITORY-LOCAL ONLY

Configured with `git config --local` in MODEL_CACHE_REPO:

    user.name  = Zonghe Model Cache Builder
    user.email = zonghe-model-cache@local.invalid

NOT configured globally. Verified: the global Git configuration contains no
`user.name` and no `user.email` entry.

Meaning: this identity asserts that the AUTONOMOUS BUILDER authored the local
engineering checkpoint. It is deliberately NOT the owner's personal identity
and must never be used to imply owner authorship of a commit.

Git operations authorized in MODEL_CACHE_REPO:
    AUTHORIZED:     local checkpoint commits (MC0->MC5).
    NOT AUTHORIZED: push, remote creation, merge, rebase, amend.
    NOT AUTHORIZED: tag (unless separately authorized).

---

## 5. OWNER RULING — Q1 RUNTIME FRONTIER (DECISION b)

Decision: do NOT design MC0 against the current dirty Runtime working tree.
The provider boundary is moving and contains uncommitted changes in
load-bearing files. The active Runtime/UI writer must finish or explicitly
checkpoint those changes first.

Binding rules:
    1. Do not stash, reset, or clean another writer's work.
    2. Do not create a snapshot commit on the writer's behalf.
    3. Wait until the Runtime owner produces a clean committed frontier.
    4. Then re-measure HEAD, tracked/untracked state, active writers, and
       provider-boundary file digests.
    5. MC0's provider census and key-material contract must bind to THAT clean
       committed Runtime frontier.

Blocker classification:

    RUNTIME_INTEGRATION_BOUNDARY_GAP = WAITING_FOR_CLEAN_RUNTIME_FRONTIER

This is a MEASUREMENT-PRECONDITION blocker, not an architecture defect in
Zonghe. Cache-key semantics must never be frozen against uncommitted provider
code.

---

## 6. OWNER RULING — Q3 RUNTIME BASELINE TESTING

MC0 remains a READ-ONLY Runtime measurement phase.

    MC0_RUNTIME_FULL_SUITE              = NOT_REQUIRED
    MC0_RUNTIME_PROVIDER_BASELINE       = REQUIRED
    MC4_RUNTIME_FULL_BASELINE           = REQUIRED_BEFORE_WRITE
    MC5_RUNTIME_FULL_QUALIFICATION      = REQUIRED

Rationale: MC0 defines the cache contract; it does not qualify the entire
Runtime product. Coupling MC0 to unrelated Desktop/UI churn would make cache
architecture depend on unrelated product movement.

MC0 must still establish a TARGETED provider-boundary test baseline against the
clean committed Runtime frontier, covering at minimum: provider request
contract, response contract, transport, tool-call / structured-output encoding,
provider capability, and any tests directly covering model identity,
temperature/top_p/seed, reasoning configuration, response format/schema,
tools/tool_choice, streaming, usage accounting, and retry semantics.

If no test exists for a load-bearing field, the coverage gap must be RECORDED
in MC0-KEY-MATERIAL.md. Confidence must not be invented.

---

## 7. PERMITTED WORK WHILE THE RUNTIME FRONTIER IS DIRTY

MAY proceed (all strictly inside MODEL_CACHE_REPO, none depending on the
unresolved Runtime provider census):

    - inspect and ratify project-local AGENTS.md / PROJECT_GOALS.md;
    - configure repo-local Git identity;
    - create a minimal docs-only MC0 skeleton;
    - write threat-model structure;
    - write exact-cache invariants that are independent of provider field names;
    - record the current blocker and the owner rulings.

MAY NOT yet freeze (these require the clean Runtime frontier):

    - ModelRequest canonical schema;
    - key-material field set;
    - provider disposition table;
    - streaming policy;
    - Runtime adapter interface;
    - provider-specific cacheability.

MC1 implementation must NOT begin before MC0 is fully closed.

---

## 8. AUTHORITY BOUNDARY — REAFFIRMED

    CORE_REPO is READ-ONLY for the entire goal.
    No Core change is authorized by this ruling.
    Cache state must never become an authority input.
    A cache HIT must never create Observation, EvidenceRecord, Criterion,
    AcceptanceEvent, authority revision, or DONE.

CACHE HIT != EVIDENCE != VERIFICATION != PASS != DONE

---

## 9. RESPONSIVE ACCURACY NOTE

This document is bound to the measurements taken at the time of writing.
Runtime HEAD and file digests below are recorded as the DIRTY-TREE state that
triggered the blocker. They are EVIDENCE OF THE BLOCKER, and are explicitly NOT
the authoritative MC0 census. The authoritative census must be re-derived from
scratch against the future clean committed frontier.

See docs/MC0-BLOCKER-STATE.json for the machine-readable record.
