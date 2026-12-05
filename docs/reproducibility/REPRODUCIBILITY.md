# Reproducibility Guide

Every test suite, live ABI check, example script, and the flagship 2x2 reliability study in
Veyra is **100% deterministic and offline** (Python >=3.12, zero network calls, zero LLM API keys).

## 1. Environment Setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install pydantic>=2.0,<3.0 jsonschema>=4.20 pytest>=8.0 setuptools>=68 wheel
python scripts/install_all.py
```

### Non-Editable Wheel Mode (Packaging Verification)

To verify that all 9 packages run cleanly outside the source tree without editable `.pth`
links:

```bash
python scripts/install_all.py --wheel
cd /tmp
veyra info
veyra doctor
veyra demo
```

## 2. Verification Entrypoints

```bash
# Quick cross-package diagnostics & ZR-ABI/0.5 digest verification
veyra info
veyra doctor

# Fast CI suite (all standalone modules + Core + Runtime structural & unit + integration)
python scripts/test_all.py --fast

# Full default suite (also includes Runtime <-> Core live subprocess seam + ModelCache compatibility)
python scripts/test_all.py

# Include all remaining 143 heavy Runtime E2E / HTTP / subprocess batches
python scripts/test_all.py --full-runtime

# Automated open-source hygiene & boundary audit
python scripts/audit_oss_hygiene.py
```

## 3. Reproducing the Flagship 2x2 Study

```bash
python experiments/reliability_study/run_study.py
# Or test bit-exact reproducibility into separate output directories:
veyra demo --out /tmp/veyra-run-1
veyra demo --out /tmp/veyra-run-2
diff -u /tmp/veyra-run-1/results.json /tmp/veyra-run-2/results.json
diff -u /tmp/veyra-run-1/summary.md /tmp/veyra-run-2/summary.md
```

Note that `preregistration.json` records a wall-clock creation timestamp from
`veritasbench.preregistration.create_registration`; `results.json` and `summary.md` are
byte-identical across runs.

## 4. Platform Notes

- **Windows**: `scripts/test_all.py` enforces `PYTHONUTF8=1` and `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`
  to guard against legacy codepage issues and third-party pytest plugin interference.
- **Line Endings**: `.gitattributes` enforces LF across Python, Markdown, JSON, YAML, and TOML
  files so SHA-256 content hashes match identically across Windows and Linux.
