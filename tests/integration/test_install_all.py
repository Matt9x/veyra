import shutil
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("mode", [[], ["--wheel"]], ids=["editable", "wheel"])
def test_install_all_reports_missing_local_sources_before_pip(tmp_path, mode):
    source = Path(__file__).resolve().parents[2] / "scripts" / "install_all.py"
    script = tmp_path / "scripts" / source.name
    script.parent.mkdir()
    shutil.copyfile(source, script)

    result = subprocess.run(
        [sys.executable, script, *mode], capture_output=True, text=True, timeout=15, check=False
    )

    assert result.returncode != 0
    assert "packages/core/pyproject.toml" in result.stderr
    assert "[install-editable]" not in result.stdout
    assert "[build-wheel]" not in result.stdout
