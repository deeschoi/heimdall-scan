from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def test_scan_workflow_runs_steps_with_pipefail():
    # Without an explicit `shell: bash`, GitHub runs `bash -e {0}` (no pipefail) and `| tee` swallows eval's exit 2.
    wf = yaml.safe_load((ROOT / ".github/workflows/scan.yml").read_text())
    assert wf["defaults"]["run"]["shell"] == "bash"
