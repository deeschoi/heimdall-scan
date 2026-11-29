"""`heimdall --version` prints the title banner."""

import json
import re
from pathlib import Path

from click.testing import CliRunner

from heimdall import __version__
from heimdall.cli import main
from heimdall.report import render


def test_version_banner():
    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "/_/ /_/\\___/_/_/ /_/ /_/\\__,_/\\__,_/_/_/" in result.output
    assert f"v{__version__}" in result.output
    assert result.output.rstrip().endswith("github.com/deeschoi")
    # The author line is the first column, under the left edge of the wordmark.
    assert "\ngithub.com/deeschoi" in result.output


def test_version_is_the_same_everywhere():
    pyproject = Path(__file__).parent.parent.joinpath("pyproject.toml").read_text()
    assert re.search(r'^version = "(.+)"', pyproject, re.M).group(1) == __version__
    assert json.loads(render("json", []))["version"] == __version__
    assert json.loads(render("sarif", []))["runs"][0]["tool"]["driver"]["version"] == __version__
