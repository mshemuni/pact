"""The guide for connectors (#122): both languages say the same, and its code is the example's."""

import ast
import importlib
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from pardus_connector.connectors import Connector

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "pardus-connector-campus"
GUIDES = {"en": ROOT / "docs" / "connectors.md", "tr": ROOT / "docs" / "connectors.tr.md"}

BLOCK = re.compile(r"^```(\w+)(?: (\S+))?\n(.*?)^```$", re.MULTILINE | re.DOTALL)
NAME = re.compile(r"`([^`\n]+)`")


def text(language):
    return GUIDES[language].read_text(encoding="utf-8")


def blocks(language):
    """Each code block: its language, the example's file it is from, and the code."""
    return BLOCK.findall(text(language))


def prose(language):
    return BLOCK.sub("", text(language))


def headings(language):
    return re.findall(r"^(#+) (.+)$", prose(language), re.MULTILINE)


def anchor(heading):
    """The name GitHub gives a heading in links."""
    return re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")


def test_both_languages_have_the_same_sections():
    assert [level for level, _ in headings("en")] == [level for level, _ in headings("tr")]
    assert len(headings("en")) > 10


def test_both_languages_have_the_same_code():
    assert blocks("en") == blocks("tr")


def test_both_languages_explain_the_same_names():
    """Section by section: what is in code style is never translated."""
    sections = [[set(NAME.findall(part)) for part in re.split(r"^#+ .+$", prose(language), flags=re.MULTILINE)] for language in GUIDES]
    for (_, heading), english, turkish in zip([("", "the beginning"), *headings("en")], *sections, strict=True):
        assert english == turkish, heading


def test_the_code_is_in_the_example():
    shown = [(file, code) for _, file, code in blocks("en") if file]
    assert len(shown) > 8
    for file, code in shown:
        assert code in (EXAMPLE / file).read_text(encoding="utf-8"), f"{file} has no longer:\n{code}"


@pytest.mark.parametrize("language", GUIDES)
def test_links(language):
    links = re.findall(r"\]\(([^)]+)\)", prose(language))
    anchors = {anchor(heading) for _, heading in headings(language)}
    assert links
    for link in links:
        if link.startswith("#"):
            assert link[1:] in anchors, link
        else:
            assert (GUIDES[language].parent / link).exists(), link


def test_what_connectors_may_use_exists():
    rows = re.findall(r"^\| `(pardus_connector[\w.]*)` \| (.+) \|$", text("en"), re.MULTILINE)
    assert len(rows) == 4
    allowed = {(module, name) for module, names in rows for name in NAME.findall(names)}
    for module, name in allowed:
        assert hasattr(importlib.import_module(module), name), f"{module}.{name}"
    last = text("en").split("## Names you can use")[1]
    of_connector = {name for line in last.splitlines() if line.startswith(("- the", "Only use, but")) for name in NAME.findall(line)}
    assert len(of_connector) == 16
    for name in of_connector:
        assert hasattr(Connector, name) or name in Connector.__annotations__, name
    # The example keeps to them.
    used = {
        (node.module, name.name)
        for path in EXAMPLE.rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.ImportFrom) and node.module.startswith("pardus_connector")
        for name in node.names
    }
    assert used and used <= allowed


def test_the_example_depends_on_this_version():
    """Its package names the versions it was tested with (Q99), so it has to follow pardus-connector's."""
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    major, minor, *_ = (int(part) for part in version.split("."))
    control = (EXAMPLE / "debian" / "control").read_text()
    assert f" pardus-connector (>= {major}.{minor}.0),\n pardus-connector (<< {major}.{minor + 1}),\n" in control


def test_the_examples_package_says_that_it_brings_connectors():
    ours = (ROOT / "debian" / "pardus-connector.triggers").read_text().split("\n")
    theirs = (EXAMPLE / "debian" / "pardus-connector-campus.triggers").read_text().split("\n")
    (listens,) = [line.split()[1] for line in ours if line.startswith("interest")]
    (says,) = [line.split()[1] for line in theirs if line.startswith("activate")]
    assert listens == says


def test_the_examples_texts_are_translated():
    marked = {
        ast.literal_eval(node.args[0])
        for path in (EXAMPLE / "src").rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "N_"
    }
    po = (EXAMPLE / "po" / "tr.po").read_text(encoding="utf-8")
    pairs = dict(re.findall(r'^msgid "(.+)"\nmsgstr "(.*)"$', po, re.MULTILINE))
    assert marked == set(pairs)
    for english, turkish in pairs.items():
        assert turkish and set(re.findall(r"{\w+}", english)) == set(re.findall(r"{\w+}", turkish)), english


def test_the_examples_own_tests_pass(tmp_path):
    """Installed as the guide says, but without pip: only its entry points are needed to be found."""
    info = tmp_path / "pardus_connector_campus-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: pardus-connector-campus\nVersion: 1.0\n")
    project = tomllib.loads((EXAMPLE / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    ((group, points),) = project["entry-points"].items()
    (info / "entry_points.txt").write_text(f"[{group}]\n" + "".join(f"{name} = {place}\n" for name, place in points.items()))
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", EXAMPLE, EXAMPLE / "tests"],
        env={"PYTHONPATH": f"{EXAMPLE / 'src'}:{tmp_path}:{ROOT / 'src'}", "PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, cwd=tmp_path,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
