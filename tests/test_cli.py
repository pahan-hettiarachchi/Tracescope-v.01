from scripts.make_demo import create
from tracescope.cli import main


def test_cli(tmp_path):
    source = tmp_path / "History"
    create(source)
    assert main(["analyze", "--history", str(source), "--output", str(tmp_path / "a.html"), "--json", str(tmp_path / "a.json")]) == 0
    assert (tmp_path / "a.html").exists()
    assert (tmp_path / "a.json").exists()


def test_missing_file(tmp_path):
    assert main(["analyze", "--history", str(tmp_path / "missing")]) == 1
