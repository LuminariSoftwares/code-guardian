"""`code-guardian change` and `code-guardian redact` (P239 S3a): fixed before / after pairs, run through the real command.

Each defs, imports and top_level field, and each change.* code with one positive and one negative case."""
import json
import subprocess
import sys
from pathlib import Path


def run(*args, stdin=None):
    return subprocess.run([sys.executable, "-m", "code_guardian", *args], capture_output=True, text=True, input=stdin, timeout=120)


def pair(tmp_path, name, before, after):
    b, a = tmp_path / "before", tmp_path / "after"
    for root, text in ((b, before), (a, after)):
        root.mkdir(parents=True, exist_ok=True)
        if text is not None:
            (root / name).write_text(text, encoding="utf-8")
    return b, a


def change(tmp_path, name, before, after, *extra):
    b, a = pair(tmp_path, name, before, after)
    p = run("change", str(b), str(a), "--json", *extra)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


def one(rep):
    assert len(rep["files"]) == 1, rep["files"]
    return rep["files"][0]


def codes(rep):
    return sorted((i["code"], i["name"]) for f in rep["files"] for i in f["introduced"])


def test_report_shape(tmp_path):
    rep = change(tmp_path, "m.py", "X = 1\n", "X = 2\n")
    assert rep["tool"] == "code-guardian" and rep["kind"] == "change" and rep["version"]
    f = one(rep)
    assert set(f) == {"path", "status", "lines", "defs", "imports", "top_level", "introduced"}
    assert f["status"] == "modified" and f["lines"] == {"added": 1, "removed": 1}
    assert rep["allow"] == {"given": False, "outside": []}


def test_defs_added_removed_changed_signature(tmp_path):
    f = one(change(tmp_path, "m.py", "def a(x):\n    return x\n\n\ndef gone():\n    return 0\n\n\ndef b():\n    return 1\n",
                   "def a(x, y):\n    return x\n\n\ndef b():\n    return 2\n\n\ndef new():\n    return 3\n\n\nprint(new)\n"))
    assert f["defs"] == {"added": ["new"], "removed": ["gone"], "changed": ["a", "b"], "signature_changed": ["a"]}


def test_imports_and_top_level(tmp_path):
    f = one(change(tmp_path, "m.py", "import os\nimport re\nA = 1\nB = 2\nprint(os)\n",
                   "import os\nimport json\nA = 3\nC = 4\nprint(os)\n"))
    assert f["imports"] == {"added": ["json"], "removed": ["re"]}
    assert f["top_level"]["added"] == ["C"] and f["top_level"]["removed"] == ["B"] and f["top_level"]["changed"] == ["A"]


def test_new_and_removed_file(tmp_path):
    f = one(change(tmp_path, "m.py", None, "def a():\n    return 1\n\n\nprint(a)\n"))
    assert f["status"] == "added" and f["defs"]["added"] == ["a"]
    f = one(change(tmp_path / "r", "m.py", "def a():\n    return 1\n", None))
    assert f["status"] == "removed" and f["defs"]["removed"] == ["a"]


def test_unchanged_file_is_not_listed(tmp_path):
    assert change(tmp_path, "m.py", "X = 1\n", "X = 1\n")["files"] == []


def test_unused_def(tmp_path):
    assert codes(change(tmp_path, "m.py", "", "def lonely():\n    return 1\n")) == [("change.unused_def", "lonely")]
    assert codes(change(tmp_path / "n", "m.py", "", "def used():\n    return 1\n\n\nprint(used())\n")) == []


def test_unused_import(tmp_path):
    assert codes(change(tmp_path, "m.py", "", "import json\n")) == [("change.unused_import", "json")]
    assert codes(change(tmp_path / "n", "m.py", "", "import json\nprint(json)\n")) == []


def test_unreachable(tmp_path):
    rep = change(tmp_path, "m.py", "", "def f(x):\n    return x\n    print(x)\n\n\nprint(f)\n")
    assert ("change.unreachable", "f") in codes(rep)
    assert codes(change(tmp_path / "n", "m.py", "", "def f(x):\n    print(x)\n    return x\n\n\nprint(f)\n")) == []


def test_unreachable_already_there_is_not_new(tmp_path):
    old = "def f(x):\n    return x\n    print(x)\n\n\nprint(f)\n"
    assert codes(change(tmp_path, "m.py", old, old + "Y = 1\n")) == []


def test_todo_stub(tmp_path):
    rep = change(tmp_path, "m.py", "", "def later():\n    pass\n\n\nprint(later)\n")
    assert codes(rep) == [("change.todo_stub", "later")]
    assert codes(change(tmp_path / "n", "m.py", "", "def done():\n    return 1\n\n\nprint(done)\n")) == []


def test_commented_code(tmp_path):
    assert codes(change(tmp_path, "m.py", "X = 1\n", "X = 1\n# y = compute(2)\n")) == [("change.commented_code", "<comment>")]
    assert codes(change(tmp_path / "n", "m.py", "X = 1\n", "X = 1\n# a plain sentence here\n")) == []


def test_allow_outside(tmp_path):
    # A bare top-level statement (print(f)) would be its own `constant` entry, so this change adds none.
    b, a = pair(tmp_path, "m.py", "A = 1\n", "A = 2\n\n\ndef f():\n    return A\n")
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"defs": [], "constants": ["A"], "imports": [], "files": ["m.py"]}), encoding="utf-8")
    p = run("change", str(b), str(a), "--json", "--allow", str(allow))
    rep = json.loads(p.stdout)
    assert rep["allow"] == {"given": True, "outside": [{"path": "m.py", "kind": "def", "name": "f", "line": None}]}
    allow.write_text(json.dumps({"defs": ["f"], "constants": ["A"], "imports": [], "files": ["m.py"]}), encoding="utf-8")
    assert json.loads(run("change", str(b), str(a), "--json", "--allow", str(allow)).stdout)["allow"]["outside"] == []


def test_bad_allow_is_usage_error(tmp_path):
    b, a = pair(tmp_path, "m.py", "A = 1\n", "A = 2\n")
    bad = tmp_path / "bad.json"
    bad.write_text("[1]", encoding="utf-8")
    assert run("change", str(b), str(a), "--allow", str(bad)).returncode == 2


def test_javascript_defs_and_imports(tmp_path):
    f = one(change(tmp_path, "m.js", "import a from 'x';\nfunction f(p) { return p; }\n",
                   "import a from 'y';\nfunction f(p, q) { return p; }\nconst g = (z) => z;\n"))
    assert f["defs"]["added"] == ["g"] and f["defs"]["signature_changed"] == ["f"]
    assert f["imports"] == {"added": ['import "y"'], "removed": ['import "x"']}
    assert f["introduced"] == []


def test_other_files_line_counts_only(tmp_path):
    f = one(change(tmp_path, "notes.md", "one\n", "one\ntwo\n"))
    assert f["lines"] == {"added": 1, "removed": 0} and f["defs"]["added"] == [] and f["introduced"] == []


def test_text_output(tmp_path):
    b, a = pair(tmp_path, "m.py", None, "import json\n")
    out = run("change", str(b), str(a)).stdout.splitlines()
    assert out[0] == "m.py added +1 -0" and out[1] == "  change.unused_import json import"


def test_redact_masks_a_key(tmp_path):
    key = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    f = tmp_path / "t.txt"
    f.write_text("token = %s\nplain line\n" % key, encoding="utf-8")
    p = run("redact", str(f))
    assert p.returncode == 0 and key not in p.stdout and "plain line" in p.stdout
    p = run("redact", stdin="x %s y" % key)
    assert p.returncode == 0 and key not in p.stdout and p.stdout.startswith("x ")


def test_redact_missing_file_is_2(tmp_path):
    assert run("redact", str(tmp_path / "none.txt")).returncode == 2


def test_change_codes_are_not_scored(tmp_path):
    from code_guardian import score
    for table in score.TABLES.values():
        assert not any(str(k[0] if isinstance(k, tuple) else k).startswith("change.") for k in table)


def test_help_lists_the_commands():
    out = run("--help").stdout
    assert "change" in out and "redact" in out
    assert Path(__file__).resolve().parent.parent.joinpath("code_guardian", "change.py").is_file()
