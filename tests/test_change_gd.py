"""`code-guardian change` on GDScript (P239 S3d, amendment 1): funcs, imports, top-level declarations and the change.* codes on
`.gd`, the GDScript cross-file exemptions, and the secret scan on Godot files. Fixed before / after pairs, run through the command."""
import json
import subprocess
import sys


def run(*args):
    return subprocess.run([sys.executable, "-m", "code_guardian", *args], capture_output=True, text=True, timeout=120)


def change_dirs(tmp_path, files_before, files_after):
    b, a = tmp_path / "before", tmp_path / "after"
    for root, files in ((b, files_before), (a, files_after)):
        root.mkdir(parents=True, exist_ok=True)
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
    proc = run("change", str(b), str(a), "--json")
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def gd(tmp_path, before, after):
    rep = change_dirs(tmp_path, {} if before is None else {"x.gd": before}, {"x.gd": after})
    assert [f["path"] for f in rep["files"]] == ["x.gd"], rep["files"]
    return rep["files"][0]


def codes(f, code=None):
    return sorted((i["code"], i["name"]) for i in f["introduced"] if code is None or i["code"] == code)


BASE = 'extends Node\n@export var speed: int = 1\nsignal hit(a)\n\n\nfunc go(x):\n\treturn x\n'


def test_funcs_added_removed_signature(tmp_path):
    f = gd(tmp_path, BASE + "\n\nfunc gone():\n\tpass\n", BASE.replace("func go(x):", "func go(x, y):") + "\n\nfunc _new():\n\tprint(1)\n")
    assert f["defs"]["added"] == ["_new"] and f["defs"]["removed"] == ["gone"] and f["defs"]["signature_changed"] == ["go"]


def test_imports_extends_class_name_preload(tmp_path):
    f = gd(tmp_path, BASE, 'class_name Hero\n' + BASE.replace("extends Node", "extends Node2D") + 'const P = preload("res://p.gd")\n')
    assert f["imports"]["added"] == ['class_name Hero', 'extends Node2D', 'preload("res://p.gd")']
    assert f["imports"]["removed"] == ["extends Node"]


def test_export_type_change_and_signal_args_are_changed(tmp_path):
    f = gd(tmp_path, BASE, BASE.replace("speed: int", "speed: float").replace("hit(a)", "hit(a, b)"))
    assert f["top_level"]["changed"] == ["signal hit", "speed"] and f["top_level"]["added"] == [] and f["top_level"]["removed"] == []


def test_export_and_signal_rename(tmp_path):
    f = gd(tmp_path, BASE, BASE.replace("var speed", "var pace").replace("signal hit", "signal hurt"))
    assert f["top_level"]["removed"] == ["signal hit", "speed"] and f["top_level"]["added"] == ["pace", "signal hurt"]


def test_unused_def_positive_and_engine_callbacks(tmp_path):
    after = BASE + "\n\nfunc lonely():\n\tprint(1)\n\n\nfunc _ready():\n\tpass\n\n\nfunc _on_x_pressed():\n\tprint(2)\n"
    assert codes(gd(tmp_path, BASE, after), "change.unused_def") == [("change.unused_def", "lonely")]


def test_unused_def_quiet_in_class_name_file(tmp_path):
    after = "class_name Hero\n" + BASE + "\n\nfunc lonely():\n\tprint(1)\n"
    assert codes(gd(tmp_path, "class_name Hero\n" + BASE, after), "change.unused_def") == []


def test_unused_def_quiet_for_an_autoload(tmp_path):
    godot = '[autoload]\nBus="*res://scripts/bus.gd"\n'
    after = BASE + "\n\nfunc lonely():\n\tprint(1)\n"
    rep = change_dirs(tmp_path, {"project.godot": godot, "scripts/bus.gd": BASE}, {"project.godot": godot, "scripts/bus.gd": after})
    f = [x for x in rep["files"] if x["path"] == "scripts/bus.gd"][0]
    assert codes(f, "change.unused_def") == []


def test_unused_preload(tmp_path):
    f = gd(tmp_path, BASE, BASE + 'const A = preload("res://a.png")\nconst B = preload("res://b.png")\n\n\nfunc _ready():\n\tprint(A)\n')
    assert codes(f, "change.unused_import") == [("change.unused_import", "B")]


def test_unreachable(tmp_path):
    f = gd(tmp_path, BASE, BASE + "\tprint(x)\n")
    assert codes(f, "change.unreachable") == [("change.unreachable", "go")]
    f = gd(tmp_path / "n", BASE, BASE.replace("\treturn x", "\tprint(x)\n\treturn x"))
    assert codes(f, "change.unreachable") == []


def test_todo_stub(tmp_path):
    f = gd(tmp_path, BASE, BASE + "\n\nfunc _later():\n\tpass\n")
    assert codes(f, "change.todo_stub") == [("change.todo_stub", "_later")]
    f = gd(tmp_path / "n", BASE, BASE + "\n\nfunc _done():\n\treturn 1\n")
    assert codes(f, "change.todo_stub") == []


def test_commented_code(tmp_path):
    f = gd(tmp_path, BASE, BASE + "\t# var y = 2\n")
    assert codes(f, "change.commented_code") == [("change.commented_code", "<comment>")]
    f = gd(tmp_path / "n", BASE, BASE + "\t# just a note here\n\t## var doc = 1\n")
    assert codes(f, "change.commented_code") == []


def dangerous(tmp_path, line):
    return codes(gd(tmp_path, BASE, BASE.replace("\treturn x", "\t%s\n\treturn x" % line)), "change.dangerous_call")


def test_dangerous_call_flagged(tmp_path):
    assert dangerous(tmp_path / "a", 'OS.execute("ls", [])') == [("change.dangerous_call", "OS.execute")]
    assert dangerous(tmp_path / "b", "var r = load(x)") == [("change.dangerous_call", "load")]
    assert dangerous(tmp_path / "c", "var f = FileAccess.open(x, FileAccess.WRITE)") == [("change.dangerous_call", "FileAccess.open")]


def test_dangerous_call_not_flagged(tmp_path):
    assert dangerous(tmp_path / "a", 'var r = load("res://x.tscn")') == []
    assert dangerous(tmp_path / "b", 'var f = FileAccess.open("user://save.dat", FileAccess.WRITE)') == []
    assert dangerous(tmp_path / "c", "var f = FileAccess.open(x, FileAccess.READ)") == []


def secrets(tmp_path, name, text):
    root = tmp_path / "proj"
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    rep = json.loads(run("scan", str(root), "--json").stdout)
    return [f["code"] for f in rep["findings"] if f["code"].startswith("secret.")]


KEY = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


def test_secret_in_gd(tmp_path):
    assert "secret.key" in secrets(tmp_path, "a.gd", 'var k = "%s"\n' % KEY)


def test_secret_in_project_godot(tmp_path):
    assert "secret.key" in secrets(tmp_path, "project.godot", '[application]\nconfig/key="%s"\n' % KEY)


def test_keystore_password_in_export_presets(tmp_path):
    text = '[preset.0.options]\nkeystore/release_user="me"\nkeystore/release_password="Xk9mQ2vL7pR4wZt8"\n'
    assert "secret.key" in secrets(tmp_path, "export_presets.cfg", text)


def test_empty_keystore_password_is_quiet(tmp_path):
    text = '[preset.0.options]\nkeystore/release_password=""\n'
    assert secrets(tmp_path, "export_presets.cfg", text) == []


def test_python_and_js_unchanged_by_gd(tmp_path):
    rep = change_dirs(tmp_path, {"m.py": "X = 1\n", "x.gd": BASE}, {"m.py": "X = 1\n", "x.gd": BASE + "\n\nfunc _n():\n\tpass\n"})
    assert [f["path"] for f in rep["files"]] == ["x.gd"]
