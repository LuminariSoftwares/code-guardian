"""change -- code-guardian's `change` and `redact` commands: what one change did, file by file, and text with secrets masked (P239 S3a, S3d)."""
import difflib
import json
import os
import sys

SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", ".godot", ".import"})
JS_FLAVOUR = {".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "jsx", ".ts": "ts", ".tsx": "tsx"}
EMPTY = {"defs": {"added": [], "removed": [], "changed": [], "signature_changed": []}, "imports": {"added": [], "removed": []},
         "top_level": {"added": [], "removed": [], "changed": []}, "introduced": [], "parse_error": None}


def _default_readers():
    from . import change_py, change_gd
    from . import change_js as change_js_mod
    from . import jsts

    def py_reader(before_text, after_text, rel, adds, autoload):
        return change_py.compare(before_text, after_text, adds)

    def gd_reader(before_text, after_text, rel, adds, autoload):
        return change_gd.compare(before_text, after_text, adds, autoload)

    def js_reader(before_text, after_text, rel, adds, autoload):
        ext = os.path.splitext(rel)[1].lower()
        flavor = JS_FLAVOUR.get(ext, "js")
        return change_js_mod.compare(jsts.tokenize(before_text, flavor), jsts.tokenize(after_text, flavor))

    return {"py": py_reader, "js": js_reader, "gd": gd_reader}


def _default_redactor():
    from . import scanners
    return scanners.redact


def _version():
    from . import __version__
    return __version__


def lang_of(path) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".py":
        return "py"
    if ext in JS_FLAVOUR:
        return "js"
    if ext == ".gd":
        return "gd"
    return "other"


def read_text(path) -> str or None:
    if path is None:
        return None
    try:
        if not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return None


def collect(before, after):
    # Normalize to absolute paths
    before = os.path.abspath(before) if before else None
    after = os.path.abspath(after) if after else None

    # Case: after is a file
    if after and os.path.isfile(after):
        if before and os.path.isfile(before):
            rel = os.path.basename(after)
            return [(rel, before, after)]
        else:
            rel = os.path.basename(after)
            return [(rel, None, after)]

    # Case: after does not exist and before is a file
    if before and os.path.isfile(before) and (not after or not os.path.exists(after)):
        rel = os.path.basename(before)
        return [(rel, before, None)]

    # Case: both are folders
    if after and os.path.isdir(after):
        files = []
        before_is_dir = before and os.path.isdir(before)

        def walk_tree(root, prefix=''):
            result = []
            for dirpath, dirnames, filenames in os.walk(root):
                # Filter out SKIP_DIRS in-place
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                rel_dir = os.path.relpath(dirpath, root)
                rel_dir = rel_dir.replace(os.sep, "/") if rel_dir != "." else ""
                for fname in filenames:
                    full_path = os.path.join(dirpath, fname)
                    rel_path = os.path.join(rel_dir, fname).replace(os.sep, "/") if rel_dir else fname
                    result.append((rel_path, full_path))
            return result

        after_files = {rel: path for rel, path in walk_tree(after)}
        before_files = {rel: path for rel, path in walk_tree(before)} if before_is_dir else {}

        all_rels = sorted(set(after_files.keys()) | set(before_files.keys()))

        for rel in all_rels:
            b_path = before_files.get(rel)
            a_path = after_files.get(rel)
            files.append((rel, b_path, a_path))

        return files

    # Case: after is not a file or folder, and before is a file (already handled above),
    # or other edge cases: return empty list
    return []


def autoload_files(root):
    result = set()
    if root is None or not os.path.isdir(root):
        return result

    project_path = os.path.join(root, "project.godot")
    if not os.path.isfile(project_path):
        return result

    try:
        with open(project_path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except Exception:
        return result

    in_autoload = False
    for line in content.splitlines():
        line = line.strip()
        if line == "[autoload]":
            in_autoload = True
            continue
        if in_autoload and line.startswith("[") and line.endswith("]"):
            in_autoload = False
            continue
        if in_autoload and "=" in line:
            key_val = line.split("=", 1)
            if len(key_val) == 2:
                value = key_val[1].strip().strip('"').strip("'")
                if value.startswith("*"):
                    value = value[1:]
                if value.startswith("res://"):
                    value = value[6:]
                if value:
                    result.add(value)

    return result


def line_counts(before_text, after_text):
    b_lines = before_text.splitlines() if before_text is not None else []
    a_lines = after_text.splitlines() if after_text is not None else []

    matcher = difflib.SequenceMatcher(None, b_lines, a_lines, autojunk=False)
    added = 0
    removed = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "replace":
            added += j2 - j1
            removed += i2 - i1
        elif tag == "insert":
            added += j2 - j1
        elif tag == "delete":
            removed += i2 - i1

    return {"added": added, "removed": removed}


def file_report(rel, before_text, after_text, adds=(), autoload=False, readers=None):
    if readers is None:
        readers = _default_readers()

    if before_text is None and after_text is None:
        return None

    if before_text is not None and after_text is not None and before_text == after_text:
        return None

    if before_text is None:
        status = "added"
    elif after_text is None:
        status = "removed"
    else:
        status = "modified"

    lang = lang_of(rel)

    r = json.loads(json.dumps(EMPTY))
    if lang in readers:
        try:
            r = readers[lang](before_text or "", after_text or "", rel, adds, autoload)
        except Exception:
            r = json.loads(json.dumps(EMPTY))
            r["parse_error"] = "parse error"

    lines = line_counts(before_text, after_text)
    return {
        "path": rel,
        "status": status,
        "lines": lines,
        "defs": r["defs"],
        "imports": r["imports"],
        "top_level": r["top_level"],
        "introduced": r["introduced"]
    }


def outside(files, allow):
    allow_defs = set(allow.get("defs", []))
    allow_imports = set(allow.get("imports", []))
    allow_constants = set(allow.get("constants", []))
    allow_files = set(allow.get("files", []))

    result = []

    for f in files:
        path = f["path"]
        basename = os.path.basename(path)

        if allow_files and path not in allow_files and basename not in allow_files:
            result.append({"path": path, "kind": "file", "name": path, "line": None})

        for kind in ["added", "removed", "changed"]:
            for name in f["defs"].get(kind, []):
                parts = name.split(".", 1)
                allowed = (name in allow_defs)
                if not allowed and len(parts) == 2:
                    allowed = (parts[0] in allow_defs)
                if not allowed:
                    result.append({"path": path, "kind": "def", "name": name, "line": None})

        for kind in ["added", "removed"]:
            for name in f["imports"].get(kind, []):
                if name not in allow_imports:
                    result.append({"path": path, "kind": "import", "name": name, "line": None})

        for kind in ["added", "removed", "changed"]:
            for name in f["top_level"].get(kind, []):
                if name not in allow_constants:
                    result.append({"path": path, "kind": "constant", "name": name, "line": None})

    seen = set()
    unique = []
    for item in result:
        key = (item["path"], item["kind"], item["name"])
        if key not in seen:
            seen.add(key)
            unique.append(item)

    return sorted(unique, key=lambda x: (x["path"], x["kind"], x["name"]))


def change(before, after, allow=None, adds=(), readers=None, version=None):
    if readers is None:
        readers = _default_readers()
    if version is None:
        version = _version()

    autoload = autoload_files(after) | autoload_files(before)

    items = collect(before, after)
    files = []
    for rel, b_path, a_path in items:
        b_text = read_text(b_path)
        a_text = read_text(a_path)
        rep = file_report(rel, b_text, a_text, adds, rel in autoload, readers)
        if rep is not None:
            files.append(rep)

    result = {
        "tool": "code-guardian",
        "version": version,
        "kind": "change",
        "files": files,
        "allow": {
            "given": allow is not None,
            "outside": outside(files, allow) if allow is not None else []
        }
    }
    return result


def render_text(rep):
    lines = []

    for f in rep["files"]:
        path = f["path"]
        status = f["status"]
        added = f["lines"]["added"]
        removed = f["lines"]["removed"]
        lines.append("%s %s +%d -%d" % (path, status, added, removed))

        for item in f["introduced"]:
            code = item.get("code", "")
            name = item.get("name", "")
            node = item.get("node", "")
            lines.append("  %s %s %s" % (code, name, node))

    if rep["allow"]["given"]:
        outs = rep["allow"]["outside"]
        lines.append("outside: %d" % len(outs))
        for item in outs:
            lines.append("  %s %s %s" % (item["kind"], item["path"], item["name"]))

    return "\n".join(lines)


def add_parsers(sub):
    change_parser = sub.add_parser("change", help="what one change did: defs, imports, top-level statements and what it introduced, file by file")
    change_parser.add_argument("before", help="path to before file or folder")
    change_parser.add_argument("after", help="path to after file or folder")
    change_parser.add_argument("--json", action="store_true", help="output in JSON format")
    change_parser.add_argument("--allow", metavar="FILE", help="path to allow JSON file")

    redact_parser = sub.add_parser("redact", help="print text with keys, secrets and email addresses masked")
    redact_parser.add_argument("files", nargs="*", help="files to redact")


def dispatch(args, out=print, stdin=None, readers=None, redactor=None, version=None):
    if getattr(args, "command", None) == "change":
        allow = None
        if getattr(args, "allow", None) is not None:
            try:
                with open(args.allow, "r", encoding="utf-8", errors="replace") as fh:
                    allow = json.load(fh)
                if not isinstance(allow, dict):
                    out("change: cannot read --allow %s" % args.allow)
                    return 2
            except Exception:
                out("change: cannot read --allow %s" % args.allow)
                return 2

        rep = change(args.before, args.after, allow, (), readers, version)
        if args.json:
            out(json.dumps(rep, indent=1, sort_keys=True))
        else:
            out(render_text(rep))
        return 0

    elif getattr(args, "command", None) == "redact":
        if redactor is None:
            redactor = _default_redactor()

        if not args.files:
            text = (stdin or sys.stdin).read()
            out(redactor(text))
        else:
            for f in args.files:
                text = read_text(f)
                if text is None:
                    out("redact: no such file %s" % f)
                    return 2
                out(redactor(text))
        return 0

    return None


def _selftest():
    import tempfile
    res = []

    def check(name, ok):
        print(("  ok   " if ok else "  FAIL ") + name)
        res.append(bool(ok))

    def fake(b, a, rel, adds, autoload):
        r = json.loads(json.dumps(EMPTY))
        if "def f" in a and "def f" not in b:
            r["defs"]["added"] = ["f"]
        return r

    rd = {"py": fake, "js": fake, "gd": fake}
    d = tempfile.mkdtemp(prefix="chg_")
    b, a = os.path.join(d, "b"), os.path.join(d, "a")
    for root, text in ((b, "x = 1\n"), (a, "x = 1\n\ndef f():\n    pass\n")):
        os.makedirs(root)
        with open(os.path.join(root, "m.py"), "w", encoding="utf-8") as fh:
            fh.write(text)
        with open(os.path.join(root, "same.txt"), "w", encoding="utf-8") as fh:
            fh.write("same\n")
    rep = change(b, a, readers=rd, version="9")
    check("one_changed_file", [f["path"] for f in rep["files"]] == ["m.py"] and rep["files"][0]["status"] == "modified")
    check("lines", rep["files"][0]["lines"] == {"added": 3, "removed": 0})
    check("allow_outside", change(b, a, {"defs": []}, readers=rd, version="9")["allow"]["outside"]
          == [{"path": "m.py", "kind": "def", "name": "f", "line": None}])
    check("allow_names_it", change(b, a, {"defs": ["f"]}, readers=rd, version="9")["allow"]["outside"] == [])
    check("lang", [lang_of(p) for p in ("a.py", "b.TSX", "c.gd", "d.md")] == ["py", "js", "gd", "other"])
    check("text", render_text(rep).splitlines()[0] == "m.py modified +3 -0")
    n, p = len(res), sum(res)
    print("change selftest: %d checks, %d passed, %d failed" % (n, p, n - p))
    return 0 if p == n else 1


if __name__ == "__main__":
    sys.exit(_selftest())

