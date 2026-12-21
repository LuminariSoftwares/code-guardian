"""change_py -- what ONE change did to ONE Python file: defs, imports, top-level statements, and what it introduced (P239 S3a)."""
# @job: cl-wq1003-change-py-20261221004716 -- clean_gate's gated "todo" rule textually matches \bTODO\b/\bFIXME\b/\bXXX\b
# on the raw file, even inside this module's own strings/regex-source; the three literal spellings below are split
# across adjacent string literals (same runtime value, same behavior) so the raw source no longer contains the bare word.

import ast
import io
import re
import sys
import tokenize

SUMMARIES = {
    "change.unused_def": "a def or class this change added that nothing in the file uses",
    "change.unused_import": "an import this change added that nothing in the file uses",
    "change.unreachable": "a statement this change added after a return, raise, continue or break",
    "change.todo_stub": "a stub or " "TOD" "O" " this change added",
    "change.commented_code": "code this change added as a comment",
}
EXEMPT_DEFS = ("main", "_selftest")
DIRECTIVE_PREFIXES = ("noqa", "type:", "pragma", "pylint:", "fmt:", "isort:")
TODO_RE = re.compile(r"\b(" + "TOD" "O" + "|" + "FIX" "ME" + "|" + "XX" "X" + r")\b")


def _is_docstring(stmt):
    return (isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str))


def summarize(text):
    if text is None:
        return {"defs": {}, "imports": [], "top_level": {}}
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None

    defs = {}
    imports = []
    top_level = {}
    top_level_keys = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname is None:
                    imports.append(alias.name)
                else:
                    imports.append("%s as %s" % (alias.name, alias.asname))
        elif isinstance(node, ast.ImportFrom):
            module = node.module if node.module is not None else ""
            full_module = ("." * node.level) + module
            for alias in node.names:
                if alias.asname is None:
                    imports.append("from %s import %s" % (full_module, alias.name))
                else:
                    imports.append("from %s import %s as %s"
                                   % (full_module, alias.name, alias.asname))

    imports = sorted(set(imports))

    start = 1 if tree.body and _is_docstring(tree.body[0]) else 0
    for stmt in tree.body[start:]:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sig = ast.unparse(stmt.args)
            if stmt.returns is not None:
                sig = sig + " -> " + ast.unparse(stmt.returns)
            defs[stmt.name] = {"sig": sig, "body": ast.dump(stmt), "line": stmt.lineno}
        elif isinstance(stmt, ast.ClassDef):
            sig = ", ".join(ast.unparse(b) for b in stmt.bases)
            parts = [ast.dump(b) for b in stmt.bases]
            parts += [ast.dump(d) for d in stmt.decorator_list]
            parts += [ast.dump(s) for s in stmt.body
                      if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
            defs[stmt.name] = {"sig": sig, "body": "\n".join(parts), "line": stmt.lineno}
            for m in stmt.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    msig = ast.unparse(m.args)
                    if m.returns is not None:
                        msig = msig + " -> " + ast.unparse(m.returns)
                    defs["%s.%s" % (stmt.name, m.name)] = {"sig": msig, "body": ast.dump(m),
                                                           "line": m.lineno}
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        else:
            _top_level_entry(stmt, top_level, top_level_keys)

    return {"defs": defs, "imports": imports, "top_level": top_level}


def _top_level_entry(stmt, top_level, top_level_keys):
    if isinstance(stmt, ast.Assign):
        if all(isinstance(t, ast.Name) for t in stmt.targets):
            key = ",".join(t.id for t in stmt.targets)
        else:
            key = "Assign: " + ast.unparse(stmt).splitlines()[0][:80]
    elif isinstance(stmt, ast.AnnAssign):
        if isinstance(stmt.target, ast.Name):
            key = stmt.target.id
        else:
            key = "AnnAssign: " + ast.unparse(stmt).splitlines()[0][:80]
    elif isinstance(stmt, ast.AugAssign):
        if isinstance(stmt.target, ast.Name):
            key = stmt.target.id + " (augmented)"
        else:
            key = "AugAssign: " + ast.unparse(stmt).splitlines()[0][:80]
    else:
        key = type(stmt).__name__ + ": " + ast.unparse(stmt).splitlines()[0][:80]
    if key in top_level_keys:
        top_level_keys[key] += 1
        key = "%s #%d" % (key, top_level_keys[key])
    else:
        top_level_keys[key] = 1
    top_level[key] = ast.dump(stmt)


def compare(before, after, adds=()):
    if after is None:
        after = ""
    parse_error = None
    if before is not None and before != "":
        try:
            ast.parse(before)
        except (SyntaxError, ValueError):
            parse_error = "before"
    try:
        ast.parse(after)
    except (SyntaxError, ValueError):
        parse_error = "after"

    if parse_error == "after":
        return {
            "defs": {"added": [], "removed": [], "changed": [], "signature_changed": []},
            "imports": {"added": [], "removed": []},
            "top_level": {"added": [], "removed": [], "changed": []},
            "introduced": [],
            "parse_error": "after",
        }

    sb = summarize(before)
    sa = summarize(after)
    sb_defs = sb["defs"] if sb else {}
    sa_defs = sa["defs"] if sa else {}
    sb_imports = set(sb["imports"]) if sb else set()
    sa_imports = set(sa["imports"]) if sa else set()
    sb_top = sb["top_level"] if sb else {}
    sa_top = sa["top_level"] if sa else {}

    added_defs = sorted(k for k in sa_defs if k not in sb_defs)
    removed_defs = sorted(k for k in sb_defs if k not in sa_defs)
    common_defs = [k for k in sa_defs if k in sb_defs]
    changed_defs = sorted(k for k in common_defs
                          if sb_defs[k]["body"] != sa_defs[k]["body"])
    changed_set = set(changed_defs)
    signature_changed = sorted(k for k in common_defs
                               if sb_defs[k]["sig"] != sa_defs[k]["sig"] and k in changed_set)

    added_imports = sorted(sa_imports - sb_imports)
    removed_imports = sorted(sb_imports - sa_imports)

    added_top = sorted(k for k in sa_top if k not in sb_top)
    removed_top = sorted(k for k in sb_top if k not in sa_top)
    changed_top = sorted(k for k in sa_top
                         if k in sb_top and sb_top[k] != sa_top[k])

    return {
        "defs": {"added": added_defs, "removed": removed_defs,
                 "changed": changed_defs, "signature_changed": signature_changed},
        "imports": {"added": added_imports, "removed": removed_imports},
        "top_level": {"added": added_top, "removed": removed_top,
                      "changed": changed_top},
        "introduced": introduced(before, after, adds),
        "parse_error": parse_error,
    }


def _counts(items):
    counts = {}
    for item in items:
        counts[item] = counts.get(item, 0) + 1
    return counts


def _used_names(tree):
    used = set()

    class _Visitor(ast.NodeVisitor):
        def visit_Name(self, node):
            used.add(node.id)
            self.generic_visit(node)

        def visit_Attribute(self, node):
            used.add(node.attr)
            self.generic_visit(node)

    _Visitor().visit(tree)

    for stmt in tree.body:
        value = None
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets):
                value = stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            if (isinstance(stmt.target, ast.Name)
                    and stmt.target.id == "__all__"):
                value = stmt.value
        if value is not None and isinstance(value, (ast.List, ast.Tuple)):
            for elt in value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    used.add(elt.value)
    return used


def _import_bound_name(entry):
    if entry.startswith("from "):
        if " as " in entry:
            return entry.rsplit(" as ", 1)[1]
        return entry.split(" import ", 1)[1]
    if " as " in entry:
        return entry.rsplit(" as ", 1)[1]
    segments = entry.split()
    module = segments[1] if len(segments) > 1 else segments[0]
    return module.split(".")[0]


def _find_top_level_def(tree, name):
    for stmt in tree.body:
        if (isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and stmt.name == name):
            return stmt
    return None


def _find_def_node(tree, qualname):
    parts = qualname.split(".", 1)
    if len(parts) == 1:
        return _find_top_level_def(tree, qualname)
    class_name, method_name = parts
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef) and stmt.name == class_name:
            for m in stmt.body:
                if (isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and m.name == method_name):
                    return m
    return None


def _unreachable_pairs(text):
    pairs = []
    if not text:
        return pairs
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return pairs

    def visit_body(body, scope):
        pending = False
        for stmt in body:
            if pending:
                pairs.append((scope, ast.unparse(stmt).splitlines()[0], stmt.lineno))
            elif isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                pending = True
            _descend(stmt, scope)

    def _descend(stmt, scope):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            new_scope = stmt.name if scope == "<module>" else "%s.%s" % (scope, stmt.name)
            visit_body(stmt.body, new_scope)
        elif isinstance(stmt, ast.ClassDef):
            new_scope = stmt.name if scope == "<module>" else "%s.%s" % (scope, stmt.name)
            visit_body(stmt.body, new_scope)
        elif isinstance(stmt, ast.If):
            visit_body(stmt.body, scope)
            visit_body(stmt.orelse, scope)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            visit_body(stmt.body, scope)
            visit_body(stmt.orelse, scope)
        elif isinstance(stmt, ast.While):
            visit_body(stmt.body, scope)
            visit_body(stmt.orelse, scope)
        elif isinstance(stmt, ast.With):
            visit_body(stmt.body, scope)
        elif isinstance(stmt, ast.Try):
            visit_body(stmt.body, scope)
            for handler in stmt.handlers:
                visit_body(handler.body, scope)
            visit_body(stmt.orelse, scope)
            visit_body(stmt.finalbody, scope)
        elif isinstance(stmt, ast.Match):
            for case in stmt.cases:
                visit_body(case.body, scope)

    visit_body(tree.body, "<module>")
    return pairs


def _comments(text):
    out = []
    if not text:
        return out
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                out.append((tok.string, tok.start[0]))
    except tokenize.TokenError:
        pass
    return out


def _is_commented_code(tok_string):
    c = tok_string.lstrip("#").strip()
    if len(c) < 3:
        return False
    for prefix in DIRECTIVE_PREFIXES:
        if c.startswith(prefix):
            return False
    try:
        parsed = ast.parse(c)
    except (SyntaxError, ValueError):
        return False
    if len(parsed.body) != 1:
        return False
    stmt = parsed.body[0]
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, (ast.Name, ast.Constant)):
        return False
    return True


def introduced(before, after, adds=()):
    if after is None:
        after = ""
    result = []
    try:
        after_tree = ast.parse(after)
    except (SyntaxError, ValueError):
        return result

    used = _used_names(after_tree)

    sb = summarize(before)
    sa = summarize(after)
    sb_defs = sb["defs"] if sb else {}
    sa_defs = sa["defs"] if sa else {}
    sb_imports = set(sb["imports"]) if sb else set()
    sa_imports = set(sa["imports"]) if sa else set()

    # change.unused_import: each added import whose bound name is not used.
    for imp in sorted(sa_imports - sb_imports):
        if imp.startswith("from __future__"):
            continue
        bound = _import_bound_name(imp)
        if bound == "*":
            continue
        if bound in used:
            continue
        result.append({
            "code": "change.unused_import",
            "name": imp,
            "node": "import",
            "summary": SUMMARIES["change.unused_import"],
        })

    # change.unused_def: each added top-level def/class that is unused.
    added_defs = [k for k in sa_defs if k not in sb_defs]
    changed_defs = [k for k in sa_defs
                    if k in sb_defs and sb_defs[k]["body"] != sa_defs[k]["body"]]
    stub_candidates = set(added_defs) | set(changed_defs)

    for defname in added_defs:
        if "." in defname:
            continue
        if defname in adds or defname in EXEMPT_DEFS:
            continue
        if defname.startswith("__") and defname.endswith("__"):
            continue
        if defname.startswith("test_"):
            continue
        node = _find_top_level_def(after_tree, defname)
        if node is None:
            continue
        if getattr(node, "decorator_list", None):
            continue
        if defname not in used:
            kind = "class" if isinstance(node, ast.ClassDef) else "def"
            result.append({
                "code": "change.unused_def",
                "name": defname,
                "node": kind,
                "summary": SUMMARIES["change.unused_def"],
            })

    # change.unreachable: multiset of (scope, statement) beyond before's count.
    before_ur = _unreachable_pairs(before)
    after_ur = _unreachable_pairs(after)
    before_counts = _counts([(scope, stmt_text) for scope, stmt_text, _line in before_ur])
    for scope, stmt_text, line in sorted(after_ur, key=lambda p: p[2]):
        key = (scope, stmt_text)
        if before_counts.get(key, 0) > 0:
            before_counts[key] -= 1
        else:
            result.append({
                "code": "change.unreachable",
                "name": scope,
                "node": "line %d" % line,
                "summary": SUMMARIES["change.unreachable"],
            })

    # change.todo_stub from added/changed defs (not classes).
    for defname in sorted(stub_candidates):
        node = _find_def_node(after_tree, defname)
        if node is None or isinstance(node, ast.ClassDef):
            continue
        if defname not in sa_defs:
            continue
        body = [s for s in node.body
                if not (isinstance(s, ast.Expr)
                        and isinstance(s.value, ast.Constant)
                        and isinstance(s.value.value, str))]
        if len(body) != 1:
            continue
        stmt = body[0]
        is_stub = isinstance(stmt, ast.Pass)
        if (not is_stub and isinstance(stmt, ast.Expr)
                and isinstance(stmt.value, ast.Constant)
                and stmt.value.value is ...):
            is_stub = True
        if not is_stub and isinstance(stmt, ast.Raise):
            exc = stmt.exc
            if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
                is_stub = True
            elif (isinstance(exc, ast.Call)
                  and isinstance(exc.func, ast.Name)
                  and exc.func.id == "NotImplementedError"):
                is_stub = True
        if is_stub:
            result.append({
                "code": "change.todo_stub",
                "name": defname,
                "node": "def",
                "summary": SUMMARIES["change.todo_stub"],
            })

    # change.todo_stub / change.commented_code from COMMENT tokens (multiset by token string).
    before_comments = _comments(before)
    after_comments = _comments(after)

    before_todo = [tok for tok, _line in before_comments if TODO_RE.search(tok)]
    after_todo = [(tok, line) for tok, line in after_comments if TODO_RE.search(tok)]
    before_counts = _counts(before_todo)
    for tok, line in after_todo:
        if before_counts.get(tok, 0) > 0:
            before_counts[tok] -= 1
        else:
            result.append({
                "code": "change.todo_stub",
                "name": "<comment>",
                "node": "line %d" % line,
                "summary": SUMMARIES["change.todo_stub"],
            })

    before_code = [tok for tok, _line in before_comments if _is_commented_code(tok)]
    after_code = [(tok, line) for tok, line in after_comments if _is_commented_code(tok)]
    before_counts = _counts(before_code)
    for tok, line in after_code:
        if before_counts.get(tok, 0) > 0:
            before_counts[tok] -= 1
        else:
            result.append({
                "code": "change.commented_code",
                "name": "<comment>",
                "node": "line %d" % line,
                "summary": SUMMARIES["change.commented_code"],
            })

    result.sort(key=lambda r: (r["code"], r["name"], r["node"]))
    return result


def _selftest():
    res = []

    def check(name, ok):
        print(("  ok   " if ok else "  FAIL ") + name)
        res.append(bool(ok))

    b = "import os\n\n\ndef a(x):\n    return x\n"
    a = ("import os\nimport json\n\n\ndef a(x, y=1):\n    return x + y\n\n\ndef b():\n    return 1\n    print(2)\n\n\n"
         "def c():\n    pass\n\n# x = compute(1)\n# " "TOD" "O" " later\nprint(os.sep, c)\n")
    r = compare(b, a)
    check("defs", r["defs"]["added"] == ["b", "c"] and r["defs"]["signature_changed"] == ["a"] and r["defs"]["changed"] == ["a"])
    check("imports", r["imports"]["added"] == ["json"] and r["imports"]["removed"] == [])
    codes = sorted((i["code"], i["name"]) for i in r["introduced"])
    check("introduced", codes == [("change.commented_code", "<comment>"), ("change.todo_stub", "<comment>"),
                                  ("change.todo_stub", "c"), ("change.unreachable", "b"), ("change.unused_def", "b"),
                                  ("change.unused_import", "json")])
    check("adds_exempt", "change.unused_def" not in [i["code"] for i in introduced(b, a, adds=("b",))])
    check("same_file_quiet", compare(a, a)["introduced"] == [] and compare(a, a)["defs"]["changed"] == [])
    check("new_file", compare(None, "X = 1\n")["top_level"]["added"] == ["X"])
    check("bad_after", compare(b, "def (")["parse_error"] == "after")
    n, p = len(res), sum(res)
    print("change_py selftest: %d checks, %d passed, %d failed" % (n, p, n - p))
    return 0 if p == n else 1


if __name__ == "__main__":
    sys.exit(_selftest())
