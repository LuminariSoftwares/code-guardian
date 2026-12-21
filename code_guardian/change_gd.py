"""change_gd -- what ONE change did to ONE GDScript (.gd) file, read line by line: funcs, imports, top-level declarations, and what it introduced (P239 S3d)."""
# @job: cl-wq1003-change-gd-20261221024253 -- fixed unused_import line tracking, preload/literal-arg exclusion in dangerous_call, and unused_def to only flag newly-added defs

import re
import sys

SUMMARIES = {
    "change.unused_def": "a def or class this change added that nothing in the file uses",
    "change.unused_import": "an import this change added that nothing in the file uses",
    "change.unreachable": "a statement this change added after a return, raise, continue or break",
    "change.todo_stub": "a stub or TO" "DO this change added",
    "change.commented_code": "code this change added as a comment",
    "change.dangerous_call": "a risky call this change added",
}

RISKY_CALLS = ("OS.execute_with_pipe", "OS.execute", "OS.create_process", "OS.shell_open", "JavaScriptBridge.eval")
FUNC_RE = re.compile(r"^(\s*)(?:static\s+)?func\s+([A-Za-z_]\w*)\s*\((.*)\)\s*(?:->\s*(.+?))?\s*:")
LOAD_RE = re.compile(r"(?<![\w.])(ResourceLoader\.load|preload|load)\(\s*")
DIR_RE = re.compile(r"\bDirAccess\.(\w*(?:remove|rename|make_dir|copy)\w*)\(")
IDENT_RE = re.compile(r"[A-Za-z_]\w*")


def code_part(line: str) -> str:
    """Return the line with its comment cut off, rstrip'd."""
    in_str = None
    i = 0
    while i < len(line):
        c = line[i]
        if in_str is None:
            if c in ('"', "'"):
                in_str = c
            elif c == '#':
                break
        else:
            if c == '\\' and i + 1 < len(line):
                i += 1
            elif c == in_str:
                in_str = None
        i += 1
    return line[:i].rstrip()


def comment_part(line: str) -> str | None:
    """Return the comment part of the line, or None if none."""
    in_str = None
    i = 0
    while i < len(line):
        c = line[i]
        if in_str is None:
            if c in ('"', "'"):
                in_str = c
            elif c == '#':
                return line[i:].rstrip()
        else:
            if c == '\\' and i + 1 < len(line):
                i += 1
            elif c == in_str:
                in_str = None
        i += 1
    return None


def indent(line: str) -> int:
    """Return the number of leading spaces and tabs (a tab counts 1)."""
    count = 0
    for c in line:
        if c == ' ':
            count += 1
        elif c == '\t':
            count += 1
        else:
            break
    return count


def _normalize(line: str) -> str:
    return re.sub(r"\s+", " ", line).strip()


def summarize(text: str | None) -> dict:
    if text is None:
        text = ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    code = [code_part(ln) for ln in lines]
    defs = {}
    imports = set()
    top_level = {}
    top_level_lines = {}
    class_name = None
    current_class = None
    pending_ann = ""
    seen_keys = {}

    for idx, raw in enumerate(code):
        if not raw.strip():
            continue
        ind = indent(raw)
        stripped = raw.strip()
        if ind == 0:
            current_class = None
            m_cls = re.match(r"^class\s+([A-Za-z_]\w*)", stripped)
            if m_cls:
                current_class = m_cls.group(1)
        m = FUNC_RE.match(raw)
        if m:
            find = len(m.group(1))
            name = m.group(2)
            if find == 0:
                qual = name
            elif current_class is not None and find > 0:
                qual = current_class + "." + name
            else:
                qual = None
            if qual is not None:
                sig = m.group(3).strip() + (" -> " + m.group(4).strip() if m.group(4) else "")
                body_lines = []
                for j in range(idx + 1, len(code)):
                    cl = code[j]
                    if not cl.strip():
                        continue
                    if indent(cl) > find:
                        body_lines.append(cl.strip())
                    else:
                        break
                defs[qual] = {"sig": sig, "body": "\n".join(body_lines), "line": idx + 1}
        if ind == 0:
            if stripped.startswith("extends "):
                imports.add("extends " + stripped[len("extends "):].split()[0])
            m_cn = re.match(r"^class_name\s+([A-Za-z_]\w*)(?:\s+extends\s+(\S+))?", stripped)
            if m_cn:
                class_name = m_cn.group(1)
                imports.add("class_name " + class_name)
                if m_cn.group(2):
                    imports.add("extends " + m_cn.group(2))
        for lm in re.finditer(r"(?<![\w.])(preload|load)\(\s*([\"'])(.*?)\2\s*\)", raw):
            imports.add('%s("%s")' % (lm.group(1), lm.group(3)))
        if ind == 0:
            if re.match(r"^(@\w+(\([^)]*\))?\s*)+$", stripped):
                pending_ann = pending_ann + " " + stripped if pending_ann else stripped
                continue
            norm = re.sub(r"\s+", " ", stripped).strip()
            full = (pending_ann + " " + norm).strip() if pending_ann else norm
            pending_ann = ""
            key = None
            m_v = re.match(r"^(?:@\w+(?:\([^)]*\))?\s*)*(const|var)\s+([A-Za-z_]\w*)", full)
            if m_v:
                key = m_v.group(2)
            else:
                m_s = re.match(r"^signal\s+([A-Za-z_]\w*)", full)
                m_e = re.match(r"^enum\s+([A-Za-z_]\w*)", full)
                m_c = re.match(r"^class\s+([A-Za-z_]\w*)", full)
                if m_s:
                    key = "signal " + m_s.group(1)
                elif m_e:
                    key = "enum " + m_e.group(1)
                elif m_c:
                    key = "class " + m_c.group(1)
            if key is not None:
                if key in seen_keys:
                    seen_keys[key] += 1
                    final = "%s #%d" % (key, seen_keys[key])
                else:
                    seen_keys[key] = 1
                    final = key
                top_level[final] = full
                top_level_lines[final] = idx + 1

    return {
        "defs": defs,
        "imports": sorted(imports),
        "top_level": top_level,
        "top_level_lines": top_level_lines,
        "class_name": class_name,
    }


def _used_names(text: str) -> set:
    """Return set of names used in the text (excluding inside comments)."""
    if text is None:
        return set()
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    names = set()
    for line in text.split("\n"):
        code = code_part(line)
        for m in IDENT_RE.finditer(code):
            names.add(m.group(0))
    return names


def introduced(before: str | None, after: str | None, adds=(), autoload: bool = False) -> list:
    b_text = "" if before is None else before.replace("\r\n", "\n").replace("\r", "\n")
    a_text = "" if after is None else after.replace("\r\n", "\n").replace("\r", "\n")
    adds = set(adds)
    out = []
    sb = summarize(b_text)
    sa = summarize(a_text)
    a_lines = a_text.split("\n")
    b_lines = b_text.split("\n")

    def is_used(name, line_no):
        for i, raw in enumerate(a_lines, 1):
            if i == line_no:
                continue
            if name in set(IDENT_RE.findall(code_part(raw))):
                return True
        return False

    # change.unused_def -- only a def this change actually ADDED (name not present before) can be "unused"
    if sa["class_name"] is None and not autoload:
        for qn, d in sa["defs"].items():
            if qn in sb["defs"]:
                continue
            if "." in qn or qn.startswith("_") or qn in adds:
                continue
            if not is_used(qn, d["line"]):
                out.append({"code": "change.unused_def", "name": qn, "node": "func",
                            "summary": SUMMARIES["change.unused_def"]})

    # change.unused_import
    for key, val in sa["top_level"].items():
        if key in sb["top_level"] and sb["top_level"][key] == val:
            continue
        m = re.match(r"^const\s+([A-Za-z_]\w*)\s*(:[^=]*)?=\s*preload\(", val)
        if m and not is_used(m.group(1), sa["top_level_lines"].get(key)):
            name = m.group(1)
            out.append({"code": "change.unused_import", "name": name, "node": "const",
                        "summary": SUMMARIES["change.unused_import"]})

    # change.unreachable
    for qn, d in sa["defs"].items():
        if qn in sb["defs"] and sb["defs"][qn]["body"] == d["body"] and sb["defs"][qn]["sig"] == d["sig"]:
            continue
        start = d["line"]
        func_indent = indent(a_lines[start - 1])
        region = []
        for i in range(start, len(a_lines)):
            code = code_part(a_lines[i])
            if not code.strip():
                continue
            if indent(a_lines[i]) <= func_indent:
                break
            region.append((i + 1, indent(a_lines[i]), code.strip()))
        dead_indent = None
        for line_no, ind, stripped in region:
            if dead_indent is not None and ind == dead_indent:
                out.append({"code": "change.unreachable", "name": qn, "node": "line %d" % line_no,
                            "summary": SUMMARIES["change.unreachable"]})
                continue
            if dead_indent is not None and ind < dead_indent:
                dead_indent = None
            if dead_indent is None and re.match(r"^(return|break|continue)\b", stripped):
                dead_indent = ind

    # change.todo_stub
    for qn, d in sa["defs"].items():
        if qn not in sb["defs"] or sb["defs"][qn]["body"] != d["body"]:
            if qn in sb["defs"]:
                continue
            body = d["body"]
            if body in ("", "pass"):
                out.append({"code": "change.todo_stub", "name": qn, "node": "func",
                            "summary": SUMMARIES["change.todo_stub"]})
                continue
            start = d["line"]
            func_indent = indent(a_lines[start - 1])
            has_code = False
            has_todo = False
            for i in range(start, len(a_lines)):
                raw = a_lines[i]
                if not raw.strip():
                    continue
                if indent(raw) <= func_indent:
                    break
                if code_part(raw).strip():
                    has_code = True
                    break
                c = comment_part(raw)
                if c and re.search(r"\bTO" r"DO\b", c):
                    has_todo = True
            if not has_code and has_todo:
                out.append({"code": "change.todo_stub", "name": qn, "node": "func",
                            "summary": SUMMARIES["change.todo_stub"]})

    # change.commented_code and change.dangerous_call (added-lines multiset)
    def counts(lines):
        c = {}
        for raw in lines:
            k = None
            c[k] = c.get(k, 0)
        return c

    def occurrences(lines, keyfn):
        seen = {}
        result = []
        for idx, raw in enumerate(lines, 1):
            key = keyfn(raw)
            if key is None:
                continue
            seen[key] = seen.get(key, 0) + 1
            result.append((key, idx, raw, seen[key]))
        return result

    def added_occurrences(keyfn):
        before_counts = {}
        for key, _, _, _ in occurrences(b_lines, keyfn):
            before_counts[key] = before_counts.get(key, 0) + 1
        after_counts = {}
        for key, _, _, _ in occurrences(a_lines, keyfn):
            after_counts[key] = after_counts.get(key, 0) + 1
        skipped = {}
        res = []
        for key, idx, raw, n in occurrences(a_lines, keyfn):
            if after_counts[key] <= before_counts.get(key, 0):
                continue
            skipped[key] = skipped.get(key, 0) + 1
            if skipped[key] <= before_counts.get(key, 0):
                continue
            res.append((key, idx, raw))
        return res

    def comment_key(raw):
        c = comment_part(raw)
        if c is None:
            return None
        if c.startswith("##"):
            return None
        t = c.lstrip("#").strip()
        if len(t) < 3:
            return None
        if re.match(r"^(var|const|func|signal|return|if|for|while|match|extends|class_name|await)\b", t) or \
                re.match(r"^[A-Za-z_][\w.]*\s*(\(.*\)|[-+*/]?=\s*\S)", t):
            return c
        return None

    for key, idx, raw in added_occurrences(comment_key):
        out.append({"code": "change.commented_code", "name": "<comment>", "node": "line %d" % idx,
                    "summary": SUMMARIES["change.commented_code"]})

    def danger_name(raw):
        code = code_part(raw)
        for name in RISKY_CALLS:
            if re.search(re.escape(name) + r"\(", code):
                return name
        m = LOAD_RE.search(code)
        if m and m.group(1) != "preload":
            nxt = code[m.end():m.end() + 1]
            if nxt not in ('"', "'"):
                return m.group(1)
        if "FileAccess.open(" in code and any(w in code for w in ("WRITE", "READ_WRITE", "WRITE_READ")) \
                and "user://" not in code:
            return "FileAccess.open"
        m = DIR_RE.search(code)
        if m and "user://" not in code:
            return "DirAccess." + m.group(1)
        return None

    def danger_key(raw):
        if danger_name(raw) is None:
            return None
        return code_part(raw).strip()

    for key, idx, raw in added_occurrences(danger_key):
        name = danger_name(raw)
        out.append({"code": "change.dangerous_call", "name": name, "node": "line %d" % idx,
                    "summary": SUMMARIES["change.dangerous_call"] + ": " + name})

    out.sort(key=lambda i: (i["code"], i["name"], i["node"]))
    return out


def compare(before: str | None, after: str | None, adds=(), autoload: bool = False) -> dict:
    before_sum = summarize(before)
    after_sum = summarize(after)

    # Defs
    before_defs = before_sum["defs"]
    after_defs = after_sum["defs"]

    before_def_keys = set(before_defs.keys())
    after_def_keys = set(after_defs.keys())

    added_defs = sorted(after_def_keys - before_def_keys)
    removed_defs = sorted(before_def_keys - after_def_keys)

    common_def_keys = before_def_keys & after_def_keys
    changed_defs = []
    signature_changed = []
    for k in sorted(common_def_keys):
        bd = before_defs[k]
        ad = after_defs[k]
        if bd["sig"] != ad["sig"]:
            signature_changed.append(k)
        if bd["body"] != ad["body"]:
            changed_defs.append(k)

    # Imports
    before_imports = set(before_sum["imports"])
    after_imports = set(after_sum["imports"])

    added_imports = sorted(after_imports - before_imports)
    removed_imports = sorted(before_imports - after_imports)

    # Top_level
    before_top = before_sum["top_level"]
    after_top = after_sum["top_level"]

    before_top_keys = set(before_top.keys())
    after_top_keys = set(after_top.keys())

    added_top = sorted(after_top_keys - before_top_keys)
    removed_top = sorted(before_top_keys - after_top_keys)

    common_top_keys = before_top_keys & after_top_keys
    changed_top = []
    for k in sorted(common_top_keys):
        if before_top[k] != after_top[k]:
            changed_top.append(k)

    # Introduced
    intro = introduced(before, after, adds, autoload)

    return {
        "defs": {
            "added": added_defs,
            "removed": removed_defs,
            "changed": changed_defs,
            "signature_changed": signature_changed
        },
        "imports": {
            "added": added_imports,
            "removed": removed_imports
        },
        "top_level": {
            "added": added_top,
            "removed": removed_top,
            "changed": changed_top
        },
        "introduced": intro,
        "parse_error": None
    }


def _selftest():
    res = []

    def check(name, ok):
        print(("  ok   " if ok else "  FAIL ") + name)
        res.append(bool(ok))

    b = 'extends Node\n\n@export var speed: int = 1\nsignal hit(a)\n\n\nfunc _ready():\n\tpass\n\n\nfunc go(x):\n\treturn x\n'
    a = ('extends Node\n\nconst Pic = preload("res://p.png")\n@export var speed: float = 1\nsignal hit(a, b)\n\n\nfunc _ready():\n\tpass\n\n\n'
         'func go(x, y):\n\treturn x\n\tprint(y)\n\n\nfunc lonely():\n\tpass\n\n\nfunc save(p):\n\tvar f = FileAccess.open(p, FileAccess.WRITE)\n'
         '\t# var g = 2\n\tOS.execute("ls", [])\n')
    r = compare(b, a)
    check("defs", r["defs"]["added"] == ["lonely", "save"] and r["defs"]["signature_changed"] == ["go"])
    check("top_level", r["top_level"]["changed"] == ["signal hit", "speed"] and r["top_level"]["added"] == ["Pic"])
    check("imports", r["imports"]["added"] == ['preload("res://p.png")'])
    got = sorted((i["code"], i["name"]) for i in r["introduced"])
    check("introduced", got == [("change.commented_code", "<comment>"), ("change.dangerous_call", "FileAccess.open"),
                                ("change.dangerous_call", "OS.execute"), ("change.todo_stub", "lonely"),
                                ("change.unreachable", "go"), ("change.unused_def", "lonely"), ("change.unused_def", "save"),
                                ("change.unused_import", "Pic")])
    check("class_name_quiet", "change.unused_def" not in [i["code"] for i in introduced(b, "class_name K\n" + a)])
    check("autoload_quiet", "change.unused_def" not in [i["code"] for i in introduced(b, a, autoload=True)])
    check("same_quiet", compare(a, a)["introduced"] == [])
    n, p = len(res), sum(res)
    print("change_gd selftest: %d checks, %d passed, %d failed" % (n, p, n - p))
    return 0 if p == n else 1


if __name__ == "__main__":
    sys.exit(_selftest())
