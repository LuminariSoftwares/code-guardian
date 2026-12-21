"""change_js -- what ONE change did to ONE JavaScript / TypeScript file, at def-and-import level, read from a token list (P239 S3a)."""
# @job: cl-wq1003-change-js-20261220235708 -- fixed arrow-function body extraction to use brace-matching when the body is a block

import sys


def unquote(s):
    """Return s without one layer of matching surrounding quotes (' or " or `); s itself when it has none."""
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', '`'):
        return s[1:-1]
    return s


def _matching(tokens, start, open_ch, close_ch):
    """Return index of the close_ch matching the open_ch at start, or -1 when none."""
    depth = 1
    i = start + 1
    n = len(tokens)
    while i < n:
        t = tokens[i]
        if t[0] == "punct":
            if t[1] == open_ch:
                depth += 1
            elif t[1] == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def _arrow_body(tokens, k, n):
    """Body of an arrow/function expression starting at token k (just after '=>' or ')')."""
    if k < n and tokens[k][0] == "punct" and tokens[k][1] == "{":
        brace_end = _matching(tokens, k, "{", "}")
        if brace_end >= 0:
            return " ".join(tokens[m][1] for m in range(k + 1, brace_end))
        return ""
    body_parts = []
    while k < n:
        if tokens[k][0] == "punct" and tokens[k][1] == ";":
            break
        body_parts.append(tokens[k][1])
        k += 1
    return " ".join(body_parts)


def summarize(tokens):
    """Summarize a token list into defs, imports, and top_level."""
    if tokens is None:
        tokens = []
    n = len(tokens)
    defs = {}
    imports = set()
    depth = 0
    i = 0
    while i < n:
        t = tokens[i]
        kind = t[0]
        text = t[1]
        if kind == "punct":
            if text == "{":
                depth += 1
            elif text == "}":
                if depth > 0:
                    depth -= 1
        if depth != 0:
            i += 1
            continue
        if kind == "keyword" and text == "import":
            if i + 2 < n and tokens[i + 1][0] == "punct" and tokens[i + 1][1] == "(" and tokens[i + 2][0] == "string":
                imports.add('import "%s"' % unquote(tokens[i + 2][1]))
                i += 3
                continue
            if i + 1 < n and tokens[i + 1][0] == "string":
                imports.add('import "%s"' % unquote(tokens[i + 1][1]))
                i += 2
                continue
        if kind == "name" and text == "from":
            if i + 1 < n and tokens[i + 1][0] == "string":
                imports.add('import "%s"' % unquote(tokens[i + 1][1]))
                i += 2
                continue
        if kind == "name" and text == "require":
            if i + 1 < n and tokens[i + 1][0] == "punct" and tokens[i + 1][1] == "(":
                if i + 2 < n and tokens[i + 2][0] == "string":
                    imports.add('import "%s"' % unquote(tokens[i + 2][1]))
                    i += 3
                    continue
        if kind == "keyword" and text == "function":
            line = t[2]
            j = i + 1
            while j < n and tokens[j][0] == "punct" and tokens[j][1] == "*":
                j += 1
            if j < n and tokens[j][0] == "name":
                name = tokens[j][1]
                j += 1
                if j < n and tokens[j][0] == "punct" and tokens[j][1] == "(":
                    paren_start = j
                    paren_end = _matching(tokens, paren_start, "(", ")")
                    if paren_end >= 0:
                        sig = " ".join(tokens[k][1] for k in range(paren_start + 1, paren_end))
                        k = paren_end + 1
                        while k < n and tokens[k][0] != "punct":
                            k += 1
                        if k < n and tokens[k][1] == "{":
                            brace_end = _matching(tokens, k, "{", "}")
                            if brace_end >= 0:
                                body = " ".join(tokens[m][1] for m in range(k + 1, brace_end))
                                defs[name] = {"sig": sig, "body": body, "line": line}
            i += 1
            continue
        if kind == "keyword" and text == "class":
            line = t[2]
            j = i + 1
            if j < n and tokens[j][0] == "name":
                name = tokens[j][1]
                j += 1
                sig = ""
                if j < n and tokens[j][0] == "keyword" and tokens[j][1] == "extends":
                    j += 1
                    if j < n:
                        sig = "extends " + tokens[j][1]
                        j += 1
                while j < n and tokens[j][0] != "punct":
                    j += 1
                if j < n and tokens[j][1] == "{":
                    brace_end = _matching(tokens, j, "{", "}")
                    if brace_end >= 0:
                        body = " ".join(tokens[m][1] for m in range(j + 1, brace_end))
                        defs[name] = {"sig": sig, "body": body, "line": line}
            i += 1
            continue
        if kind == "keyword" and text in ("const", "let", "var"):
            line = t[2]
            j = i + 1
            if j < n and tokens[j][0] == "name":
                name = tokens[j][1]
                j += 1
                if j < n and tokens[j][0] == "punct" and tokens[j][1] == "=":
                    j += 1
                    if j < n and tokens[j][0] == "name" and tokens[j][1] == "async":
                        j += 1
                    if j < n and tokens[j][0] == "keyword" and tokens[j][1] == "function":
                        while j < n and tokens[j][1] != "(":
                            j += 1
                        if j < n and tokens[j][1] == "(":
                            paren_start = j
                            paren_end = _matching(tokens, paren_start, "(", ")")
                            if paren_end >= 0:
                                sig = " ".join(tokens[k][1] for k in range(paren_start + 1, paren_end))
                                k = paren_end + 1
                                while k < n and tokens[k][0] != "punct":
                                    k += 1
                                if k < n and tokens[k][1] == "{":
                                    brace_end = _matching(tokens, k, "{", "}")
                                    if brace_end >= 0:
                                        body = " ".join(tokens[m][1] for m in range(k + 1, brace_end))
                                        defs[name] = {"sig": sig, "body": body, "line": line}
                        i += 1
                        continue
                    if j < n and tokens[j][0] == "punct" and tokens[j][1] == "(":
                        paren_start = j
                        paren_end = _matching(tokens, paren_start, "(", ")")
                        if paren_end >= 0:
                            sig = " ".join(tokens[k][1] for k in range(paren_start + 1, paren_end))
                            if paren_end + 1 < n and tokens[paren_end + 1][0] == "punct" and tokens[paren_end + 1][1] == "=>":
                                body = _arrow_body(tokens, paren_end + 2, n)
                                defs[name] = {"sig": sig, "body": body, "line": line}
                        i += 1
                        continue
                    if j < n and tokens[j][0] == "name":
                        param_name = tokens[j][1]
                        j2 = j + 1
                        if j2 < n and tokens[j2][0] == "punct" and tokens[j2][1] == "=>":
                            body = _arrow_body(tokens, j2 + 1, n)
                            defs[name] = {"sig": param_name, "body": body, "line": line}
                        i += 1
                        continue
        i += 1
    return {"defs": defs, "imports": sorted(imports), "top_level": {}}


def compare(before, after):
    """Compare two token lists and produce a change report."""
    b = summarize(before)
    a = summarize(after)
    bdefs = b["defs"]
    adefs = a["defs"]
    bnames = set(bdefs)
    anames = set(adefs)
    added = sorted(anames - bnames)
    removed = sorted(bnames - anames)
    common = sorted(bnames & anames)
    changed = []
    signature_changed = []
    for name in common:
        bdef = bdefs[name]
        adef = adefs[name]
        if bdef["sig"] != adef["sig"] or bdef["body"] != adef["body"]:
            changed.append(name)
            if bdef["sig"] != adef["sig"]:
                signature_changed.append(name)
    return {
        "defs": {
            "added": added,
            "removed": removed,
            "changed": sorted(changed),
            "signature_changed": sorted(signature_changed),
        },
        "imports": {
            "added": sorted(set(a["imports"]) - set(b["imports"])),
            "removed": sorted(set(b["imports"]) - set(a["imports"])),
        },
        "top_level": {"added": [], "removed": [], "changed": []},
        "introduced": [],
        "parse_error": None,
    }


def _selftest():
    res = []

    def check(name, ok):
        print(("  ok   " if ok else "  FAIL ") + name)
        res.append(bool(ok))

    def T(*items):
        return [tuple(x) for x in items]

    b = T(("keyword", "import", 1), ("name", "x", 1), ("name", "from", 1), ("string", '"a"', 1), ("punct", ";", 1),
          ("keyword", "function", 2), ("name", "f", 2), ("punct", "(", 2), ("name", "a", 2), ("punct", ")", 2),
          ("punct", "{", 2), ("keyword", "return", 2), ("name", "a", 2), ("punct", "}", 2))
    a = T(("keyword", "import", 1), ("name", "x", 1), ("name", "from", 1), ("string", '"b"', 1), ("punct", ";", 1),
          ("comment", "// note", 1),
          ("keyword", "function", 2), ("name", "f", 2), ("punct", "(", 2), ("name", "a", 2), ("punct", ",", 2), ("name", "c", 2),
          ("punct", ")", 2), ("punct", "{", 2), ("keyword", "return", 2), ("name", "a", 2), ("punct", "}", 2),
          ("keyword", "const", 3), ("name", "g", 3), ("punct", "=", 3), ("name", "y", 3), ("punct", "=>", 3), ("name", "y", 3),
          ("punct", ";", 3))
    r = compare(b, a)
    check("defs", r["defs"]["added"] == ["g"] and r["defs"]["signature_changed"] == ["f"] and r["defs"]["changed"] == ["f"])
    check("imports", r["imports"] == {"added": ['import "b"'], "removed": ['import "a"']})
    check("arrow_sig_body", summarize(a)["defs"]["g"] == {"sig": "y", "body": "y", "line": 3})
    check("unquote", unquote("'fs'") == "fs" and unquote("x") == "x")
    check("empty", compare(None, [])["defs"]["added"] == [] and compare(None, None)["introduced"] == [])
    n, p = len(res), sum(res)
    print("change_js selftest: %d checks, %d passed, %d failed" % (n, p, n - p))
    return 0 if p == n else 1


if __name__ == "__main__":
    sys.exit(_selftest())
