"""Protocol versions: the server is dual-era.

Legacy clients (an `initialize` handshake, 2024-11-05 to 2025-11-25) get the version they asked for when it is one
the server speaks, else the newest legacy one. Modern clients (2026-07-28: no handshake, the version in every
request's `_meta`) can probe with `server/discover`, are served statelessly, and get `resultType` and `serverInfo`
on every result. An unsupported version in `_meta` is UnsupportedProtocolVersionError (-32022) listing what is.
"""
import json
import subprocess
import sys

from code_guardian import mcp_server

META = "io.modelcontextprotocol/"
MODERN = "2026-07-28"


def ask(method, params=None, rid=1):
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return mcp_server.handle(msg, {"scan": lambda a: {"ok": True}})


def modern(extra=None, version=MODERN):
    p = {"_meta": {META + "protocolVersion": version, META + "clientInfo": {"name": "t", "version": "0"},
                   META + "clientCapabilities": {}}}
    p.update(extra or {})
    return p


def test_initialize_echoes_a_supported_legacy_version():
    for v in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"):
        assert ask("initialize", {"protocolVersion": v})["result"]["protocolVersion"] == v


def test_initialize_with_an_unknown_version_gets_the_newest_legacy_one():
    for v in ("1900-01-01", None, MODERN):
        assert ask("initialize", {"protocolVersion": v})["result"]["protocolVersion"] == "2025-11-25"


def test_server_discover_lists_versions_capabilities_and_identity():
    r = ask("server/discover", modern())["result"]
    assert r["resultType"] == "complete"
    assert r["supportedVersions"][0] == MODERN and "2024-11-05" in r["supportedVersions"]
    assert r["capabilities"] == {"tools": {}}
    assert r["_meta"][META + "serverInfo"] == {"name": "code-guardian", "version": mcp_server.VERSION}


def test_server_discover_answers_without_meta_too():
    """A stdio probe may carry no `_meta`; the answer is still a DiscoverResult, never -32601."""
    assert "supportedVersions" in ask("server/discover")["result"]


def test_an_unsupported_modern_version_is_error_32022():
    r = ask("tools/list", modern(version="1900-01-01"))
    assert r["error"]["code"] == -32022
    assert r["error"]["data"]["requested"] == "1900-01-01"
    assert MODERN in r["error"]["data"]["supported"]


def test_modern_results_carry_result_type_and_server_info():
    lst = ask("tools/list", modern())["result"]
    assert lst["resultType"] == "complete" and lst["_meta"][META + "serverInfo"]["name"] == "code-guardian"
    assert lst["ttlMs"] > 0 and lst["cacheScope"] == "public"
    call = ask("tools/call", modern({"name": "scan", "arguments": {}}))["result"]
    assert call["resultType"] == "complete" and call["isError"] is False


def test_legacy_results_are_unchanged():
    lst = ask("tools/list")["result"]
    assert set(lst) == {"tools"}


def test_an_unknown_tool_is_invalid_params():
    r = ask("tools/call", {"name": "delete_everything", "arguments": {}})
    assert r["error"]["code"] == -32602 and "delete_everything" in r["error"]["message"]


def test_a_modern_client_works_over_real_stdio_without_initialize():
    lines = [{"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": modern()},
             {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": modern()}]
    run = subprocess.run([sys.executable, "-m", "code_guardian.mcp_server"],
                         input="\n".join(json.dumps(m) for m in lines) + "\n",
                         capture_output=True, text=True, timeout=120)
    out = {o["id"]: o for o in (json.loads(x) for x in run.stdout.splitlines() if x.strip())}
    assert out[1]["result"]["supportedVersions"][0] == MODERN, run.stdout + run.stderr
    assert [t["name"] for t in out[2]["result"]["tools"]] == ["scan", "diff", "plan", "orphans", "explain"]
