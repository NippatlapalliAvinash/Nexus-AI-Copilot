"""Proposes narrow, rule-based remediation patches as unified diff text.

Safety boundary: NEVER writes, executes, imports, or deploys uploaded code.
"""
from __future__ import annotations

import ast
import difflib
import re
from typing import Any


def _safe_path(path: str) -> bool:
    if not path or path.startswith("/") or "\\" in path or ":" in path:
        return False
    parts = path.split("/")
    if any(p in ("", "..", ".") for p in parts):
        return False
    if any(ord(c) < 32 for c in path):
        return False
    return True


def pool_leak(src: str) -> str | None:
    """Wrap everything after `conn = pool.getconn()` in try/finally. Refuses anything unclear."""
    tree = ast.parse(src)
    for f in ast.walk(tree):
        if not isinstance(f, ast.FunctionDef):
            continue
        for i, s in enumerate(f.body[:-1]):
            call = getattr(s, "value", None)
            if not (
                isinstance(s, ast.Assign)
                and len(s.targets) == 1
                and isinstance(s.targets[0], ast.Name)
                and isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr == "getconn"
                and not call.args
                and not call.keywords
            ):
                continue
            conn_name, rest = s.targets[0].id, f.body[i + 1 :]
            nodes = [n for r in rest for n in ast.walk(r)]
            uses = lambda x: any(isinstance(n, ast.Name) and n.id == conn_name for n in ast.walk(x))
            unsafe = (
                rest[0].lineno <= (s.end_lineno or s.lineno)
                or "\t" in src
                or any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) for n in nodes)
                or any(isinstance(n, ast.Constant) and isinstance(n.value, str) and (n.end_lineno or n.lineno) > n.lineno for n in nodes)
                or any(isinstance(n, ast.Attribute) and n.attr == "putconn" for n in nodes)
                or any(isinstance(n, ast.Assign) and uses(n.value) and not isinstance(n.value, ast.Call) for n in nodes)
                or any(isinstance(n, ast.Return) and n.value and uses(n.value) and "attr='fetch" not in ast.dump(n.value) for n in nodes)
            )
            if unsafe:
                continue
            lines = src.split("\n")
            eol = "\r" if lines and lines[0].endswith("\r") else ""
            pad = " " * s.col_offset
            end_ln = s.end_lineno or s.lineno
            fn_end = f.end_lineno or end_ln
            body = ["    " + x if x.strip() else x for x in lines[end_ln:fn_end]]
            release = f"{pad}    {ast.unparse(call.func.value)}.putconn({conn_name}){eol}"
            new = "\n".join(lines[:end_ln] + [f"{pad}try:{eol}"] + body + [f"{pad}finally:{eol}", release] + lines[fn_end:])
            ast.parse(new)  # syntax check only
            return new
    return None


def html_sink(src: str) -> str | None:
    """Replace simple non-markup innerHTML assignments with textContent."""
    new = re.sub(
        r"(?m)^([ \t]*[\w$.]+)\.innerHTML([ \t]*=[ \t]*[A-Za-z_$][\w$.]*;[ \t\r]*)$",
        r"\1.textContent\2",
        src,
    )
    # A value named like markup is probably meant to render: do not rewrite it
    if re.search(r"(?i)\.innerHTML[ \t]*=[ \t]*[\w$.]*(html|markup|template|svg)", src):
        return None
    return new if new != src else None


def insecure_tls_flag(src: str) -> str | None:
    """Suggest enabling TLS certificate verification when verify=False appears in Python."""
    new = re.sub(r"\bverify\s*=\s*False\b", "verify=True", src)
    if new == src:
        return None
    ast.parse(new)
    return new


def propose(code: dict[str, str], d: dict[str, Any], secret: re.Pattern[str]) -> dict[str, str]:
    """Return path -> annotated unified diff proposal text (never applied)."""
    out: dict[str, str] = {}
    for path, src in code.items():
        if not _safe_path(path):
            continue
        ids = [e["id"] for e in d.get("evidence", []) if e.get("kind") == "code" and str(e.get("source", "")).split(":")[0] == path]
        new = why = None
        try:
            if path.endswith(".py") and d.get("verification") == "SUPPORTED" and d.get("root_cause") == "Database connection pool exhaustion":
                new = pool_leak(src)
                if new:
                    why = (
                        "Returns the connection to the pool on every path. "
                        f"Evidence: {', '.join([e['id'] for e in d.get('supporting', [])] + ids)}. "
                        "Test: force a query error and confirm pool usage returns to baseline. Risk: MEDIUM."
                    )
            if not new and path.endswith(".py") and re.search(r"\bverify\s*=\s*False\b", src):
                new = insecure_tls_flag(src)
                if new:
                    why = (
                        "Security hardening, not necessarily the incident fix. Re-enables TLS certificate verification. "
                        f"Evidence: {', '.join(ids) or 'static match'}. "
                        "Test: verify outbound HTTPS calls succeed against trusted certificates. Risk: MEDIUM."
                    )
            if not new and path.endswith((".js", ".jsx", ".ts", ".tsx")):
                new = html_sink(src)
                if new:
                    why = (
                        "Security hardening, not the incident fix. Renders the value as text, so intended markup will stop rendering. "
                        "If markup is intended, keep innerHTML and sanitize with a maintained library such as DOMPurify, or build DOM nodes. "
                        f"Evidence: {', '.join(ids) or 'static match'}. "
                        "Test: pass <img src=x onerror=alert(1)> and confirm it shows as text. Risk: MEDIUM."
                    )
        except (SyntaxError, ValueError, RecursionError):
            continue
        if new:
            diff = "".join(difflib.unified_diff(src.splitlines(True), new.splitlines(True), "a/" + path, "b/" + path))
            if not secret.search(diff):
                out[path] = f"PROPOSAL (rule-generated, untested). {why} Rollback: git apply -R.\n\n{diff}"
    return out
