"""Extract and highlight the vulnerable/secure functions of an agent lab module.

The functions are located with ``ast`` (never imported or executed) and rendered with
a small ``tokenize``-based highlighter. Lines that hand data to a process are marked
as sinks so learners can find the dangerous call immediately.
"""
from __future__ import annotations

import ast
import html
import io
import keyword
import re
import tokenize
from pathlib import Path

SINK_PATTERN = re.compile(
    r"\b(ctx\.shell|ctx\.run|run_shell|run_argv|subprocess\.\w+|os\.system|os\.popen|Popen|check_output|"
    r"create_subprocess_\w+)\b")
BUILTINS = {"len", "int", "str", "dict", "list", "min", "max", "sorted", "open", "print", "range",
            "isinstance", "bool", "bytes", "any", "all", "enumerate", "repr", "set", "tuple", "float"}


def extract_function(source: str, name: str) -> tuple[str, int] | None:
    """Return (source_text, first_line_number) of a module-level function."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            start = node.lineno
            if node.decorator_list:
                start = min(d.lineno for d in node.decorator_list)
            lines = source.splitlines()
            return "\n".join(lines[start - 1:node.end_lineno]), start
    return None


def highlight(code: str) -> list[str]:
    """Return one HTML string per source line with token classes applied."""
    lines = code.split("\n")
    spans: list[tuple[int, int, int, int, str]] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(code + "\n").readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return [html.escape(line) for line in lines]
    previous = None
    for tok in tokens:
        cls = None
        if tok.type == tokenize.COMMENT:
            cls = "c"
        elif tok.type == tokenize.STRING or tok.type in _fstring_types():
            cls = "s"
        elif tok.type == tokenize.NUMBER:
            cls = "n"
        elif tok.type == tokenize.NAME:
            if keyword.iskeyword(tok.string):
                cls = "k"
            elif previous is not None and previous.string == "def":
                cls = "f"
            elif tok.string in BUILTINS:
                cls = "b"
        if cls:
            spans.append((tok.start[0], tok.start[1], tok.end[0], tok.end[1], cls))
        if tok.type not in (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
            previous = tok
    out_lines: list[str] = []
    # Build per-line segments (multi-line strings are split across lines).
    per_line: dict[int, list[tuple[int, int, str]]] = {}
    for sl, sc, el, ec, cls in spans:
        for ln in range(sl, el + 1):
            text = lines[ln - 1] if ln - 1 < len(lines) else ""
            start = sc if ln == sl else 0
            end = ec if ln == el else len(text)
            per_line.setdefault(ln, []).append((start, end, cls))
    for idx, text in enumerate(lines, start=1):
        segments = sorted(per_line.get(idx, []))
        pos = 0
        buf = []
        for start, end, cls in segments:
            if start < pos:
                continue
            buf.append(html.escape(text[pos:start]))
            buf.append(f'<span class="tok-{cls}">{html.escape(text[start:end])}</span>')
            pos = end
        buf.append(html.escape(text[pos:]))
        out_lines.append("".join(buf))
    return out_lines


def _fstring_types() -> tuple[int, ...]:
    types = []
    for name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):
        value = getattr(tokenize, name, None)
        if value is not None:
            types.append(value)
    return tuple(types)


def render_function(source_dir: Path, module: str, function: str) -> dict:
    """Load ``<source_dir>/<module>.py`` and return a render-ready dict."""
    path = Path(source_dir) / (module if module.endswith(".py") else module + ".py")
    if not path.is_file():
        return {"available": False, "reason": f"{path.name} is not present in this build.",
                "module": module, "function": function}
    source = path.read_text(encoding="utf-8")
    found = extract_function(source, function)
    if not found:
        return {"available": False, "reason": f"Function {function}() was not found in {path.name}.",
                "module": module, "function": function}
    code, first_line = found
    lines = []
    for offset, (raw, rendered) in enumerate(zip(code.split("\n"), highlight(code))):
        lines.append({
            "number": first_line + offset,
            "html": rendered,
            "sink": bool(SINK_PATTERN.search(raw)) and not raw.lstrip().startswith("#"),
        })
    return {"available": True, "module": path.name, "function": function, "lines": lines,
            "first_line": first_line}
