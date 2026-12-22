"""
Small, read-only Terraform (HCL) reader. Mirrors `/src/lib/engine/terraform-hcl.ts`.

It never guesses: anything that can't be worked out from the file alone becomes
a visible `<unresolved ...>` marker, which the importer turns into a warning.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

MAX_DEPTH = 60
MAX_WORK = 5_000_000

# Expressions are tuples: ("lit", v) ("tpl", parts) ("list", items) ("obj", entries)
# ("call", name, args) ("ref", path) ("unk",)
Expr = tuple

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_NUMBER = re.compile(r"-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?")
_INDEX = re.compile(r"\*|[0-9]+")
_FOR = re.compile(r"\s*for\s")
_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")


def unresolved(what: str) -> str:
    return f"<unresolved {what}>"


def is_unresolved(value: Any) -> bool:
    return isinstance(value, str) and "<unresolved " in value


class HclError(Exception):
    pass


@dataclass
class Body:
    attrs: dict[str, Expr] = field(default_factory=dict)
    blocks: list["Block"] = field(default_factory=list)


@dataclass
class Block:
    type: str
    labels: list[str]
    body: Body
    text: str


class _Parser:
    def __init__(self, source: str, depth: int = 0):
        self.s = source
        self.i = 0
        self.depth = depth

    def fail(self, msg: str):
        line = self.s.count("\n", 0, self.i) + 1
        raise HclError(f"Terraform syntax problem on line {line}: {msg}.")

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            self.fail("the file is nested too deeply")

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def ws(self, newlines: bool) -> None:
        while True:
            c = self.peek()
            if c and (c in " \t\r" or (newlines and c == "\n")):
                self.i += 1
            elif c == "#" or self.s.startswith("//", self.i):
                end = self.s.find("\n", self.i)
                self.i = len(self.s) if end < 0 else end
            elif self.s.startswith("/*", self.i):
                end = self.s.find("*/", self.i + 2)
                if end < 0:
                    self.fail("a comment is never closed")
                self.i = end + 2
            else:
                return

    def ident(self) -> str | None:
        m = _IDENT.match(self.s, self.i)
        if not m:
            return None
        self.i = m.end()
        return m.group(0)

    def expect(self, c: str) -> None:
        if self.peek() != c:
            self.fail(f'expected "{c}"')
        self.i += 1

    def body(self, closing: bool) -> Body:
        self.enter()
        out = Body()
        while True:
            self.ws(True)
            c = self.peek()
            if not c:
                if closing:
                    self.fail('a "{" is never closed')
                break
            if c == "}":
                if not closing:
                    self.fail('unexpected "}"')
                self.i += 1
                break
            start = self.i
            name = self.ident()
            if not name:
                self.fail("expected a setting or block name")
            self.ws(False)
            if self.peek() == "=":
                self.i += 1
                self.ws(False)
                out.attrs[name] = self.expr(False)
                self.ws(False)
                if self.peek() and self.peek() not in "\n}":
                    self.fail(f'unexpected text after "{name}"')
                continue
            labels: list[str] = []
            while self.peek() != "{":
                if self.peek() == '"':
                    e = self.string()
                    labels.append(str(e[1]) if e[0] == "lit" else "")
                else:
                    label = self.ident()
                    if not label:
                        self.fail(f'expected "{{" after "{name}"')
                    labels.append(label)
                self.ws(False)
            self.i += 1
            body = self.body(True)
            out.blocks.append(Block(name, labels, body, self.s[start : min(self.i, start + 400)]))
        self.depth -= 1
        return out

    def expr(self, nl: bool) -> Expr:
        """`nl` is true inside brackets, where an expression may continue on the next line."""
        self.enter()
        value = self.primary()
        save = self.i
        self.ws(nl)
        c = self.peek()
        if c and c in "?+-*/%<>!&|=.[":
            self.skip_rest(nl)
            value = ("unk",)
        else:
            self.i = save
        self.depth -= 1
        return value

    def skip_rest(self, nl: bool) -> None:
        """Step over an expression we don't evaluate (conditionals, maths, `for`)."""
        opened = 0
        while True:
            self.ws(nl or opened > 0)
            c = self.peek()
            if not c:
                if opened > 0:
                    self.fail("a bracket is never closed")
                return
            if c == '"':
                self.string()
            elif self.s.startswith("<<", self.i):
                self.heredoc()
            elif c in "([{":
                opened += 1
                self.i += 1
            elif c in ")]}":
                if opened == 0:
                    return
                opened -= 1
                self.i += 1
            elif opened == 0 and c in ",\n":
                return
            else:
                self.i += 1

    def primary(self) -> Expr:
        c = self.peek()
        if c == '"':
            return self.string()
        if self.s.startswith("<<", self.i):
            return self.heredoc()
        if c and c in "[{" and _FOR.match(self.s, self.i + 1):
            self.i += 1
            self.skip_rest(True)
            self.expect("]" if c == "[" else "}")
            return ("unk",)
        if c == "[":
            self.i += 1
            return ("list", self.items("]"))
        if c == "{":
            self.i += 1
            entries: list[tuple[Expr, Expr]] = []
            while True:
                self.ws(True)
                if self.peek() == "}":
                    break
                key = self.primary()
                self.ws(False)
                if self.peek() not in ("=", ":"):
                    self.fail('expected "=" in an object')
                self.i += 1
                self.ws(False)
                if key[0] == "ref" and len(key[1]) == 1:
                    key = ("lit", str(key[1][0]))
                entries.append((key, self.expr(False)))
                self.ws(False)
                if self.peek() == ",":
                    self.i += 1
                elif self.peek() not in ("\n", "}"):
                    self.fail('expected "," or a new line in an object')
            self.i += 1
            return ("obj", entries)
        if c == "(":
            self.i += 1
            self.ws(True)
            e = self.expr(True)
            self.ws(True)
            self.expect(")")
            return e
        m = _NUMBER.match(self.s, self.i)
        if m:
            self.i = m.end()
            raw = m.group(0)
            return ("lit", float(raw) if m.group(1) or m.group(2) else int(raw) if len(raw) < 400 else float("inf"))
        if c in ("!", "-"):
            self.i += 1
            self.enter()
            self.primary()
            self.depth -= 1
            return ("unk",)
        name = self.ident()
        if not name:
            self.fail("expected a value")
        if name in ("true", "false"):
            return ("lit", name == "true")
        if name == "null":
            return ("lit", None)
        if self.peek() == "(":
            self.i += 1
            return ("call", name, self.items(")"))
        path: list[str | int] = [name]
        while True:
            if self.peek() == ".":
                self.i += 1
                idx = _INDEX.match(self.s, self.i)
                if idx:
                    self.i = idx.end()
                    path.append("*" if idx.group(0) == "*" else int(idx.group(0)[:18]))
                else:
                    part = self.ident()
                    if not part:
                        self.fail('expected a name after "."')
                    path.append(part)
            elif self.peek() == "[":
                self.i += 1
                self.ws(True)
                if self.peek() == "*":
                    self.i += 1
                    path.append("*")
                else:
                    e = self.expr(True)
                    if e[0] != "lit":
                        path.append("?")
                    else:
                        path.append(e[1] if type(e[1]) is int else str(e[1]))
                self.ws(True)
                self.expect("]")
            else:
                return ("ref", path)

    def items(self, close: str) -> list[Expr]:
        out: list[Expr] = []
        while True:
            self.ws(True)
            if self.peek() == close:
                break
            out.append(self.expr(True))
            self.ws(True)
            if self.s.startswith("...", self.i):
                self.i += 3
                out[-1] = ("unk",)
                self.ws(True)
            if self.peek() == ",":
                self.i += 1
            elif self.peek() != close:
                self.fail(f'expected "," or "{close}"')
        self.i += 1
        return out

    def string(self) -> Expr:
        self.i += 1
        return self.template(True)

    def template(self, quoted: bool) -> Expr:
        parts: list[Any] = []
        text: list[str] = []
        while True:
            c = self.peek()
            if not c or (quoted and c == "\n"):
                if quoted:
                    self.fail("a quote is never closed")
                break
            if quoted and c == '"':
                self.i += 1
                break
            if quoted and c == "\\":
                n = self.s[self.i + 1 : self.i + 2]
                if n == "u":
                    m = re.match(r"[0-9a-fA-F]{4}", self.s[self.i + 2 : self.i + 6])
                    text.append(chr(int(m.group(0), 16)) if m else "\ufffd")
                    self.i += 6
                else:
                    text.append({"n": "\n", "t": "\t", "r": "\r"}.get(n, n))
                    self.i += 2
            elif self.s.startswith(("$${", "%%{"), self.i):
                text.append(c + "{")
                self.i += 3
            elif self.s.startswith("${", self.i):
                self.i += 2
                if self.peek() == "~":
                    self.i += 1
                self.ws(True)
                e = self.expr(True)
                self.ws(True)
                if self.peek() == "~":
                    self.i += 1
                self.expect("}")
                if text:
                    parts.append("".join(text))
                text = []
                parts.append(e)
            elif self.s.startswith("%{", self.i):
                self.i += 2
                self.enter()
                self.skip_rest(True)
                self.depth -= 1
                self.expect("}")
                parts.append(("unk",))
            else:
                text.append(c)
                self.i += 1
        if not parts:
            return ("lit", "".join(text))
        if text:
            parts.append("".join(text))
        return ("tpl", parts)

    def heredoc(self) -> Expr:
        m = _HEREDOC.match(self.s, self.i)
        if not m:
            self.fail("this multi-line text can't be read")
        pos = m.end()
        lines: list[str] = []
        while True:
            if pos >= len(self.s):
                self.fail(f'multi-line text "{m.group(2)}" is never closed')
            end = self.s.find("\n", pos)
            end = len(self.s) if end < 0 else end
            line = self.s[pos:end]
            if line.strip() == m.group(2):
                self.i = end
                break
            lines.append(line)
            pos = end + 1
        if m.group(1):
            pad = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
            lines = [x[pad:] for x in lines]
        return _Parser("\n".join(lines) + "\n", self.depth).template(False)


def parse_hcl(source: str) -> Body:
    return _Parser(source.removeprefix("\ufeff")).body(False)


class Evaluator:
    """Works out values. `external` answers references to resources and data sources."""

    def __init__(self, local_values: dict[str, Expr], defaults: dict[str, Expr], external: Callable[[list], Any]):
        self._locals = local_values
        self._defaults = defaults
        self._external = external
        self._active: set[str] = set()
        self._work = 0
        self.defaults_used: dict[str, None] = {}

    def guard(self, key: str, fn: Callable[[], Any], fallback: Any) -> Any:
        """Runs `fn` unless `key` is already being worked out (a loop in the file)."""
        if key in self._active or len(self._active) > MAX_DEPTH:
            return fallback
        self._active.add(key)
        try:
            return fn()
        finally:
            self._active.discard(key)

    def _spend(self, n: int) -> None:
        self._work += n
        if self._work > MAX_WORK:
            raise HclError("Terraform file is too complex to analyse safely.")

    def body(self, body: Body) -> dict[str, Any]:
        out = {k: self.value(e) for k, e in body.attrs.items()}
        for b in body.blocks:
            if not isinstance(out.get(b.type), list):
                out[b.type] = []
            out[b.type].append((b.labels[0] if b.labels else "") if b.type == "dynamic" else self.body(b.body))
        return out

    def value(self, e: Expr) -> Any:
        self._spend(1)
        kind = e[0]
        if kind == "lit":
            if isinstance(e[1], str):
                self._spend(len(e[1]))
            return e[1]
        if kind == "list":
            return [self.value(x) for x in e[1]]
        if kind == "obj":
            return {self._text(self.value(k)): self.value(v) for k, v in e[1]}
        if kind == "tpl":
            if len(e[1]) == 1 and not isinstance(e[1][0], str):
                return self.value(e[1][0])
            out = "".join(p if isinstance(p, str) else self._text(self.value(p)) for p in e[1])
            self._spend(len(out))
            return out
        if kind == "call":
            return self._call(e[1], [self.value(a) for a in e[2]])
        if kind == "ref":
            return self._ref(e[1])
        return unresolved("expression")

    @staticmethod
    def _text(v: Any) -> str:
        if v is None or isinstance(v, (dict, list)):
            return unresolved("expression")
        if isinstance(v, bool):
            return "true" if v else "false"
        return str(v)

    def _call(self, name: str, vals: list[Any]) -> Any:
        if name == "jsonencode" and len(vals) == 1:
            out = json.dumps(vals[0])
            self._spend(len(out))
            return out
        if name in ("toset", "tolist") and len(vals) == 1:
            return vals[0]
        if name == "concat" and all(isinstance(v, list) for v in vals):
            return [x for v in vals for x in v]
        return unresolved(f"{name}()")

    def _ref(self, path: list) -> Any:
        label = ".".join(str(p) for p in path)
        source = {"local": self._locals, "var": self._defaults}.get(path[0])
        if source is None:
            v = self._external(path)
            return unresolved(label) if v is None else v
        key = str(path[1]) if len(path) > 1 else ""
        if key not in source:
            return unresolved(label)
        if path[0] == "var":
            self.defaults_used[key] = None
        v = self.guard(f"{path[0]}.{key}", lambda: self.value(source[key]), unresolved(label))
        for p in path[2:]:
            if isinstance(v, dict) and str(p) in v:
                v = v[str(p)]
            elif isinstance(v, list) and isinstance(p, int) and p < len(v):
                v = v[p]
            else:
                return unresolved(label)
        return v
