/**
 * Small, read-only Terraform (HCL) reader. Mirrors `/backend/terraform_hcl.py`.
 *
 * It never guesses: anything that can't be worked out from the file alone becomes
 * a visible `<unresolved ...>` marker, which the importer turns into a warning.
 */

export type Value = string | number | boolean | null | Value[] | { [key: string]: Value };

type Expr =
  | { t: "lit"; v: string | number | boolean | null }
  | { t: "tpl"; parts: (string | Expr)[] }
  | { t: "list"; items: Expr[] }
  | { t: "obj"; entries: [Expr, Expr][] }
  | { t: "call"; name: string; args: Expr[] }
  | { t: "ref"; path: (string | number)[] }
  | { t: "unk" };

export interface Block {
  type: string;
  labels: string[];
  body: Body;
  text: string;
}

export interface Body {
  attrs: Map<string, Expr>;
  blocks: Block[];
}

const MAX_DEPTH = 60;
const MAX_WORK = 5_000_000;

export const unresolved = (what: string) => `<unresolved ${what}>`;
export const isUnresolved = (v: unknown): boolean =>
  typeof v === "string" && v.includes("<unresolved ");

export class HclError extends Error {}

class Parser {
  private i = 0;
  private depth = 0;
  constructor(private readonly s: string) {}

  private fail(msg: string): never {
    const line = this.s.slice(0, this.i).split("\n").length;
    throw new HclError(`Terraform syntax problem on line ${line}: ${msg}.`);
  }

  private nested<T>(fn: () => T): T {
    if (++this.depth > MAX_DEPTH) this.fail("the file is nested too deeply");
    const out = fn();
    this.depth -= 1;
    return out;
  }

  private ws(newlines: boolean) {
    for (;;) {
      const c = this.s[this.i];
      if (c === " " || c === "\t" || c === "\r" || (newlines && c === "\n")) this.i += 1;
      else if (c === "#" || this.s.startsWith("//", this.i)) {
        const end = this.s.indexOf("\n", this.i);
        this.i = end < 0 ? this.s.length : end;
      } else if (this.s.startsWith("/*", this.i)) {
        const end = this.s.indexOf("*/", this.i + 2);
        if (end < 0) this.fail("a comment is never closed");
        this.i = end + 2;
      } else return;
    }
  }

  private ident(): string | null {
    const re = /[A-Za-z_][\w-]*/y;
    re.lastIndex = this.i;
    const m = re.exec(this.s);
    if (!m) return null;
    this.i += m[0].length;
    return m[0];
  }

  private expect(c: string) {
    if (this.s[this.i] !== c) this.fail(`expected "${c}"`);
    this.i += 1;
  }

  body(closing: boolean): Body {
    return this.nested(() => {
      const out: Body = { attrs: new Map(), blocks: [] };
      for (;;) {
        this.ws(true);
        if (this.i >= this.s.length) {
          if (closing) this.fail('a "{" is never closed');
          return out;
        }
        if (this.s[this.i] === "}") {
          if (!closing) this.fail('unexpected "}"');
          this.i += 1;
          return out;
        }
        const start = this.i;
        const name = this.ident();
        if (!name) this.fail("expected a setting or block name");
        this.ws(false);
        if (this.s[this.i] === "=") {
          this.i += 1;
          this.ws(false);
          out.attrs.set(name!, this.expr(false));
          this.ws(false);
          if (this.i < this.s.length && !"\n}".includes(this.s[this.i])) {
            this.fail(`unexpected text after "${name}"`);
          }
          continue;
        }
        const labels: string[] = [];
        while (this.s[this.i] !== "{") {
          if (this.s[this.i] === '"') {
            const e = this.string();
            labels.push(e.t === "lit" ? String(e.v) : "");
          } else {
            const l = this.ident();
            if (!l) this.fail(`expected "{" after "${name}"`);
            labels.push(l!);
          }
          this.ws(false);
        }
        this.i += 1;
        const body = this.body(true);
        out.blocks.push({ type: name!, labels, body, text: this.s.slice(start, Math.min(this.i, start + 400)) });
      }
    });
  }

  /** `nl` is true inside brackets, where an expression may continue on the next line. */
  private expr(nl: boolean): Expr {
    return this.nested(() => {
      const v = this.primary();
      const save = this.i;
      this.ws(nl);
      const c = this.s[this.i];
      if (c !== undefined && "?+-*/%<>!&|=.[".includes(c)) {
        this.skipRest(nl);
        return { t: "unk" } as Expr;
      }
      this.i = save;
      return v;
    });
  }

  /** Step over an expression we don't evaluate (conditionals, maths, `for`). */
  private skipRest(nl: boolean) {
    let open = 0;
    for (;;) {
      this.ws(nl || open > 0);
      const c = this.s[this.i];
      if (c === undefined) {
        if (open > 0) this.fail("a bracket is never closed");
        return;
      }
      if (c === '"') this.string();
      else if (this.s.startsWith("<<", this.i)) this.heredoc();
      else if ("([{".includes(c)) {
        open += 1;
        this.i += 1;
      } else if (")]}".includes(c)) {
        if (open === 0) return;
        open -= 1;
        this.i += 1;
      } else if (open === 0 && (c === "," || c === "\n")) return;
      else this.i += 1;
    }
  }

  private isFor(): boolean {
    const re = /\s*for\s/y;
    re.lastIndex = this.i + 1;
    return re.test(this.s);
  }

  private primary(): Expr {
    const c = this.s[this.i];
    if (c === '"') return this.string();
    if (this.s.startsWith("<<", this.i)) return this.heredoc();
    if ((c === "[" || c === "{") && this.isFor()) {
      this.i += 1;
      this.skipRest(true);
      this.expect(c === "[" ? "]" : "}");
      return { t: "unk" };
    }
    if (c === "[") {
      this.i += 1;
      return { t: "list", items: this.items("]") };
    }
    if (c === "{") {
      this.i += 1;
      const entries: [Expr, Expr][] = [];
      for (;;) {
        this.ws(true);
        if (this.s[this.i] === "}") break;
        const key = this.primary();
        this.ws(false);
        if (this.s[this.i] !== "=" && this.s[this.i] !== ":") this.fail('expected "=" in an object');
        this.i += 1;
        this.ws(false);
        entries.push([
          key.t === "ref" && key.path.length === 1 ? { t: "lit", v: String(key.path[0]) } : key,
          this.expr(false),
        ]);
        this.ws(false);
        if (this.s[this.i] === ",") this.i += 1;
        else if (this.s[this.i] !== "\n" && this.s[this.i] !== "}") this.fail('expected "," or a new line in an object');
      }
      this.i += 1;
      return { t: "obj", entries };
    }
    if (c === "(") {
      this.i += 1;
      this.ws(true);
      const e = this.expr(true);
      this.ws(true);
      this.expect(")");
      return e;
    }
    if (c === "!" || (c === "-" && !/\d/.test(this.s[this.i + 1] ?? ""))) {
      this.i += 1;
      this.primary();
      return { t: "unk" };
    }
    const num = /-?\d+(\.\d+)?([eE][+-]?\d+)?/y;
    num.lastIndex = this.i;
    const m = num.exec(this.s);
    if (m) {
      this.i += m[0].length;
      return { t: "lit", v: Number(m[0]) };
    }
    const name = this.ident();
    if (!name) this.fail("expected a value");
    if (name === "true" || name === "false") return { t: "lit", v: name === "true" };
    if (name === "null") return { t: "lit", v: null };
    if (this.s[this.i] === "(") {
      this.i += 1;
      return { t: "call", name: name!, args: this.items(")") };
    }
    const path: (string | number)[] = [name!];
    for (;;) {
      if (this.s[this.i] === ".") {
        this.i += 1;
        const re = /\*|\d+/y;
        re.lastIndex = this.i;
        const idx = re.exec(this.s);
        if (idx) {
          this.i += idx[0].length;
          path.push(idx[0] === "*" ? "*" : Number(idx[0]));
        } else {
          const part = this.ident();
          if (!part) this.fail('expected a name after "."');
          path.push(part!);
        }
      } else if (this.s[this.i] === "[") {
        this.i += 1;
        this.ws(true);
        if (this.s[this.i] === "*") {
          this.i += 1;
          path.push("*");
        } else {
          const e = this.expr(true);
          path.push(e.t === "lit" && typeof e.v === "number" ? e.v : e.t === "lit" ? String(e.v) : "?");
        }
        this.ws(true);
        this.expect("]");
      } else return { t: "ref", path };
    }
  }

  private items(close: string): Expr[] {
    const out: Expr[] = [];
    for (;;) {
      this.ws(true);
      if (this.s[this.i] === close) break;
      out.push(this.expr(true));
      this.ws(true);
      if (this.s.startsWith("...", this.i)) {
        this.i += 3;
        out[out.length - 1] = { t: "unk" };
        this.ws(true);
      }
      if (this.s[this.i] === ",") this.i += 1;
      else if (this.s[this.i] !== close) this.fail(`expected "," or "${close}"`);
    }
    this.i += 1;
    return out;
  }

  private string(): Expr {
    this.i += 1;
    return this.template(true);
  }

  template(quoted: boolean): Expr {
    const parts: (string | Expr)[] = [];
    let text = "";
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined || (quoted && c === "\n")) {
        if (quoted) this.fail("a quote is never closed");
        break;
      }
      if (quoted && c === '"') {
        this.i += 1;
        break;
      }
      if (quoted && c === "\\") {
        const n = this.s[this.i + 1] ?? "";
        if (n === "u") {
          text += String.fromCharCode(parseInt(this.s.slice(this.i + 2, this.i + 6), 16) || 0xfffd);
          this.i += 6;
        } else {
          text += ({ n: "\n", t: "\t", r: "\r" } as Record<string, string>)[n] ?? n;
          this.i += 2;
        }
      } else if (this.s.startsWith("$${", this.i) || this.s.startsWith("%%{", this.i)) {
        text += c + "{";
        this.i += 3;
      } else if (this.s.startsWith("${", this.i)) {
        this.i += 2;
        if (this.s[this.i] === "~") this.i += 1;
        this.ws(true);
        const e = this.expr(true);
        this.ws(true);
        if (this.s[this.i] === "~") this.i += 1;
        this.expect("}");
        if (text) parts.push(text);
        text = "";
        parts.push(e);
      } else if (this.s.startsWith("%{", this.i)) {
        this.i += 2;
        this.skipRest(true);
        this.expect("}");
        parts.push({ t: "unk" });
      } else {
        text += c;
        this.i += 1;
      }
    }
    if (parts.length === 0) return { t: "lit", v: text };
    if (text) parts.push(text);
    return { t: "tpl", parts };
  }

  private heredoc(): Expr {
    const re = /<<(-?)([A-Za-z_]\w*)[ \t]*\r?\n/y;
    re.lastIndex = this.i;
    const m = re.exec(this.s);
    if (!m) this.fail("this multi-line text can't be read");
    let pos = this.i + m![0].length;
    let lines: string[] = [];
    for (;;) {
      if (pos >= this.s.length) this.fail(`multi-line text "${m![2]}" is never closed`);
      const nl = this.s.indexOf("\n", pos);
      const end = nl < 0 ? this.s.length : nl;
      const line = this.s.slice(pos, end);
      if (line.trim() === m![2]) {
        this.i = end;
        break;
      }
      lines.push(line);
      pos = end + 1;
    }
    if (m![1]) {
      const pads = lines.filter((l) => l.trim()).map((l) => l.length - l.trimStart().length);
      const pad = pads.length ? pads.reduce((a, b) => Math.min(a, b)) : 0;
      lines = lines.map((l) => l.slice(pad));
    }
    const inner = new Parser(lines.join("\n") + "\n");
    inner.depth = this.depth;
    return inner.template(false);
  }
}

export function parseHcl(source: string): Body {
  return new Parser(source.replace(/^\uFEFF/, "")).body(false);
}

/** Works out values. `external` answers references to resources and data sources. */
export class Evaluator {
  private readonly active = new Set<string>();
  private work = 0;
  readonly defaultsUsed = new Set<string>();

  constructor(
    private readonly locals: Map<string, Expr>,
    private readonly defaults: Map<string, Expr>,
    private readonly external: (path: (string | number)[]) => Value | undefined
  ) {}

  /** Runs `fn` unless `key` is already being worked out (a loop in the file). */
  guard<T>(key: string, fn: () => T, fallback: T): T {
    if (this.active.has(key) || this.active.size > MAX_DEPTH) return fallback;
    this.active.add(key);
    try {
      return fn();
    } finally {
      this.active.delete(key);
    }
  }

  private spend(n: number) {
    this.work += n;
    if (this.work > MAX_WORK) throw new HclError("Terraform file is too complex to analyse safely.");
  }

  body(body: Body): Record<string, Value> {
    const out: Record<string, Value> = {};
    for (const [k, e] of body.attrs) out[k] = this.value(e);
    for (const b of body.blocks) {
      const list = Array.isArray(out[b.type]) ? (out[b.type] as Value[]) : (out[b.type] = []);
      list.push(b.type === "dynamic" ? (b.labels[0] ?? "") : this.body(b.body));
    }
    return out;
  }

  value(e: Expr): Value {
    this.spend(1);
    switch (e.t) {
      case "lit":
        if (typeof e.v === "string") this.spend(e.v.length);
        return e.v;
      case "unk":
        return unresolved("expression");
      case "list":
        return e.items.map((x) => this.value(x));
      case "obj":
        return Object.fromEntries(e.entries.map(([k, v]) => [this.text(this.value(k)), this.value(v)]));
      case "tpl": {
        if (e.parts.length === 1 && typeof e.parts[0] !== "string") return this.value(e.parts[0]);
        const out = e.parts.map((p) => (typeof p === "string" ? p : this.text(this.value(p)))).join("");
        this.spend(out.length);
        return out;
      }
      case "call":
        return this.call(e.name, e.args);
      case "ref":
        return this.ref(e.path);
    }
  }

  private text(v: Value): string {
    return v === null || typeof v === "object" ? unresolved("expression") : String(v);
  }

  private call(name: string, args: Expr[]): Value {
    const vals = args.map((a) => this.value(a));
    if (name === "jsonencode" && vals.length === 1) {
      const out = JSON.stringify(vals[0]);
      this.spend(out.length);
      return out;
    }
    if ((name === "toset" || name === "tolist") && vals.length === 1) return vals[0];
    if (name === "concat" && vals.every(Array.isArray)) return (vals as Value[][]).flat(1);
    return unresolved(`${name}()`);
  }

  private ref(path: (string | number)[]): Value {
    const label = path.join(".");
    const source = path[0] === "local" ? this.locals : path[0] === "var" ? this.defaults : null;
    if (!source) return this.external(path) ?? unresolved(label);
    const key = String(path[1]);
    const expr = source.get(key);
    if (!expr) return unresolved(label);
    if (path[0] === "var") this.defaultsUsed.add(key);
    let v: Value | undefined = this.guard<Value>(`${path[0]}.${key}`, () => this.value(expr), unresolved(label));
    for (const p of path.slice(2)) {
      v = v !== null && typeof v === "object" && Object.hasOwn(v, p)
        ? (v as Record<string | number, Value>)[p]
        : undefined;
    }
    return v === undefined ? unresolved(label) : v;
  }
}
