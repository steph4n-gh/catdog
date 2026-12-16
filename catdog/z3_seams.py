"""Z3 SMT seam predicate solver & fail-closed UNSAT false-positive pruner for CatDog v5.3.

Uses a strictly fail-closed recursive-descent tokenizer/parser over pure intra-procedural
predicates supporting:
- Nested parentheses and boolean connectives (`&&`, `||`, `!`, `and`, `or`, `not`)
- Dense linear real comparisons (`<`, `<=`, `>`, `>=`, `==`, `!=`, `===`, `!==`) for
  branch partitioning and policy deny-override checks (preventing false UNSAT pruning
  on non-integer gaps such as `version <= 1` vs `version >= 2` in float-capable runtimes)
- Signed integer comparisons (`z3.Int`) for explicit integer sentinel checks (`-1`, `0`, `2^32`)
- Exact string-literal equality/inequality (`==`, `!=`, `===`, `!==`) via `z3.String`
- Quote-aware, injective flat call atoms preserving exact receiver paths and arguments

Explicit fail-closed soundness boundaries (returns `PARSE_UNSUPPORTED` / `UNKNOWN`,
never pruned as `UNSAT_SAFE`):
- Arithmetic/bitwise/index operators (`+`, `-`, `*`, `/`, `%`, `[`, `?`, `&`, `|`, `^`)
- Leading-zero octal integer literals (`010`, `0755`)
- Ambiguous unparenthesized negation before a comparison (`!a == b`)
- Nullable/tri-state comparisons (`x == true`, `x == false`, `x == null`/`nil`/`None`/`undefined`)
- Mixed loose (`==`/`!=`) and strict (`===`/`!==`) equality in the same obligation
- Heuristic stateful/non-deterministic call receivers & verb tokens (`rand.*`, `time.*`,
  `atomic.*`, `Allow*`, `TryAcquire`, `Read*`, `next*`, `increment*`, `Now`, etc.)
- Ordering dead-zone pruning (`<`, `<=`, `>`, `>=`) in `typescript`/`javascript`/`python`
  candidates where `NaN` or `undefined` can falsify both sides
- Multi-subject `content_length` comparisons (e.g., `req.ContentLength < resp.ContentLength`)
- Z3 `unknown` / timeout outcomes (only explicit `z3.unsat` yields `UNSAT_SAFE`)

Scope assumption: remaining parsed expressions are modeled as pure, side-effect-free
single-state predicates; the Rust cartographer skips single-state Z3 pruning obligations
for syntactic loops, closure/lambda callbacks, `goto` functions, and branch pairs separated
by a local variable assignment.

Production static-scan obligations (3 active emitters in `catdog-cartographer`):
1. `split_predicate_dead_zone` — checks `!(branch_a) && !(branch_b)` (prunes logical complements).
2. `negative_content_length` — checks `(request_content_length == -1) && guard` (prunes explicit `>= 0` guards).
3. `policy_deny_override` — checks `allow_cond && deny_cond` (prunes mutually exclusive pairs).

Additional standalone library solvers (for explicit programmatic/API use):
4. `merge_monotonicity` — checks `expected && !actual`.
5. `route_prefix_overlap` — Z3 String `PrefixOf` check for prefix shadowing and traversal.
6. `integer_bounds_overflow` — checks zero-sentinel skip and negative/32-bit bounds.
"""

from __future__ import annotations

import json
import re
from typing import Any, Literal

import z3

from catdog.schema import SeamReport, Z3Obligation

_WS_RE = re.compile(r"\s*")
_OP_OR_RE = re.compile(r"\|\||\bor\b", re.IGNORECASE)
_OP_AND_RE = re.compile(r"&&|\band\b", re.IGNORECASE)
_OP_CMP_RE = re.compile(r"<=|>=|===|!==|==|!=|<|>")
_OP_NOT_RE = re.compile(r"!(?!=)|\bnot\b", re.IGNORECASE)
_STR_RE = re.compile(r'"[^"\\]*"|\'[^\'\\]*\'')
# Match signed/unsigned decimal integers or floats (leading-zero octals rejected explicitly)
_NUM_RE = re.compile(r"-?\d+(?:\.\d+)?")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_WORD_SPLIT_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|[^A-Za-z]|$)|\d+")

_SOLVER_TIMEOUT_MS = 2000

_NULLISH_IDENTS = frozenset({"null", "nil", "none", "undefined", "nan"})
_BOOL_LITERALS = frozenset({"true", "false"})

_IMPURE_CALL_VERBS = frozenset(
    {
        "allow",
        "consume",
        "next",
        "pop",
        "push",
        "take",
        "read",
        "write",
        "inc",
        "dec",
        "increment",
        "decrement",
        "acquire",
        "release",
        "lock",
        "unlock",
        "trylock",
        "try_lock",
        "rand",
        "random",
        "step",
        "shift",
        "poll",
        "recv",
        "receive",
        "send",
        "emit",
        "commit",
        "rollback",
        "reset",
        "clear",
        "delete",
        "remove",
        "set",
        "put",
        "add",
        "append",
        "update",
        "save",
        "close",
        "open",
        "exec",
        "execute",
        "run",
        "fetch",
        "dial",
    }
)
_IMPURE_CALL_PREFIXES = (
    "try_",
    "pop_",
    "read_",
    "write_",
    "next_",
    "take_",
    "consume_",
    "inc_",
    "dec_",
    "acquire_",
    "release_",
)

_LIMIT_TOKENS = frozenset(
    {
        "max",
        "min",
        "limit",
        "cap",
        "bound",
        "threshold",
        "budget",
        "allowed",
        "quota",
        "ceiling",
        "maxsize",
        "maxmem",
    }
)


def _ident_tokens(name: str) -> set[str]:
    return {tok.lower() for tok in _WORD_SPLIT_RE.findall(name)}


def _is_valid_number_literal(raw: str) -> bool:
    """Reject leading-zero octal literals (`010`, `-0755`) while accepting `0`, `-0`, `0.5`, `10`."""
    body = raw[1:] if raw.startswith("-") else raw
    int_part = body.split(".", 1)[0]
    if len(int_part) > 1 and int_part.startswith("0"):
        return False
    return True


_IMPURE_RECEIVERS = frozenset(
    {
        "rand",
        "random",
        "rng",
        "secrets",
        "time",
        "clock",
        "system",
        "atomic",
        "math",
        "os",
        "io",
    }
)


def _is_impure_callee(fn_name: str) -> bool:
    parts = [p for p in fn_name.split(".") if p]
    if not parts:
        return False
    # Check stateful/non-deterministic receiver modules (`rand.Intn`, `time.Now`, `atomic.AddInt64`, `System.nanoTime`, `secrets.randbelow`)
    for parent in parts[:-1]:
        if parent.lower() in _IMPURE_RECEIVERS:
            return True
    leaf_raw = parts[-1]
    leaf = leaf_raw.lower()
    if leaf in _IMPURE_CALL_VERBS:
        return True
    if any(leaf.startswith(pfx) for pfx in _IMPURE_CALL_PREFIXES):
        return True
    tokens = _ident_tokens(leaf_raw)
    if tokens & (
        _IMPURE_CALL_VERBS
        | {"now", "try", "uuid", "clock", "sleep", "wait", "swap", "cas", "scan", "randbelow", "millis", "nano"}
    ):
        return True
    return False


def _scan_call(expr: str, pos: int) -> tuple[str, int] | None:
    """Scan a flat, quote-aware call atom starting at `pos` into an injective canonical form.

    Returns `(canonical_call, end_pos)` if `expr[pos:]` starts with `ident(...)` and all
    arguments are simple string literals, non-octal numbers, or identifiers; otherwise None.
    """
    m_fn = _IDENT_RE.match(expr, pos)
    if not m_fn:
        return None
    fn_name = m_fn.group(0)
    idx = m_fn.end()
    n = len(expr)
    while idx < n and expr[idx].isspace():
        idx += 1
    if idx >= n or expr[idx] != "(":
        return None
    if _is_impure_callee(fn_name):
        return None

    idx += 1  # consume '('
    args: list[str] = []
    while True:
        while idx < n and expr[idx].isspace():
            idx += 1
        if idx >= n:
            return None
        if expr[idx] == ")":
            if args and expr[idx - 1] == ",":
                return None
            return f"{fn_name}({', '.join(args)})", idx + 1

        if expr[idx] in ('"', "'"):
            m_str = _STR_RE.match(expr, idx)
            if not m_str:
                return None
            raw_s = m_str.group(0)
            args.append(json.dumps(raw_s[1:-1]))
            idx = m_str.end()
        elif expr[idx] == "-" or expr[idx].isdigit():
            m_num = _NUM_RE.match(expr, idx)
            if not m_num or not _is_valid_number_literal(m_num.group(0)):
                return None
            args.append(m_num.group(0))
            idx = m_num.end()
        else:
            m_id = _IDENT_RE.match(expr, idx)
            if not m_id:
                return None
            ident_val = m_id.group(0)
            if ident_val.lower() in _NULLISH_IDENTS:
                return None
            args.append(ident_val)
            idx = m_id.end()

        while idx < n and expr[idx].isspace():
            idx += 1
        if idx >= n:
            return None
        if expr[idx] == ",":
            idx += 1
            while idx < n and expr[idx].isspace():
                idx += 1
            if idx >= n or expr[idx] == ")":
                return None
            continue
        if expr[idx] == ")":
            return f"{fn_name}({', '.join(args)})", idx + 1
        # Nested call, operator, indexing, etc. inside arguments -> fail closed
        return None


def _tokenize(expr: str) -> list[tuple[str, str]] | None:
    """Strictly fail-closed tokenizer. Returns None on any unsupported syntax."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        ws = _WS_RE.match(expr, pos)
        if ws:
            pos = ws.end()
        if pos >= n:
            break

        ch = expr[pos]
        if ch == "(":
            tokens.append(("LP", "("))
            pos += 1
            continue
        if ch == ")":
            tokens.append(("RP", ")"))
            pos += 1
            continue

        # Match logical keywords & operators BEFORE call/ident so `not(a && b)` stays NOT + LP
        if m := _OP_OR_RE.match(expr, pos):
            tokens.append(("OR", m.group(0)))
            pos = m.end()
            continue
        if m := _OP_AND_RE.match(expr, pos):
            tokens.append(("AND", m.group(0)))
            pos = m.end()
            continue
        if m := _OP_CMP_RE.match(expr, pos):
            tokens.append(("CMP", m.group(0)))
            pos = m.end()
            continue
        if m := _OP_NOT_RE.match(expr, pos):
            tokens.append(("NOT", m.group(0)))
            pos = m.end()
            continue
        if m := _STR_RE.match(expr, pos):
            tokens.append(("STR", m.group(0)))
            pos = m.end()
            continue

        # Signed/unsigned numeric literal only when unary minus is valid (never binary `5 - y`)
        if m := _NUM_RE.match(expr, pos):
            raw_num = m.group(0)
            if not _is_valid_number_literal(raw_num):
                return None
            if raw_num.startswith("-"):
                prev_kind = tokens[-1][0] if tokens else None
                if prev_kind not in (None, "LP", "CMP", "OR", "AND", "NOT"):
                    return None
            # Reject suffixes like `0x10`, `1e5`, `10u64`, `1.2.3`
            if m.end() < n and (expr[m.end()].isalnum() or expr[m.end()] in (".", "_")):
                return None
            tokens.append(("NUM", raw_num))
            pos = m.end()
            continue

        # Check if an identifier is followed by `(` -> must parse cleanly as a pure flat call
        if m_id := _IDENT_RE.match(expr, pos):
            look = m_id.end()
            while look < n and expr[look].isspace():
                look += 1
            if look < n and expr[look] == "(":
                scanned = _scan_call(expr, pos)
                if scanned is None:
                    return None
                canon_call, end_pos = scanned
                tokens.append(("CALL", canon_call))
                pos = end_pos
                continue
            tokens.append(("IDENT", m_id.group(0)))
            pos = m_id.end()
            continue

        # Any unsupported operator (`+`, `-`, `*`, `/`, `[`, `?`, bitwise ops, etc.) fails closed
        return None

    return tokens


class _ParseContext:
    """Shared symbol tables and equality-mode tracker across predicates in one obligation."""

    def __init__(self, *, numeric_sort: Literal["real", "int"] = "real") -> None:
        self.numeric_sort = numeric_sort
        self.bool_env: dict[str, z3.BoolRef] = {}
        self.num_env: dict[str, z3.ArithRef] = {}
        self.str_env: dict[str, z3.SeqRef] = {}
        self.saw_loose_eq = False
        self.saw_strict_eq = False
        self.saw_ordering_cmp = False


class _ExprParser:
    """Fail-closed recursive-descent parser for boolean, real/int, and string-equality predicates."""

    def __init__(self, expr: str, ctx: _ParseContext) -> None:
        self.tokens = _tokenize(expr)
        self.idx = 0
        self.ctx = ctx

    def _peek(self, offset: int = 0) -> tuple[str, str] | None:
        if self.tokens is None or self.idx + offset >= len(self.tokens):
            return None
        return self.tokens[self.idx + offset]

    def _consume(self) -> tuple[str, str]:
        assert self.tokens is not None
        if self.idx >= len(self.tokens):
            raise ValueError("unexpected end of expression")
        tok = self.tokens[self.idx]
        self.idx += 1
        return tok

    def _get_bool(self, raw: str) -> z3.BoolRef:
        low = raw.strip().lower()
        if low == "true":
            return z3.BoolVal(True)
        if low == "false":
            return z3.BoolVal(False)
        if low in _NULLISH_IDENTS:
            raise ValueError("nullish literal unsupported")
        name = raw.strip()
        if name in self.ctx.num_env or name in self.ctx.str_env:
            raise ValueError(f"conflicting sort for `{name}`")
        if name not in self.ctx.bool_env:
            self.ctx.bool_env[name] = z3.Bool(name)
        return self.ctx.bool_env[name]

    def _get_num(self, kind: str, raw: str) -> z3.ArithRef:
        if kind == "NUM":
            if self.ctx.numeric_sort == "int":
                if "." in raw:
                    raise ValueError("float literal unsupported in integer sentinel solver")
                return z3.IntVal(int(raw))
            return z3.RealVal(raw)
        if kind not in ("IDENT", "CALL"):
            raise ValueError(f"expected numeric operand, got {kind}")
        if kind == "IDENT" and raw.strip().lower() in (_NULLISH_IDENTS | _BOOL_LITERALS):
            raise ValueError(f"non-numeric keyword `{raw}`")
        name = raw.strip()
        if name in self.ctx.bool_env or name in self.ctx.str_env:
            raise ValueError(f"conflicting sort for `{name}`")
        if name not in self.ctx.num_env:
            self.ctx.num_env[name] = (
                z3.Int(name) if self.ctx.numeric_sort == "int" else z3.Real(name)
            )
        return self.ctx.num_env[name]

    def _get_str(self, kind: str, raw: str) -> z3.SeqRef:
        if kind == "STR":
            return z3.StringVal(raw[1:-1])
        if kind not in ("IDENT", "CALL"):
            raise ValueError(f"expected string operand, got {kind}")
        if kind == "IDENT" and raw.strip().lower() in (_NULLISH_IDENTS | _BOOL_LITERALS):
            raise ValueError(f"non-string keyword `{raw}`")
        name = raw.strip()
        if name in self.ctx.bool_env or name in self.ctx.num_env:
            raise ValueError(f"conflicting sort for `{name}`")
        if name not in self.ctx.str_env:
            self.ctx.str_env[name] = z3.String(name)
        return self.ctx.str_env[name]

    def parse(self) -> z3.BoolRef | None:
        if not self.tokens:
            return None
        try:
            node = self._parse_or()
            if self.idx != len(self.tokens):
                return None
            if self.ctx.saw_loose_eq and self.ctx.saw_strict_eq:
                return None
            return node
        except Exception:
            return None

    def _parse_or(self) -> z3.BoolRef:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume()
            right = self._parse_and()
            left = z3.Or(left, right)
        return left

    def _parse_and(self) -> z3.BoolRef:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume()
            right = self._parse_not()
            left = z3.And(left, right)
        return left

    def _parse_not(self) -> z3.BoolRef:
        tok = self._peek()
        if tok is not None and tok[0] == "NOT":
            self._consume()
            # Fail closed on ambiguous precedence like `!a == b` (differs between C/Go/JS and Python);
            # explicit `!(a == b)` has LP next and parses unambiguously.
            nxt = self._peek(0)
            after = self._peek(1)
            if (
                nxt is not None
                and nxt[0] in ("IDENT", "CALL", "NUM", "STR")
                and after is not None
                and after[0] == "CMP"
            ):
                raise ValueError("ambiguous precedence: unary NOT before unparenthesized comparison")
            return z3.Not(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> z3.BoolRef:
        tok = self._peek()
        if tok is None:
            raise ValueError("unexpected end of expression")
        if tok[0] == "LP":
            self._consume()
            inner = self._parse_or()
            nxt = self._peek()
            if nxt is None or nxt[0] != "RP":
                raise ValueError("missing closing parenthesis")
            self._consume()
            return inner

        lhs_kind, lhs_val = self._consume()
        if lhs_kind not in ("IDENT", "CALL", "NUM", "STR"):
            raise ValueError(f"unexpected token {lhs_kind}")

        nxt = self._peek()
        if nxt is not None and nxt[0] == "CMP":
            _, op = self._consume()
            rhs_kind, rhs_val = self._consume()
            if rhs_kind not in ("IDENT", "CALL", "NUM", "STR"):
                raise ValueError(f"unexpected rhs token {rhs_kind}")

            # Reject chained comparisons (`a < b < c`)
            if (after := self._peek()) is not None and after[0] == "CMP":
                raise ValueError("chained comparison unsupported")

            if op in ("==", "!="):
                self.ctx.saw_loose_eq = True
            elif op in ("===", "!=="):
                self.ctx.saw_strict_eq = True

            # Reject nullish comparisons (`x == null`, `x != nil`, `x !== undefined`)
            if (lhs_kind == "IDENT" and lhs_val.lower() in _NULLISH_IDENTS) or (
                rhs_kind == "IDENT" and rhs_val.lower() in _NULLISH_IDENTS
            ):
                raise ValueError("nullish equality comparison unsupported")

            # Reject explicit boolean equality (`isLegacy == true` / `isLegacy == false`) because
            # nullable/tri-state values leave a real dead zone that 2-valued Bool would falsely prune.
            if (lhs_kind == "IDENT" and lhs_val.lower() in _BOOL_LITERALS) or (
                rhs_kind == "IDENT" and rhs_val.lower() in _BOOL_LITERALS
            ):
                raise ValueError("explicit boolean equality may hide nullable/tri-state dead zone")

            # String equality/inequality (`role == "admin"`)
            if lhs_kind == "STR" or rhs_kind == "STR":
                if op not in ("==", "===", "!=", "!=="):
                    raise ValueError(f"ordering comparison `{op}` unsupported on strings")
                sa = self._get_str(lhs_kind, lhs_val)
                sb = self._get_str(rhs_kind, rhs_val)
                return (sa == sb) if op in ("==", "===") else (sa != sb)

            # Numeric comparison (`z3.Real` or `z3.Int`)
            a = self._get_num(lhs_kind, lhs_val)
            b = self._get_num(rhs_kind, rhs_val)
            if op in ("<", "<=", ">", ">="):
                self.ctx.saw_ordering_cmp = True
            if op == "<":
                return a < b
            if op == "<=":
                return a <= b
            if op == ">":
                return a > b
            if op == ">=":
                return a >= b
            if op in ("==", "==="):
                return a == b
            if op in ("!=", "!=="):
                return a != b
            raise ValueError(f"unsupported comparison operator {op}")

        if lhs_kind in ("NUM", "STR"):
            raise ValueError("bare literal is not a boolean predicate")
        return self._get_bool(lhs_val)


def parse_predicate(
    expr: str,
    bool_env: dict[str, z3.BoolRef],
    num_env: dict[str, z3.ArithRef],
    str_env: dict[str, z3.SeqRef] | None = None,
    *,
    numeric_sort: Literal["real", "int"] = "real",
    ctx: _ParseContext | None = None,
) -> z3.BoolRef | None:
    if ctx is None:
        ctx = _ParseContext(numeric_sort=numeric_sort)
        ctx.bool_env = bool_env
        ctx.num_env = num_env
        ctx.str_env = str_env if str_env is not None else {}
    return _ExprParser(expr, ctx).parse()


def _format_arith_val(val: Any) -> int | str:
    if z3.is_int_value(val):
        return val.as_long()
    if z3.is_rational_value(val):
        if val.denominator_as_long() == 1:
            return val.numerator_as_long()
        return f"{val.numerator_as_long()}/{val.denominator_as_long()}"
    return str(val)


def _extract_model(model: z3.ModelRef, ctx: _ParseContext) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, var in ctx.bool_env.items():
        out[name] = bool(z3.is_true(model.evaluate(var, model_completion=True)))
    for name, var in ctx.num_env.items():
        val = model.evaluate(var, model_completion=True)
        out[name] = _format_arith_val(val)
    for name, var in ctx.str_env.items():
        val = model.evaluate(var, model_completion=True)
        out[name] = val.as_string() if hasattr(val, "as_string") else str(val)
    return out


def _make_solver() -> z3.Solver:
    s = z3.Solver()
    s.set("timeout", _SOLVER_TIMEOUT_MS)
    return s


_NAN_ORDERING_LANGS = frozenset({"typescript", "javascript", "python"})


def solve_split_predicate(ob: Z3Obligation, *, language: str | None = None) -> Z3Obligation:
    """Check whether branch_a and branch_b leave an uncovered dead zone (`!a && !b`).

    Uses dense `z3.Real` for numeric comparisons so non-integer gaps (`version <= 1` vs
    `version >= 2`) remain `SAT_DEAD_ZONE`, and fails closed (`PARSE_UNSUPPORTED`) on
    ordering comparisons for NaN/undefined-capable languages (`typescript`, `javascript`,
    `python`), while genuine partitions (`a && b` vs `!a || !b`) return `UNSAT_SAFE`.
    """
    if not ob.branch_a or not ob.branch_b:
        ob.z3_status = "SKIPPED"
        ob.witness = None
        return ob

    ctx = _ParseContext(numeric_sort="real")
    pa = _ExprParser(ob.branch_a, ctx).parse()
    pb = _ExprParser(ob.branch_b, ctx).parse()
    if pa is None or pb is None or (ctx.saw_loose_eq and ctx.saw_strict_eq):
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob
    if language and language.lower() in _NAN_ORDERING_LANGS and ctx.saw_ordering_cmp:
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob

    s_dead = _make_solver()
    s_dead.add(z3.Not(pa), z3.Not(pb))
    res_dead = s_dead.check()
    if res_dead == z3.sat:
        ob.z3_status = "SAT_DEAD_ZONE"
        ob.witness = _extract_model(s_dead.model(), ctx)
        return ob
    if res_dead != z3.unsat:
        ob.z3_status = "UNKNOWN"
        ob.witness = None
        return ob

    s_ov = _make_solver()
    s_ov.add(pa, pb)
    res_ov = s_ov.check()
    if res_ov == z3.sat:
        ob.z3_status = "SAT_OVERLAP"
        ob.witness = _extract_model(s_ov.model(), ctx)
        return ob
    if res_ov != z3.unsat:
        ob.z3_status = "UNKNOWN"
        ob.witness = None
        return ob

    ob.z3_status = "UNSAT_SAFE"
    ob.witness = None
    return ob


def _is_content_length_ident(name: str) -> bool:
    low = name.lower()
    return "contentlength" in low or "content_length" in low


def _is_limit_ident(name: str) -> bool:
    return bool(_ident_tokens(name) & _LIMIT_TOKENS)


def solve_negative_content_length(ob: Z3Obligation) -> Z3Obligation:
    """Prove whether `request_content_length == -1` (chunked/unknown body) satisfies the guard.

    Requires exactly one non-limit `*contentlength*` variable (so comparisons such as
    `r.ContentLength < maxContentLength` pin ONLY `r.ContentLength == -1`, and multi-message
    comparisons such as `req.ContentLength < resp.ContentLength` fail closed as `PARSE_UNSUPPORTED`).
    """
    if not ob.branch_a:
        ob.z3_status = "SKIPPED"
        ob.witness = None
        return ob

    ctx = _ParseContext(numeric_sort="int")
    guard = _ExprParser(ob.branch_a, ctx).parse()
    if guard is None:
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob

    all_cl_vars = [k for k in ctx.num_env.keys() if _is_content_length_ident(k)]
    limit_cl_vars = [k for k in all_cl_vars if _is_limit_ident(k)]
    subject_cl_vars = [k for k in all_cl_vars if k not in limit_cl_vars]

    # Must identify exactly one subject Content-Length variable; fail closed otherwise
    if len(subject_cl_vars) != 1:
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob

    subject_name = subject_cl_vars[0]
    s = _make_solver()
    s.add(ctx.num_env[subject_name] == -1)
    for name, var in ctx.num_env.items():
        if name != subject_name and _is_limit_ident(name):
            s.add(var >= 0)
    s.add(guard)

    res = s.check()
    if res == z3.sat:
        witness = _extract_model(s.model(), ctx)
        witness["content_length"] = -1
        ob.z3_status = "SAT_NEGATIVE_BYPASS"
        ob.witness = witness
    elif res == z3.unsat:
        ob.z3_status = "UNSAT_SAFE"
        ob.witness = None
    else:
        ob.z3_status = "UNKNOWN"
        ob.witness = None
    return ob


def solve_bound_alias(bit_width: int, modulus: int) -> dict[str, Any]:
    """Prove whether x < 2^bit_width admits a prime-field/range alias x + modulus < 2^bit_width."""
    x = z3.Int("x")
    s = _make_solver()
    limit = 1 << bit_width
    s.add(x >= 0, x < modulus, x + modulus < limit)
    res = s.check()
    if res == z3.sat:
        m = s.model()
        xv = m[x].as_long()
        return {
            "status": "SAT_ALIAS",
            "x": xv,
            "alias": xv + modulus,
            "alias_count": max(0, limit - modulus),
        }
    if res == z3.unsat:
        return {"status": "UNSAT_SAFE"}
    return {"status": "UNKNOWN"}


def solve_merge_monotonicity(ob: Z3Obligation) -> Z3Obligation:
    """Standalone helper: check merge monotonicity when concrete actual/expected predicates exist."""
    if not ob.branch_a or not ob.branch_b:
        ob.z3_status = "SKIPPED"
        ob.witness = None
        return ob

    ctx = _ParseContext(numeric_sort="real")
    actual = _ExprParser(ob.branch_a, ctx).parse()
    expected = _ExprParser(ob.branch_b, ctx).parse()
    if actual is None or expected is None or (ctx.saw_loose_eq and ctx.saw_strict_eq):
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob

    s = _make_solver()
    s.add(expected, z3.Not(actual))
    res = s.check()
    if res == z3.sat:
        ob.z3_status = "SAT_VIOLATION"
        ob.witness = _extract_model(s.model(), ctx)
    elif res == z3.unsat:
        ob.z3_status = "UNSAT_SAFE"
        ob.witness = None
    else:
        ob.z3_status = "UNKNOWN"
        ob.witness = None
    return ob


def solve_policy_deny_override(ob: Z3Obligation) -> Z3Obligation:
    """Prove whether an earlier ALLOW predicate can fire concurrently with a later DENY predicate.

    - `allow_cond="isAdmin"`, `deny_cond="isDenied"` -> `SAT_DENY_OVERRIDDEN`
    - `allow_cond="isAdmin && !isDenied"`, `deny_cond="isDenied"` -> `UNSAT_SAFE` (pruned)
    - `allow_cond='role == "admin"'`, `deny_cond='role == "banned"'` -> `UNSAT_SAFE` (pruned)
    - `allow_cond="role == 1"`, `deny_cond="role == 0"` -> `UNSAT_SAFE` (pruned)
    """
    if not ob.branch_a or not ob.branch_b:
        ob.z3_status = "SKIPPED"
        ob.witness = None
        return ob

    ctx = _ParseContext(numeric_sort="real")
    allow_pred = _ExprParser(ob.branch_a, ctx).parse()
    deny_pred = _ExprParser(ob.branch_b, ctx).parse()
    if allow_pred is None or deny_pred is None or (ctx.saw_loose_eq and ctx.saw_strict_eq):
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob

    s = _make_solver()
    s.add(allow_pred, deny_pred)
    res = s.check()
    if res == z3.sat:
        ob.z3_status = "SAT_DENY_OVERRIDDEN"
        ob.witness = _extract_model(s.model(), ctx)
    elif res == z3.unsat:
        ob.z3_status = "UNSAT_SAFE"
        ob.witness = None
    else:
        ob.z3_status = "UNKNOWN"
        ob.witness = None
    return ob


def solve_route_prefix_overlap(ob: Z3Obligation) -> Z3Obligation:
    """Standalone helper: Z3 String theory check for route prefix shadowing or uncanonicalized traversal."""
    exempt = (ob.branch_a or "").strip()
    protected = (ob.branch_b or "").strip()
    if not exempt.startswith("/") or not protected.startswith("/"):
        ob.z3_status = "SKIPPED"
        ob.witness = None
        return ob

    raw_path = z3.String("raw_path")
    z_exempt = z3.StringVal(exempt)
    z_protected = z3.StringVal(protected)

    s_shadow = _make_solver()
    s_shadow.add(z3.PrefixOf(z_exempt, raw_path))
    s_shadow.add(z3.PrefixOf(z_protected, raw_path))
    res_shadow = s_shadow.check()
    if res_shadow == z3.sat:
        witness_path = s_shadow.model().evaluate(raw_path, model_completion=True).as_string()
        ob.z3_status = "SAT_ROUTE_OVERLAP"
        ob.witness = {
            "raw_path": witness_path,
            "exempt_prefix": exempt,
            "protected_prefix": protected,
            "overlap_kind": "prefix_shadowing",
        }
        return ob
    if res_shadow != z3.unsat:
        ob.z3_status = "UNKNOWN"
        ob.witness = None
        return ob

    if "uncanonicalized" in (ob.note or "").lower():
        base = exempt.rstrip("/")
        s_trav = _make_solver()
        s_trav.add(z3.PrefixOf(z_exempt, raw_path))
        s_trav.add(raw_path == z3.Concat(z3.StringVal(base + "/.."), z_protected))
        res_trav = s_trav.check()
        if res_trav == z3.sat:
            witness_path = s_trav.model().evaluate(raw_path, model_completion=True).as_string()
            ob.z3_status = "SAT_ROUTE_OVERLAP"
            ob.witness = {
                "raw_path": witness_path,
                "exempt_prefix": exempt,
                "protected_prefix": protected,
                "overlap_kind": "dot_segment_traversal",
            }
            return ob
        if res_trav != z3.unsat:
            ob.z3_status = "UNKNOWN"
            ob.witness = None
            return ob

    ob.z3_status = "UNSAT_SAFE"
    ob.witness = None
    return ob


def solve_integer_bounds_overflow(ob: Z3Obligation) -> Z3Obligation:
    """Standalone helper: check whether a numeric guard fails open at `0`, `-1`, or `2^32`."""
    if not ob.branch_a:
        ob.z3_status = "SKIPPED"
        ob.witness = None
        return ob

    ctx = _ParseContext(numeric_sort="int")
    guard = _ExprParser(ob.branch_a, ctx).parse()
    if guard is None or not ctx.num_env:
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob

    limit_like = [k for k in ctx.num_env.keys() if _is_limit_ident(k)]
    non_limits = [k for k in ctx.num_env.keys() if k not in limit_like]
    if len(non_limits) != 1:
        ob.z3_status = "PARSE_UNSUPPORTED"
        ob.witness = None
        return ob
    primary_name = non_limits[0]
    primary_var = ctx.num_env[primary_name]

    note_l = (ob.note or "").lower()
    if "skip_when_zero" in note_l:
        s = _make_solver()
        s.add(primary_var == 0)
        s.add(z3.Not(guard))
        res = s.check()
        if res == z3.sat:
            ob.z3_status = "SAT_ZERO_BYPASS"
            ob.witness = _extract_model(s.model(), ctx)
        elif res == z3.unsat:
            ob.z3_status = "UNSAT_SAFE"
            ob.witness = None
        else:
            ob.z3_status = "UNKNOWN"
            ob.witness = None
        return ob

    s = _make_solver()
    for lname in limit_like:
        if lname != primary_name:
            s.add(ctx.num_env[lname] > 0)
            s.add(ctx.num_env[lname] < (1 << 31))
    s.add(z3.Or(primary_var == -1, primary_var == (1 << 32)))
    s.add(guard)
    res = s.check()
    if res == z3.sat:
        ob.z3_status = "SAT_BOUNDS_BYPASS"
        ob.witness = _extract_model(s.model(), ctx)
    elif res == z3.unsat:
        ob.z3_status = "UNSAT_SAFE"
        ob.witness = None
    else:
        ob.z3_status = "UNKNOWN"
        ob.witness = None
    return ob


def enrich_seam_report(report: SeamReport, *, prune_unsat: bool = True) -> SeamReport:
    """Evaluate all Z3 obligations across every SeamCandidate and prune sound UNSAT false positives."""
    kept = []
    pruned = 0
    for cand in report.candidates:
        all_unsat = bool(cand.z3_obligations)
        any_concrete_sat = False
        for ob in cand.z3_obligations:
            if ob.kind == "split_predicate_dead_zone":
                solve_split_predicate(ob, language=cand.language)
            elif ob.kind == "negative_content_length":
                solve_negative_content_length(ob)
            elif ob.kind == "merge_monotonicity":
                solve_merge_monotonicity(ob)
            elif ob.kind == "policy_deny_override":
                solve_policy_deny_override(ob)
            elif ob.kind == "route_prefix_overlap":
                solve_route_prefix_overlap(ob)
            elif ob.kind == "integer_bounds_overflow":
                solve_integer_bounds_overflow(ob)
            else:
                ob.z3_status = "SKIPPED"

            if ob.z3_status != "UNSAT_SAFE":
                all_unsat = False

            if ob.z3_status in (
                "SAT_NEGATIVE_BYPASS",
                "SAT_VIOLATION",
                "SAT_ROUTE_OVERLAP",
                "SAT_ZERO_BYPASS",
                "SAT_BOUNDS_BYPASS",
            ):
                any_concrete_sat = True

        if all_unsat:
            cand.confidence = min(cand.confidence, 0.25)
            if prune_unsat:
                pruned += 1
                continue
        elif any_concrete_sat:
            # Order-independent boost for concrete value witnesses without capping higher baseline confidence
            cand.confidence = max(cand.confidence, 0.80)

        kept.append(cand)

    report.candidates = kept
    setattr(report, "z3_pruned_count", pruned)
    return report
