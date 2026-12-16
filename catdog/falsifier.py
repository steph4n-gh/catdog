"""Stage-2 deterministic pre-triage shortlister, EvidenceLedger, and Stage-4 reproducer runner."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import asdict
from pathlib import Path
from typing import Any

from catdog.schema import FalsifiedCandidate, VerifiedFinding

_SEVERITY_BASE_SCORE = {
    "critical": 100.0,
    "high": 75.0,
    "medium": 45.0,
    "low": 20.0,
}

_INTENTIONAL_TEST_MARKERS = (
    "should remain application-defined",
    "by design",
    "intentional",
    "expected to allow",
    "application-defined",
)

_NON_GUARANTEE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bnot\s+jailed\b", re.IGNORECASE),
    re.compile(r"\bnot\s+isolated\b", re.IGNORECASE),
    re.compile(r"\bno\s+isolation\b", re.IGNORECASE),
    re.compile(r"\bescaping\s+the\s+directory\b", re.IGNORECASE),
    re.compile(r"\bescaping\s+it\s+via\s+relative\s+path", re.IGNORECASE),
    re.compile(r"\brelative\s+path\s+lookups?\s+like\b", re.IGNORECASE),
    re.compile(r"\bcallers?\s+must\s+(?:validate|sanitize|check|confine|enforce|canonicalize|verify|authenticate|authorize)\b", re.IGNORECASE),
    re.compile(
        r"\bcallers?\s+(?:is|are)\s+responsible\s+for\s+(?:[^.;!\n]{0,80}\b"
        r"(?:validat\w*|sanitiz\w*|check\w*|confin\w*|canonicaliz\w*|resolv\w*|"
        r"authenticat\w*|authoriz\w*|verif\w*|escap\w*|trust\w*|filter\w*|"
        r"limit\w*|cap(?:ping)?|bound\w*|strip\w*|guard\w*|path\w*|symlink\w*|"
        r"travers\w*|permission\w*|access|scope|origin|redirect\w*|isolat\w*|"
        r"sandbox\w*|security))\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bdoes\s+not\s+(?:sanitize|confine|enforce|jail|isolate|restrict|prevent\s+(?:path\s+)?(?:traversal|escap(?:e|ing)))\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bintentionally\s+allows?\b", re.IGNORECASE),
    re.compile(r"\bby\s+design\b", re.IGNORECASE),
    re.compile(r"\bnot\s+a\s+security\s+boundary\b", re.IGNORECASE),
    re.compile(r"\bnot\s+(?:intended|designed)\s+(?:as|to\s+be)\s+a\s+(?:security\s+boundary|sandbox)\b", re.IGNORECASE),
)

_BROAD_NON_GUARANTEE_PATS = frozenset({9, 10})  # "intentionally allows", "by design"

_PATH_DOMAIN_RE = re.compile(
    r"\b(?:path|dir|directory|file|symlink|travers\w*|jail\w*|isolat\w*|sandbox\w*|confin\w*|escap\w*|root|archive|zip|tar|security\s+boundary)\b",
    re.IGNORECASE,
)

_TEST_BLOCK_START_RE = re.compile(
    r"^\s*(?:func\s+Test\w+|(?:async\s+)?def\s+test_\w+|#\[(?:tokio::)?test\b|(?:pub\s+)?(?:async\s+)?fn\s+test_\w+|(?:it|test)\s*\()",
)

_PROTECTIVE_NEGATION_RE = re.compile(
    r"(?<!\bdoes not\s)(?<!\bdo not\s)(?<!\bdoesn't\s)(?<!\bdon't\s)(?<!\bnot\s)"
    r"\b(?:prevents?|blocks?|rejects?|disallows?|forbids?|prohibits?|denies?|"
    r"stops?|protects?\s+against|guards?\s+against|cannot|never\s+allows?|"
    r"does\s+not\s+allow|must\s+not\s+allow|without\s+allowing)\b",
    re.IGNORECASE,
)

_SECURITY_PROMISE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bonly\s+read(?:-only)?\s+operations?\s+(?:are|is)\s+(?:permitted|allowed)\b", re.IGNORECASE),
    re.compile(
        r"(?<!\bdoes not\s)(?<!\bdo not\s)(?<!\bnot\s)"
        r"\b(?:rejects?|prevents?|blocks?|disallows?|forbids?|denies?|prohibits?)\s+"
        r"(?:path\s+)?(?:traversal|escap(?:e|ing)|symlinks?|writes?|modifications?|relative\s+path|directory\s+escape)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<!\bdoes not\s)(?<!\bdo not\s)(?<!\bnot\s)"
        r"\b(?:confines?|jails?|isolates?|restricts?|enforces?)\s+"
        r"(?:all\s+)?(?:access|paths?|lookups?|operations?|requests?|reads?|writes?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bmust\s+(?:not\s+allow|reject|prevent|block|enforce|confine)\b", re.IGNORECASE),
)

_DECL_LINE_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:export\s+)?(?:default\s+)?(?:async\s+)?"
    r"(?:func|def|fn|class|type|struct|interface|trait|function)\b"
)

_DOC_EXACT_FILENAMES = {
    "readme.md",
    "readme.rst",
    "readme.txt",
    "security.md",
    "doc.go",
    "interface.go",
    "interfaces.go",
    "fsconfig.go",
    "config.go",
    "options.go",
    "types.go",
    "lib.rs",
    "mod.rs",
}


def _strip_comment_prefix(raw_line: str) -> str:
    s = raw_line.strip()
    if s.startswith("/**"):
        s = s[3:]
    elif s.startswith("/*"):
        s = s[2:]
    if s.endswith("*/"):
        s = s[:-2]
    s = s.strip()
    if s.startswith("///") or s.startswith("//!"):
        s = s[3:]
    elif s.startswith("//"):
        s = s[2:]
    elif s.startswith("#") and not s.startswith("#["):
        s = s[1:]
    elif s.startswith("*"):
        s = s[1:]
    return re.sub(r"\s+", " ", s).strip()


def _is_negated_by_protection(text: str, match_start: int) -> bool:
    clause = re.split(r"[.;!]", text[:match_start])[-1]
    return bool(_PROTECTIVE_NEGATION_RE.search(clause))


def _match_non_guarantee_in_block(
    block: list[tuple[int, str]],
    *,
    generator: str = "",
) -> tuple[int, str] | None:
    non_empty = [(ln, txt) for ln, txt in block if txt]
    if not non_empty:
        return None
    spans: list[tuple[int, int, int, str]] = []
    parts: list[str] = []
    offset = 0
    for ln, txt in non_empty:
        if parts:
            offset += 1
        start = offset
        parts.append(txt)
        offset += len(txt)
        spans.append((start, offset, ln, txt))
    joined = " ".join(parts)
    gen_u = generator.upper()
    is_path_rule = gen_u in {
        "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
        "ARCHIVE_EXTRACTION_TRAVERSAL",
        "READONLY_OPEN_FLAG_GAP",
    }
    for pat_idx, pat in enumerate(_NON_GUARANTEE_PATTERNS):
        if is_path_rule and pat_idx in _BROAD_NON_GUARANTEE_PATS and not _PATH_DOMAIN_RE.search(joined):
            continue
        for m in pat.finditer(joined):
            if _is_negated_by_protection(joined, m.start()):
                continue
            hit_line = non_empty[0][0]
            hit_line_txt = non_empty[0][1]
            same_line = False
            for start, end, ln, txt in spans:
                if start <= m.start() < end:
                    hit_line = ln
                    hit_line_txt = txt
                    same_line = m.end() <= end
                    break
            if same_line:
                return hit_line, hit_line_txt[:180]
            s_start = max(0, joined.rfind(".", 0, m.start()) + 1)
            s_end = joined.find(".", m.end())
            snippet = joined[s_start : (s_end + 1 if s_end != -1 else len(joined))].strip()
            return hit_line, (snippet or joined)[:180]
    return None


def _block_has_security_promise(block: list[tuple[int, str]]) -> bool:
    joined = " ".join(txt for _, txt in block if txt)
    if not joined:
        return False
    return any(pat.search(joined) for pat in _SECURITY_PROMISE_PATTERNS)


def _extract_preceding_comment_block(lines: list[str], decl_line_1based: int) -> list[tuple[int, str]]:
    if not lines or decl_line_1based < 2 or decl_line_1based > len(lines):
        return []
    i = decl_line_1based - 2
    # Skip Python/Java decorators and Rust attributes sitting between doc comment and declaration
    while i >= 0 and re.match(r"^\s*(?:@[A-Za-z_]|#\[)", lines[i]):
        i -= 1
    if i < 0:
        return []

    raw_tail = lines[i].strip()
    if not raw_tail:
        return []

    # Block comment: /* ... */ or /** ... */
    if raw_tail.endswith("*/"):
        collected: list[tuple[int, str]] = []
        j = i
        while j >= 0 and (i - j) < 60:
            collected.append((j + 1, _strip_comment_prefix(lines[j])))
            if "/*" in lines[j]:
                break
            j -= 1
        collected.reverse()
        return [(ln, txt) for ln, txt in collected if txt]

    # Single-line comments: // ... or # ...
    if raw_tail.startswith("//"):
        collected = []
        j = i
        while j >= 0 and (i - j) < 60 and lines[j].lstrip().startswith("//"):
            collected.append((j + 1, _strip_comment_prefix(lines[j])))
            j -= 1
        collected.reverse()
        return [(ln, txt) for ln, txt in collected if txt]

    if raw_tail.startswith("#") and not raw_tail.startswith("#["):
        collected = []
        j = i
        while j >= 0 and (i - j) < 60:
            ls = lines[j].lstrip()
            if not ls.startswith("#") or ls.startswith("#["):
                break
            collected.append((j + 1, _strip_comment_prefix(lines[j])))
            j -= 1
        collected.reverse()
        return [(ln, txt) for ln, txt in collected if txt]

    return []


def _extract_python_docstring(lines: list[str], decl_line_1based: int) -> list[tuple[int, str]]:
    idx = decl_line_1based - 1
    if idx < 0 or idx >= len(lines):
        return []
    if not re.match(r"^\s*(?:async\s+)?(?:def|class)\s+", lines[idx]):
        return []

    # Advance to the end of the def/class signature (line ending with ':')
    sig_end = idx
    while sig_end < min(len(lines), idx + 15):
        if re.search(r":\s*(?:#.*)?$", lines[sig_end]):
            break
        sig_end += 1
    else:
        return []

    k = sig_end + 1
    while k < min(len(lines), sig_end + 4) and not lines[k].strip():
        k += 1
    if k >= len(lines):
        return []

    m = re.match(r'^\s*(?:[rRuUfFbB]{0,2})("""|\'\'\')(.*)$', lines[k])
    if not m:
        return []
    quote, rest = m.group(1), m.group(2)
    if quote in rest:
        body = re.sub(r"\s+", " ", rest.split(quote, 1)[0]).strip()
        return [(k + 1, body)] if body else []

    out: list[tuple[int, str]] = []
    first = re.sub(r"\s+", " ", rest).strip()
    if first:
        out.append((k + 1, first))
    for m_idx in range(k + 1, min(len(lines), k + 80)):
        ln_txt = lines[m_idx]
        if quote in ln_txt:
            before = re.sub(r"\s+", " ", ln_txt.split(quote, 1)[0]).strip()
            if before:
                out.append((m_idx + 1, before))
            break
        cleaned = re.sub(r"\s+", " ", ln_txt).strip()
        if cleaned:
            out.append((m_idx + 1, cleaned))
    return out


def _find_enclosing_decl_line(lines: list[str], line_1based: int, fn_name: str) -> int | None:
    if not lines or line_1based < 1 or line_1based > len(lines):
        return None
    idx = line_1based - 1
    if _DECL_LINE_RE.match(lines[idx]):
        return idx + 1
    nearest_decl: int | None = None
    fn_pat = re.compile(rf"\b{re.escape(fn_name)}\b") if fn_name else None
    for j in range(idx - 1, max(-1, idx - 65), -1):
        if _DECL_LINE_RE.match(lines[j]):
            if nearest_decl is None:
                nearest_decl = j + 1
            if fn_pat is None or fn_pat.search(lines[j]):
                return j + 1
    return nearest_decl if nearest_decl is not None else (idx + 1)


def _find_type_decl_line(lines: list[str], type_name: str) -> int | None:
    if not type_name or len(type_name) < 3:
        return None
    pat = re.compile(
        rf"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:export\s+)?(?:type|struct|class|interface|trait)\s+{re.escape(type_name)}\b"
    )
    for idx, ln in enumerate(lines):
        if pat.match(ln):
            return idx + 1
    return None


def _is_interface_or_doc_file(path: Path) -> bool:
    name_l = path.name.lower()
    if name_l in _DOC_EXACT_FILENAMES:
        return True
    if name_l.endswith(("_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js", ".servertest.ts")) or name_l.startswith("test_"):
        return False
    suf = path.suffix.lower()
    if suf in (".md", ".rst", ".txt", ".pyi"):
        return True
    if name_l.endswith(".d.ts"):
        return True
    stem_l = path.stem.lower()
    # Reject implementation files such as `infra-config.resolver.ts` or `auth-config.service.ts`
    if any(
        stem_l.endswith(role)
        for role in (
            ".resolver",
            ".controller",
            ".service",
            ".handler",
            ".router",
            ".middleware",
            ".processor",
            ".worker",
            ".component",
            "_resolver",
            "_controller",
            "_service",
            "_handler",
        )
    ):
        return False
    return stem_l.endswith(("config", "interface", "interfaces", "options", "spec"))


def _scan_interface_or_doc_file(
    doc_path: Path,
    symbol: str,
    type_name: str,
    fn_name: str,
    *,
    generator: str = "",
) -> tuple[int, str] | None:
    try:
        text = doc_path.read_text(errors="ignore")[:300_000]
    except OSError:
        return None
    if not text.strip():
        return None

    # Build identifier matchers: prefer specific symbol/type names over overly generic method names
    specific_terms: list[str] = []
    for term in (symbol, type_name):
        if term and len(term) >= 4 and term not in specific_terms:
            specific_terms.append(term)
    generic_methods = {"open", "read", "write", "close", "init", "run", "get", "set", "new", "call", "handle"}
    fn_specific = fn_name if (fn_name and len(fn_name) >= 4 and fn_name.lower() not in generic_methods) else ""

    specific_pats = [re.compile(rf"\b{re.escape(t)}\b", re.IGNORECASE) for t in specific_terms]
    fn_pat = re.compile(rf"\b{re.escape(fn_specific)}\b") if fn_specific else None

    if doc_path.suffix.lower() in (".md", ".rst", ".txt"):
        # Paragraph-level scan so disclaimers are scoped to the documented option/type
        lines = text.splitlines()
        para: list[tuple[int, str]] = []

        def _flush_para() -> tuple[int, str] | None:
            if not para:
                return None
            blob = " ".join(t for _, t in para)
            matched_ident = any(p.search(blob) for p in specific_pats) or (
                not specific_pats and fn_pat is not None and bool(fn_pat.search(blob))
            )
            if matched_ident:
                hit = _match_non_guarantee_in_block(para, generator=generator)
                if hit is not None:
                    return hit
            return None

        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped:
                hit = _flush_para()
                if hit is not None:
                    return hit
                para = []
            else:
                para.append((idx, re.sub(r"\s+", " ", stripped)))
        return _flush_para()

    # Source interface/config file: check comment blocks paired strictly with their own declaration line
    # (never body lines of an unrelated method that merely references a service field).
    lines = text.splitlines()
    n = len(lines)
    i = 0
    while i < n:
        stripped = lines[i].lstrip()
        block: list[tuple[int, str]] = []
        if stripped.startswith("//"):
            while i < n and lines[i].lstrip().startswith("//"):
                c = _strip_comment_prefix(lines[i])
                if c:
                    block.append((i + 1, c))
                i += 1
        elif stripped.startswith("/*"):
            while i < n:
                c = _strip_comment_prefix(lines[i])
                if c:
                    block.append((i + 1, c))
                if "*/" in lines[i]:
                    i += 1
                    break
                i += 1
        elif stripped.startswith("#") and not stripped.startswith("#["):
            while i < n and lines[i].lstrip().startswith("#") and not lines[i].lstrip().startswith("#["):
                c = _strip_comment_prefix(lines[i])
                if c:
                    block.append((i + 1, c))
                i += 1
        else:
            i += 1
            continue

        if not block:
            continue
        # Skip decorators/attributes to inspect only the single adjacent declaration signature line
        decl_idx = i
        while decl_idx < min(n, i + 4) and re.match(r"^\s*(?:@[A-Za-z_]|#\[)", lines[decl_idx]):
            decl_idx += 1
        decl_line_txt = lines[decl_idx] if decl_idx < n else ""
        comment_blob = " ".join(t for _, t in block)
        combined = f"{comment_blob} {decl_line_txt}"
        mentions_specific = any(p.search(combined) for p in specific_pats)
        mentions_fn_decl = fn_pat is not None and bool(fn_pat.search(decl_line_txt))
        if mentions_specific or (not specific_pats and mentions_fn_decl) or (
            mentions_fn_decl and "interface" in doc_path.stem.lower()
        ):
            hit = _match_non_guarantee_in_block(block, generator=generator)
            if hit is not None:
                return hit
    return None


def _detect_documented_non_guarantee(
    file_path: Path,
    line: int,
    symbol: str,
    repo_root: Path,
    *,
    generator: str = "",
) -> tuple[bool, str]:
    """Detect explicit threat-model non-guarantee disclaimers in doc comments or package docs.

    Checks:
    1. Doc comment block directly preceding `line` (or its enclosing declaration) and Python
       docstrings immediately following `def`/`class`.
    2. Receiver/class declaration doc comment in the same file (for qualified `Type.Method` symbols).
    3. Interface/config/README doc files in the same package directory and immediate parent dir.

    Avoids false demotions when a symbol's own doc comment promises a security boundary.
    """
    root = Path(repo_root).resolve()
    target = Path(file_path)
    if not target.is_absolute():
        target = root / target
    target = target.resolve()

    def _rel_label(p: Path) -> str:
        try:
            return p.resolve().relative_to(root).as_posix()
        except ValueError:
            return p.name

    sym_clean = symbol.strip()
    type_name = ""
    fn_name = sym_clean
    if "." in sym_clean:
        type_name, fn_name = sym_clean.rsplit(".", 1)
        type_name = type_name.lstrip("*").rsplit(".", 1)[-1]
    elif "::" in sym_clean:
        type_name, fn_name = sym_clean.rsplit("::", 1)
        type_name = type_name.rsplit("::", 1)[-1]

    own_promises_boundary = False
    if target.exists() and target.is_file():
        try:
            raw_text = target.read_text(errors="ignore")
            src_lines = raw_text[:400_000].splitlines()
        except OSError:
            raw_text = ""
            src_lines = []

        # Fail closed when the candidate line lies beyond the read/truncated prefix:
        # we cannot check whether the symbol's own doc promises a security boundary,
        # so never demote using unrelated earlier type or sibling-file comments.
        if src_lines and line and int(line) > len(src_lines):
            return False, ""

        if src_lines:
            decl_line = _find_enclosing_decl_line(src_lines, max(1, int(line or 1)), fn_name)
            blocks_to_check: list[list[tuple[int, str]]] = []
            if decl_line is not None:
                # Direct comment before candidate line (when different from enclosing decl)
                if line and line != decl_line:
                    blocks_to_check.append(_extract_preceding_comment_block(src_lines, int(line)))
                blocks_to_check.append(_extract_preceding_comment_block(src_lines, decl_line))
                if target.suffix.lower() in (".py", ".pyi"):
                    blocks_to_check.append(_extract_python_docstring(src_lines, decl_line))
                    if line and line != decl_line:
                        blocks_to_check.append(_extract_python_docstring(src_lines, int(line)))
            if type_name:
                type_line = _find_type_decl_line(src_lines, type_name)
                if type_line is not None:
                    blocks_to_check.append(_extract_preceding_comment_block(src_lines, type_line))
                    if target.suffix.lower() in (".py", ".pyi"):
                        blocks_to_check.append(_extract_python_docstring(src_lines, type_line))

            for blk in blocks_to_check:
                if not blk:
                    continue
                hit = _match_non_guarantee_in_block(blk, generator=generator)
                if hit is not None:
                    hit_line, quote = hit
                    return True, f'documented non-guarantee at {_rel_label(target)}:{hit_line}: "{quote}"'
                if _block_has_security_promise(blk):
                    own_promises_boundary = True

    # If the symbol's own doc comment explicitly promises a security boundary, do not demote
    # based on broader package/interface docs.
    if own_promises_boundary:
        return False, ""

    # Scan interface/config/README doc files in the same package directory and immediate parent dir
    search_dirs: list[Path] = []
    if target.parent.exists() and target.parent.is_dir():
        search_dirs.append(target.parent)
    parent_dir = target.parent.parent
    if (
        parent_dir != target.parent
        and parent_dir.exists()
        and parent_dir.is_dir()
        and (parent_dir == root or root in parent_dir.parents)
    ):
        search_dirs.append(parent_dir)

    seen_paths: set[Path] = {target}
    for sdir in search_dirs:
        try:
            entries = sorted(sdir.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        checked = 0
        for entry in entries:
            if checked >= 25:
                break
            if entry.is_symlink() or not entry.is_file():
                continue
            resolved = entry.resolve()
            if resolved in seen_paths or not _is_interface_or_doc_file(entry):
                continue
            seen_paths.add(resolved)
            checked += 1
            hit = _scan_interface_or_doc_file(resolved, sym_clean, type_name, fn_name, generator=generator)
            if hit is not None:
                hit_line, quote = hit
                return True, f'documented non-guarantee at {_rel_label(resolved)}:{hit_line}: "{quote}"'

    root_readme = root / "README.md"
    if root_readme.exists() and root_readme.is_file() and not root_readme.is_symlink():
        resolved_readme = root_readme.resolve()
        if resolved_readme not in seen_paths:
            hit = _scan_interface_or_doc_file(resolved_readme, sym_clean, type_name, fn_name, generator=generator)
            if hit is not None:
                hit_line, quote = hit
                return True, f'documented non-guarantee at {_rel_label(resolved_readme)}:{hit_line}: "{quote}"'

    return False, ""


def _split_test_blocks(test_text: str) -> list[str]:
    """Split a unit-test file/slice into individual test function blocks so markers stay scoped."""
    lines = test_text.splitlines()
    blocks: list[list[str]] = []
    current: list[str] = []
    for ln in lines:
        if _TEST_BLOCK_START_RE.match(ln):
            if current:
                blocks.append(current)
            current = [ln]
        elif current:
            current.append(ln)
    if current:
        blocks.append(current)
    if not blocks:
        return [test_text] if len(lines) <= 80 else []
    return ["\n".join(b) for b in blocks]


def _detect_explicitly_tested_behavior(file_path: Path, symbol: str) -> tuple[bool, str]:
    """Check embedded or sibling unit tests for explicit assertions locking in edge-case behavior.

    Requires BOTH the target symbol reference AND the intentional-behavior marker to appear
    within the SAME individual test function block (preventing file-wide keyword collisions
    across unrelated tests in large *_test files).
    """
    fn_name = symbol.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
    if not fn_name or len(fn_name) < 4:
        return False, ""

    candidates_to_read: list[Path] = []
    if file_path.exists() and file_path.is_file():
        candidates_to_read.append(file_path)

    stem = file_path.stem
    ext = file_path.suffix
    parent = file_path.parent
    for sibling_name in (
        f"{stem}_test{ext}",
        f"test_{stem}{ext}",
        f"{stem}.test{ext}",
        f"{stem}.spec{ext}",
    ):
        sib = parent / sibling_name
        if sib.exists() and sib.is_file():
            candidates_to_read.append(sib)

    for p in candidates_to_read:
        try:
            text = p.read_text(errors="ignore")[:400_000]
        except OSError:
            continue
        test_slice = text
        match_names = {fn_name.lower()}
        if p == file_path:
            idx = text.find("#[cfg(test)]")
            if idx == -1:
                idx = text.find("mod tests")
            if idx == -1:
                continue
            code_part = text[:idx]
            test_slice = text[idx:]
            cur_fn = None
            for line_txt in code_part.splitlines():
                m_fn = re.match(
                    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|def|func)\s+([A-Za-z_][A-Za-z0-9_]*)",
                    line_txt,
                )
                if m_fn:
                    cur_fn = m_fn.group(1)
                elif cur_fn and f"{fn_name}(" in line_txt:
                    match_names.add(cur_fn.lower())
        name_pats = [re.compile(rf"\b{re.escape(n)}\b", re.IGNORECASE) for n in sorted(match_names)]
        for blk in _split_test_blocks(test_slice):
            if not any(pat.search(blk) for pat in name_pats):
                continue
            blk_l = blk.lower()
            for marker in _INTENTIONAL_TEST_MARKERS:
                if marker in blk_l:
                    return True, f"unit test in {p.name} asserts '{marker}' for {', '.join(sorted(match_names))}"
    return False, ""


def _build_diff_summary(cand: dict[str, Any]) -> str:
    gen = str(cand.get("generator", ""))
    sym = str(cand.get("symbol", ""))
    ev = cand.get("evidence") or {}
    siblings = ev.get("enforcing_siblings") or []
    missing = ev.get("missing_guards") or []
    if gen == "SIBLING_SINK_GUARD_PARITY" and siblings and missing:
        return f"Sibling {siblings[0]} enforces {missing[:3]}; `{sym}` omits them"
    if gen == "NEGATIVE_CONTENT_LENGTH_BYPASS":
        return f"`{sym}` compares ContentLength < limit without >= 0 check ({ev.get('guard_expr', '')})"
    if gen == "STRING_LENGTH_AS_CONTENT_LENGTH":
        return f"`{sym}` sets HTTP Content-Length from UTF-16 JS `.length` instead of UTF-8 byte length"
    if gen == "REDIRECT_CREDENTIAL_STRIP_GAP":
        return f"`{sym}` strips Authorization on redirect without stripping Proxy-Authorization"
    if gen == "UNTRUSTED_FORWARDED_HEADER":
        return f"`{sym}` trusts X-Forwarded-*/Forwarded header without a visible trusted-proxy allowlist"
    if gen == "EMPTY_HMAC_KEY_ACCEPTANCE":
        return f"`{sym}` verifies HMAC without checking that the secret key is non-empty"
    if gen == "ARCHIVE_EXTRACTION_TRAVERSAL":
        return f"`{sym}` extracts archive entry path without traversal/symlink confinement"
    return str(cand.get("title", ""))[:180]


def triage_seams(
    seams_report: dict[str, Any],
    repo_root: Path,
    *,
    top_n: int = 15,
) -> dict[str, Any]:
    """Deterministic Stage-2 pre-triage filter, demotion engine, and top-N ranked shortlist.

    Scores candidates transparently by severity, calibrated confidence, Z3 SAT witness,
    and cross-file parity evidence—without arbitrary per-cohort generator boosts.
    """
    root = Path(repo_root).resolve()
    raw_candidates = list(seams_report.get("candidates") or [])
    scored: list[dict[str, Any]] = []
    demoted: list[dict[str, Any]] = []

    for c in raw_candidates:
        item = dict(c)
        ev = dict(item.get("evidence") or {})
        gen = str(item.get("generator", ""))
        sev = str(item.get("severity", "low")).lower()
        conf = float(item.get("confidence", 0.5))
        rel_file = str(item.get("file", ""))
        sym = str(item.get("symbol", ""))

        score = _SEVERITY_BASE_SCORE.get(sev, 20.0) + conf * 15.0
        triage_flags: list[str] = []
        demote_reasons: list[str] = []

        # 1. Transparent evidence signals (Z3 SAT witness + cross-file parity)
        z3_obs = item.get("z3_obligations") or []
        if any(str((o or {}).get("z3_status") or "").startswith("SAT_") for o in z3_obs):
            score += 20.0
            triage_flags.append("z3_sat_witness")

        if gen == "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT":
            score += 8.0
            triage_flags.append("structural_confinement")
        elif gen == "cache_key_omission":
            ctx_l = f"{rel_file} {sym}".lower()
            if any(tok in ctx_l for tok in ("jwt", "token", "jti", "replay", "auth", "session", "reuse")):
                score += 15.0
                triage_flags.append("auth_cache_key_collision")
        elif gen == "broken_merge_comparator":
            rel_l = rel_file.lower()
            if (
                rel_l.endswith((".tsx", ".jsx"))
                or rel_l.startswith("frontend/")
                or "/frontend/" in rel_l
                or "/site/src/" in rel_l
            ):
                score -= 45.0
                triage_flags.append("frontend_ui_comparator")
                demote_reasons.append("frontend UI table/list sort comparator")
        elif gen == "SIBLING_SINK_GUARD_PARITY":
            if ev.get("cross_file") and len(ev.get("missing_guards") or []) >= 2:
                score += 10.0
                triage_flags.append("cross_file_multi_guard_parity")
            if rel_file.endswith((".tsx", ".jsx")):
                score -= 20.0
                triage_flags.append("frontend_ui_component")

        # 2. Check 1-hop caller-guarded flag from cartographer or same-file caller scan
        caller_guarded = bool(ev.get("caller_guarded", False))
        if not caller_guarded and rel_file and sym and gen == "SIBLING_SINK_GUARD_PARITY":
            fn_short = sym.rsplit(".", 1)[-1]
            if fn_short and fn_short[0].islower() and len(fn_short) >= 6:
                fpath = root / rel_file
                if fpath.exists() and fpath.is_file():
                    try:
                        src = fpath.read_text(errors="ignore")[:200_000]
                        call_pat = re.compile(rf"\b{re.escape(fn_short)}\s*\(")
                        if (
                            len(call_pat.findall(src)) >= 2
                            and any(
                                tok in src.lower()
                                for tok in ("authorize(", "check_object_permissions", "rbac::", "enforce_rbac")
                            )
                            and not any(tok in str(ev.get("sink", "")).lower() for tok in ("authenticate", "validate"))
                        ):
                            caller_guarded = True
                    except OSError:
                        pass

        if caller_guarded:
            score -= 35.0
            triage_flags.append("caller_guarded")
            demote_reasons.append("direct callers already enforce security/RBAC guard")

        # 3. Boundary-schema validation demotion for key_field_aliasing
        if gen == "key_field_aliasing":
            schema_validated = bool(ev.get("typed_param_schema", False))
            if not schema_validated and rel_file:
                fpath = root / rel_file
                if fpath.exists() and fpath.is_file():
                    try:
                        src = fpath.read_text(errors="ignore")[:200_000]
                        sl = src.lower()
                        has_schema_lib = (
                            "schema.struct" in sl
                            or "schema.literal" in sl
                            or "z.object(" in sl
                            or "z.literal(" in sl
                            or "basemodel" in sl
                        )
                        if has_schema_lib and "kty" in sl and "crv" in sl and (
                            "schema.never" in sl or 'literal("ec")' in sl or "literal('ec')" in sl
                        ):
                            schema_validated = True
                    except OSError:
                        pass
            if schema_validated:
                score -= 40.0
                triage_flags.append("schema_validated_caller")
                demote_reasons.append("parameter validated by strict boundary schema (kty/crv literal constraints)")

        # 4. Co-located unit-test check for explicitly tested intentional edge cases
        if rel_file:
            tested, note = _detect_explicitly_tested_behavior(root / rel_file, sym)
            if tested:
                score -= 40.0
                triage_flags.append("explicitly_tested_behavior")
                demote_reasons.append(note)

        # 5. Doc-comment & interface threat-model intent filter
        if rel_file:
            doc_non_guar, doc_reason = _detect_documented_non_guarantee(
                root / rel_file,
                int(item.get("line", 1) or 1),
                sym,
                root,
                generator=gen,
            )
            if doc_non_guar:
                score -= 50.0
                triage_flags.append("documented_non_guarantee")
                demote_reasons.append(doc_reason)

        item["triage_score"] = round(score, 2)
        item["triage_flags"] = triage_flags
        item["diff_summary"] = _build_diff_summary(item)
        if demote_reasons:
            item["demote_reasons"] = demote_reasons
            demoted.append(item)
        else:
            scored.append(item)

    scored.sort(key=lambda x: (-x["triage_score"], x.get("file", ""), int(x.get("line", 0))))
    demoted.sort(key=lambda x: (-x["triage_score"], x.get("file", ""), int(x.get("line", 0))))
    shortlist = scored[: max(1, top_n)]

    return {
        "schema_version": "4.0",
        "target_root": str(root),
        "total_input": len(raw_candidates),
        "active_count": len(scored),
        "demoted_count": len(demoted),
        "shortlist_count": len(shortlist),
        "shortlist": shortlist,
        "demoted": demoted,
    }


class EvidenceLedger:
    """Maintains strictly separated `verified.json` and `falsified.json` records."""

    def __init__(self, ledger_dir: Path):
        self.ledger_dir = ledger_dir
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        self.verified_path = self.ledger_dir / "verified.json"
        self.falsified_path = self.ledger_dir / "falsified.json"

    def load_verified(self) -> list[VerifiedFinding]:
        if not self.verified_path.exists():
            return []
        raw = json.loads(self.verified_path.read_text())
        return [VerifiedFinding(**item) for item in raw]

    def load_falsified(self) -> list[FalsifiedCandidate]:
        if not self.falsified_path.exists():
            return []
        raw = json.loads(self.falsified_path.read_text())
        return [FalsifiedCandidate(**item) for item in raw]

    def record_verified(self, finding: VerifiedFinding) -> None:
        items = [f for f in self.load_verified() if f.finding_id != finding.finding_id]
        items.append(finding)
        self.verified_path.write_text(json.dumps([asdict(f) for f in items], indent=2) + "\n")

    def record_falsified(self, cand: FalsifiedCandidate) -> None:
        items = [c for c in self.load_falsified() if c.candidate_id != cand.candidate_id]
        items.append(cand)
        self.falsified_path.write_text(json.dumps([asdict(c) for c in items], indent=2) + "\n")

    def summary(self) -> dict[str, Any]:
        ver = self.load_verified()
        fal = self.load_falsified()
        by_sev: dict[str, int] = {}
        for f in ver:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        return {
            "verified_count": len(ver),
            "falsified_count": len(fal),
            "by_severity": by_sev,
        }


def run_reproducer(cmd: list[str], cwd: Path, timeout: float = 120.0) -> dict[str, Any]:
    """Execute a local unit-test reproducer and return exit code + combined output."""
    if not cmd:
        return {"returncode": 2, "red": False, "green": False, "excerpt": "empty command"}
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return {"returncode": 124, "red": False, "green": False, "excerpt": f"TIMEOUT after {timeout}s: {exc}"}
    except FileNotFoundError as exc:
        return {"returncode": 127, "red": False, "green": False, "excerpt": f"COMMAND NOT FOUND: {exc}"}
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    return {
        "returncode": proc.returncode,
        "red": proc.returncode != 0,
        "green": proc.returncode == 0,
        "excerpt": combined[-2000:],
    }
