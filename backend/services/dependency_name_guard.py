"""
Guardrails: block AI-generated fixes that introduce unknown or misspelled npm package names
(e.g. @radiv-ui/... instead of @radix-ui/...).

- **package.json**: A dependency key is "new" if it appears in the proposed file’s dep tree but not
  in the **original** file. Every new key must be in the **global allowlist**: all names from every
  ``package.json`` we already loaded for this run, plus each open issue’s ``package_name``.
- **Other source files**: Reject ``@scope/...`` import paths that are not in that allowlist.
"""

from __future__ import annotations

import json
import re
from difflib import get_close_matches
from typing import Any, Dict, List, Set, Tuple

_DEP_BLOCKS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)

# Scoped: from "@a/b" / require("@a/b/…")
_SCOPED_IMPORT = re.compile(r'["\'](@([^"\'/]+/[^"\'\s,;`]+?))["\']')

_OVERRIDE_KEY_SKIP = frozenset(
    {
        "dependencies",
        "peerDependencies",
        "devDependencies",
        "optionalDependencies",
    }
)


def _overrides_rec_pkg_keys(d: Any, out: Set[str], depth: int) -> None:
    """Recursively collect @scope/… override keys (npm v8+ can nest by package name)."""
    if not isinstance(d, dict) or depth > 20:
        return
    for k, v in d.items():
        if not isinstance(k, str) or not k or k.startswith(("$", "_")):
            continue
        if k in _OVERRIDE_KEY_SKIP:
            if isinstance(v, dict):
                _overrides_rec_pkg_keys(v, out, depth + 1)
            continue
        if k[0:1] == "@" and "/" in k:
            out.add(k)
        if isinstance(v, dict):
            _overrides_rec_pkg_keys(v, out, depth + 1)


def collect_npm_names_from_package_json_data(data: dict) -> Set[str]:
    out: Set[str] = set()
    for b in _DEP_BLOCKS:
        part = data.get(b)
        if isinstance(part, dict):
            for name in part.keys():
                if isinstance(name, str) and name:
                    out.add(name)
    if isinstance(data.get("overrides"), dict):
        _overrides_rec_pkg_keys(data["overrides"], out, 0)
    pnpm = data.get("pnpm")
    if isinstance(pnpm, dict) and isinstance(pnpm.get("overrides"), dict):
        _overrides_rec_pkg_keys(pnpm["overrides"], out, 0)
    if isinstance(data.get("resolutions"), dict):
        for rk in data["resolutions"].keys():
            if not isinstance(rk, str) or not rk:
                continue
            out.add(rk)
            if not rk.startswith("@"):
                if "@" in rk and not rk.startswith("@"):
                    out.add(rk.split("@", 1)[0])
            else:
                p = rk.rfind("/")
                if p == -1:
                    continue
                at = rk.rfind("@", p)
                if at > 0 and at > 1:
                    out.add(rk[:at])
    if isinstance(data.get("bundleDependencies"), list):
        for x in data["bundleDependencies"]:
            if isinstance(x, str) and x:
                out.add(x)
    return {n for n in out if n}


def collect_npm_names_from_json_text(text: str) -> Set[str]:
    try:
        d = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return set()
    if not isinstance(d, dict):
        return set()
    return collect_npm_names_from_package_json_data(d)


def build_global_allowlist(
    original_files: Dict[str, Any],
    open_issues: List[dict],
) -> Set[str]:
    out: Set[str] = set()
    for path, meta in (original_files or {}).items():
        if not isinstance(path, str) or not path.endswith("package.json"):
            continue
        if not isinstance(meta, dict):
            continue
        c = meta.get("content")
        if not isinstance(c, str):
            continue
        out |= collect_npm_names_from_json_text(c)
    for iss in open_issues or []:
        if not isinstance(iss, dict):
            continue
        pn = (iss.get("package_name") or "").strip()
        if pn:
            out.add(pn)
    return out


def format_npm_allowlist_for_prompt(
    original_files: Dict[str, Any],
    open_issues: List[dict],
    *,
    max_names: int = 500,
) -> str:
    """
    Human-readable list of allowed npm names for the bulk-fix AI prompt (same set as
    :func:`build_global_allowlist`). Truncated if huge to stay within token budget.
    """
    allow = build_global_allowlist(original_files, open_issues)
    if not allow:
        return (
            "\n## Allowed npm package names\n\n"
            "*(No `package.json` was loaded in this run — the server will still block "
            "new dependency names that are not in the repository.)*\n\n"
        )
    items = sorted(allow)[: max(0, int(max_names))]
    rest = max(0, len(allow) - len(items))
    lines = "\n".join(f"- `{n}`" for n in items)
    tail = ""
    if rest:
        tail = f"\n- *… and {rest} more — same allowlist; do not add names outside it.*\n"
    return (
        "\n## Allowed npm package names (authoritative for this run)\n\n"
        "For **package.json** (`dependencies` / `devDependencies` / `overrides` / `resolutions`, "
        "etc.) and for **scoped** `import` / `require` of `@scope/...`, you may use **only** the "
        "names below (union of all loaded manifests plus issue `package_name`s). **Do not** invent, "
        "typo, or substitute lookalike packages.\n\n"
        f"{lines}{tail}\n"
    )


# Version values a fix may introduce: registry ranges/tags, workspace: and catalog: protocols.
# Anything else (git+…, http(s)://, file:, link:, github:, user/repo, npm: aliases) points the
# dependency at code outside the registry, so an AI fix may keep such a value but never add one.
_SAFE_SPEC = re.compile(r"^[A-Za-z0-9.\-+*^~<>=|_ ]*$")
_SAFE_PROTOCOL = ("workspace:", "catalog:")
_SPEC_BLOCKS = _DEP_BLOCKS + ("overrides", "resolutions")


def _is_safe_spec(value: str) -> bool:
    v = value.strip()
    return bool(_SAFE_SPEC.fullmatch(v)) or v.startswith(_SAFE_PROTOCOL)


def _spec_leaves(node: Any, path: Tuple[str, ...], out: Dict[Tuple[str, ...], Any], depth: int) -> None:
    if depth > 20:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                _spec_leaves(v, path + (k,), out, depth + 1)
    else:
        out[path] = node


def _spec_map(data: dict) -> Dict[Tuple[str, ...], Any]:
    out: Dict[Tuple[str, ...], Any] = {}
    for b in _SPEC_BLOCKS:
        if b in data:
            _spec_leaves(data[b], (b,), out, 0)
    pnpm = data.get("pnpm")
    if isinstance(pnpm, dict) and "overrides" in pnpm:
        _spec_leaves(pnpm["overrides"], ("pnpm", "overrides"), out, 0)
    return out


def unsafe_package_json_changes(original_text: str, proposed_text: str) -> str:
    """Why an AI-written package.json change is refused, or "" when it is acceptable.

    Fixes only bump versions. They must not touch ``scripts`` (CI runs them on push, before any
    review) or point a dependency at a non-registry source.
    """
    try:
        proposed = json.loads(proposed_text or "{}")
    except (TypeError, ValueError):
        return "Refused: the proposed package.json is not valid JSON."
    try:
        original = json.loads(original_text or "{}")
    except (TypeError, ValueError):
        original = {}
    if not isinstance(proposed, dict):
        return "Refused: the proposed package.json is not a JSON object."
    if not isinstance(original, dict):
        original = {}
    for field in ("scripts", "bin"):
        if proposed.get(field) != original.get(field):
            return f"Refused: the fix changes \"{field}\" in package.json; fixes may only change versions."
    before = _spec_map(original)
    bad: List[str] = []
    for path, value in _spec_map(proposed).items():
        if before.get(path) == value:
            continue
        if not isinstance(value, str) or not _is_safe_spec(value):
            bad.append(f"{'.'.join(path)}={value!r}")
    if bad:
        return (
            "Refused: the fix sets non-registry dependency versions in package.json: "
            f"{sorted(bad)[:5]!r}. Use a version range from the npm registry."
        )
    return ""


def new_dep_keys_in_file(original_text: str, proposed_text: str) -> Set[str]:
    a = collect_npm_names_from_json_text(original_text)
    b = collect_npm_names_from_json_text(proposed_text)
    return b - a


def _find_unknown_scoped_in_source(proposed: str, allow: Set[str]) -> List[str]:
    bad: List[str] = []
    seen: Set[str] = set()
    for m in _SCOPED_IMPORT.finditer(proposed):
        s = m.group(1)
        if not s or s in seen or len(s) > 220 or "\n" in s or "/../" in s or ".." in s:
            continue
        seen.add(s)
        if s[0:1] != "@" or "/" not in s:
            continue
        if s in allow:
            continue
        bad.append(s)
    return bad


def validate_bulk_fix_against_dep_allowlist(
    fixes: Dict[str, str],
    original_files: Dict[str, Any],
    open_issues: List[dict],
) -> Tuple[bool, str]:
    allow = build_global_allowlist(original_files, open_issues)
    for path, proposed in (fixes or {}).items():
        if not isinstance(proposed, str) or not isinstance(path, str):
            continue
        if not path.endswith("package.json"):
            continue
        meta = (original_files or {}).get(path) or {}
        otxt = (meta or {}).get("content") if isinstance(meta, dict) else None
        if not isinstance(otxt, str):
            otxt = ""
        unsafe = unsafe_package_json_changes(otxt, proposed)
        if unsafe:
            return False, f"{unsafe} ({path})"
        not_allowed: Set[str] = set()
        for nk in new_dep_keys_in_file(otxt, proposed):
            if nk not in allow:
                not_allowed.add(nk)
        if not_allowed:
            srt = sorted(not_allowed)[:8]
            first = srt[0]
            hint = get_close_matches(first, list(allow), n=3, cutoff=0.5)
            hint_s = f" Suggested: {', '.join(hint)}." if hint else ""
            return (
                False,
                f"Refused: new or unknown package name(s) in {path}: {srt!r}. "
                f"Only use dependencies that already exist in the repo (or the issue’s package); "
                f"typoed alternatives are blocked. {hint_s}",
            )
    for path, proposed in (fixes or {}).items():
        if not isinstance(proposed, str) or not proposed or not isinstance(path, str):
            continue
        if path.endswith("package.json"):
            continue
        unknown = _find_unknown_scoped_in_source(proposed, allow)
        if unknown:
            u = list(dict.fromkeys(unknown))[:5]
            return (
                False,
                f"Refused: unknown scoped import(s) in {path}: {u!r}. Use only @scope/ packages that "
                f"already exist in a package.json in this repository.",
            )
    return True, ""


def validate_single_package_json_fix(
    original_text: str, proposed_text: str, issue_package_name: str
) -> Tuple[bool, str]:
    unsafe = unsafe_package_json_changes(original_text, proposed_text)
    if unsafe:
        return False, unsafe
    allow = collect_npm_names_from_json_text(original_text)
    pn = (issue_package_name or "").strip()
    if pn:
        allow = set(allow) | {pn}
    nks = new_dep_keys_in_file(original_text, proposed_text)
    bad = {k for k in nks if k not in allow}
    if not bad:
        return True, ""
    first = sorted(bad)[0]
    hint = get_close_matches(first, list(allow), n=3, cutoff=0.5)
    hint_s = f" Suggested: {', '.join(hint)}." if hint else ""
    return (
        False,
        f"Refused: new package name(s) not in manifest: {sorted(bad)[:5]!r}. {hint_s}",
    )
