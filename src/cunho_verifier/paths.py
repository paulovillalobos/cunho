"""Claims by path, for both formats (OpenID4VP 1.0 §7, claims path pointers).

A path is a tuple of components. For an SD-JWT VC: a text component names a member of an object, a whole number
>= 0 the element of an array at that index, and None every element of an array (`null` in the JSON). For an mdoc:
exactly two texts, the namespace and the element identifier (OpenID4VP 1.0 §7.2.1 and B.2.4).

A party file written before paths keeps its meaning: a claim, a rule's claim or a till_display entry written as a
name is the one-element path [name] (for an mdoc query, [the query's namespace, name]), and a name in `registered`
registers that name in any format and type (for an SD-JWT VC the top-level claim, for an mdoc the element of that
name in any namespace). A `registered` entry may instead be typed: {"format", "type", "path"}, which registers that
path of that credential type and format alone (CIR 2025/848 Annex I(9): the data, with the attestation type it is
grouped under).

The claims a party is given are the credential's claims reduced to what the query's paths select, keeping their
structure: an object keeps the members a path names, an array the elements a path selects (in their order, the
indexes not kept), and the values at the ends of the paths are whole. For an mdoc the claims are an object of
namespaces, each an object of elements: `{"eu.europa.ec.eudi.pid.1": {"family_name": "Silva"}}`. Two elements of
one name in two namespaces therefore never meet. For an SD-JWT VC asked by top-level names this is the object the
verifier always gave: `{"student_status": "Ativo"}`.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable
from typing import Any

Component = str | int | None
Path = tuple[Component, ...]
# A registered entry: (format, type, path), "" for any format or type (a name written in the old form).
Registered = tuple[str, str, Path]
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")  # a member name or an element identifier
MAX_PATH = 8  # components in one path
MAX_INDEX = 1024


class PathError(ValueError):
    """A path that is not one, with why."""


def read(value: Any, fmt: str, namespace: str = "") -> Path:
    """The path a party file writes: a name (the old form) or a list of components. For an mdoc, two texts (or a
    name, under the query's namespace)."""
    if isinstance(value, str):
        if not NAME.fullmatch(value):
            raise PathError(f"{value!r} is not a claim name (letters, digits, and _ . : - after the first)")
        if fmt == "mso_mdoc":
            if not namespace:
                raise PathError(f"{value!r} needs a namespace: write [namespace, element] or give the query one")
            return (namespace, value)
        return (value,)
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_PATH:
        raise PathError("a path is a list of 1 to 8 components")
    if fmt == "mso_mdoc":
        if len(value) != 2 or not all(isinstance(step, str) and NAME.fullmatch(step) for step in value):
            raise PathError("an mdoc path is [namespace, element], two names")
        return (value[0], value[1])
    path: list[Component] = []
    for step in value:
        if isinstance(step, str) and NAME.fullmatch(step):
            path.append(step)
        elif type(step) is int and 0 <= step < MAX_INDEX:
            path.append(step)
        elif step is None:
            path.append(None)
        else:
            raise PathError("a path's components are names, whole numbers from 0, or null")
    if not isinstance(path[0], str):
        raise PathError("a path begins with a name")
    return tuple(path)


def plain(path: Path) -> bool:
    """Whether every component is a name: a path a rule or a till may read one value at."""
    return all(isinstance(step, str) for step in path)


def label(path: Path) -> str:
    """The path as one line, for a refusal's claim, a log or a till: its components joined by / (null as *)."""
    return "/".join("*" if step is None else str(step) for step in path)


def written(path: Path) -> Any:
    """The path as the party API describes it: a name for a one-element path (the old form), a list otherwise."""
    return path[0] if len(path) == 1 and isinstance(path[0], str) else list(path)


def registered(value: Any) -> Registered:
    """One entry of `registered`: a name (any format and type) or {"format", "type", "path"}."""
    if isinstance(value, str):
        return ("", "", (read(value, "dc+sd-jwt")[0],))
    if not isinstance(value, dict) or set(value) != {"format", "type", "path"}:
        raise PathError("a registered entry is a name, or {format, type, path}")
    fmt, kind = value["format"], value["type"]
    if fmt not in ("dc+sd-jwt", "mso_mdoc", "jwt_vc_json") or not isinstance(kind, str) or not kind or len(kind) > 255:
        raise PathError(
            "a registered entry's format is dc+sd-jwt, mso_mdoc or jwt_vc_json, and its type a credential type"
        )
    return (fmt, kind, read(value["path"], fmt))


def is_pid(kind: str) -> bool:
    """Whether a credential type is a PID's, in either format: urn:eudi:pid:1 and its domestic types
    (urn:eudi:pid:<country>:1, CIR 2024/2977 Annex §4.2), eu.europa.ec.eudi.pid.1 and its domestic ones."""
    return kind.startswith("urn:eudi:pid:") or kind.startswith("eu.europa.ec.eudi.pid.")


def allowed(entries: Iterable[Registered], fmt: str, kind: str, path: Path, typed_only: bool = False) -> bool:
    """Whether a query may ask path of a credential of that format and type: an entry registers exactly that, or a
    name registered in the old form is the path's (the top-level claim of an SD-JWT VC, or of a W3C credential's
    subject, or the element of an mdoc). With typed_only (a PID's claims), only a typed entry counts."""
    for held_fmt, held_kind, held_path in entries:
        if held_fmt == "" and typed_only:
            continue
        if held_fmt == "":
            if path == held_path if fmt != "mso_mdoc" else (len(path) == 2 and path[1] == held_path[0]):
                return True
        elif (held_fmt, held_kind, held_path) == (fmt, kind, path):
            return True
    return False


def at(document: Any, path: Path) -> list[Any]:
    """The values path selects in document (DCQL §7.1: a name selects a member, an index an element, null every
    element); empty when it selects nothing."""
    found = [document]
    for step in path:
        nxt: list[Any] = []
        for node in found:
            if isinstance(step, str) and isinstance(node, dict) and step in node:
                nxt.append(node[step])
            elif isinstance(step, int) and isinstance(node, list) and step < len(node):
                nxt.append(node[step])
            elif step is None and isinstance(node, list):
                nxt.extend(node)
        found = nxt
    return found


def reduced(document: Any, paths: Iterable[Path]) -> Any:
    """document reduced to what the paths select, structure kept (the module's docstring). KeyError naming the
    first path that selects nothing."""
    kept: Any = None
    for path in paths:
        if not at(document, path):
            raise KeyError(label(path))
        kept = _merge(kept, _keep(document, path))
    return _final(kept) if kept is not None else {}


class _Picked(dict[int, Any]):
    """The elements kept of an array, by their index in it, until the whole is put back in order."""


class _Members(dict[str, Any]):
    """The members kept of an object, a selection inside it (never the object whole)."""


def _keep(node: Any, path: Path) -> Any:
    if not path:
        return node  # the value at the path's end, whole
    step, rest = path[0], path[1:]
    if isinstance(step, str):
        return _Members({step: _keep(node[step], rest)})
    picked = _Picked()
    for index, item in enumerate(node):
        if (step is None or index == step) and (not rest or at(item, rest)):
            picked[index] = _keep(item, rest)
    return picked


def _merge(left: Any, right: Any) -> Any:
    """Two selections of one value, whatever the order the paths came in: a value kept whole (a path ended there)
    holds everything a selection inside it would, and is kept; two selections of the same kind are merged."""
    if left is None:
        return right
    chosen = (_Members, _Picked)
    if not isinstance(left, chosen):
        return left
    if not isinstance(right, chosen):
        return right
    if type(left) is type(right):
        merged: dict[Any, Any] = type(left)()
        merged.update(left)
        for key, value in right.items():
            merged[key] = _merge(merged[key], value) if key in merged else value
        return merged
    return right  # (an object's members and an array's elements of one value cannot both be: no path makes them)


def _final(node: Any) -> Any:
    if isinstance(node, _Picked):
        return [_final(node[index]) for index in sorted(node)]
    if isinstance(node, _Members):
        return {key: _final(value) for key, value in node.items()}
    return node


# The value types a query may declare for a claim (value_types): what the value must be, in the credential's own
# encoding, for the claim to be taken (as the value_type of an issuer's claims metadata, OpenID4VCI 1.0 App. B.2).
TYPES = ("string", "full-date", "tdate", "uint", "int", "bool", "bytes", "array", "object")
DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
MOMENT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})")


def fits(kind: str, value: Any, fmt: str) -> bool:
    """Whether value, as the credential carries it, is of the declared kind. For an mdoc the value as its CBOR
    reads (mdoc.Tag for a tagged one): a full-date is tag 1004, a tdate tag 0, bytes a byte string. For an SD-JWT VC
    the JSON: a full-date is text YYYY-MM-DD, a tdate an RFC 3339 date-time, and bytes are not a JSON type."""
    tag = getattr(value, "number", None) if type(value).__name__ == "Tag" else None
    inner = getattr(value, "value", None)
    if kind == "string":
        return isinstance(value, str)
    if kind == "full-date":
        text = inner if (fmt == "mso_mdoc" and tag == 1004) else (value if fmt != "mso_mdoc" else None)
        return isinstance(text, str) and bool(DAY.fullmatch(text)) and _real(dt.date.fromisoformat, text)
    if kind == "tdate":
        text = inner if (fmt == "mso_mdoc" and tag == 0) else (value if fmt != "mso_mdoc" else None)
        moment = text.replace("Z", "+00:00") if isinstance(text, str) else ""
        return isinstance(text, str) and bool(MOMENT.fullmatch(text)) and _real(dt.datetime.fromisoformat, moment)
    if kind in ("uint", "int"):
        return type(value) is int and (kind == "int" or value >= 0)
    if kind == "bool":
        return isinstance(value, bool)
    if kind == "bytes":
        return fmt == "mso_mdoc" and isinstance(value, bytes)
    if kind == "array":
        return isinstance(value, list)
    return kind == "object" and isinstance(value, dict)


def _real(read_as: Any, text: str) -> bool:
    """Whether text, which has the form of a date or a moment, is a real one (no 31 February, no 25:00)."""
    try:
        read_as(text)
    except ValueError:
        return False
    return True
