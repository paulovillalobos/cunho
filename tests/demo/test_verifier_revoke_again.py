"""`till revoke-again` against a planted generation (review 8, B1): the generation of a revocation line is read
whatever its length and judged as a number against the set's own; `--above` far past the set's generation is
refused; only the node's own line form, from the start of the line, is a revocation."""

from __future__ import annotations

import io
from pathlib import Path

from cunho_verifier import applied as sets
from cunho_verifier import cli
from tests.demo.test_verifier_applied import Node
from tests.engine.helpers import Pki


def _with_tills(node: Node, generation: int) -> list[dict[str, str]]:
    tills = [{"id": f"{n:016x}", "party": "cantina", "query": "q", "label": f"till {n}"} for n in (1, 2, 3)]
    _, ring = node.custody().master()
    sets.write_set(node.data, sets.sign(dict(node.applied()) | {"generation": generation, "tills": tills}, ring))
    return tills


def _restore(node: Node, tills: list[dict[str, str]]) -> None:
    """What a restore does to the set: the archive's, which still holds every till."""
    _, ring = node.custody().master()
    sets.write_set(node.data, sets.sign(dict(node.applied()) | {"tills": tills}, ring))


def test_a_planted_generation_does_not_hide_a_later_revocation(pki: Pki, tmp_path: Path) -> None:
    """The reviewer's b01: one line of the copy (any line: here a note) ends in `; generation 999999999999`. A
    restore that takes it as --above is refused, with what to do; the operator gives --above from the node's own
    lines. A till revoked afterwards stays revoked across two restores, its generation read whatever its length."""
    node = Node(tmp_path / "node", pki)
    node.run("init")
    tills = _with_tills(node, 5)
    copy = tmp_path / "operator.log.second"
    copy.write_text("2026-11-24T09:00:00Z note: x; generation 999999999999\n")
    out = io.StringIO()
    assert cli.main(["till", "revoke-again", "--above", "999999999999", "-"], out, node.environ,
                    io.BytesIO(copy.read_bytes())) == 1  # fmt: skip
    assert node.applied()["generation"] == 5, "nothing was changed"
    assert node.run("till", "revoke-again", "--above", "6") and node.applied()["generation"] == 7
    node.run("till", "revoke", f"{2:016x}")
    line = [line for line in (node.data / "operator.log").read_text().splitlines() if "till revoke:" in line][-1]
    assert cli._revocation(line) is not None
    for _ in range(2):  # two restores, each of the archive that still holds till 2
        _restore(node, tills)
        node.run("till", "revoke-again")
        assert [till["id"][-1] for till in node.applied()["tills"]] == ["1", "3"]


def test_a_revocation_line_is_the_node_s_own_form_and_its_generation_a_number(pki: Pki, tmp_path: Path) -> None:
    """A copy's line is a revocation only in the node's own form from the start of the line (a note that holds the
    words is not); its generation is read as a number of any length, taken when it is above the set's and at most
    GENERATION_STEP above, and refused, and said, when it is further."""
    node = Node(tmp_path / "node", pki)
    node.run("init")
    _with_tills(node, 5)
    step = cli.GENERATION_STEP
    copy = (
        f"2026-11-25T11:00:00Z note: x 2026-11-25T11:00:00Z till revoke: {1:016x}; generation 9\n"
        f"2026-11-25T11:00:01Z till revoke: {2:016x}; generation {'0' * 20}8\n"  # 21 digits, the number 8
        f"2026-11-25T11:00:02Z till revoke: {3:016x}; generation {5 + step + 1}\n"
    )
    out = io.StringIO()
    assert cli.main(["till", "revoke-again", "-"], out, node.environ, io.BytesIO(copy.encode())) == 0
    assert [till["id"][-1] for till in node.applied()["tills"]] == ["1", "3"]
    assert f"1 line(s) of the copy name a generation more than {step} above the set's (5)" in out.getvalue()
