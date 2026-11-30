"""The probe presents mdocs as well as SD-JWT VCs (src/cunho_verifier/probe.py): its own document signer under its
own root, a valid mdoc and a revoked one on its one status list, presented every round at a till of its own, the
first expected accepted and the second refused as revoked."""

from __future__ import annotations

import json
import zlib
from pathlib import Path

import pytest
from cryptography import x509

import cunho_verifier.app as module
import cunho_verifier.probe as probe
from cunho.jose import b64u
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued is a fixture
from tests.demo.test_verifier_applied import Node
from tests.demo.test_verifier_pilot import node  # noqa: F401 - a fixture
from tests.demo.test_verifier_probe import Probed, told
from tests.engine.helpers import Pki


def with_mdocs(world: Probed, node: Node) -> None:  # noqa: F811
    """What the operator does for a probe's mdocs: the sample and the entry `probe init` printed in the party
    probe's file with the query probe-mdoc, apply, and a second till enrolled for that query."""
    (node.parties / "probe-mdoc-sample.txt").write_bytes((world.folder / "probe-mdoc-sample.txt").read_bytes())
    held = json.loads((node.parties / "probe.json").read_text())
    held["issuers"].append(probe.mdoc_entry(world.config))
    held["queries"][probe.MDOC_QUERY] = {
        "format": "mso_mdoc",
        "doctype": probe.PROBE_DOCTYPE,
        "namespace": probe.PROBE_DOCTYPE,
        "claims": ["probe"],
        "issuers": [probe.MDOC_ENTRY],
        "max_status_age": 600,
    }
    (node.parties / "probe.json").write_text(json.dumps(held))
    node.run("apply")
    assert world.app.state.reload()
    link = node.run("till", "add", "probe", probe.MDOC_QUERY, "probe-mdoc").strip().splitlines()[-1]
    digits = probe.enrol(world.config, world.web, link, probe.MDOC_TOKEN_FILE)
    world.client.cookies.clear()
    node.run("till", "confirm", link.split("#")[1].split(".")[0], digits)
    assert world.app.state.reload()
    world.app.state.statuses.refresh()


def test_a_round_presents_the_probes_mdocs_at_its_mdoc_till(
    issued: Issued,  # noqa: F811
    node: Node,  # noqa: F811
    pki: Pki,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [issued.issuer.time()]
    monkeypatch.setattr(module.time, "time", lambda: now[0])
    world = Probed(node, pki, tmp_path, now[0])
    world.now = now
    for secret in ("card-mdoc-valid.txt", "card-mdoc-revoked.txt", "mdoc-signing.key"):
        assert (world.folder / secret).stat().st_mode & 0o777 == 0o600
    with pytest.raises(probe.ProbeError, match="already"):
        probe.init_mdoc(world.config, now[0])
    with_mdocs(world, node)

    running = world.probe()
    found = running.round()
    assert found["accept"] and found["refuse"] and found["measured"], found
    assert told(world) == []
    counted = world.app.state.sessions.usage.months("probe")
    month = {name: n for held in counted.values() for name, n in held.items() if n}
    assert (month["accepted"], month["refused"]) == (2, 2), "an SD-JWT VC and an mdoc of each"

    # A node that no longer refuses the revoked mdoc (its list says nothing of card 3): the refusal check fails,
    # and the probe tells the node of the wrong yes, as it does of an SD-JWT VC.
    signing = probe._load_key(world.folder / "list.key")  # the probe's list signer, apart from its cards'
    leaf = (world.folder / "list.pem").read_bytes()
    listed = bytearray(16)
    listed[0] = 0b10
    payload = {
        "sub": world.config.status_url,
        "iat": int(now[0]),
        "ttl": probe.LIST_TTL,
        "status_list": {"bits": 1, "lst": b64u(zlib.compress(bytes(listed)))},
    }
    x5c = probe._x5c(x509.load_pem_x509_certificate(leaf))
    (world.folder / "public" / "status.jwt").write_text(
        probe._es256(signing, {"alg": "ES256", "typ": "statuslist+jwt", "x5c": x5c}, payload)
    )
    world.app.state.statuses.refresh()
    now[0] += 60
    found = running.round()
    assert found["accept"] and not found["refuse"], found
    assert "expected ('refused', 'revoked'), was ('accepted', None)" in found["why"]
