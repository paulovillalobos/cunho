"""live_status (parties.Query.live_status, Statuses.live): a party's query that has its lists fetched again when a
response arrives, so a revocation counts from the moment the issuer publishes it, not from the refresher's next look."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from cunho_verifier.parties import PartiesError
from tests.demo.test_verifier import Issued, issued  # noqa: F401 - issued: fixture
from tests.demo.test_verifier_parties import KEY, against, answer, bearer, party, serving, write_parties
from tests.engine.helpers import ADMIN_TOKEN, Clock, Pki


def verdicts(issued: Issued, pki: Pki, clock: Clock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live: bool) -> list[str]:  # noqa: F811
    """Accepted once from a fresh copy; then the issuer revokes and publishes, the refresher does not look again,
    and the same card is shown: what the verifier says the second time."""
    cantina = party("cantina", KEY)
    cantina["queries"]["student-card"]["max_status_age"] = 86400
    if live:
        cantina["queries"]["student-card"]["live_status"] = True
    client = serving(tmp_path, write_parties(tmp_path / "conf", pki, cantina), issuer_runs=True)
    url = "/v1/parties/cantina/requests"

    def verdict() -> str:
        started = client.post(url, json={"query": "student-card"}, headers=bearer(KEY))
        assert started.status_code == 201, started.text
        made = started.json()
        answer(client, issued, made["link"])
        got: dict[str, Any] = client.get(f"{url}/{made['id']}", headers=bearer(KEY)).json()
        return f"{got['state']} {got.get('code', '')}".strip()

    with against(issued, monkeypatch):
        statuses = client.app.state.statuses  # type: ignore[attr-defined]
        statuses.refresh()
        # The refresher's next look has not come yet: it does not run again during this test.
        monkeypatch.setattr(statuses, "tick", lambda wait=False: None)
        first = verdict()
        revoked = issued.wallet.client.post(
            "/admin/revocations",
            json={"subject_ref": issued.subject_ref, "reason": "administrative"},
            headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
        )
        assert revoked.status_code == 200, revoked.text
        # Past the issuer's next publication after its jitter (an hour here, by its defaults); the refresher is not run.
        clock.now += 3600 + 61
        issued.issuer.status.publish()
        return [first, verdict()]


def test_without_live_status_the_copy_held_still_says_valid(
    issued: Issued, pki: Pki, clock: Clock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    assert verdicts(issued, pki, clock, tmp_path, monkeypatch, live=False) == ["accepted", "accepted"]


def test_with_live_status_a_published_revocation_refuses_the_next_card(
    issued: Issued, pki: Pki, clock: Clock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    assert verdicts(issued, pki, clock, tmp_path, monkeypatch, live=True) == ["accepted", "refused revoked"]


def test_live_status_is_true_or_false(pki: Pki, tmp_path: Path) -> None:
    cantina = party("cantina", KEY)
    cantina["queries"]["student-card"]["live_status"] = "yes"
    with pytest.raises(PartiesError, match="live_status must be true or false"):
        serving(tmp_path, write_parties(tmp_path / "conf", pki, cantina), issuer_runs=True)
