"""A demo's issuer that publishes its status lists every second, with no jitter: a revocation shows in the list a
second later at most, so a verifier that fetches the list when a card arrives refuses it at once."""

from __future__ import annotations

from collections.abc import Callable

from cunho.jose import parse_jws
from cunho.service import Issuer

from .conftest import Clock


def test_a_revocation_shows_within_a_second(make_issuer: Callable[..., Issuer], clock: Clock) -> None:
    issuer = make_issuer(status_revocation_jitter=0, status_publish_interval=1)
    ref = issuer.status.allocate()
    before = parse_jws(issuer.status_token(ref.list_id)).payload
    issuer.revoke({"list": ref.list_id, "index": ref.index, "reason": "death"}, "admin")
    clock.now += 1
    after = parse_jws(issuer.status_token(ref.list_id)).payload
    assert after["status_list"] != before["status_list"], "the revoked bit is in the next second's list"
    assert after["iat"] > before["iat"]
