"""The demo till's own configuration: the one canteen that `/`, `/tx` and `/tx/{id}` show when VERIFIER_DEMO_TILL is
true, and never a pilot's. Its credential type is VERIFIER_VCT; what it asks, its rule and the lines it shows under
an accepted card are here, so that nothing a party asks, and no check of a party's, depends on them: a party's rule
comes from its own query alone (parties.py)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable

from cryptography import x509

from cunho_verifier.check import Accepted, check_presentation, check_rules

NAME = "Cantina (demo)"  # what a wallet shows as who asks at the demo till
WANTED = ["student_status", "institution", "valid_until"]  # the claims it asks
CARD_EQUAL: dict[str, str | bool | int] = {"student_status": "Ativo"}  # its rule: an active student
CARD_DATES: tuple[str, ...] = ("valid_until",)  # and a card within its validity
# What the demo till lists under an accepted card.
CHECKS = [
    "assinatura do emissor",
    "cartão na carteira do titular",
    "tipo e validade",
    "informação partilhada",
    "não revogado",
    "matrícula ativa",
]


def check_card(
    presentation: str,
    *,
    nonce: str,
    client_id: str,
    vct: str,
    anchors: list[x509.Certificate],
    fetch_status: Callable[[str], str | None],
    wanted: list[str],
    now: float,
) -> Accepted:
    """The demo canteen's whole check of one presented student card: the presentation, then the canteen's own rule
    (an active student, a card within its validity)."""
    accepted = check_presentation(
        presentation,
        nonce=nonce,
        client_id=client_id,
        vct=vct,
        anchors=anchors,
        fetch_status=fetch_status,
        wanted=wanted,
        now=now,
    )
    check_rules(accepted.claims, CARD_EQUAL, CARD_DATES, dt.datetime.fromtimestamp(now, dt.UTC).date())
    return accepted
