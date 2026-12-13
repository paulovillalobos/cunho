"""The text catalogue: everything the verifier says to a person, in each language a party may have. The lines of a
hosted till around its code, and one sentence for each outcome and each code of a verdict.

A party's own words go into the sentences as plain text: its name, and its word for the place (a canteen, a
library desk). They are length-limited when the party file is read, escaped where a page shows them, and read by
the operator at apply (`review`), because the name is also what a wallet shows as who asks. A sentence that names
the place keeps it in brackets after "neste local", so that it reads well whatever the word's gender.

No raw code is ever shown to a person: a code without a sentence here gets the sentence for `other`.
"""

from __future__ import annotations

TILL = {
    "pt": {
        "lang": "pt-PT",
        "scan": "Abra a sua aplicação de carteira e leia este código com ela",
        "asks_as": (
            "A sua carteira vai mostrar este pedido como vindo de {name}. Pode dizer que o pedido não está "
            "verificado ou não é de confiança. Se mostrar outro nome, pare."
        ),
        "privacy": "Privacidade",
        "not_available": "Indisponível: use a alternativa",
        "other_window": "Este posto está aberto noutra janela. Feche esta, ou recarregue-a para usar esta.",
        "ran_out": "O código expirou. Leia o novo.",
        "ours": "Falha nossa, não sua. Leia o código de novo.",
        "unlisted": "Esta credencial não é de um emissor aceite neste local ({place}).",
        "unfinished": "O telemóvel respondeu mas não concluiu; veja o telemóvel.",
        "enrol_title": "Registar este dispositivo como posto",
        "enrol_digits": "Leia estes seis algarismos a quem lhe telefonou:",
        "enrol_then": "Depois de os ler, abra o posto:",
        "enrol_open": "Abrir o posto",
        "enrol_used": "Esta ligação já foi usada. Peça uma nova.",
        "enrol_failed": "Não foi possível registar este dispositivo. Peça uma nova ligação.",
    },
    "en": {
        "lang": "en",
        "scan": "Open your wallet app and scan this code with it",
        "asks_as": (
            "Your wallet will show this request as coming from {name}. It may say the request is not verified "
            "or not trusted. If it shows another name, stop."
        ),
        "privacy": "Privacy",
        "not_available": "Not available: use the alternative",
        "other_window": "This till is open in another window. Close this one, or reload it to use this one.",
        "ran_out": "The code ran out. Scan the new one.",
        "ours": "Our fault, not yours. Scan the code again.",
        "unlisted": "This credential is not from an issuer accepted here ({place}).",
        "unfinished": "The phone answered but did not finish; look at the phone.",
        "enrol_title": "Register this device as a till",
        "enrol_digits": "Read these six digits to the person who phoned you:",
        "enrol_then": "After reading them out, open the till:",
        "enrol_open": "Open the till",
        "enrol_used": "This link was already used. Ask for a new one.",
        "enrol_failed": "This device could not be registered. Ask for a new link.",
    },
}

LATER = (
    "Não conseguimos verificar a credencial agora. A culpa não é sua. "
    "Tente de novo dentro de um minuto, ou use a alternativa indicada."
)

# What a till says of a credential it does not accept because of its own state (ended, not yet valid, revoked,
# suspended, without a status): one sentence for all of them. The screen is read by the cashier and by the queue,
# and which of these it is is the holder's own business; the code itself goes to the party's software, never to
# the screen.
NOT_ACCEPTED = {
    "pt": "Esta credencial não foi aceite aqui. Se tiver uma mais recente, escolha essa; se não, fale com o emissor.",
    "en": "This credential was not accepted here. If you have a newer one, choose it; if not, ask the issuer.",
}
LATER_EN = (
    "We could not check the credential just now. It is not your fault. Try again in a minute, or use the "
    "alternative shown."
)

# The sentence for each outcome: accepted, then a code of refused or of try_again. A till is told not_accepted for
# every refusal of the card's own state and for a party's rule (app.NOT_ACCEPTED_CODES), and shows that one
# sentence; the sentences of those codes are the party's software's (the API's reason).
RESULTS = {
    "en": {
        "accepted": "Accepted.",
        "type": "This is not the credential that is asked for.",
        "credential_expired": NOT_ACCEPTED["en"],
        "not_yet_valid": NOT_ACCEPTED["en"],
        "disclosure": "The credential could not be read; ask the issuer for a new one.",
        "claims": "Share everything that is asked and try again.",
        "no_status": NOT_ACCEPTED["en"],
        "revoked": NOT_ACCEPTED["en"],
        "suspended": NOT_ACCEPTED["en"],
        "rule": "This credential does not meet the rule in force here ({place}).",
        "issuer_country": NOT_ACCEPTED["en"],
        "not_accepted": NOT_ACCEPTED["en"],
        "status_stale": LATER_EN,
        "status_unavailable": LATER_EN,
        "status_unmapped": "We cannot check this credential here yet. It is not your fault. Use the alternative shown.",
        "other": "This could not be completed. Try again, or use the alternative shown.",
    },
    "pt": {
        "accepted": "Aceite.",
        "type": "Esta não é a credencial pedida.",
        "credential_expired": NOT_ACCEPTED["pt"],
        "not_yet_valid": NOT_ACCEPTED["pt"],
        "disclosure": "Não foi possível ler a credencial; peça uma nova ao emissor.",
        "claims": "Partilhe tudo o que é pedido e tente de novo.",
        "no_status": NOT_ACCEPTED["pt"],
        "revoked": NOT_ACCEPTED["pt"],
        "suspended": NOT_ACCEPTED["pt"],
        "rule": "Esta credencial não cumpre a regra em vigor neste local ({place}).",
        "issuer_country": NOT_ACCEPTED["pt"],
        "not_accepted": NOT_ACCEPTED["pt"],
        "status_stale": LATER,
        "status_unavailable": LATER,
        "status_unmapped": (
            "Ainda não conseguimos verificar esta credencial aqui. A culpa não é sua. Use a alternativa indicada."
        ),
        "other": "Não foi possível concluir. Tente de novo, ou use a alternativa indicada.",
    },
}


# Every code a verdict may carry (check.py and status.py give them); each has a sentence in every language.
CODES = (
    "type",
    "credential_expired",
    "not_yet_valid",
    "disclosure",
    "claims",
    "no_status",
    "revoked",
    "suspended",
    "rule",
    "issuer_country",
    "status_stale",
    "status_unavailable",
    "status_unmapped",
)
DEFAULT = "pt"


def _filled(line: str, name: str, place: str) -> str:
    """The line with the party's words in it; without a word for the place, without its brackets too."""
    line = line.replace(" ({place})", f" ({place})" if place else "")
    return line.replace("{name}", name).replace("{place}", place)


def language_of(spoken: tuple[str, ...] | list[str] = ()) -> str:
    """The first of a party's languages that the catalogue has, or the catalogue's own."""
    return next((language for language in spoken if language in RESULTS), DEFAULT)


def sentence(code: str | None, language: str = DEFAULT, place: str = "") -> str:
    """The sentence for a verdict: for its code or, with none, for an accepted one."""
    sentences = RESULTS[language_of([language])]
    return _filled(sentences.get(code or "accepted", sentences["other"]), "", place)


def till_texts(language: str, name: str, place: str) -> dict[str, str]:
    """Every line a till page may show for a party, with the party's own words in place."""
    lines = TILL[language] | {f"result_{code}": line for code, line in RESULTS[language].items()}
    return {key: _filled(line, name, place) for key, line in lines.items()}


def page_texts(spoken: tuple[str, ...] | list[str], name: str, places: dict[str, str]) -> dict[str, str]:
    """The lines of a till's page for a party that speaks one language or several: each line in the party's first
    language and, under it, in each of its others (a line that reads the same in two is said once)."""
    known = [language for language in spoken if language in TILL] or [DEFAULT]
    each = [till_texts(language, name, places.get(language, "")) for language in known]
    joined = {key: "\n".join(dict.fromkeys(texts[key] for texts in each)) for key in each[0]}
    return joined | {"lang": each[0]["lang"]}


def review(party_id: str, document: dict[str, object]) -> list[str]:
    """What a party's own words make, for the operator to read when they are applied: who a wallet will say is
    asking, and each line of a till that carries the party's words, as a person will read it."""
    name = str(document.get("name", ""))
    lines = [f'read {party_id}: a wallet shows this request as coming from "{name}"']
    words, fallback = document.get("words"), document.get("fallback")
    spoken = document.get("languages")
    for language in spoken if isinstance(spoken, list) else []:
        if language not in TILL:
            continue
        own = words.get(language, {}) if isinstance(words, dict) else {}
        filled = till_texts(language, name, str(own.get("place", "")) if isinstance(own, dict) else "")
        shown = [filled["asks_as"], filled["unlisted"]]
        shown += [str(fallback.get(language, ""))] if isinstance(fallback, dict) else []
        shown += [f"{filled['not_available']} · {document.get('support', '')}"]
        notice = document.get("notice")
        shown += [str(notice[language])] if isinstance(notice, dict) and notice.get(language) else []
        lines += [f'read {party_id} [{language}]: "{line}"' for line in shown]
    return lines


def displayed(value: object) -> str:
    """A claim as a till shows it. It comes from the issuer: a text is cut at 80 characters and loses its control
    and direction-changing characters; a number is shown as it is; anything else is a dash."""
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return "–"
    text = str(value)
    hidden = {0x200E, 0x200F, 0x061C, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
    kept = "".join(char for char in text if char.isprintable() and ord(char) not in hidden)
    return kept[:80]
