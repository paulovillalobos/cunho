"""The operator's commands of a pilot verifier: `python -m cunho_verifier <command>`, run on the node, inside the
verifier's container (they need the keys).

    init                          once, on an empty data directory: the master secret and an applied set with no party
    apply                         validate every party file of VERIFIER_PARTIES; write the whole new set or nothing
    cert request <party> [--new] [--out <file>]   a new request-signing key for the party, kept beside the one in
                                  use, and its certificate request, for the offline root to sign (with --out, the
                                  request alone in that file, and the signing hint on the terminal)
    cert load <party> <chain>     put the signed chain and the new key in the party's slot
    till add <party> <query> <label>   a till for one point of use: prints the link to open once on the device
    till confirm <till> <digits>  make that device a till, with the six digits it shows, read to you by phone
    till revoke <till>            end a till at once
    till revoke-again [--list] [<log>|-]   end again every till of the set that the operator log says was revoked
    till revoke-again --above <generation> [<log>|-]   the same, writing a generation above the one given
                                  (after a restore or a rollback brought back an older set); also reads the copy
                                  given, or -; --list says which, and whose line, and changes nothing
    till list                     every till of the applied set, and every enrolment that waits
    key rotate k0                 write every key again under the next node key (VERIFIER_WRAP_KEY_NEW_FILE)
    key rotate master             a new master secret, and the applied set authenticated under it
    key reseal                    seal the channel destinations again under the master secret in use (where key rotate
                                  master said it could not)
    party switch-reset <party>    end a party's own suspension and till blocks (a key of it was stolen: it names which)
    lines shorten                 put in force the shorter period of the customers' record that VERIFIER_LINES_KEPT_DAYS
                                  asks (after a log note): the lines past it are deleted, counted in the log
    key forget <key>              destroy the request-signing key of a party that has left the set
    key fingerprint <cert.pem>    the SHA-256 of each certificate's public key, as status.former and signer_keys
                                  name keys (reads the file; needs no node); or <did:key:...|did:jwk:...>, of the
                                  key that DID names
    counters --export             every usage counter, as JSON
    counters --import <file>      put back the counters an export wrote, into a store that has none (unauthenticated:
                                  a restore uses --import-backup)
    counters --import-backup <seal>   the same, from the sealed archive on standard input, once its seal verifies
    backup check <folder>         whether the keys and the applied set of an unpacked backup's data folder open
                                  under this node's key: asked before a backup is relied on, and after key rotate k0
    backup seal <stamp> <sha256>  the seal of one backup archive, under a key derived from the node key
    backup verify <seal>          whether the archive on standard input is the one the seal names, sealed under
                                  this node key, of a moment that is not ahead of this clock, and holds only files
                                  and folders of a backup (needs the node key only, no data directory)
    counters --forget <party>     delete every counter of a party that has left the applied set
    alerts                        the alert rules that hold now, how many messages are still owed to a channel, and
                                  each guarded occurrence that waits (recorded as shown, for alerts confirm)
    alerts test                   have the process send one test line (rule test_alert) to every alert channel
    log note <text>               one line of your own in the operator log (a date the onboarding list asks for)
    alerts test <party>           one test line to the party's customer channels, and whether each took it
    alerts confirm                you have read the guarded occurrences alerts, present or resume last showed you
                                  (guard.py): those wait no more; one noted since still waits
    present                       a sign of life: without one for VERIFIER_LIFE_WITHIN (two days unless the
                                  installation record says other) the service stops by itself
    absence on <YYYY-MM-DD>       away until the end of that day (Lisbon, at most VERIFIER_ABSENCE_MOST days, 3
                                  unless the installation record says other): a guarded start line
                                  stops the service at once, and the sign-of-life rule waits until the absence ends
    absence off                   back: the absence ends now
    resume                        start the service again after it stopped by itself, once `log note` says why
    stop                          stop the service yourself (reason operator), once `log note` says why: for an
                                  absence longer than its maximum; resume ends it
    crl forget <digest>           forget a CRL point's floor and held CRL, after its CA confirmed it renumbered

Each command holds the lock file of the data directory while it runs, so two never write at once; appends one line
to `operator.log` there (the three that only read, `till list`, `backup check` and `alerts`, append none; `alerts`
writes one row in the store, the guarded occurrences it showed, which the next `alerts confirm` confirms); and,
where it changed what the process reads, tells the process to read it again (SIGHUP to the process named in
`pid`). A command either does all of what it says or changes nothing, and then exits 1 saying
"nothing was changed" and why. The rare command that changed something and could not finish (something was written
and the log could not be; a certificate load cut short while its files were moved into place) exits 2 and says
what is so and what to do (it is not always to run the same command again).

The environment is the process's own: VERIFIER_DATA, VERIFIER_ENV (test or live), VERIFIER_DOMAIN (a party's host
is <id>.<domain>), VERIFIER_URL (the API host), VERIFIER_PARTIES (the directory of party files),
VERIFIER_WRAP_KEY_FILE (the node key, kept outside the data directory), VERIFIER_TEST_ROOTS (a PEM file of the test
roots: a test deployment trusts only these, a live one none of them), VERIFIER_PILOT_ROOT (the certificate of the
pilot root, and beside it that of the next one while parties are moved to it: a party's certificate goes into its
slot only if one of them issued it).
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import fcntl
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import signal
import sys
import tarfile
import time
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, TextIO, cast
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cunho.errors import ConfigError
from cunho.keyring import same
from cunho.store import SqliteStore
from cunho_verifier import applied as sets
from cunho_verifier.check import key_id
from cunho_verifier.crl import Revocations
from cunho_verifier.custody import Custody, CustodyError, backup_seal_key, read_k0
from cunho_verifier.guard import (
    EVERY_PARTY,
    NOTICE_KEEP,
    OPERATOR,
    STOP_LINE,
    UNREADABLE,
    Guard,
    Limits,
    changed,
    highest_stop,
    in_lisbon,
    later,
    log_lines,
    minute,
    rekeep_begin,
    rekeep_step,
    stamp,
    tell,
)
from cunho_verifier.jwtvc import did_public_key, key_fingerprint
from cunho_verifier.parties import ID as PARTY_ID
from cunho_verifier.parties import MAX_FILE, PartiesError, Party
from cunho_verifier.status import ListKeys
from cunho_verifier.texts import review
from cunho_verifier.watch import Channel, held_note, load_customers, open_channels, read_mark, seal_channels

ORGANISATION = "FOAAP Lda"


class CommandError(Exception):
    """A command that changed nothing, with why."""


class Changed(Exception):
    """A command that did change something and could not finish cleanly: what is so now, and what to do. Never
    said as "nothing was changed"."""


@dataclass
class Node:
    """What a command knows of the deployment it runs in."""

    data: Path
    env: str
    domain: str
    api_host: str
    api_url: str
    parties: Path
    custody: Custody
    test_roots: set[bytes]
    pilot_roots: list[x509.Certificate]  # the pilot root, and beside it the next one while parties move to it

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> Node:
        env = os.environ if environ is None else environ

        def need(name: str) -> str:
            value = env.get(name, "").strip()
            if not value:
                raise ConfigError(f"{name} is not set")
            return value

        data = Path(need("VERIFIER_DATA"))
        if need("VERIFIER_ENV") not in sets.ENVS:
            raise ConfigError("VERIFIER_ENV must be test or live")
        domain = need("VERIFIER_DOMAIN").lower().strip(".")
        host = (urlsplit(need("VERIFIER_URL")).hostname or "").lower()
        if not host or "." not in domain:
            raise ConfigError("VERIFIER_URL must be the API host's URL, and VERIFIER_DOMAIN a domain name")
        try:
            roots = x509.load_pem_x509_certificates(Path(need("VERIFIER_TEST_ROOTS")).read_bytes())
        except (OSError, ValueError) as exc:
            raise ConfigError("VERIFIER_TEST_ROOTS does not read as PEM certificates") from exc
        try:
            pilot_roots = x509.load_pem_x509_certificates(Path(need("VERIFIER_PILOT_ROOT")).read_bytes())
        except (OSError, ValueError) as exc:
            raise ConfigError("VERIFIER_PILOT_ROOT does not read as PEM certificates") from exc
        if not pilot_roots:
            raise ConfigError("VERIFIER_PILOT_ROOT holds no certificate")
        next_file = env.get("VERIFIER_WRAP_KEY_NEW_FILE", "").strip()
        custody = Custody.open(data, Path(need("VERIFIER_WRAP_KEY_FILE")), Path(next_file) if next_file else None)
        return cls(data, env["VERIFIER_ENV"].strip(), domain, host, need("VERIFIER_URL").rstrip("/"),
                   Path(need("VERIFIER_PARTIES")), custody,
                   sets.fingerprints(roots), pilot_roots)  # fmt: skip


@contextlib.contextmanager
def locked(data: Path) -> Iterator[None]:
    """The command lock: one command at a time writes to a data directory."""
    data.mkdir(parents=True, exist_ok=True)
    with (data / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise CommandError("another command is running on this data directory") from exc
        yield


def logged(data: Path, line: str) -> None:
    """One line of the operator log: when, and what was done. Never a key, a claim or a party's secret."""
    stamp = dt.datetime.fromtimestamp(time.time(), dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")  # (the clock resume reads)
    with (data / "operator.log").open("a", encoding="utf-8") as log:
        log.write(f"{stamp} {line}\n")
        log.flush()
        os.fsync(log.fileno())


def logged_after(data: Path, line: str, what: str) -> None:
    """The line of the log for something already done: a log that cannot be written does not undo it, and the
    command then says what is so (exit 2), never "nothing was changed"."""
    try:
        logged(data, line)
    except (OSError, ValueError) as exc:
        raise Changed(f"{what}, but this could not be written in the operator log ({type(exc).__name__})") from exc


def tell_process(data: Path) -> bool:
    """Tell the running process to read the applied set and the keys again; false when none is running."""
    try:
        pid = int((data / "pid").read_text().strip())
        os.kill(pid, signal.SIGHUP)
    except (OSError, ValueError):
        return False
    return True


def done(node: Node, out: TextIO, line: str, lines: list[str], generation: int) -> None:
    """What follows the writing of a new set: the process is told, whatever else fails; then the line of the log,
    and what the operator reads. A log or a terminal that cannot be written to does not undo what was applied, and
    is not said to have."""
    told = tell_process(node.data)
    try:
        logged(node.data, line)
        print("\n".join(lines), file=out)
        print(f"applied generation {generation}" + ("" if told else " (no process is running)"), file=out)
        out.flush()
    except (OSError, ValueError) as exc:  # a full disk, a terminal that went away
        raise Changed(
            f"generation {generation} IS applied"
            + (" and the process was told" if told else "")
            + f", but this could not be written down ({type(exc).__name__})"
        ) from exc


def _issued_by(cert: x509.Certificate, root: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(root)
    except Exception:  # noqa: BLE001 - whatever the library says of two certificates that are not parent and child
        return False
    return True


def _plain(name: Any) -> str:
    """A file a party's file names: a plain name in the same directory, and never a party file itself."""
    plain = isinstance(name, str) and name and name == Path(name).name and not name.startswith(".")
    if not plain or str(name).endswith(".json"):
        raise PartiesError(f"a party's file names its files by plain file names, in the same directory, not {name!r}")
    return str(name)


def _read(path: Path) -> str:
    """The text of a regular file of at most MAX_FILE bytes (its size is asked before it is read)."""
    try:
        if not path.is_file() or path.stat().st_size > MAX_FILE:
            raise PartiesError(f"{path.name} is not a file, or is too large")
        raw = path.read_bytes()
    except OSError as exc:
        raise PartiesError(f"{path.name} cannot be read") from exc
    return raw.decode("utf-8", "replace")


def _kept(name: str, text: str) -> str:
    """What goes into the applied set of a file a party names: certificates, and nothing that is a key."""
    if "PRIVATE KEY" in text:
        raise PartiesError(f"{name} holds a private key: only certificates belong in a file the set keeps")
    return text


def build(
    node: Node,
    old: dict[str, Any],
    out: TextIO,
    slot: tuple[str, str, ec.EllipticCurvePrivateKey] | None = None,
) -> dict[str, Any]:
    """The set that the party files of VERIFIER_PARTIES make, validated whole, unsigned. A party that is not in the
    applied set and whose chain file does not exist yet (its certificate is still being issued) is left out with a
    warning, instead of failing the others. slot stands a new chain and key in for one party's own (cert load).
    PartiesError or CustodyError when any file breaks a rule: then nothing is to be written."""
    now = time.time()
    made: dict[str, Any] = {}
    parties: dict[str, Party] = {}
    for path in sorted(node.parties.glob("*.json")):
        try:
            document = json.loads(_read(path))
        except (ValueError, RecursionError) as exc:
            raise PartiesError(f"{path.name} is not JSON") from exc
        party_id = document.get("id") if isinstance(document, dict) else None
        if party_id != path.stem:
            raise PartiesError(f"{path.name} must hold the party whose id is {path.stem}")
        kept, samples = sets.named_files(document)
        rp = document.get("rp") if isinstance(document.get("rp"), dict) else {}
        if not isinstance(rp.get("chain"), str) or not isinstance(rp.get("key"), str):
            raise PartiesError(f"{path.name} names no rp.chain and rp.key")
        standing = slot is not None and slot[0] == party_id
        chain_file = node.parties / _plain(rp["chain"])
        waiting = not chain_file.exists() or not node.custody.has(sets.SLOT + rp["key"])
        if party_id not in old["parties"] and waiting and not standing:
            # A party whose first certificate is still on its way (no chain file yet, or its key is not in its
            # slot yet: the chain is loaded with cert load) does not stop the others.
            print(f"warning: {party_id} is left out: its certificate has not been loaded yet (cert load)", file=out)
            continue
        files = {_plain(name): _read(node.parties / name) for name in kept + samples if not (
            standing and name == rp.get("chain")
        )}  # fmt: skip
        if slot is not None and standing:
            files[_plain(rp.get("chain"))] = slot[1]
            key = slot[2]
        else:
            if not sets.ID.fullmatch(str(rp.get("key", ""))):
                raise PartiesError(f"party {party_id}.rp.key must be lowercase letters, digits and -")
            key = node.custody.signing_key(sets.SLOT + str(rp.get("key", "")))
        try:
            parties[party_id] = sets.read_party(
                document, sets.Bundle(files), domain=node.domain, now=now, sample=True, signing_key=key
            )
        except PartiesError as exc:
            if "is not the key the leaf" in str(exc) and party_id in old["parties"] and not standing:
                # The usual cause, and the way out: the keys were moved and the node stopped before the rest.
                raise PartiesError(
                    f"{exc}. If a cert load for {party_id} was cut short, run that same cert load again"
                ) from exc
            raise
        if not any(_issued_by(parties[party_id].pilot.chain[-1], root) for root in node.pilot_roots):
            raise PartiesError(f"party {party_id}.rp.chain was not issued by a pilot root of VERIFIER_PILOT_ROOT")
        made[party_id] = {"file": document, "files": {name: _kept(name, files[name]) for name in kept}}
    sets.check_set(parties, env=node.env, api_host=node.api_host, test_roots=node.test_roots, tills=old["tills"])
    return {"generation": int(old["generation"]) + 1, "env": node.env, "parties": made, "tills": old["tills"]}


def cmd_init(node: Node, out: TextIO) -> None:
    if (node.data / "keys").exists() or (node.data / sets.FILE).exists():
        raise CommandError("this data directory already has keys or an applied set: init runs once, on an empty one")
    generation = node.custody.make_master()
    keyring = node.custody.master()[1]
    sets.write_set(node.data, sets.sign({"generation": 0, "env": node.env, "parties": {}, "tills": []}, keyring))
    Guard(SqliteStore(node.data / "requests.db", lambda: time.time())).present(time.time())  # its life counts from now
    logged_after(
        node.data,
        f"init: master secret of generation {generation}, an empty applied set, env {node.env}",
        f"a {node.env} deployment IS initialised (do not run init again)",
    )
    with contextlib.suppress(OSError, ValueError):  # a terminal that went away does not undo it
        print(f"initialised a {node.env} deployment: no party, no till", file=out)


def _current(node: Node) -> tuple[dict[str, Any], bool]:
    try:
        old, previous = sets.read_set(node.data, node.custody)
    except sets.AppliedError as exc:
        raise CommandError(str(exc)) from exc
    if old["env"] != node.env:
        raise CommandError(f"the applied set is of a {old['env']} deployment, and VERIFIER_ENV is {node.env}")
    return old, previous


def _words_to_read(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """A party's own words, wherever they are new or changed: read by the operator, as a person will read them, at
    the command that brings them into the set (apply, or the cert load that adds the party)."""
    words = ("name", "languages", "words", "fallback", "support", "notice")
    return [
        line
        for party_id, held in sorted(new["parties"].items())
        if [held["file"].get(k) for k in words]
        != [old["parties"].get(party_id, {}).get("file", {}).get(k) for k in words]
        for line in review(party_id, held["file"])
    ]


def cmd_apply(node: Node, out: TextIO) -> None:
    old, _ = _current(node)
    new = sets.sign(build(node, old, out), node.custody.master()[1])
    lines = sets.difference(old, new)
    # Every root the set trusts, at every apply: its subject and fingerprint, to compare with the issuer's word.
    read = sets.roots_of(new) + _words_to_read(old, new)
    # A party with tills and no notice: the person at the till is told nothing of what is read. Said at every apply.
    with_tills = {str(till.get("party")) for till in new["tills"]}
    for party_id, held in sorted(new["parties"].items()):
        if party_id in with_tills and not held["file"].get("notice"):
            read.append(f"warning: {party_id} has no notice for the person at its tills (the party's file, notice)")
    # Said at every apply: which parties have an audit key (customers_for_live refuses a live one with no key).
    customers = {party_id: held["file"] for party_id, held in new["parties"].items() if party_id != sets.PROBE}
    audited = sorted(p for p, file in customers.items() if file.get("audit_key_sha256"))
    read.append(f"audit keys: {', '.join(audited) or 'none'}")
    read += _former_unseen(node, new)
    _list_keys_pinned(node, new)
    gone = [
        (party_id, held["file"]["rp"]["key"])
        for party_id, held in old["parties"].items()
        if party_id not in new["parties"] or new["parties"][party_id]["file"]["rp"]["key"] != held["file"]["rp"]["key"]
    ]
    sets.write_set(node.data, new)
    # A party that left the set still has its request-signing key here: a file moved by mistake must not cost a
    # key that cannot be made again. The operator destroys it by name once the party is really gone.
    read += _forget_hints(gone, new)
    done(node, out, f"apply: generation {new['generation']}: " + "; ".join(lines), lines + read, new["generation"])
    _told(node, "apply", _changed_parties(old, new), new)


def _list_keys_pinned(node: Node, new: dict[str, Any]) -> None:
    """No entry of the new set pins for its credentials (signer_keys) a key this node has seen sign a status list,
    with or without a certificate (parties.not_list_keys): CommandError, and nothing is written. An entry that says
    status.one_key aside."""
    seen = ListKeys.seen_keys(SqliteStore(node.data / "requests.db", lambda: time.time()))
    for party_id, held in sorted(new["parties"].items()):
        for entry in held["file"].get("issuers", []):
            if not isinstance(entry, dict) or entry.get("status", {}).get("one_key") is True:
                continue
            for key in sorted(set(entry.get("signer_keys", [])) & seen):
                raise CommandError(
                    f"{party_id}/{entry.get('id')} pins in signer_keys the key {key}, which this node has seen sign "
                    "a status list: a list key signs no credential (put it in status.former if it is an old one)"
                )


def _former_unseen(node: Node, new: dict[str, Any]) -> list[str]:
    """For the operator, never a refusal: each key of an entry's status.former that this node has not seen sign a
    list (status.ListKeys remembers those it saw). That is as it should be for a key from before this node, or one
    another node saw; a digest written by another tool than `key fingerprint` (another encoding of the same key)
    matches no key at all, and would leave that key signing cards."""
    seen = ListKeys.seen_keys(SqliteStore(node.data / "requests.db", lambda: time.time()))
    lines = []
    for party_id, held in sorted(new["parties"].items()):
        for entry in held["file"].get("issuers", []):
            former = entry.get("status", {}).get("former", []) if isinstance(entry, dict) else []
            for key in [key for key in former if key not in seen]:
                lines.append(
                    f"note: {party_id}/{entry.get('id')}: status.former names the key {key}, which this node has not "
                    "seen sign a list: fine for a key from before this node; it matches the key only as "
                    "`cunho-verifier key fingerprint <certificate.pem>` writes it"
                )
    return lines


def _party_file(node: Node, party_id: str) -> dict[str, Any]:
    path = node.parties / f"{_plain(party_id)}.json"
    try:
        document = json.loads(_read(path))
    except (ValueError, RecursionError) as exc:
        raise PartiesError(f"{path.name} is not JSON") from exc
    rp = document.get("rp") if isinstance(document, dict) else None
    if not isinstance(rp, dict) or not isinstance(rp.get("key"), str) or not isinstance(rp.get("chain"), str):
        raise PartiesError(f"{path.name} names no rp.key and rp.chain")
    return dict(document)


def _same_key(leaf: x509.Certificate, key: ec.EllipticCurvePrivateKey) -> bool:
    public = leaf.public_key()
    return (
        isinstance(public, ec.EllipticCurvePublicKey) and public.public_numbers() == key.public_key().public_numbers()
    )


def _applied_leaf(old: dict[str, Any], party_id: str) -> x509.Certificate | None:
    """The leaf of the party's chain as the applied set holds it, or None for a party that is not in the set."""
    held = old["parties"].get(party_id)
    if not isinstance(held, dict):
        return None
    name = held["file"]["rp"]["chain"]
    return x509.load_pem_x509_certificates(held["files"][name].encode())[0]


def cmd_cert_request(node: Node, party_id: str, out: TextIO, anew: bool = False, target: Path | None = None) -> None:
    """A new key for the party's slot, beside the one in use (which is not touched), and the certificate request
    the offline root signs. Nothing the process reads changes. A request that is already waiting for its chain is
    not written over unless --new says so (its chain may be on its way back); and none is made while the key in
    the slot is not the one the applied set's certificate names (a cert load was cut short: run it again first).
    With --out <file> (target) the file holds the request alone and the offline hint goes to the terminal; without,
    both go to the output, the hint after the PEM block."""
    if target is not None and (target.is_dir() or not target.parent.is_dir()):
        raise CommandError(f"--out {target}: not a file in a folder that exists")
    old, _ = _current(node)
    document = _party_file(node, party_id)
    name = sets.SLOT + str(document["rp"]["key"])
    if not sets.ID.fullmatch(str(document["rp"]["key"])):
        raise PartiesError(f"{party_id}.json: rp.key must be lowercase letters, digits and -")
    shown = document.get("name")
    printable = isinstance(shown, str) and shown.strip() and shown.isprintable()
    if not isinstance(shown, str) or not printable or not 1 <= len(shown) <= 64 or "," in shown:
        raise PartiesError(f"{party_id}.json: name must be 1 to 64 printable characters with no comma")
    for other, held in old["parties"].items():
        if other != party_id and held["file"]["rp"]["key"] == document["rp"]["key"]:
            raise PartiesError(f"{party_id}.json names the rp.key of {other}: each party has a key of its own")
    if node.custody.has(f"{name}.next") and not anew:
        raise CommandError(
            f"a request for {party_id} is already waiting for its chain: load that chain with cert load, or make "
            "another request with cert request --new (the chain of the first will then no longer fit)"
        )
    leaf = _applied_leaf(old, party_id)
    if leaf is not None and node.custody.has(name) and not _same_key(leaf, node.custody.signing_key(name)):
        raise CommandError(
            f"the key in {party_id}'s slot is not the one its applied certificate names: a cert load was cut "
            "short. Run that cert load again before asking for another certificate"
        )
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANISATION),
        x509.NameAttribute(NameOID.COMMON_NAME, shown),
    ])  # fmt: skip
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{party_id}.{node.domain}")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    # Only now, with the request made, is anything written: the key, wrapped, beside the one in use.
    node.custody.put(f"{name}.next", key.private_numbers().private_value.to_bytes(32, "big"))
    _told(node, "cert_request", [party_id])
    logged_after(
        node.data,
        f"cert request: a new key for {party_id}, waiting for its chain",
        f"a new key for {party_id} IS written and its request was not shown (cert request {party_id} --new "
        "makes another, with its request)",
    )
    # What to run offline with it: the certificate never outlives the party's last day (rp.until). After the PEM
    # block, so the request file this output is saved to still reads.
    # The exact UTC instant the party's last day ends, in its own time zone, as the process computes it.
    ends = sets.party_ends(document)
    last = f" --not-after-utc {stamp(ends)}" if ends is not None else ""
    pem = request.public_bytes(serialization.Encoding.PEM).decode()
    try:
        if target is not None:
            # With --out, the file holds the request alone, and the hint goes to the terminal (finding 23).
            target.write_text(pem, encoding="ascii")
            out.write(
                f"the request for {party_id} is in {target}\n"
                f"# offline: python tools/pilot_root.py sign <root folder> {target.name} <chain.pem>{last}\n"
            )
        else:
            out.write(
                pem + f"# offline: python tools/pilot_root.py sign <root folder> <this request> <chain.pem>{last}\n"
            )
        out.flush()
    except (OSError, ValueError) as exc:  # a terminal that went away, or a file that cannot be written
        raise Changed(
            f"a new key for {party_id} IS written and its request could not be shown ({type(exc).__name__}): "
            f"cert request {party_id} --new makes another, with its request"
        ) from exc


def cmd_cert_load(node: Node, party_id: str, chain_file: Path, out: TextIO) -> None:
    """Put a signed chain, and the key it certifies, in the party's slot. The whole new set is validated first, with
    the new key standing in. Then everything that is to be written is written beside where it belongs (the copy of
    the key in use as <key>.prev, the new key, the chain file, the applied set): until then nothing has changed, and
    a failure or an interrupt only removes those files. Then each is moved into place, the keys first and the set
    last, the key that waited is removed, and the process is told. Cut short during the moves (the node lost
    power), the same command run again completes it: it finds the new key in the slot already."""
    old, _ = _current(node)
    document = _party_file(node, party_id)
    name, chain_text = sets.SLOT + str(document["rp"]["key"]), _read(chain_file)
    try:
        leaf = x509.load_pem_x509_certificates(chain_text.encode())[0]
    except (ValueError, IndexError) as exc:
        raise PartiesError("the chain file does not read as PEM certificates") from exc
    custody = node.custody
    in_place = custody.signing_key(name) if custody.has(name) else None
    waiting = custody.signing_key(f"{name}.next") if custody.has(f"{name}.next") else None
    if in_place is not None and _same_key(leaf, in_place):
        key, pending = in_place, False  # the keys were moved before an interruption: only the files are left to write
    elif waiting is not None and _same_key(leaf, waiting):
        key, pending = waiting, True
    else:
        raise PartiesError(
            "the chain's leaf certifies neither the key cert request made nor the key in the party's slot"
        )
    # The contract's most for a party's request certificate (tools/pilot_root.py issues no more): 90 days, and never
    # past the party's last day (in its own time zone), each with an hour of slack for the clocks.
    lives = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    if lives > dt.timedelta(days=CERT_DAYS_MOST, hours=1):
        raise CommandError(f"the certificate is valid {lives.days} days: a party's is valid {CERT_DAYS_MOST} at most")
    ends = sets.party_ends(document)
    if ends is not None and leaf.not_valid_after_utc.timestamp() > ends + 3600:
        raise CommandError(f"the certificate is valid past the party's last day (rp.until ends {stamp(ends)})")
    new = sets.sign(build(node, old, out, (party_id, chain_text, key)), custody.master()[1])
    target = node.parties / _plain(document["rp"]["chain"])
    # First everything that can fail for want of space or of anything else is written BESIDE where it belongs: the
    # copy of the key in use, the new key, the chain and the set. Nothing is changed by that, and undoing it is
    # removing those files. Then each is moved into place, which a full disk cannot stop.
    # What a load that was killed outright left beside the files: nobody reads it, and it goes now.
    leftovers = ((node.data / "keys", ".*.staged.*"), (node.parties, ".*.staged.*"), (node.data, f".{sets.FILE}.*"))
    for folder, pattern in leftovers:
        for left in folder.glob(pattern) if folder.is_dir() else ():
            left.unlink(missing_ok=True)
    staged: list[tuple[Path, Path]] = []
    began = False
    try:
        if pending:
            if in_place is not None:
                staged += custody.stage(f"{name}.prev", custody.get(name))
            staged += custody.stage(name, custody.get(f"{name}.next"))
        beside = target.with_name(f".{target.name}.staged.{os.getpid()}")
        staged.append((beside, target))  # (named before it is written: a write that fails half-way is removed too)
        with beside.open("w", encoding="utf-8") as handle:
            handle.write(chain_text)
            handle.flush()
            os.fsync(handle.fileno())
        staged.append((sets.stage_set(node.data, new), node.data / sets.FILE))
        began = True
        for written, final in staged:
            os.replace(written, final)
        for folder in {final.parent for _, final in staged}:
            sets.sync_folder(folder)  # the moves are on disk before the key that waited is taken away
        # The key that waited is now the key in the slot, and goes; so does one a load that was cut short left
        # behind. A different key that waits (another request, made since) is not this load's to remove.
        if pending or (waiting is not None and _same_key(leaf, waiting)):
            custody.remove(f"{name}.next")
    except BaseException as exc:
        for written, _ in staged:
            written.unlink(missing_ok=True)
        if began:
            # Cut short while the files were being moved into place: the same command, run again, completes it.
            raise Changed("the certificate load was cut short: run the same command again") from exc
        raise
    lines = sets.difference(old, new)
    line = f"cert load: {party_id} has a new certificate; generation {new['generation']}: " + "; ".join(lines)
    before = old["parties"].get(party_id)
    changed = (
        [(party_id, before["file"]["rp"]["key"])]
        if before and before["file"]["rp"]["key"] != name[len(sets.SLOT) :]
        else []
    )
    done(node, out, line, lines + _words_to_read(old, new) + _forget_hints(changed, new), new["generation"])
    _told(node, "cert_load", [party_id], new)


def cmd_till_add(node: Node, party_id: str, query: str, label: str, out: TextIO) -> None:
    """A till for a party's query at one point of use. Nothing is enrolled yet: a one-time code is made, good for
    ten minutes, and the link that carries it is printed for the operator to send to the party's named contact.
    Opened on the device, the link gives that device a token and shows six digits; the device becomes a till only
    when the operator confirms those digits (till confirm)."""
    old, _ = _current(node)
    held = old["parties"].get(party_id)
    if not isinstance(held, dict) or query not in held["file"].get("queries", {}):
        raise CommandError(f"the applied set has no party {party_id!r} with a query {query!r}")
    if not label.strip() or len(label) > 80 or not label.isprintable():
        raise CommandError("a till's label is 1 to 80 printable characters: where the device stands")
    till_id = secrets.token_hex(8)
    code = f"{till_id}.{secrets.token_urlsafe(32)}"
    row: dict[str, Any] = {"code": sets.token_hash(code), "party": party_id, "query": query, "label": label}
    row |= {"token": None}
    row |= {"digits": None, "wrong": 0, "until": time.time() + sets.ENROL_SECONDS}
    SqliteStore(node.data / "requests.db", lambda: time.time()).put("enrol", till_id, row, sets.ENROL_SECONDS)
    _told(node, "till_add", [party_id])
    logged_after(
        node.data,
        f"till add: {till_id} for {party_id}/{query} ({label}), waiting to be opened and confirmed",
        f"an enrolment {till_id} IS waiting and its link was not shown (it ends by itself in ten minutes; run "
        "till add again)",
    )
    origin = sets.party_origin(node.api_url, f"{party_id}.{node.domain}")
    try:
        print(
            f"till {till_id}: within ten minutes, have this opened once on the device, and then confirm it:", file=out
        )
        print(f"{origin}/till/enrol#{code}", file=out)
        out.flush()
    except (OSError, ValueError) as exc:  # a terminal that went away
        raise Changed(
            f"an enrolment {till_id} IS waiting and its link could not be shown ({type(exc).__name__}): it ends by "
            "itself in ten minutes; run till add again"
        ) from exc


def cmd_till_confirm(node: Node, till_id: str, digits: str, out: TextIO) -> None:
    """Make the device that opened the link a till, with the six digits it shows: read to the operator by the
    party's named contact, standing at the device, on a call the operator placed. Three wrong codes void the
    enrolment."""
    old, _ = _current(node)
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    row = store.get("enrol", till_id) if sets.TILL_ID.fullmatch(till_id) else None
    if not isinstance(row, dict):
        raise CommandError("no enrolment is waiting under that till id: ten minutes passed, or it was voided")
    if not row.get("token"):
        raise CommandError("the link has not been opened on the device yet")
    if not same("".join(digits.split()), str(row.get("digits"))):  # the device shows them in two groups
        wrong = int(row.get("wrong", 0)) + 1
        if wrong >= sets.WRONG_CODES:
            store.delete("enrol", till_id)
            with contextlib.suppress(OSError, ValueError):  # said below either way
                logged(node.data, f"till confirm: {till_id} voided after {wrong} wrong codes")
            raise Changed(f"that was the wrong code {wrong} times: the enrolment is void; start again with till add")
        store.put("enrol", till_id, dict(row) | {"wrong": wrong}, max(float(row["until"]) - time.time(), 1))
        raise CommandError(f"that is not the code the device shows ({sets.WRONG_CODES - wrong} more tries)")
    till = {"id": till_id, "party": row["party"], "query": row["query"], "label": row["label"]}
    new = dict(old) | {
        "generation": int(old["generation"]) + 1,
        "tills": [*old["tills"], till | {"token_sha256": row["token"]}],
    }
    parties, _keys = sets.parties_of(new, None, domain=node.domain, now=time.time())
    sets.check_set(parties, env=node.env, api_host=node.api_host, test_roots=node.test_roots, tills=new["tills"])
    sets.write_set(node.data, sets.sign(new, node.custody.master()[1]))
    store.delete("enrol", till_id)
    line = f"till confirm: {till_id} is a till of {till['party']}/{till['query']} ({till['label']})"
    said = [f"+ till {till_id}"]
    if not new["parties"][till["party"]]["file"].get("notice"):
        said.append(f"warning: {till['party']} has no notice for the person at its tills (the party's file, notice)")
    done(node, out, line + f"; generation {new['generation']}", said, new["generation"])
    _told(node, "till_confirm", [str(till["party"])])


def cmd_till_revoke(node: Node, till_id: str, out: TextIO) -> None:
    old, _ = _current(node)
    kept = [till for till in old["tills"] if till.get("id") != till_id]
    if len(kept) == len(old["tills"]):
        raise CommandError("the applied set has no such till")
    new = dict(old) | {"generation": int(old["generation"]) + 1, "tills": kept}
    sets.write_set(node.data, sets.sign(new, node.custody.master()[1]))
    line = f"till revoke: {till_id}; generation {new['generation']}"
    done(node, out, line, [f"- till {till_id}"], new["generation"])
    _told(node, "till_revoke", [str(till.get("party")) for till in old["tills"] if till.get("id") == till_id])


# The line `till revoke` writes, in its own form from the start of the line (`<UTC stamp> till revoke: <16 hex>;
# generation <N>`); a till's id is made once and never again, so a till once revoked is never a till. The generation
# is read whatever its length (a line is bounded at MAX_LOG_LINE bytes), and judged as a number against the set's.
REVOKED = re.compile(r"\S+ till revoke: ([0-9a-f]{16}); generation ([0-9]{1,1000})")
# How far past the set's own generation a generation of the copy (or `--above`) may be: the commands a node runs
# between two backups write far fewer sets; a line beyond is one nobody wrote, not taken, and said.
GENERATION_STEP = 100_000
# The same line carried into a new year's log by the 1 January closing (deploy.sh year-close): it was written in the
# closed file after the last copy, so the second host's copy has it only in this form.
CARRIED = re.compile(r"\S+ note: carried over from the log of [0-9]{4}: (.*)")


def _revocation(line: str) -> re.Match[str] | None:
    """A revocation line, as written or as carried over into the next year's log."""
    if found := REVOKED.fullmatch(line):
        return found
    carried = CARRIED.fullmatch(line)
    return REVOKED.fullmatch(carried.group(1)) if carried else None


def _all_log_lines(data: Path) -> Iterator[str]:
    """Every line of the operator log, the closed years' files (operator-<year>.log, oldest first) and the current
    one: a revocation stays a revocation after the year's closing. Each read by guard.log_lines: a regular file
    only, opened without following a link, each line bounded (a longer one is passed over, never held)."""
    names = sorted(entry.name for entry in data.iterdir() if re.fullmatch(r"operator-[0-9]{4}\.log", entry.name))
    for name in [*names, "operator.log"]:
        yield from log_lines(data / name)


MAX_LOG_LINE = 4096  # bytes of one line of a copy that are read (guard.LINE_MOST); a longer line is not taken


def _copy_lines(handle: BinaryIO, too_long: list[int]) -> Iterator[str]:
    """The lines of a log copy, each read with a bound: a line longer than MAX_LOG_LINE is passed over to its end
    without being held, and counted in too_long[0] (refused, not the whole copy)."""
    while raw := handle.readline(MAX_LOG_LINE + 1):
        if len(raw) > MAX_LOG_LINE and not raw.endswith(b"\n"):
            while (rest := handle.readline(MAX_LOG_LINE)) and not rest.endswith(b"\n"):
                pass
            too_long[0] += 1
            continue
        yield raw.decode("utf-8", "replace").rstrip("\r\n")


def cmd_till_revoke_again(
    node: Node, source: str | None, stdin: BinaryIO, out: TextIO, listing: bool = False, above: int | None = None
) -> None:
    """Revoke again every till of the applied set that the operator log says was revoked. A restore puts back the set
    of the archive's moment, and a rollback copy the set of its own: a till revoked after either would be a till
    again, without a word. The log of the data directory is read, and the copy given too (the second host's, which
    holds the lines written after the archive was made; `-` for standard input). Of the copy, only revocations of a
    generation after the set's own are taken: one before it would already be in the set, so such a line was never
    written by the node. Whoever can append to the copy (the timer key, the node's container) can still name a
    till: that ends a till, it never brings one back, and `--list` shows, changing nothing, which tills the node's
    own log revokes and which only the copy does, for the operator to look at first (restore.sh stops for it)."""
    old, _ = _current(node)
    if above is not None and above > int(old["generation"]) + GENERATION_STEP:
        raise CommandError(
            f"--above {above} is far above the set's generation {old['generation']}: a planted line of the copy? "
            "Look at it (grep '; generation ' in the copy), and give --above yourself from the node's own lines"
        )
    own = {found.group(1) for line in _all_log_lines(node.data) if (found := _revocation(line))}
    copied: set[str] = set()
    if source is not None:
        # Streamed, line by line, whatever its size (the receiver lets a year's copy reach 256 MiB, and a restore gives
        # every closed year too): only the revocations are kept.
        after, impossible, too_long = int(old["generation"]), 0, [0]
        try:
            if source == "-":
                handle: BinaryIO = stdin
            else:
                # A regular file only, opened without following a link.
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                handle = os.fdopen(fd, "rb")
                if (os.fstat(fd).st_mode & 0o170000) != 0o100000:  # (S_ISREG: a regular file only)
                    handle.close()
                    raise CommandError("the copy of the operator log is not a regular file")
            try:
                for line in _copy_lines(handle, too_long):
                    found = _revocation(line)
                    if found is None:
                        continue
                    generation = int(found.group(2))
                    if generation > after + GENERATION_STEP:
                        impossible += 1  # far above any set this node wrote since: a planted line
                    elif generation > after:
                        copied.add(found.group(1))
            finally:
                if handle is not stdin:
                    handle.close()
        except OSError as exc:
            raise CommandError(f"the copy of the operator log cannot be read ({type(exc).__name__})") from exc
        if impossible:
            print(
                f"{impossible} line(s) of the copy name a generation more than {GENERATION_STEP} above the set's "
                f"({after}), which no command wrote: not taken",
                file=out,
            )
        if too_long[0]:
            print(f"{too_long[0]} line(s) of the copy are longer than {MAX_LOG_LINE} bytes: not taken", file=out)
    revoked = own | copied
    if listing:
        tills = {str(till.get("id")): till for till in old["tills"]}
        for till_id in sorted(revoked & tills.keys()):
            till = tills[till_id]
            whose = "the node's log" if till_id in own else "ONLY the copy"
            print(f"{whose}: {till_id} {till.get('party')}/{till.get('query')} ({till.get('label')})", file=out)
        return
    again = sorted(str(till.get("id")) for till in old["tills"] if till.get("id") in revoked)
    # --above <generation> (a put-back): the set written takes a generation above the one it replaced, so the
    # numbers never go back, even when no till needs revoking again.
    floor = int(old["generation"]) if above is None else max(int(old["generation"]), above)
    if not again and floor == int(old["generation"]):
        print(f"no till of the applied set was revoked before ({len(revoked)} revocations read)", file=out)
        return
    kept = [till for till in old["tills"] if till.get("id") not in revoked]
    new = dict(old) | {"generation": floor + 1, "tills": kept}
    sets.write_set(node.data, sets.sign(new, node.custody.master()[1]))
    line = f"till revoke-again: {', '.join(again) or 'none'}; generation {new['generation']}"
    done(node, out, line, [f"- till {till_id} (revoked before)" for till_id in again], new["generation"])
    _told(node, "till_revoke", sorted({str(till.get("party")) for till in old["tills"] if till.get("id") in revoked}))


def _moment(at: Any) -> str:
    try:
        return dt.datetime.fromtimestamp(float(at), dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def cmd_till_list(node: Node, out: TextIO) -> None:
    """Every till of the applied set, and every enrolment that waits to be opened or confirmed. Nothing is changed,
    and no token or code is shown: a till is known here by its id, its party and query, and where it stands."""
    old, _ = _current(node)
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    for till in sorted(old["tills"], key=lambda till: (str(till.get("party")), str(till.get("label")))):
        # A till its own party blocked (its stop switch): shown so, with when.
        block = store.get("tillblock", str(till.get("id")))
        blocked = f"; BLOCKED by its party since {_moment(block.get('at'))}" if isinstance(block, dict) else ""
        print(
            f"till {till.get('id')}: {till.get('party')}/{till.get('query')} ({till.get('label')}){blocked}", file=out
        )
    waiting = store.items("enrol")
    for till_id, row in waiting:
        if not isinstance(row, dict):
            continue
        state = "opened on a device, waiting for till confirm" if row.get("token") else "its link was not opened yet"
        until = _moment(row.get("until"))
        print(
            f"waiting {till_id}: {row.get('party')}/{row.get('query')} ({row.get('label')}): {state}, until {until}",
            file=out,
        )
    print(f"{len(old['tills'])} tills, {len(waiting)} waiting; generation {old['generation']}", file=out)


def cmd_backup_check(node: Node, folder: Path, out: TextIO) -> None:
    """Whether what a backup holds can be used with this node's key: every wrapped key of the folder's `keys` opens
    under it, and the folder's applied set verifies under the master secret among them. The folder is the `data`
    folder of an unpacked backup (or any data directory). Nothing is read into the node and nothing is changed."""
    if not (folder / "keys").is_dir() or not (folder / sets.FILE).is_file():
        raise CommandError(f"{folder} is not a data folder: it has no keys folder and {sets.FILE}")
    held = node.custody.beside(folder)
    names, closed = held.names(), []
    for name in names:
        try:
            held.get(name)
        except CustodyError as exc:
            closed.append(str(exc))  # which key, and whether it does not open or is one that may never be used
    if not names or closed:
        raise CommandError(
            f"{len(closed)} of {len(names)} keys of {folder} cannot be used with this node's key"
            + (": " + "; ".join(closed) if closed else "")
            + ". A restore from it would not start with this key"
        )
    try:
        applied, previous = sets.read_set(folder, held)
    except sets.AppliedError as exc:
        raise CommandError(f"the keys of {folder} open, but its applied set does not verify: {exc}") from exc
    slots = {sets.SLOT + str(party["file"]["rp"]["key"]) for party in applied["parties"].values()}
    missing = sorted(slots - set(names))
    if missing:
        raise CommandError(f"{folder} lacks the request-signing key of a party of its own set: " + ", ".join(missing))
    print(f"{len(names)} keys open under this node's key: " + ", ".join(names), file=out)
    print(
        f"the applied set verifies: generation {applied['generation']}, env {applied['env']}, "
        f"{len(applied['parties'])} parties, {len(applied['tills'])} tills"
        + (" (under the master secret before the newest: run key rotate master again after a restore)" * previous),
        file=out,
    )


# A backup archive's seal: one line, written beside the archive on the node, sent with it, and kept beside it on the
# second host:
#     cunho-backup-seal 1 <moment> <sha256 of the archive> <HMAC-SHA-256 of the four words before, in hex>
# under a key derived from the node key (custody.backup_seal_key), never the node key itself. The timer key, the
# second host and whoever holds a backup without the node key can neither make a seal nor change the moment one
# names: the moment is sealed together with the digest, so an archive cannot be passed off as one of another moment,
# and a restore takes the newest archive by the moment its seal verified, not by its file name.
SEAL_WORD = "cunho-backup-seal"
SEAL_VERSION = "1"
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z")
SEAL = re.compile(rf"{SEAL_WORD} {SEAL_VERSION} ({STAMP.pattern}) ([0-9a-f]{{64}}) ([0-9a-f]{{64}})")
AHEAD = 600  # how far a sealed moment may be ahead of the clock that reads it: two synchronised clocks, and no more
MAX_ARCHIVE = 512 * 1024 * 1024  # what the second host's receiver stores of one backup
# The names a backup has (deploy/pilot/backup.sh): the counters, and what lies under data/, parties/ and config/.
# Exactly those it makes, and no other: requests.db, pid, watchdog, a party sub-folder are never in one.
BACKUP_NAMES = re.compile(
    r"backup(/counters\.json|/data(/applied\.json|/operator\.log|/keys(/[A-Za-z0-9][A-Za-z0-9._-]*)?)?"
    r"|/parties(/[A-Za-z0-9][A-Za-z0-9._-]*)?|/config(/[^/]+)*)?"
)


def _moment_of(stamp: str) -> dt.datetime:
    if not STAMP.fullmatch(stamp):
        raise CommandError(f"{stamp!r} is not the moment of a backup (YYYY-MM-DDTHHMMSSZ)")
    try:
        return dt.datetime.strptime(stamp, "%Y-%m-%dT%H%M%SZ").replace(tzinfo=dt.UTC)
    except ValueError as exc:
        raise CommandError(f"{stamp} is not a moment that exists") from exc


def _seal_mac(key: bytes, stamp: str, digest: str) -> str:
    return hmac.new(key, f"{SEAL_WORD} {SEAL_VERSION} {stamp} {digest}".encode(), hashlib.sha256).hexdigest()


def seal_of(key: bytes, stamp: str, digest: str) -> str:
    """The seal line of the archive whose sha256 is digest, made at the moment stamp."""
    _moment_of(stamp)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise CommandError("the digest of an archive is 64 lowercase hex digits (sha256sum)")
    return f"{SEAL_WORD} {SEAL_VERSION} {stamp} {digest} {_seal_mac(key, stamp, digest)}"


class _Counted:
    """A stream read through: the SHA-256 and the length of every byte taken from it, and never more than a backup
    can be."""

    def __init__(self, raw: BinaryIO) -> None:
        self.raw, self.sha, self.size = raw, hashlib.sha256(), 0

    def read(self, size: int = -1) -> bytes:
        chunk = self.raw.read(size if size is not None and size >= 0 else MAX_ARCHIVE + 1)
        self.size += len(chunk)
        if self.size > MAX_ARCHIVE:
            raise CommandError("what was given is larger than a backup archive can be")
        self.sha.update(chunk)
        return chunk


def read_sealed(
    stream: BinaryIO, seal: str, key: bytes, now: float, take: str | None = None
) -> tuple[str, str, bytes | None]:
    """Read a whole archive from stream. Its moment, its digest and, when take names a file of it, that file's bytes,
    and only if all of this holds: the seal is under key and names exactly these bytes; its moment is not ahead of
    now by more than AHEAD; and every member is a file or a folder (no link of either kind, no device), under a name
    a backup has. Otherwise CommandError, and nothing was written anywhere: this reads, it never unpacks."""
    found = SEAL.fullmatch(seal.strip())
    if not found:
        raise CommandError("that is not the seal of a backup (cunho-backup-seal 1 <moment> <sha256> <mac>)")
    stamp, digest, mac = found.groups()
    moment = _moment_of(stamp)
    if not hmac.compare_digest(mac, _seal_mac(key, stamp, digest)):
        raise CommandError(
            "the seal was not made under this node key: the archive is not one of this node's, or the node key in "
            "place is not the one it was made under"
        )
    if moment.timestamp() > now + AHEAD:
        raise CommandError(f"the seal names {stamp}, a moment ahead of this clock: refused")
    # The bytes first, hashed whole (at most MAX_ARCHIVE of them), and compared with the seal before one byte is
    # decompressed or parsed: a genuine seal replayed beside other bytes costs no decompression (no gzip bomb).
    counted, taken = _Counted(stream), None
    held = io.BytesIO()
    while chunk := counted.read(1 << 20):
        held.write(chunk)
    if not hmac.compare_digest(counted.sha.hexdigest(), digest):
        raise CommandError("the archive is not the one the seal names (its sha256 differs): refused")
    held.seek(0)
    try:
        with tarfile.open(fileobj=held, mode="r|gz") as archive:
            for member in archive:
                name = member.name
                if not (member.isfile() or member.isdir()):
                    raise CommandError(f"the archive holds {name!r}, which is neither a file nor a folder: refused")
                parts = name.split("/")
                if not BACKUP_NAMES.fullmatch(name) or not name.isprintable() or {"", ".", ".."} & set(parts):
                    raise CommandError(f"the archive holds a name a backup never has: {name!r}")
                if take is not None and name == take and member.isfile():
                    if member.size > MAX_FILE:
                        raise CommandError(f"{take} in the archive is too large")
                    handle = archive.extractfile(member)
                    taken = handle.read() if handle else None
    except (tarfile.TarError, EOFError, zlib.error) as exc:
        raise CommandError("the archive does not read as a compressed tar archive") from exc
    return stamp, digest, taken


def _seal_key(environ: dict[str, str] | None) -> bytes:
    """The key that seals backups, from the node key file alone: `backup seal` and `backup verify` run on a node that
    has no data directory yet (a restore checks the seal before anything is unpacked)."""
    env = os.environ if environ is None else environ
    k0_file = env.get("VERIFIER_WRAP_KEY_FILE", "").strip()
    if not k0_file:
        raise ConfigError("VERIFIER_WRAP_KEY_FILE is not set")
    return backup_seal_key(read_k0(Path(k0_file), Path(env.get("VERIFIER_DATA", "").strip() or "/data")))


def cmd_key_fingerprint(path: Path, out: TextIO) -> None:
    """key fingerprint <certificate.pem>: for each certificate of the file, the SHA-256 of its public key
    (SubjectPublicKeyInfo) in hex, as status.former and signer_keys name keys, and the certificate's subject and
    end date, one line each. key fingerprint <did:key or did:jwk>: the same of the key that DID names, read here
    (a W3C credential issuer that signs with no certificate, whose key a jwt_vc_json entry pins)."""
    if str(path).startswith("did:"):
        key = did_public_key(str(path))
        if key is None:
            raise CommandError("a DID read here is a did:key (Ed25519, P-256) or a did:jwk; no other is resolved")
        print(f"{key_fingerprint(key)}  {path}", file=out)
        return
    try:
        certs = x509.load_pem_x509_certificates(path.read_bytes()[: 1024 * 1024])
    except ValueError as exc:
        raise CommandError(f"{path} holds no certificate in PEM") from exc
    for cert in certs:
        print(f"{key_id(cert)}  {cert.subject.rfc4514_string()}  until {cert.not_valid_after_utc:%Y-%m-%d}", file=out)


def cmd_backup_seal(args: list[str], environ: dict[str, str] | None, stdin: BinaryIO, out: TextIO) -> None:
    """backup seal <stamp> <sha256>: print the seal line. backup verify <seal>: read the archive from stdin and say
    which moment it was sealed at, or refuse it. Neither reads or writes the data directory, nor logs a line."""
    key = _seal_key(environ)
    match args:
        case ["seal", stamp, digest]:
            print(seal_of(key, stamp, digest), file=out)
        case ["verify", seal]:
            stamp, digest, _ = read_sealed(stdin, seal, key, time.time())
            print(f"sealed {stamp} sha256 {digest}", file=out)
        case _:
            raise CommandError("backup takes seal <stamp> <sha256>, verify <seal>, or check <folder>")


LOGIN_WAIT = 15.0  # seconds `alerts` waits at most for the process to read a login mark it has not read yet
LOGIN_MARK = "/run/marks/admin-login"  # where the host's login hook writes it (VERIFIER_ADMIN_LOGIN_MARK otherwise)


def _login_read(
    node: Node, environ: dict[str, str] | None, out: TextIO, sleep: Callable[[float], None] = time.sleep
) -> None:
    """Wait (LOGIN_WAIT seconds at most, half a second at a time) until the process has read the host's login mark,
    where it holds a value the store does not have yet; at once where the mark cannot be read here, or is read."""
    env = os.environ if environ is None else environ
    path = Path(env.get("VERIFIER_ADMIN_LOGIN_MARK", "").strip() or LOGIN_MARK)
    value = read_mark(path, time.time(), float("inf"))
    if value is None:
        return
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    if store.get("marks", "admin_login") == value:
        return
    print(f"a login on this host the process has not read yet: waiting for it (up to {LOGIN_WAIT:.0f} s)", file=out)
    waited = 0.0
    while waited < LOGIN_WAIT:
        sleep(0.5)
        waited += 0.5
        if store.get("marks", "admin_login") == value:
            return
    print("the process has not read the login yet: is it running? `alerts` again in a moment lists it", file=out)


def cmd_alerts(node: Node, out: TextIO, environ: dict[str, str] | None = None) -> None:
    """The alert rules that hold now, oldest first, and what is still owed to a channel. Read from the store the
    process keeps them in; the one thing written is which guarded occurrences were shown (guard.shown), which the
    next `alerts confirm` confirms. (The probe keeps its own rules, on its own host.) Where the host's login mark
    holds a value the process has not read yet (an administrator's login of a moment ago: the process reads the mark
    at its next look, a few seconds later), it waits up to LOGIN_WAIT seconds for it first, so that the operator's
    own login is listed in the same session."""
    _login_read(node, environ, out)
    rows = SqliteStore(node.data / "requests.db", lambda: time.time()).items("alert")
    holding = [(key, row) for key, row in rows if isinstance(row, dict) and row.get("holds")]
    now = time.time()
    for key, row in sorted(holding, key=lambda item: (str(item[1].get("since")), item[0])):
        rule, _, party = key.rpartition("|")
        # A rule that an event started ends by itself; the process says so at its next look. If none is running,
        # the row still says "holds": told here as what it is.
        until = row.get("until")
        over = isinstance(until, (int, float)) and until < now
        print(
            f"holds since {_moment(row.get('since'))}: {rule}"
            + ("" if party == "-" else f" ({party})")
            + held_note(row)
            + (f" (its time ended {_moment(until)}: the process has not said so yet; is it running?)" * over),
            file=out,
        )
    owed = sum(1 for _, row in rows if isinstance(row, dict) and (row.get("queue") or row.get("owes")))
    print(f"{len(holding)} rules hold; {owed} rules have a message that has not reached every channel", file=out)
    _guard_said(node, environ, out, now)


def _guard_said(node: Node, environ: dict[str, str] | None, out: TextIO, now: float) -> None:
    """What `alerts` says of the automatic stop: whether the service is stopped, the last sign of life and when it
    stops for want of one, the absence, and each start line that waits with when it stops the service."""
    guard = _guard(node, environ)
    held = guard.stopped()
    if held is not None:
        print(f"STOPPED since {_moment(held.get('at'))} ({held.get('why')}): log note the cause, then resume", file=out)
    away = guard.absence(now)
    ends = guard.life_ends(now)
    print(f"last sign of life {stamp(guard.last_life() or now)}", file=out)
    print(
        f"away until {_moment(away.get('until'))}: a guarded start line stops the service at once"
        if away
        else f"without a sign of life (present), the service stops at {in_lisbon(ends or now)}",
        file=out,
    )
    in_force = guard.store.get("guard", "settings")
    said = in_force if isinstance(in_force, str) and in_force.isprintable() else "not known (no process has started)"
    print(f"settings in force (as the process last started; each change goes to the parties): {said}", file=out)
    code, waiting = guard.shown()
    _shown_said(out, waiting, guard.limits.confirm_within, away is not None, code)


def _shown_said(
    out: TextIO, waiting: list[tuple[str, str, float]], within: float, away: bool, code: str, verb: str = "to confirm"
) -> None:
    """The occurrences a command shows, one line each, and the code that confirms exactly those."""
    for rule, party, since in waiting:
        when = "at once (away)" if away else stamp(since + within)
        if rule == UNREADABLE:
            print(f"{verb}: a row of the guard that does not read (taken as due now): the service stops at once;"
                  " alerts confirm takes it away", file=out)  # fmt: skip
            continue
        print(f"{verb}: {rule} {party} since {stamp(since)}; unconfirmed, the service stops {when}", file=out)
    if waiting:
        print(f"to confirm exactly these: alerts confirm {code}", file=out)


def cmd_alerts_test(node: Node, out: TextIO) -> None:
    """Ask the running process to send one test line to every alert channel: the mark is written, the process is
    told, and it raises the rule test_alert, which ends by itself a minute later. Asked at the install and after a
    channel's address or token changed; the operator then looks at each channel."""
    logged(node.data, "alerts test: the process is asked to send test_alert to every channel")
    mark = node.data / "alert-test"
    mark.touch()
    if not tell_process(node.data):
        mark.unlink(missing_ok=True)
        raise Changed("no process is running: no test line was sent (the log says one was asked for)")
    print(
        "asked: the line 'test_alert' reaches every channel within a minute, and its end a minute after; "
        "look at each channel, and at `alerts` for what is still owed",
        file=out,
    )


def cmd_log_note(node: Node, text: str, out: TextIO) -> None:
    """One line of the operator's own in the operator log: a date the onboarding list asks for, a call that was
    made. It is copied to the second host like every other line, and cannot be taken back."""
    if not text.strip() or len(text) > 300 or not text.isprintable():
        raise CommandError("a note is one line of 1 to 300 printable characters")
    logged(node.data, f"note: {text.strip()}")
    print("noted in the operator log", file=out)


# The automatic stop (guard.py): what the operator does so that the service does not stop by itself, and starts it
# again when it did. Each writes its line to the operator log; the process reads the store at its next look.


def _guard(node: Node, environ: dict[str, str] | None) -> Guard:
    # A command's lines to the parties are numbered by the process, when it sends them (guard.LATER).
    return Guard(SqliteStore(node.data / "requests.db", lambda: time.time()), Limits.from_env(environ), command=True)


def _said(out: TextIO, *lines: str) -> None:
    with contextlib.suppress(OSError, ValueError):  # a terminal that went away does not undo what was done
        print("\n".join(lines), file=out)


def cmd_alerts_confirm(node: Node, environ: dict[str, str] | None, out: TextIO, code: str | None = None) -> None:
    """The operator has read the occurrences of guarded rules that `alerts` (or `present`, or `resume`) showed him:
    those stop the service no more. With the code that command printed, exactly the set it showed in that
    terminal; without, the last set any command showed on this node (another terminal's, if one ran since). An
    occurrence not in that set was never shown: it is said, not confirmed, and still waits (run `alerts`, read it,
    then confirm again)."""
    if code is not None and not re.fullmatch(r"[0-9a-f]{8}", code):
        raise CommandError("the code is the 8 hex digits `alerts` printed")
    try:
        held, left = _guard(node, environ).confirm(code=code)
    except ValueError as exc:
        raise CommandError(str(exc)) from exc
    named = ", ".join(f"{rule} {party} {stamp(since)}" for rule, party, since in held) or "none"
    logged_after(node.data, f"alerts confirm: {len(held)} start lines confirmed ({named})", "they ARE confirmed")
    if held:
        _audit(node, "alerts confirm", f"confirm {len(held)}")
    _said(out, *(f"confirmed: {rule} {party} since {stamp(since)}" for rule, party, since in held),
          *(f"NOT confirmed (noted after the last alerts): {rule} {party} since {stamp(since)}"
            for rule, party, since in left),
          f"{len(held)} start lines confirmed")  # fmt: skip


def cmd_present(node: Node, environ: dict[str, str] | None, out: TextIO) -> None:
    """A sign of life: the service does not stop for want of one before LIFE_WITHIN from now. Every alert start since
    the previous sign of life is shown first (rule, party, time), guarded or not, so that the operator has seen
    them when he records his presence; the line of the log says how many were shown."""
    guard, now = _guard(node, environ), time.time()
    since = guard.last_life()
    shown = guard.starts_since(since if since is not None else 0.0)
    _said(out, *(f"since the last sign of life: start {rule} {party} {stamp(at)}" for rule, party, at in shown))
    code, waiting = guard.shown()
    with contextlib.suppress(OSError, ValueError):  # a terminal that went away does not undo what was done
        _shown_said(out, waiting, guard.limits.confirm_within, guard.absence(now) is not None, code)
    guard.present(now)
    logged_after(node.data, f"present: a sign of life; {len(shown)} alert starts shown", "the sign of life IS recorded")
    _audit(node, "present", "present")
    ends = guard.life_ends(now)
    _said(out, "recorded" + (f"; without another, the service stops at {in_lisbon(ends)}" if ends else ""))


def _set_parties(node: Node) -> list[str] | None:
    """The parties of the applied set now (the probe aside), for a line to every party; None where it does not read
    (the line then goes to every party the process holds when it numbers it)."""
    try:
        applied, _ = _current(node)
    except CommandError:
        return None
    return [party for party in applied["parties"] if party != sets.PROBE]


def _audit(node: Node, command: str, said: str) -> None:
    """One line `<said> <UTC time>` for every party's customer channel (the probe aside): what the operator did of
    the automatic stop (present, confirm, absence), so that each customer's own staff can see it, and see a pattern
    in it. In fixed words, with no personal data; the process sends it. Raises Changed: the command is done."""
    try:
        store = SqliteStore(node.data / "requests.db", lambda: time.time())
        now = time.time()
        # The process gives it to each party of the set as it is now (never to one applied later).
        tell(store, [EVERY_PARTY], f"{said} {minute(now)}", now, _set_parties(node))
    except Exception as exc:  # noqa: BLE001 - whatever stops it, what the command did stays done
        said = f"{command} IS done, and the parties' own channels could not be told ({type(exc).__name__})"
        raise Changed(said) from exc


def _customers(environ: dict[str, str] | None) -> dict[str, list[Channel]]:
    """The customer channels of the alerts file the process is given (VERIFIER_ALERTS_FILE)."""
    env = os.environ if environ is None else environ
    path = env.get("VERIFIER_ALERTS_FILE", "").strip()
    if not path:
        raise CommandError("VERIFIER_ALERTS_FILE is not set: no customer channel is known")
    try:
        return load_customers(Path(path))
    except ConfigError as exc:
        raise CommandError(f"the alerts file does not read: {exc}") from exc


def cmd_alerts_test_party(node: Node, party: str, environ: dict[str, str] | None, out: TextIO) -> None:
    """One fixed test line, `test <party> <UTC time>`, to each customer channel of the party, sent by the running
    process (which reads the alerts file again for it, at the signal the commands send); and whether each took it.
    A test that passes means the process itself can deliver. Asked when a party's channel is set up or changed."""
    if not PARTY_ID.fullmatch(party):
        raise CommandError("that is not a party's id")
    if not _customers(environ).get(party):
        raise CommandError(f"the alerts file has no customer channel for {party}")
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    store.put("customertest", party, {"asked": time.time()}, 300)
    if not tell_process(node.data):
        store.delete("customertest", party)
        raise CommandError("no process is running: it is the process that sends the test line")
    answer: Any = None
    for _ in range(TEST_WAITS):
        answer = store.get("customertest", party)
        if isinstance(answer, dict) and "taken" in answer:
            break
        time.sleep(TEST_PAUSE)
    store.delete("customertest", party)
    if not isinstance(answer, dict) or "taken" not in answer:
        raise CommandError(f"the process did not answer within {TEST_WAITS * TEST_PAUSE:.0f} seconds")
    took, hosts = list(answer["taken"]), list(answer.get("hosts", []))
    waiting = list(answer.get("waiting", [])) + [None] * len(took)
    logged_after(
        node.data,
        f"alerts test {party}: {sum(took)} of {len(took)} customer channels took the test line",
        "the test line WAS sent",
    )

    def said(host: str, ok: bool, after: Any) -> str:
        if ok:
            return f"{host}: taken"
        if isinstance(after, int | float):  # never offered now: earlier lines wait for it, or it failed lately
            return f"{host}: NOT TRIED (it failed lately; the line waits its turn, tried again at {_moment(after)})"
        return f"{host}: tried and NOT taken"

    _said(out, *(said(host, ok, after) for host, ok, after in zip(hosts, took, waiting, strict=False)))
    if not took or not all(took):
        raise Changed(f"a customer channel of {party} did not take the test line: look at its address and token")


TEST_WAITS, TEST_PAUSE = 100, 0.2  # how long `alerts test <party>` waits for the process's answer: twenty seconds


def cmd_crl_forget(node: Node, digest: str, out: TextIO) -> None:
    """The step after an issuer's CA confirmed that it started its CRL numbering again (or its partitions anew):
    the floors and the CRL held of the distribution point whose URL has that digest (the one its alert
    `revocation_list_rolled_back:<digest>` names) are forgotten, so that the CA's next CRL is taken as on a first
    sight. The running process drops what it held within a second, and a refresh under way keeps nothing. The
    parties whose issuer entries use the point hear of it on their own channels (`change crl_forget`)."""
    if not re.fullmatch(r"[0-9a-f]{8}", digest):
        raise CommandError("name the point by the 8 hex digits its alert carries")
    revocations = Revocations(SqliteStore(node.data / "requests.db", lambda: time.time()), lambda url: None)
    try:
        owners = revocations.forget(digest)
    finally:
        revocations.close()
    if not owners:
        raise CommandError(f"no distribution point with the digest {digest} is held here")
    parties = sorted({owner.partition("|")[0] for owner in owners} - {"-"})
    logged_after(
        node.data,
        f"crl forget: the floor and the CRL held of the point {digest} are forgotten ({', '.join(owners)})",
        f"the point {digest} IS forgotten",
    )
    _told(node, "crl_forget", parties)
    _said(out, f"forgotten: the point {digest}, used by {', '.join(owners)}; its next CRL is taken as new")


def customers_for_live(node: Node, environ: dict[str, str] | None) -> None:
    """A live deployment's parties each have a customer channel (the contract tells each party of every change and
    of every stop through it): apply refuses a party file of one that has none, by name. And each has an API key or
    an audit key (audit_key_sha256: a till-only party gives the digest of a key it makes), so that every customer
    can pull its record of lines and hold its own switch: refused by name otherwise. The probe is ours."""
    if node.env != "live":
        return
    _current(node)  # a set of another environment is said as such first, as apply would
    held = _customers(environ)
    files = sorted(path for path in node.parties.glob("*.json") if path.stem != sets.PROBE)
    lacking = [path.stem for path in files if path.stem not in held]
    if lacking:
        raise CommandError(f"no customer channel in the alerts file for: {', '.join(lacking)}")
    keyless = []
    for path in files:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue  # (a file that does not read is said by the set's own reading, with what is wrong)
        if isinstance(document, dict) and not document.get("key_sha256") and not document.get("audit_key_sha256"):
            keyless.append(path.stem)
    if keyless:
        raise CommandError(
            f"no API key and no audit key for: {', '.join(keyless)} (a live party needs one of them, to pull its "
            "record of lines and hold its own switch: audit_key_sha256 in its file, the digest of a key the customer "
            "makes)"
        )


def cmd_absence(node: Node, environ: dict[str, str] | None, args: list[str], out: TextIO) -> None:
    """Away until the end of a day, or back: while away, a start line of a guarded rule stops the service at once,
    and the sign-of-life rule is suspended until the absence ends."""
    guard, now = _guard(node, environ), time.time()
    if args == ["off"]:
        if not guard.absence_off(now):
            raise CommandError("no absence is on")
        logged_after(node.data, "absence off: back", "the absence IS ended")
        _audit(node, "absence off", "absence off")
        _said(
            out,
            "the absence is over; without a sign of life the service stops at "
            + in_lisbon(guard.life_ends(now) or now),
        )
        return
    if len(args) != 2 or args[0] != "on" or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args[1]):
        raise CommandError("absence takes on <YYYY-MM-DD>, or off")
    waiting = guard.unconfirmed()
    if waiting:
        # Away with a line that waits would stop the service at the next look: read and confirm it first.
        said = "; ".join(f"{rule} {party} since {stamp(since)}" for rule, party, since in waiting)
        raise CommandError(f"start lines wait ({said}): run alerts, read them, alerts confirm, then absence on")
    try:
        until = guard.absence_on(dt.date.fromisoformat(args[1]), now)
    except ValueError as exc:
        raise CommandError(f"that absence is refused: {exc}") from exc
    logged_after(node.data, f"absence on: away until the end of {args[1]} (Lisbon)", "the absence IS on")
    _audit(node, "absence on", "absence on")  # (its dates go to the customer's contact by the contract's notice)
    _said(
        out,
        f"away until {stamp(until)}: a start line of a guarded rule now stops the service at once, and the "
        "sign-of-life rule waits until then",
    )


NOTE = re.compile(r"(\S+) note: ")
NOTE_FRESH = 86400  # seconds old a note may be at most to stand for the cause of a `stop`
CERT_DAYS_MOST = 90  # days a party's request certificate is valid at most (the contract's; tools/pilot_root.py)
# The notes the year's closing writes by itself (deploy.sh year-close): not the operator's word on a cause.
AUTOMATIC_NOTE = re.compile(r"\S+ note: (carried over from the log of [0-9]{4}: |operator log of [0-9]{4} closed$)")


def cmd_lines_shorten(node: Node, out: TextIO) -> None:
    """The operator confirms a shorter period of the customers' record (VERIFIER_LINES_KEPT_DAYS lowered): the
    process deletes nothing by itself, it only says, at the start that read it, how many lines of which parties it
    would take out. Only with a note of the operator's own written since then and in the last day (why the record
    is shortened). The change is applied here, batch by batch, from a mark kept first (a command cut short is
    finished by the process at its next look); one line for every party (`change settings`), and the operator log
    counts the rows set again and the rows deleted, by party."""
    store, now = SqliteStore(node.data / "requests.db", lambda: time.time()), time.time()
    asked = store.get("guard", "linesasked")
    if not isinstance(asked, dict) or not isinstance(asked.get("period"), int | float):
        raise CommandError("no shorter period waits: VERIFIER_LINES_KEPT_DAYS asks none shorter than the one in force")
    since = stamp(max(float(asked.get("at") or 0), now - NOTE_FRESH))
    if not any(
        (found := NOTE.match(line)) and not AUTOMATIC_NOTE.match(line) and found.group(1) >= since
        for line in _log_lines(node.data)
    ):
        raise CommandError("write why the record is shortened first with log note (since it was asked), then this")
    days = round(float(asked["period"]) / 86400)
    with store.atomic():
        store.delete("guard", "linesasked")
        rekeep_begin(store, float(asked["period"]), now)
        tell(store, [EVERY_PARTY], f"change settings {stamp(now)}", now, _set_parties(node))
    logged_after(node.data, f"lines shorten: the customers' record is kept {days} days from now on, confirmed",
                 "the shorter period IS in force")  # fmt: skip
    while (done := rekeep_step(store, time.time())) is None:
        pass
    deleted = (done or {}).get("deleted") or {}
    said = ", ".join(f"{party} {count}" for party, count in sorted(deleted.items())) or "none"
    counts = f"{(done or {}).get('rewritten', 0)} rows set again, {sum(deleted.values())} rows deleted ({said})"
    logged_after(node.data, f"lines kept: {days} days in force: {counts}", "the shorter period IS in force")
    _said(out, f"the customers' record is kept {days} days: {counts}")


def cmd_stop(node: Node, environ: dict[str, str] | None, out: TextIO) -> None:
    """Stop the service by hand, as the automatic stop does, with the reason `operator`: no new session for any
    party, every till says it is not available, `service_stopped operator <UTC time>` to every channel and every
    party's, kept through restarts, and ended only by `resume` after a note written after this stop's line. Only
    once the operator log holds a note written since the service last started (`resume`) or stopped: its cause.
    For an absence longer than VERIFIER_ABSENCE_MOST, and whatever else needs the service off."""
    guard, now = _guard(node, environ), time.time()
    if guard.stopped() is not None:
        raise CommandError("the service is stopped already: resume ends that stop")
    lines = _log_lines(node.data)
    since = max(
        (index for index, line in enumerate(lines) if STOP_LINE.fullmatch(line) or re.match(r"\S+ resume: ", line)),
        default=-1,
    )
    # A note of the operator's own (not one the year's closing wrote), since the last stop or resume, and of the
    # last day: an old note never stands for the cause of this stop.
    fresh = stamp(now - NOTE_FRESH)
    if not any(
        (found := NOTE.match(line)) and not AUTOMATIC_NOTE.match(line) and found.group(1) >= fresh
        for line in lines[since + 1 :]
    ):
        raise CommandError("write the cause of the stop first with log note, then stop")
    applied, _ = _current(node)
    parties = [party for party in applied["parties"] if party != sets.PROBE]
    if not guard.stop(now, "operator", [OPERATOR, *parties], highest_stop(node.data)):
        raise CommandError("the service is stopped already: resume ends that stop")
    number = (guard.stopped() or {}).get("id")
    logged_after(
        node.data, f"stop#{number}: the service is stopped by the operator (operator)", "the service IS stopped"
    )
    _said(out, f"stopped (stop#{number}); no new session is started until resume, after a log note of its end")


def cmd_resume(node: Node, environ: dict[str, str] | None, out: TextIO) -> None:
    """Start the service again after it stopped by itself: only once the operator log holds a note written after
    the stop (its cause, as the operator found it), and once every occurrence that waited when it stopped has been
    shown by a command. While one had not, resume refuses (exit 1: the service stays stopped, nothing is confirmed
    and no line goes to any channel), prints those occurrences (which shows them), and the next resume, after the
    same note, confirms them with the rest. Then the stop goes, a sign of life is taken, the occurrences that waited
    when it stopped are confirmed with it (each one said and logged), and the line service_resumed goes to every
    channel and to each party's. Any other occurrence, noted after the stop, even of a rule that waited then, is
    not confirmed: it is said, and waits for `alerts confirm` (and, unconfirmed past its time, stops the service
    again)."""
    guard, now = _guard(node, environ), time.time()
    held = guard.stopped()
    if held is None:
        raise CommandError("the service is not stopped")
    moment = held.get("at")
    at = float(moment) if isinstance(moment, int | float) and not isinstance(moment, bool) else now
    # By the order of the log's lines (a clock that was wrong when the service stopped would otherwise refuse every
    # note): a note after THIS stop's line (`stop#<id>:`). Where that line could not be written, a note read from
    # the end of the log back to the first line older than the stop's moment, and never past the last resume.
    lines = _log_lines(node.data)
    mine = [
        index
        for index, line in enumerate(lines)
        if (found := STOP_LINE.fullmatch(line)) and found[1] == str(held.get("id"))
    ]
    if mine:
        noted = any(NOTE.match(line) for line in lines[mine[-1] + 1 :])
    else:
        _said(out, f"the line of this stop (stop#{held.get('id')}) is not in the operator log: it could not be written")
        noted = False
        for line in reversed(lines):
            if " resume: " in line or line.split(" ", 1)[0] < stamp(at):
                break
            noted = noted or bool(NOTE.match(line))
    if not noted:
        raise CommandError(
            f"the service stopped at {stamp(at)} ({held.get('why')}): write its cause first with log note, then resume"
        )
    applied, _ = _current(node)
    # The occurrences still waiting are printed below, and recorded as shown by resume itself: the next `alerts
    # confirm` confirms exactly those.
    done_ = guard.resume(now, [OPERATOR, *(party for party in applied["parties"] if party != sets.PROBE)])
    if done_["refused"]:
        # Nothing done: printed now (which shows them), and the next `resume` confirms them with the rest.
        _shown_said(out, done_["refused"], guard.limits.confirm_within, False, done_["code"], "not read yet")
        raise CommandError(
            f"{len(done_['refused'])} occurrences waited at the stop and no command had shown them (printed above): "
            "read them, then run resume again (the service stays stopped until then)"
        )
    confirmed = ", ".join(f"{rule} {party} {stamp(since)}" for rule, party, since in done_["confirmed"]) or "none"
    logged_after(
        node.data,
        f"resume: the service is started again after {held.get('why')}; start lines confirmed: {confirmed}",
        "the service IS started again",
    )
    if done_["confirmed"]:
        _audit(node, "resume", f"confirm {len(done_['confirmed'])}")
    _said(
        out,
        f"started again; it had stopped at {stamp(at)} ({held.get('why')})",
        *(f"confirmed: {rule} {party} since {stamp(since)}" for rule, party, since in done_["confirmed"]),
        *(
            f"STILL WAITING (noted after the stop): {rule} {party} since {stamp(since)}; read it, then alerts confirm "
            f"{done_['code']}"
            for rule, party, since in done_["waiting"]
        ),
    )


def _told(node: Node, command: str, parties: list[str], applied: dict[str, Any] | None = None) -> None:
    """One line for each party's customer channel that the command changed it (guard.changed), and which party
    each request-signing key belongs to, for key forget. Raises Changed: the command itself is done."""
    try:
        store = SqliteStore(node.data / "requests.db", lambda: time.time())
        if applied is not None:
            for party_id, held in applied["parties"].items():
                store.put("keyparty", str(held["file"]["rp"]["key"]), party_id, None)
        told = [party for party in parties if party != sets.PROBE]  # the probe is ours: it has no customer channel
        if told:
            changed(store, command, told, time.time())
    except Exception as exc:  # noqa: BLE001 - whatever stops it, what the command did stays done
        raise Changed(
            f"{command} IS done, and the parties' own channels could not be told ({type(exc).__name__}): "
            "tell them yourself"
        ) from exc


def _changed_parties(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    before, after = old.get("parties", {}), new.get("parties", {})
    return sorted(party for party in set(before) | set(after) if before.get(party) != after.get(party))


def cmd_key_rotate(node: Node, which: str, out: TextIO) -> None:
    if which == "k0":
        count = node.custody.rotate_k0()
        logged_after(
            node.data,
            f"key rotate k0: {count} keys written under the next node key",
            f"{count} keys ARE written under the next node key (go on as key rotate k0 says)",
        )
        _told(node, "key_rotate", list(_current(node)[0]["parties"]))
        print(
            f"{count} keys are written under the next node key. Now: swap the two node key files on the host, "
            "restart the process outside opening hours, make the new offline copy, run the backup, check that its "
            "keys unwrap under the new node key, and only then destroy the old copy.",
            file=out,
        )
        return
    if which == "master":
        applied, previous = _current(node)
        # Cut short between the new secret and the set written under it, the command is run again and completes:
        # the set then verifies only under the secret before, and no second new secret is made.
        generation = node.custody.master()[0] if previous else node.custody.make_master()
        try:
            sets.write_set(node.data, sets.sign(applied, node.custody.master()[1]))
        except Exception as exc:
            raise Changed(
                f"a master secret of generation {generation} was made, and the applied set could not be written "
                f"under it ({type(exc).__name__}): the process goes on under the one before; run the same command again"
            ) from exc
        # The channel destinations sealed again under it. Whatever becomes of that, the rotation is logged, the
        # process told and the parties told; where it failed, the command says so, and `key reseal` (which may be
        # run any number of times) finishes it: never a second rotation.
        try:
            said = f"{_reseal_channels(node)} sealed channel destinations sealed again under it"
            failed: Exception | None = None
        except Exception as exc:  # noqa: BLE001 - said below, after the line and the parties' lines
            said, failed = f"the channel destinations were NOT sealed again ({type(exc).__name__})", exc
        line = f"key rotate master: generation {generation}; the applied set is authenticated under it; {said}"
        done(node, out, line, [f"master secret of generation {generation}"], applied["generation"])
        _told(node, "key_rotate", list(applied["parties"]))
        if failed is not None:
            raise Changed(
                f"key rotate master IS done (generation {generation}); {said}: do NOT rotate again; run key reseal"
            ) from failed
        return
    if which == "reseal":
        count = _reseal_channels(node)
        logged_after(node.data, f"key reseal: {count} sealed channel destinations sealed again under the master "
                     "secret in use", "they ARE sealed again")  # fmt: skip
        _said(out, f"{count} sealed channel destinations sealed again under the master secret in use")
        return
    raise CommandError("key rotate takes k0 or master (the verdict keys come with the party API's verdict tokens)")


def cmd_party_switch_reset(node: Node, party: str, out: TextIO) -> None:
    """The operator ends a party's own suspension and every till block it set, at once: for a party whose API key was
    stolen (whoever holds it could keep the party suspended). Logged, and one line to the party's channel and the
    operator's (`change switch_reset <party> <UTC time>`). The party's API key is then to be replaced."""
    if not PARTY_ID.fullmatch(party):
        raise CommandError("that is not a party's id")
    applied, _ = _current(node)
    if party not in applied["parties"]:
        raise CommandError(f"no party {party} in the applied set")
    store, now = SqliteStore(node.data / "requests.db", lambda: time.time()), time.time()
    with store.atomic():
        store.put("partystate", party, {"suspended": False, "since": now}, None)
        tills = [key for key, row in store.items("tillblock") if isinstance(row, dict) and row.get("party") == party]
        for till in tills:
            store.delete("tillblock", till)
        tell(store, later([OPERATOR, party]), f"change switch_reset {party} {stamp(now)}", now)
        used = store.get("partykeyused", party)
        store.delete("partykeyused", party)
        for key, _ in store.items("partyswitch", f"{party}|"):  # the hour's counts go with the state (M1)
            store.delete("partyswitch", key)
        store.delete("partyswitchlast", party)
    # Which keys changed the switch since the last reset (the process keeps each, `<kind> <first 8 hex of its
    # digest>`, with its change): those to replace, each named by its digest's first 8 hex digits.
    held = [str(entry) for entry in used] if isinstance(used, list) else []
    keys = [entry.partition(" ") for entry in held]
    kinds = sorted({kind for kind, _, _ in keys})
    named = {kind: sorted(key_id for each, _, key_id in keys if each == kind and key_id) for kind in kinds}
    audit_ids, api_ids = ", ".join(named.get("audit", [])), ", ".join(named.get("api", []))
    if kinds == ["audit"]:
        which = (f"its audit key {audit_ids} changed the switch: replace it now: a new digest in the party's file "
                 "(audit_key_sha256)")  # fmt: skip
    elif kinds == ["api"]:
        which = f"its API key {api_ids} changed the switch: replace it now: a new key in the party's file (key_sha256)"
    elif kinds:
        which = (f"both its API key {api_ids} and its audit key {audit_ids} changed the switch: replace both now "
                 "(key_sha256 and audit_key_sha256 in the party's file)")  # fmt: skip
    else:
        which = ("no key of it changed the switch since the last reset; if a key was stolen, replace it (key_sha256 "
                 "or audit_key_sha256 in the party's file)")  # fmt: skip
    logged_after(node.data, f"party switch-reset: {party}; suspension ended, {len(tills)} till blocks ended "
                 f"({', '.join(tills) or 'none'}); keys that changed it: {', '.join(held) or 'none'}",
                 "the switch IS reset")  # fmt: skip
    _said(
        out, f"{party}: not suspended, {len(tills)} till blocks ended. {which}, apply, and give the party its new key"
    )


def _reseal_channels(node: Node) -> int:
    """At `key rotate master`, from the command itself, whether a process runs or not: every sealed channel
    destination in the store (a party's last channels, and those a line for a former channel waits for) is opened
    under the new master secret or the one before it and sealed again under the new one, so that a former channel
    is still reached after the rotation whatever the process saw of it. How many were sealed again."""
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    keyrings = [node.custody.master()[1]]
    if node.custody.has("master.prev"):
        keyrings.append(node.custody.master("master.prev")[1])
    count = 0
    with store.atomic():
        for party, row in store.items("channelstate"):
            if isinstance(row, dict) and (held := open_channels(keyrings, party, row.get("sealed"))):
                entries = [dataclasses.asdict(channel) for channel in held]
                store.put("channelstate", party, row | {"sealed": seal_channels(keyrings[0], party, entries)}, None)
                count += 1
        for key, row in store.items("notice"):
            party = key.partition("|")[0].removeprefix("@")
            if (
                key.startswith("@")
                and isinstance(row, dict)
                and (held := open_channels(keyrings, party, row.get("to")))
            ):
                entries = [dataclasses.asdict(channel) for channel in held]
                store.put("notice", key, row | {"to": seal_channels(keyrings[0], party, entries)}, 2 * NOTICE_KEEP)
                count += 1
    return count


def _forget_hints(gone: list[tuple[str, str]], new: dict[str, Any]) -> list[str]:
    """What apply and cert load say of a key a party no longer uses, where no party of the new set uses it."""
    used = {held["file"]["rp"]["key"] for held in new["parties"].values()}
    return [
        f"{party_id} no longer uses the key {key}; it is kept until you run: key forget {key}"
        for party_id, key in gone
        if key not in used
    ]


def cmd_key_forget(node: Node, key: str, out: TextIO) -> None:
    """Destroy the request-signing key of a party that has left: the key in its slot, the one before it (kept at a
    renewal), one that waited for a certificate, and what a certificate load that was cut short left behind. On
    this node nothing is then left that could sign in the party's name; copies in earlier backups open only with
    the node key. Refused while any party of the applied set, or any party file still in VERIFIER_PARTIES, names
    the key: a party waiting for its first certificate keeps the key its request was made for."""
    if not sets.ID.fullmatch(key):  # a key is named as a party's file names it: no suffix, no other spelling
        raise CommandError("name the key as the party's file did (rp.key): lowercase letters, digits and -")
    applied, _ = _current(node)
    users = [party_id for party_id, held in applied["parties"].items() if held["file"]["rp"]["key"] == key]
    if users:
        raise CommandError(f"the key {key!r} is the key of {users[0]}, which is in the applied set")
    for path in sorted(node.parties.glob("*.json")):
        try:
            named = json.loads(_read(path)).get("rp", {}).get("key")
        except (ValueError, AttributeError, PartiesError, RecursionError):
            raise CommandError(f"{path.name} does not read: whether it names this key cannot be told") from None
        if not isinstance(named, str):
            raise CommandError(f"{path.name} does not read: whether it names this key cannot be told")
        if named == key:
            raise CommandError(f"{path.name} names the key {key!r}: take that file away first, if the party is gone")
    slot = sets.SLOT + key
    held = (slot, slot + ".next", slot + ".prev")
    names = [name for name in held if node.custody.has(name)]
    # What a certificate load that was cut short left of these very keys, and of no other whose name begins alike.
    keys = node.data / "keys"
    left = sorted(
        path for name in held for form in (f".{name}.staged.*", f".{name}.*.staged.*") for path in keys.glob(form)
    )
    left = [path for path in left if path.name.split(".staged.")[0].lstrip(".").split(".")[0] == slot]
    began = f"key forget: destroying {key} "
    if not names and not left:
        # Run again after it was cut short between the destruction and saying so: finish that, and say so.
        last = [line for line in _log_lines(node.data) if f"key forget: {key} destroyed" in line or began in line]
        if last and began in last[-1]:
            sets.sync_folder(keys)
            logged(node.data, f"key forget: {key} destroyed")
            print(f"the key {key} is destroyed (a run before this one destroyed it and could not say so)", file=out)
            return
        raise CommandError(f"no key {key!r} is held here")
    # Written down first: what follows cannot be undone, and a log that cannot be written stops it before it starts.
    logged(node.data, f"{began}({len(names) + len(left)} files)")
    try:
        for name in names:
            node.custody.remove(name)
        for path in left:
            path.unlink(missing_ok=True)
        sets.sync_folder(keys)
        logged(node.data, f"key forget: {key} destroyed")
        owner = SqliteStore(node.data / "requests.db", lambda: time.time()).get("keyparty", key)
    except (OSError, ValueError) as exc:
        raise Changed(
            f"the key {key} was being destroyed and that did not finish ({type(exc).__name__}): "
            "run the same command again"
        ) from exc
    with contextlib.suppress(OSError, ValueError):  # a terminal that went away does not undo what was destroyed
        print(
            f"the key {key} is destroyed; a party that names it again needs a new key and a new certificate", file=out
        )
    _told(node, "key_forget", [owner] if isinstance(owner, str) else [])


def _log_lines(data: Path) -> list[str]:
    """The operator log's lines, each read with a bound (guard.log_lines): a line longer than that is passed over."""
    return list(log_lines(data / "operator.log"))


def cmd_counters(node: Node, args: list[str], out: TextIO, stdin: BinaryIO | None = None) -> None:
    store = SqliteStore(node.data / "requests.db", lambda: time.time())
    if args == ["--export"]:
        counters = dict(sorted(store.items("usage")))
        logged(node.data, f"counters --export: {len(counters)} counters")
        json.dump(counters, out, indent=1, sort_keys=True)
        out.write("\n")
        return
    if len(args) == 2 and args[0] in ("--import", "--import-backup"):
        try:
            if args[0] == "--import":
                text = _read(Path(args[1]))
            else:
                # From the archive itself, read whole and checked against its seal before one counter is taken:
                # the counters of a backup are as authenticated as the rest of it.
                sealing = node.custody.backup_seal_key()
                given = stdin or sys.stdin.buffer
                taken = read_sealed(given, args[1], sealing, time.time(), "backup/counters.json")[2]
                if taken is None:
                    raise CommandError("the sealed archive holds no backup/counters.json")
                text = taken.decode("utf-8", "replace")
            counters = json.loads(text)
        except (ValueError, PartiesError) as exc:
            raise CommandError("the file is not a counters export") from exc
        whole = isinstance(counters, dict) and all(
            isinstance(key, str) and key.count("|") in (2, 3) and type(value) is int and value >= 0
            for key, value in counters.items()
        )
        if not whole:
            raise CommandError("the file is not a counters export")
        with store.atomic():
            if store.items("usage"):
                raise CommandError("this store already has counters: an import goes into a store that has none")
            for key, value in counters.items():
                store.put("usage", key, value, None)
        logged_after(
            node.data, f"counters --import: {len(counters)} counters", f"{len(counters)} counters ARE imported"
        )
        with contextlib.suppress(OSError, ValueError):
            print(f"imported {len(counters)} counters", file=out)
        return
    if len(args) == 2 and args[0] == "--forget":
        party = args[1]
        applied, _ = _current(node)
        if not PARTY_ID.fullmatch(party):
            raise CommandError("that is not a party's id")
        if party in applied["parties"]:
            raise CommandError(f"{party} is in the applied set: its counters are deleted after it has left")
        with store.atomic():
            mine = [key for key, _ in store.items("usage") if key.split("|")[0] == party]
            for key in mine:
                store.delete("usage", key)
        if not mine:
            raise CommandError(f"no counter of {party} is held here")
        logged_after(
            node.data,
            f"counters --forget: {len(mine)} counters of {party} deleted",
            f"{len(mine)} counters ARE deleted",
        )
        with contextlib.suppress(OSError, ValueError):
            print(f"deleted {len(mine)} counters of {party}", file=out)
        return
    raise CommandError("counters takes --export, --import <file>, --import-backup <seal>, or --forget <party>")


USAGE = __doc__.split("\n\n")[1] if __doc__ else ""


def main(
    argv: list[str] | None = None,
    out: TextIO | None = None,
    environ: dict[str, str] | None = None,
    stdin: BinaryIO | None = None,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    out = out or sys.stdout
    given = stdin if stdin is not None else cast(BinaryIO, getattr(sys.stdin, "buffer", sys.stdin))
    try:
        if args[:2] == ["key", "fingerprint"] and len(args) == 3:
            # Reads a file and changes nothing: it runs anywhere, with no node.
            cmd_key_fingerprint(Path(args[2]), out)
            return 0
        if args[:2] in (["backup", "seal"], ["backup", "verify"]):
            # The node key alone: these run where no data directory exists yet, and hold no lock.
            cmd_backup_seal(args[1:], environ, given, out)
            return 0
        node = Node.from_env(environ)
        with locked(node.data):
            match args:
                case ["init"]:
                    cmd_init(node, out)
                case ["apply"]:
                    customers_for_live(node, environ)
                    cmd_apply(node, out)
                case ["cert", "request", party]:
                    cmd_cert_request(node, party, out)
                case ["cert", "request", party, "--new"]:
                    cmd_cert_request(node, party, out, anew=True)
                case ["cert", "request", party, "--out", target]:
                    cmd_cert_request(node, party, out, target=Path(target))
                case ["cert", "request", party, "--new", "--out", target] | [
                    "cert", "request", party, "--out", target, "--new"
                ]:  # fmt: skip
                    cmd_cert_request(node, party, out, anew=True, target=Path(target))
                case ["cert", "load", party, chain]:
                    customers_for_live(node, environ)  # it writes the whole set, as apply does
                    cmd_cert_load(node, party, Path(chain), out)
                case ["till", "add", party, query, label]:
                    cmd_till_add(node, party, query, label, out)
                case ["till", "confirm", till, digits]:
                    cmd_till_confirm(node, till, digits, out)
                case ["till", "revoke", till]:
                    cmd_till_revoke(node, till, out)
                case ["till", "revoke-again", "--list"]:
                    cmd_till_revoke_again(node, None, given, out, listing=True)
                case ["till", "revoke-again", "--list", source]:
                    cmd_till_revoke_again(node, source, given, out, listing=True)
                case ["till", "revoke-again"]:
                    cmd_till_revoke_again(node, None, given, out)
                case ["till", "revoke-again", "--above", floor] if re.fullmatch(r"[0-9]{1,1000}", floor):
                    cmd_till_revoke_again(node, None, given, out, above=int(floor))
                case ["till", "revoke-again", "--above", floor, source] if re.fullmatch(r"[0-9]{1,1000}", floor):
                    cmd_till_revoke_again(node, source, given, out, above=int(floor))
                case ["till", "revoke-again", source]:
                    cmd_till_revoke_again(node, source, given, out)
                case ["till", "list"]:
                    cmd_till_list(node, out)
                case ["backup", "check", folder]:
                    cmd_backup_check(node, Path(folder), out)
                case ["alerts"]:
                    cmd_alerts(node, out, environ)
                case ["alerts", "test"]:
                    cmd_alerts_test(node, out)
                case ["alerts", "test", party]:
                    cmd_alerts_test_party(node, party, environ, out)
                case ["alerts", "confirm"]:
                    cmd_alerts_confirm(node, environ, out)
                case ["alerts", "confirm", code]:
                    cmd_alerts_confirm(node, environ, out, code)
                case ["present"]:
                    cmd_present(node, environ, out)
                case ["absence", *rest]:
                    cmd_absence(node, environ, rest, out)
                case ["resume"]:
                    cmd_resume(node, environ, out)
                case ["stop"]:
                    cmd_stop(node, environ, out)
                case ["crl", "forget", digest]:
                    cmd_crl_forget(node, digest, out)
                case ["log", "note", text]:
                    cmd_log_note(node, text, out)
                case ["key", "forget", key]:
                    cmd_key_forget(node, key, out)
                case ["key", "rotate", which]:
                    cmd_key_rotate(node, which, out)
                case ["key", "reseal"]:
                    cmd_key_rotate(node, "reseal", out)
                case ["party", "switch-reset", party]:
                    cmd_party_switch_reset(node, party, out)
                case ["lines", "shorten"]:
                    cmd_lines_shorten(node, out)
                case ["counters", *rest]:
                    cmd_counters(node, rest, out, given)
                case _:
                    raise CommandError("the commands are:\n" + USAGE)
    except Changed as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (CommandError, ConfigError, PartiesError, CustodyError, sets.AppliedError) as exc:
        print(f"nothing was changed: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        # Whatever else stops a command before it changed anything (a full disk while it prepared, a value no rule
        # foresaw): said plainly, never as a traceback. What a command changed and could not finish is a Changed.
        print(f"nothing was changed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0
