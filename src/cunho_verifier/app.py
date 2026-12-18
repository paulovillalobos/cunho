"""The canteen: a campus service that asks a wallet for a student card over OpenID4VP 1.0 and gives the student
discount when the card checks out. One screen (the till) shows a QR code; the wallet fetches the signed request
(request_uri, client_id prefix x509_hash), asks the student which claims to share (DCQL: status, institution,
validity; never the name), and posts the answer encrypted to a key made for this one request (direct_post.jwt).

Settings, from the environment:
- VERIFIER_URL: the public base URL (https://verifier.example).
- VERIFIER_DATA: a directory of its own, where it makes its key and certificate on first start.
- VERIFIER_ISSUER_ANCHORS: a PEM file of the roots whose student cards it trusts.
- VERIFIER_VCT: the student card's type (vct).
- VERIFIER_STATUS_ROUTES: JSON, a public URL prefix to the internal one it reads status lists from (the demo stack
  and the tests; without it a party's lists are read at their public https URLs, through cunho's hardened fetcher).
- VERIFIER_NAME (optional): the name in the request signing certificate, which wallets show as who asks; for a
  verifier that serves several parties, the operator's own (each party's name goes in client_name).
- VERIFIER_STORE_URL (optional): a PostgreSQL URL, for workers on several hosts; without it, the open requests are
  kept in VERIFIER_DATA/requests.db (SQLite), shared by every worker on the host. Either way they outlive a restart.
- VERIFIER_SECRET_KEY_FILE: the secret that seals each request's decryption key and verdict in the store, kept
  apart from it and its backups. Without it, VERIFIER_DATA/secret.key, made on first start; with Postgres it must be
  given, and be the same file on every host.
- VERIFIER_CLIENT_ID_PREFIX (optional): x509_hash (the default: the hash of the request signing certificate) or
  x509_san_dns (the verifier's host name).
- VERIFIER_X5C_ROOT (optional): true sends the CA itself in x5c, for a wallet shown to refuse the request without
  it; false, the default, sends the signing certificate alone, as HAIP 1.0 requires.
- VERIFIER_TRUSTED_AUTHORITIES (optional): false leaves trusted_authorities out of the query, for a wallet shown to
  fail with it; true, the default, names the key identifier of every root the query's cards may come from.
- VERIFIER_DRAFT_ENC_FIELDS (optional): true adds the two client metadata fields of the drafts before OpenID4VP
  1.0, for a wallet shown to need them; false is the default.
- VERIFIER_ALERTS_FILE (optional): JSON, the two webhooks alerts are posted to (see watch.py); without it alerts
  are only written to the log.
- VERIFIER_CLOCK_FILE (optional): a file a timer on the host writes every 30 seconds with the state of its time-sync
  client (`synchronised` or anything else), for a container that may not ask the kernel.
- VERIFIER_COUNTERS_PORT (optional, 9100 unless said): a port on 127.0.0.1 that serves every party's counters as
  text.
- VERIFIER_ENV (optional): test or live makes this a pilot deployment, which is run another way. It serves no demo
  till and reads no parties file: its parties come from the applied set that `python -m cunho_verifier apply` wrote
  (applied.py, cli.py), its keys are wrapped under the node key of VERIFIER_WRAP_KEY_FILE (custody.py), each party
  is served on <party id>.<VERIFIER_DOMAIN> under its own certificate, the API on the host of VERIFIER_URL, and a
  request is read only with the handle its start returned. VERIFIER_PILOT_ROOT and VERIFIER_DOMAIN_EXPIRES give
  two dates the operator is warned ahead of. A pilot deployment refuses to start without an applied set that its
  own commands wrote, for its own environment, with every party's key matching its certificate.
- VERIFIER_PARTIES (optional): the parties file (see parties.py). With it, the same verifier also serves other
  relying parties through an API: each party's own backend starts a request with its API key, shows the QR code, and
  reads the verdict, under the party's name and only for what the party registered.
- VERIFIER_DEPLOY_MARK and VERIFIER_ADMIN_LOGIN_MARK (optional; /run/marks/deploy and /run/marks/admin-login in a
  pilot deployment): the marks the host writes in a folder the process reads and cannot write, one line each,
  `<32 hex digits> <UTC seconds>`: that the operator's procedure announced this start (within 120 seconds), and
  that an administrator logged in on the host (guard.py).
- VERIFIER_CONFIRM_WITHIN and VERIFIER_LIFE_WITHIN (optional, seconds; four hours and two days): how long the
  operator has to confirm a start line of a guarded rule, and between two signs of life, before the service stops
  by itself (guard.py); VERIFIER_ABSENCE_MOST (optional, days; 3): the longest absence `absence on` takes.
- VERIFIER_HOST_BOOT_MARK and VERIFIER_WATCHDOG_MARK (optional; /run/marks/host-boot and /run/marks/watchdog in a
  pilot deployment): the host's marks of its own boot and of a watchdog exit (code 70), read like the others.
- VERIFIER_RESTORED_MARK (optional; /run/marks/restored in a pilot deployment): the restore procedure's mark; a
  start that finds an unseen value there starts stopped, with the reason `restored` (guard.py).
- VERIFIER_CRL_AGE_MOST (optional, seconds; seven days): how long after its thisUpdate a CRL is used at most
  (crl.py).
- VERIFIER_DEMO_TILL (optional): true serves the demo till (/, /tx, /tx/{id}) and its CA; false, the default, serves
  none of them. The demo till judges cards by a looser entry than a party's (any issuer under its roots whose
  certificate names the iss of its card) and fetches the status list a card names when it is presented: it is for
  the demo stack, and a deployment that serves parties has it only when this says so. A pilot deployment never.

The API, for a party:
- POST /v1/parties/{party}/requests, Authorization: Bearer <key>, {"query": "<query id>"}: 201 with the request's
  id, the wallet link, its QR code (SVG) and when it expires.
- GET /v1/parties/{party}/requests/{id}: its state. While it is open: waiting, fetched or expired, with the count
  of hints (posted responses that were not a holder's authentic answer; they end nothing). Once it has a verdict:
  accepted with the claims shown, refused with a code (and the claim a rule refused, by name), or try_again with a
  code when a check of ours could not be completed. The same answer at every read for VERDICT_KEEP seconds.
- DELETE /v1/parties/{party}/requests/{id}: the party has its verdict; it goes from the store at once.
- GET /v1/parties/{party}/usage: the party's counters by month (started, fetched, accepted, refused, try_again, and
  those of sessions that ended without a verdict).
- GET /v1/parties/{party}/lines?after=<n>&limit=<m>: the record of the party's numbered lines, in number order,
  complete (delivered to a channel or not), kept VERIFIER_LINES_KEPT_DAYS: what the party's check runs over.
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import contextlib
import dataclasses
import datetime as dt
import fcntl
import hashlib
import html
import http.server
import json
import os
import re
import secrets
import shutil
import signal
import threading
import time
import traceback
from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import segno
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from cunho.app import client_bucket
from cunho.errors import ConfigError
from cunho.fetch import Fetcher, FetchError
from cunho.jose import JoseError, b64u, b64u_decode, jwk_from_public_key, strict_json, thumbprint
from cunho.jwe import JweError, RequestKeys
from cunho.keyring import Keyring
from cunho.revocation import CRL_TYPES
from cunho.store import BUSY_TIMEOUT, MemoryStore, PostgresStore, SqliteStore, Store
from cunho_verifier import jwtvc, mdoc, projection
from cunho_verifier import paths as claim_paths
from cunho_verifier.applied import PROBE, TILL_ID, Applied, AppliedError, party_origin, token_hash
from cunho_verifier.budget import ANONYMOUS, FETCHES, POSTS, TILL_CODES, Buckets, Ranges, Strikes, party_sessions
from cunho_verifier.callback import Callbacks
from cunho_verifier.check import (
    LEEWAY,
    Hint,
    IssuerEntry,
    Presented,
    Refused,
    authenticate,
    authority_ids,
    check_rules,
    demo_entry,
    fetched_status,
    judge,
)
from cunho_verifier.crl import CRL_AGE_MOST, MAX_CRL, Revocations
from cunho_verifier.custody import Custody, CustodyError
from cunho_verifier.demo import CARD_DATES, CARD_EQUAL, CHECKS, WANTED
from cunho_verifier.demo import NAME as DEMO_NAME
from cunho_verifier.guard import (
    ADMIN_LOGIN,
    EVERY_PARTY,
    LATER,
    LINES_KEPT_DAYS,
    LINES_KEPT_RANGE,
    NOTICE_KEEP,
    OPERATOR,
    PROBE_SIGNALS,
    PROBE_WRONG_YES,
    SECOND_HOST,
    SIGNAL_EVERY,
    SIGNALS,
    UNGROUPED,
    Guard,
    Limits,
    guarded,
    highest_stop,
    last_number,
    last_settings,
    lines_kept,
    minute,
    numbered,
    operator_line,
    record_id,
    rekeep_begin,
    rekeep_step,
    stamp,
    would_go,
)
from cunho_verifier.guard import caught_up as guard_caught_up
from cunho_verifier.guard import tell as guard_tell
from cunho_verifier.mdoc import FORMAT as MDOC
from cunho_verifier.parties import ID, Parties, PartiesError, Party, Query, unregistered
from cunho_verifier.status import MAX_TOKEN, Key, ListKeys, Statuses, Wanted
from cunho_verifier.texts import displayed, language_of, page_texts, sentence
from cunho_verifier.watch import (
    BOARD_DAYS,
    DISK_LEAST,
    LINES,
    SHARE_WINDOW,
    STATEMENT_HEADER,
    STATEMENT_KEEP,
    TEST_ALERT_HOLDS,
    Alerts,
    Channel,
    Shares,
    Watchdog,
    clock_synchronised,
    days_left,
    host_uptime,
    load_channels,
    load_customers,
    mark_moment,
    open_channels,
    read_mark,
    say,
    seal_channels,
    started,
    statement_holds,
    statement_nonce,
)

VCT = "https://foaap.app/vct/student-card/1"
SESSION_TTL = 180  # seconds a session lives: the exp of its request object, signed once when it begins
SESSION_KEEP = 240  # seconds its row stays without a verdict, so its reader is told expired or replaced for a while
VERDICT_KEEP = 60  # seconds a verdict can be read, unless its reader acknowledges it sooner
MARKS_KEEP = 300  # seconds from a session's creation that the marks beside it stay (they hold no claims)
GRACE = 2  # seconds past its lifetime that a response which arrived in time may still get its verdict
TOLD_EXPIRED = 1  # seconds more before a reader is told expired, so no verdict is written after that was said
PER_CLIENT = 20  # requests a client may start in a minute
PER_PARTY = 120  # requests a party may start in a minute
RENEW_AHEAD = 30  # days before its certificate ends that a start makes the request signing key and certificate anew
MAX_PER_MINUTE = 3000  # requests the till's anonymous clients together may start in a minute (parties not counted)
PARTY_OPEN = 600  # requests one party may hold at once (five minutes at PER_PARTY), so no party fills the till
SWEEP = 5  # seconds between sweeps
REFRESH_TICK = 1  # seconds between looks at which status lists are due
LOOK = 2  # seconds between looks at the alert rules, and between deliveries of what is due
SWEEP_STALLED = 30  # seconds without a completed sweep before the operator is told
LOOK_LEASE = 10  # seconds one process keeps the alert rules to itself, where several share a store
START_WINDOW = 15  # seconds within which the processes of one deployment start, and share what kind of start it is
START_TRIES = 3  # times the kind of a start is asked of the store before it is taken as unannounced
START_PAUSE = 1.0  # seconds between two of those
START_BUSY = 2.0  # seconds a store that is busy is waited for during those tries (its own wait is 30)
GUARD_FAILURES_MOST = 3  # looks in a row the automatic stop could not judge, after which the service stops
SUSPEND_REASONS = ("incident", "maintenance", "contract", "other")  # what a party may say of its suspension
PARTY_SWITCHES_HOUR = 12  # suspensions and blocks a party may make in one hour (each is a line to the operator)
PARTY_READS_HOUR = 600  # readings of its switch's state a party may make in one hour
LINES_READS_HOUR = 600  # pages of its record of lines a party may read in one hour
LINES_PAGE = 500  # lines in one page of the record, unless the party asks fewer or more
LINES_PAGE_MOST = 1000  # lines one page holds at most: a larger `limit` is refused (400)
# Requests in flight (H1 of the final attack: about a thousand bodies never finished held every descriptor the
# container had, and every party, the alerts and the loopback /ready stopped). Each is counted from its headers,
# before any body is read, and refused at once past its bound (429 for a credential's or a range's own bound, 503
# for the whole node's), without reading the body; and every body is read under a deadline (BODY_SECONDS).
PARTY_WORKERS = 8  # parties whose lines are sent at once, each on its own worker (a slow one holds only its own)
RESTORE_RESERVE = 2  # resumptions (or unblocks) an hour past the bound, after a quiet spell: the owner's own
RESTORE_QUIET = 600  # seconds with no change of a party's switch before its reserve may be used
IN_FLIGHT_TILL = 4  # one till's cookie
IN_FLIGHT_KEY = 16  # one party key (an API key and an audit key are two keys)
IN_FLIGHT_SESSION = 4  # one session id (the till screen's code: what an outsider can read)
IN_FLIGHT_RANGE = 32  # one client network range (an IPv4 address, an IPv6 /48), for calls with no credential
IN_FLIGHT_MOST = 256  # the whole public listener, but the probe's host (VERIFIER_IN_FLIGHT_MOST)
IN_FLIGHT_PROBE = 8  # the probe's verified till, on its host, apart from the whole: places nobody else can take
IN_FLIGHT_PROBE_OTHERS = 2  # every other call on the probe's host (an enrolment, a stranger)
IN_FLIGHT_ENROL = 1  # unfinished enrolments from one network range at once (well below the probe's places)
IN_FLIGHT_SHARE = 48  # one area (a party's API path, a party's host, the API's own) of the whole listener, at most
IN_FLIGHT_STRANGERS = 3  # unverified calls together hold at most two thirds of the whole listener
IN_FLIGHT_PART = 4  # each part of an area for unverified calls (wallets' fetches, their posts, the rest): a quarter
IN_FLIGHT_POSTS_RANGE = 4  # unfinished posts of one network range on one party's host, over all its sessions
FIRST_BYTES_SECONDS = 1.0  # a wallet's post, or an enrolment, sends its first body bytes within this
ENROL_MOST = 512  # bytes of an enrolment's body at most
ENROL_BODY_SECONDS = 1.0  # an enrolment's body (its code, some 80 bytes) arrives whole within this
SEND_SECONDS = 5.0  # an answer, each part of it, is taken by its caller within this, or the call is dropped
FULL_HOLD = 3600.0  # seconds area_full and listener_full stay told after an episode: one start an hour at most
AGAIN_QUIET = 600.0  # ... and inside that hour an episode after this many quiet seconds is told `again` (six an hour)
IN_FLIGHT_ENROL_PARTY = 4  # enrolments on one party's host at once, from every range together
UNVERIFIED_BODY_SECONDS = 2.0  # the body of a call with no verified credential arrives whole within this ...
UNVERIFIED_BODY_MOST = 2048  # ... and is at most this many bytes (a wallet's post aside: its own, POST_MOST)
FULL_WINDOW = 30.0  # seconds of refusals an area's gauge looks back over (and the whole listener's) ...
FULL_AFTER = 10.0  # ... in which refusals FULL_AFTER seconds apart or more, FULL_COUNT of them, make it full
FULL_COUNT = 3
LISTENER_FULL_AFTER = FULL_AFTER  # (listener_full: the whole listener's gauge, by the same rule)
REFUSED_LINE_EVERY = 60.0  # seconds between two log lines of one area's refusals (the calls in between are counted)
PROBE_CALLS = (1.0, 60.0)  # the probe's signed calls of /till/probe (it makes one a minute): a probe gone wrong
PROBE_UNSIGNED_CALLS = (2 / 60, 10.0)  # calls of /till/probe with its cookie and no signature that holds
BOOT_CLOCK_GRACE = 120.0  # seconds after a boot of the host in which clock_unsynchronised is not told
BODY_SECONDS = 5.0  # a request's body arrives whole within this, or the call is refused (VERIFIER_BODY_SECONDS)
PROBE_STARTS_HOUR = 60  # new starts of the second host's rules the node takes in one hour
FORMER = "@"  # the audience of a party's former customer channels (`@<party>`), whose destination is in the row
MARK_LINE = re.compile(r"[0-9a-f]{32} [0-9]{1,12}")  # a host mark's one line, as watch.read_mark reads it
SECOND_LOGIN_WITHIN = 8 * 86400  # seconds old a second host login's moment may be (and not ahead of the clock)
SECOND_LOGIN_KEEP = 2 * SECOND_LOGIN_WITHIN  # its value is remembered longer than that: a replay counts for nothing
# Second-host logins (trials-2: about ten logins collapsed into one when an hour's cap dropped all but the newest).
# Each is its own occurrence, in order; none is dropped: what is not taken now is answered `later`, and the probe,
# which keeps every value it read, sends it again at its next call, oldest first.
SECOND_LOGINS_CALL = 6  # logins one call may carry, and the node takes from one call at most
SECOND_LOGINS_MINUTE = 30  # new logins taken in one minute; past it, `later` (sent again), never dropped
DEPLOY_WITHIN = 120  # seconds around a start within which the deploy mark announces it (the old one may stop slowly)
BOOT_WITHIN = 900  # seconds since the host booted (its uptime) within which a new boot mark makes a start the host's
WATCHDOG_WITHIN = 300  # seconds before a start within which the host's watchdog mark says the watchdog caused it
ALERT_BUDGET = 5.0  # seconds one delivery of an alert may take
CALLBACKS_A_MINUTE = 600  # callbacks posted to one host in a minute, at most
CALLBACK_HOSTS = 1000  # hosts whose fetcher is kept at once
CUSTOMER_BUDGET = 2.0  # seconds one delivery to a party's customer channel may take
MAX_RESPONSE = 256 * 1024
# A wallet's post, at most: below the proxy's own bound on a body (request_body max_size 256 KiB in both Caddyfiles),
# so a body the proxy passes on whole is never one byte short of the verifier's limit, left waiting for a byte that
# never comes (N1 of the fifth attack). An answer is a few kB.
POST_MOST = 255 * 1024
MAX_START = 4096  # bytes in a party's request to start one
STATUS_DEADLINE = 2.0  # seconds a status list may take to arrive, whole
# The types a W3C status list credential as a JWT is served as (vc-jose-cose: application/vc+jwt; VC-JWT 1.1 and
# others: application/jwt, application/vc+ld+json+jwt).
VC_LIST_TYPES = frozenset({"application/vc+jwt", "application/jwt", "application/vc+ld+json+jwt"})
# Threads that check answers, apart from the ones that serve every other call: a slow status host holds these
# alone, so tills, wallets fetching requests and parties reading verdicts are served meanwhile.
ANSWER_WORKERS = 8
# No comma in the organisation's name: some wallets split a subject at every comma, escaped or not, and show the rest.
ORGANISATION = "FOAAP Lda"
CA_NAME = x509.Name(
    [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANISATION),
        x509.NameAttribute(NameOID.COMMON_NAME, "FOAAP demo verifier CA"),
    ]
)
NAME = "Cantina (demo)"
PREFIXES = ("x509_hash", "x509_san_dns")  # the client identifier prefixes a deployment may choose between


def flag(name: str, default: bool) -> bool:
    """A true or false setting from the environment; anything else stops the start, so a typo is never a choice."""
    value = os.environ.get(name, "").strip().lower()
    if value not in ("", "true", "false"):
        raise ConfigError(f"{name} must be true or false")
    return default if not value else value == "true"


def crl_age() -> float:
    """VERIFIER_CRL_AGE_MOST: seconds after its thisUpdate a CRL is used at most (one hour to 400 days)."""
    value = os.environ.get("VERIFIER_CRL_AGE_MOST", "").strip()
    if not value:
        return CRL_AGE_MOST
    if not value.isdigit() or not 3600 <= int(value) <= 400 * 86400:
        raise ConfigError("VERIFIER_CRL_AGE_MOST must be a whole number of seconds from 3600 to 400 days")
    return float(value)


def whole_setting(name: str, default: float, low: int, high: int) -> float:
    """An optional whole number from the environment, from low to high; ConfigError otherwise."""
    value = os.environ.get(name, "").strip()
    if not value:
        return default
    if not (value.isascii() and value.isdigit()) or not low <= int(value) <= high:
        raise ConfigError(f"{name} must be a whole number from {low} to {high}")
    return float(value)


def lines_kept_days() -> int:
    """VERIFIER_LINES_KEPT_DAYS: how many days a party's record of its lines is kept (LINES_KEPT_RANGE)."""
    value = os.environ.get("VERIFIER_LINES_KEPT_DAYS", "").strip()
    if not value:
        return LINES_KEPT_DAYS
    low, high = LINES_KEPT_RANGE
    if not (value.isascii() and value.isdigit()) or not low <= int(value) <= high:
        raise ConfigError(f"VERIFIER_LINES_KEPT_DAYS must be a whole number of days from {low} to {high}")
    return int(value)


def port(name: str) -> int | None:
    """An optional port from the environment; ConfigError when it is not one."""
    value = os.environ.get(name, "").strip()
    if not value:
        return None
    if not value.isdigit() or not 1 <= int(value) <= 65535:
        raise ConfigError(f"{name} must be a port number")
    return int(value)


def leaf_name(name: str = NAME) -> x509.Name:
    """The request signing certificate's subject, which a wallet shows as who asks."""
    if not name or len(name) > 64 or "," in name or not name.isprintable():
        raise ValueError("the verifier's name must be 1 to 64 printable characters, with no comma")
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANISATION),
            x509.NameAttribute(NameOID.COMMON_NAME, name),
        ]
    )


LEAF_NAME = leaf_name()


@dataclass
class Settings:
    url: str
    data: Path
    anchors: list[x509.Certificate]
    vct: str
    status_routes: dict[str, str]
    anchors_path: Path | None = None  # read again whenever it changes, so a renewed issuer root is trusted at once
    parties_path: Path | None = None
    name: str = NAME
    store_url: str | None = None
    secret_key_file: Path | None = None
    _read: tuple[float, int] | None = None
    # The request profile (HAIP 1.0 by default); each of the four leaves its default only for a wallet shown to
    # need it.
    client_id_prefix: str = "x509_hash"
    x5c_root: bool = False
    trusted_authorities: bool = True
    draft_enc_fields: bool = False
    # What tells the operator: the two alert channels, the host's note of the clock's state where the kernel cannot
    # be asked from inside the container, and the loopback port the counters are read on.
    alerts_file: Path | None = None
    clock_file: Path | None = None
    counters_port: int | None = None
    # A pilot deployment (env set): it runs from the applied set an operator's command wrote, under keys wrapped by
    # the node key, and serves each party on a host of its own; the demo till and the parties file are not there.
    env: str | None = None
    domain: str | None = None
    wrap_key_file: Path | None = None
    wrap_key_new_file: Path | None = None
    pilot_root: Path | None = None  # the pilot root's certificate, read for the date it ends
    domain_expires: dt.date | None = None  # when the registration of the domain ends
    # Whether the demo till is served: off unless the deployment says so (VERIFIER_DEMO_TILL), and never in a pilot.
    demo_till: bool = False
    # The host's marks (watch.read_mark), and how long the operator has before the service stops by itself.
    deploy_mark: Path | None = None
    admin_login_mark: Path | None = None
    host_boot_mark: Path | None = None
    # Where the host notes that the watchdog ended the process (a pilot: the container's exit code 70, seen by a unit
    # of the host); None reads the process's own note in the data folder, as the demo's mode does.
    watchdog_mark: Path | None = None
    # Where the restore procedure notes that it restored this node: a start that finds an unseen value there starts
    # stopped (reason `restored`), since what the guard held and the backup did not is gone.
    restored_mark: Path | None = None
    # The public key of the probe's statement key (VERIFIER_PROBE_STATEMENT_KEY, a PEM file): the second host's
    # statements (logins, alerts, a wrong yes, the parties measured) are taken only signed by it. Not set: none is.
    probe_statement_key: Path | None = None
    # How long since the host booted (/proc/uptime); a boot mark counts only when this agrees with it.
    uptime: Callable[[], float | None] = host_uptime
    # How long after its thisUpdate a CRL is used at most (crl.py): VERIFIER_CRL_AGE_MOST, seven days unless said.
    crl_age_most: float = CRL_AGE_MOST
    limits: Limits = field(default_factory=Limits)
    # How many days a party's record of its lines is kept (GET /v1/parties/<party>/lines): VERIFIER_LINES_KEPT_DAYS.
    lines_kept_days: int = LINES_KEPT_DAYS
    # How long a request's body may take to arrive whole (VERIFIER_BODY_SECONDS, 1 to 60), and how many requests the
    # public listener holds in flight at most (VERIFIER_IN_FLIGHT_MOST, 16 to 4096): app.Bounded, read_within.
    body_seconds: float = BODY_SECONDS
    in_flight_most: int = IN_FLIGHT_MOST
    # How long after a boot of the host (its boot mark: a start told as host_restarted) clock_unsynchronised is not
    # told: the kernel's clock is not yet synchronised then (VERIFIER_BOOT_CLOCK_GRACE, 0 to 600 seconds).
    boot_clock_grace: float = BOOT_CLOCK_GRACE

    def __post_init__(self) -> None:
        if self.env is not None:
            if self.env not in ("test", "live"):
                raise ConfigError("VERIFIER_ENV must be test or live")
            if self.demo_till:
                raise ConfigError("a pilot deployment serves no demo till: VERIFIER_DEMO_TILL is not set there")
            if not self.domain or self.wrap_key_file is None:
                raise ConfigError("a pilot deployment needs VERIFIER_DOMAIN and VERIFIER_WRAP_KEY_FILE")
            if self.parties_path is not None or self.store_url or self.secret_key_file is not None:
                raise ConfigError(
                    "a pilot deployment reads its parties from the applied set and its keys from the node key: "
                    "VERIFIER_PARTIES is the commands' own, and no store URL or secret key file is given"
                )
        if self.client_id_prefix not in PREFIXES:
            raise ConfigError(f"the client identifier prefix must be one of {', '.join(PREFIXES)}")
        if self.x5c_root and self.client_id_prefix != "x509_san_dns":
            # The one form with the root that wallets were shown: the host name as who asks.
            raise ConfigError("the root goes in x5c only with the client identifier prefix x509_san_dns")

    @classmethod
    def from_env(cls) -> Settings:
        url = os.environ["VERIFIER_URL"].rstrip("/")
        env = os.environ.get("VERIFIER_ENV", "").strip() or None

        def named(name: str) -> Path | None:
            return Path(os.environ[name]) if os.environ.get(name, "").strip() else None

        expires = os.environ.get("VERIFIER_DOMAIN_EXPIRES", "").strip()
        try:
            domain_expires = dt.date.fromisoformat(expires) if expires else None
        except ValueError:
            raise ConfigError("VERIFIER_DOMAIN_EXPIRES must be a date, YYYY-MM-DD") from None
        if env is not None:
            # What a pilot deployment may not run without: someone to tell, and the dates it must warn of.
            for name in ("VERIFIER_ALERTS_FILE", "VERIFIER_PILOT_ROOT", "VERIFIER_DOMAIN_EXPIRES"):
                if not os.environ.get(name, "").strip():
                    raise ConfigError(f"a pilot deployment needs {name}")
            if flag("VERIFIER_DEMO_TILL", False):
                raise ConfigError("a pilot deployment serves no demo till: VERIFIER_DEMO_TILL is not set there")
            return cls(
                url,
                Path(os.environ["VERIFIER_DATA"]),
                [],
                VCT,
                json.loads(os.environ.get("VERIFIER_STATUS_ROUTES", "{}")),
                alerts_file=named("VERIFIER_ALERTS_FILE"),
                clock_file=named("VERIFIER_CLOCK_FILE"),
                counters_port=port("VERIFIER_COUNTERS_PORT") or 9100,
                env=env,
                domain=os.environ.get("VERIFIER_DOMAIN", "").strip().lower().strip(".") or None,
                wrap_key_file=named("VERIFIER_WRAP_KEY_FILE"),
                pilot_root=named("VERIFIER_PILOT_ROOT"),
                domain_expires=domain_expires,
                limits=Limits.from_env(),
                deploy_mark=named("VERIFIER_DEPLOY_MARK") or Path("/run/marks/deploy"),
                admin_login_mark=named("VERIFIER_ADMIN_LOGIN_MARK") or Path("/run/marks/admin-login"),
                host_boot_mark=named("VERIFIER_HOST_BOOT_MARK") or Path("/run/marks/host-boot"),
                watchdog_mark=named("VERIFIER_WATCHDOG_MARK") or Path("/run/marks/watchdog"),
                restored_mark=named("VERIFIER_RESTORED_MARK") or Path("/run/marks/restored"),
                probe_statement_key=named("VERIFIER_PROBE_STATEMENT_KEY"),
                crl_age_most=crl_age(),
                lines_kept_days=lines_kept_days(),
                body_seconds=whole_setting("VERIFIER_BODY_SECONDS", BODY_SECONDS, 1, 60),
                in_flight_most=int(whole_setting("VERIFIER_IN_FLIGHT_MOST", IN_FLIGHT_MOST, 16, 4096)),
                boot_clock_grace=whole_setting("VERIFIER_BOOT_CLOCK_GRACE", BOOT_CLOCK_GRACE, 0, 600),
            )
        path = Path(os.environ["VERIFIER_ISSUER_ANCHORS"])
        routes = json.loads(os.environ.get("VERIFIER_STATUS_ROUTES", "{}"))
        parties = os.environ.get("VERIFIER_PARTIES")
        made = cls(
            url,
            Path(os.environ["VERIFIER_DATA"]),
            [],
            os.environ.get("VERIFIER_VCT", VCT),
            routes,
            path,
            Path(parties) if parties else None,
            os.environ.get("VERIFIER_NAME") or NAME,
            os.environ.get("VERIFIER_STORE_URL") or None,
            Path(os.environ["VERIFIER_SECRET_KEY_FILE"]) if os.environ.get("VERIFIER_SECRET_KEY_FILE") else None,
            client_id_prefix=os.environ.get("VERIFIER_CLIENT_ID_PREFIX") or "x509_hash",
            x5c_root=flag("VERIFIER_X5C_ROOT", False),
            trusted_authorities=flag("VERIFIER_TRUSTED_AUTHORITIES", True),
            draft_enc_fields=flag("VERIFIER_DRAFT_ENC_FIELDS", False),
            alerts_file=Path(os.environ["VERIFIER_ALERTS_FILE"]) if os.environ.get("VERIFIER_ALERTS_FILE") else None,
            clock_file=Path(os.environ["VERIFIER_CLOCK_FILE"]) if os.environ.get("VERIFIER_CLOCK_FILE") else None,
            counters_port=port("VERIFIER_COUNTERS_PORT") or 9100,
            demo_till=flag("VERIFIER_DEMO_TILL", False),
            deploy_mark=named("VERIFIER_DEPLOY_MARK"),
            admin_login_mark=named("VERIFIER_ADMIN_LOGIN_MARK"),
            crl_age_most=crl_age(),
            host_boot_mark=named("VERIFIER_HOST_BOOT_MARK"),
            watchdog_mark=named("VERIFIER_WATCHDOG_MARK"),
            restored_mark=named("VERIFIER_RESTORED_MARK"),
            limits=Limits.from_env(),
            lines_kept_days=lines_kept_days(),
            body_seconds=whole_setting("VERIFIER_BODY_SECONDS", BODY_SECONDS, 1, 60),
            in_flight_most=int(whole_setting("VERIFIER_IN_FLIGHT_MOST", IN_FLIGHT_MOST, 16, 4096)),
            boot_clock_grace=whole_setting("VERIFIER_BOOT_CLOCK_GRACE", BOOT_CLOCK_GRACE, 0, 600),
        )
        made.current_anchors()
        return made

    def current_anchors(self) -> list[x509.Certificate]:
        """The trusted roots, read again from their file when it has changed since it was last read."""
        if self.anchors_path is not None:
            stat = self.anchors_path.stat()
            if self._read != (stat.st_mtime, stat.st_size):
                self.anchors = x509.load_pem_x509_certificates(self.anchors_path.read_bytes())
                self._read = (stat.st_mtime, stat.st_size)
        return self.anchors

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""


@dataclass
class Signer:
    key: ec.EllipticCurvePrivateKey
    chain: list[x509.Certificate]

    @classmethod
    def load_or_make(cls, data: Path, host: str, now: dt.datetime | None = None, name: str = NAME) -> Signer:
        """The verifier's request signing key and certificate (SAN dNSName = its host, subject naming it name), under
        a CA of its own, made once and kept in its data directory."""
        subject = leaf_name(name)
        data.mkdir(parents=True, exist_ok=True)
        # Workers that start together take turns: the first makes the key and certificate, the others read them, so
        # every worker signs with the same key under the same CA.
        with (data / ".signer.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return cls._load_or_make(data, host, now, subject)

    @classmethod
    def _load_or_make(cls, data: Path, host: str, now: dt.datetime | None, subject: x509.Name) -> Signer:
        key_path, chain_path = data / "verifier.key", data / "verifier-chain.pem"
        if key_path.exists() and chain_path.exists():
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            chain = x509.load_pem_x509_certificates(chain_path.read_bytes())
            san = chain[0].extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            ahead = (now or dt.datetime.now(dt.UTC)) + dt.timedelta(days=RENEW_AHEAD)
            if (
                isinstance(key, ec.EllipticCurvePrivateKey)
                and host in san.get_values_for_type(x509.DNSName)
                and [cert.subject for cert in chain] == [subject, CA_NAME]
                and all(cert.not_valid_after_utc > ahead for cert in chain)
            ):
                return cls(key, chain)
            # Otherwise a new key and certificate are made below: a start renews them a month before they end, and
            # when the names they carry have changed.
        now = now or dt.datetime.now(dt.UTC)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = CA_NAME
        ca = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=730))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        data.mkdir(parents=True, exist_ok=True)
        pem = serialization.Encoding.PEM
        # Owner-only from the first byte: a file made readable and narrowed afterwards could be opened meanwhile.
        key_path.unlink(missing_ok=True)
        descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        chain_path.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (leaf, ca)))
        return cls(key, [leaf, ca])

    def sign(self, header: dict[str, Any], payload: dict[str, Any]) -> str:
        head = b64u(json.dumps(header, separators=(",", ":")).encode())
        body = b64u(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())
        r, s = decode_dss_signature(self.key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
        return f"{head}.{body}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

    def x5c(self, root: bool = False) -> list[str]:
        """The certificates a request carries: the signing certificate and any below the root. The root itself, the
        wallet's trust anchor, goes only when asked for (HAIP 1.0 forbids it)."""
        chain = self.chain if root else self.chain[:-1]
        return [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode() for c in chain]

    def client_id(self, prefix: str, host: str) -> str:
        """Who asks, as the wallet reads it: the hash of the signing certificate, or the host name it carries."""
        if prefix == "x509_san_dns":
            return f"x509_san_dns:{host}"
        leaf = self.chain[0].public_bytes(serialization.Encoding.DER)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(leaf)
        return f"x509_hash:{b64u(digest.finalize())}"


@dataclass(frozen=True)
class Session:
    """One open session as the store holds it, opened. It is written once, when it begins, and never changed: what
    happens to it afterwards is in rows beside it (fetched, hint, ended, verdict, counted)."""

    id: str  # public: it is in the QR code, and proves nothing
    created: float
    party: str | None  # None: the demo till's own
    door: str  # api or till
    nonce: str
    state: str  # what the wallet is told and must tell back; never the id
    client_id: str
    key: ec.EllipticCurvePrivateKey  # the response is encrypted to it
    # A party's query, as it was when the session began: what the wallet is asked, and what its answer is held to,
    # even if the parties file changes the query meanwhile.
    query: str | None = None
    asks: dict[str, Any] | None = None
    request: str = ""  # the request object, signed once
    # Its one reader, where the session has one of its own: the public key its verdict is sealed to and the hash of
    # the reader's capability secret (projection.py). The secret itself is here only in the session as it is
    # returned by new(), for whoever started it, and is never stored.
    reader: str = ""
    reader_hash: str = ""
    secret: str = field(default="", repr=False)
    till: str = ""  # the hosted till that asked for it, where one did
    # A same-device session: the party's redirect URI the wallet sends the person back to, with a response code of
    # its own, made at the verdict. Empty for a session shown as a code on another device (cross-device).
    redirect: str = ""

    @property
    def kid(self) -> str:
        return thumbprint(jwk_from_public_key(self.key.public_key()))


# The codes a hint may carry (a posted response that fails the terminal test), and the three outcomes of a verdict.
HINTS = (
    "malformed",
    "undecryptable",
    "state",
    "signature",
    "issuer_not_listed",
    "key_binding",
    "wallet_error",
    "internal",
)
OUTCOMES = ("accepted", "refused", "try_again")
COUNTED = ("started", "fetched", *OUTCOMES)  # the counters every month of a party's usage shows, even at zero


def response_code_hash(code: str) -> str:
    """What a verdict row keeps of a same-device session's response code: its SHA-256."""
    return hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()


def code_opens(row: dict[str, Any], code: str | None) -> bool:
    """Whether a verdict row may be read with code: any row without one, and one with a response code only with
    that very code."""
    if "code" not in row:
        return True
    return code is not None and secrets.compare_digest(response_code_hash(code), str(row["code"]))


def till_mark(till: str, session_id: str) -> str:
    """What a verdict row says of the till its session was made by: nothing for a session no till made, and
    otherwise a digest of the till's id with the session's, which only someone who knows the till can match."""
    return hashlib.sha256(f"{till}|{session_id}".encode()).hexdigest() if till else ""


class Usage:
    """What happened to each party's sessions, counted by month, in the store every process shares: what a party
    sees of its own use, and what it is billed by. Never who answered or what they showed."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.note: Callable[[str | None, str, float], None] = lambda party, counter, now: None  # who else is told

    def record(self, party: str | None, counter: str, now: float, till: str = "") -> None:
        """One more of counter for the party this month; and, for a session of a hosted till, for that till too."""
        if party is None:  # the demo till's own sessions are nobody's to bill
            return
        self.note(party, counter, now)
        month = dt.datetime.fromtimestamp(now, dt.UTC).strftime("%Y-%m")
        self.store.incr("usage", f"{party}|{month}|{counter}", None)
        if till:
            self.store.incr("usage", f"{party}|{month}|{till}|{counter}", None)

    def of_till(self, party: str, till: str) -> dict[str, dict[str, int]]:
        """One till's counters by month: its funnel, from codes shown to verdicts."""
        counts: dict[str, dict[str, int]] = {}
        for key, value in self.store.items("usage", f"{party}|"):
            parts = key.split("|")
            if len(parts) == 4 and parts[2] == till:
                counts.setdefault(parts[1], dict.fromkeys(COUNTED, 0))[parts[3]] = int(value)
        return counts

    def months(self, party: str) -> dict[str, dict[str, int]]:
        """The party's counters by month (YYYY-MM)."""
        counts: dict[str, dict[str, int]] = {}
        for key, value in self.store.items("usage", f"{party}|"):
            parts = key.split("|")
            if len(parts) != 3:  # a till's own counter, which belongs to the till's count and not to this one
                continue
            counts.setdefault(parts[1], dict.fromkeys(COUNTED, 0))[parts[2]] = int(value)
        return counts


class Sessions:
    """The open sessions, in a store every worker process shares and that outlives a restart: SQLite on one host,
    Postgres across hosts (cunho's own stores, whose atomic() holds across processes).

    Nothing here is read, changed and written back. A session row is added once. A wallet's fetch adds a mark. A
    response that fails the terminal test adds to a count of hints and ends nothing: anyone who read the code can
    send one. A terminal response is checked without a write, and its verdict is then one insert-if-absent, so the
    first wins and a process that dies during a check leaves the session open. A session ends with a verdict, or by
    its lifetime, or because it was replaced or flooded (the ended mark); the sweeper counts each one that ended
    without a verdict, once.

    An anonymous client of the demo till may start PER_CLIENT sessions a minute, and all of them together
    MAX_PER_MINUTE; a party holds PARTY_OPEN at once, outside the anonymous budget, and what it may start in a
    minute is a budget the process keeps (budget.py), taken from before a session is made here. Everything but a
    session's id, time, party, door and key id is sealed at rest (AES-GCM, under a key from the keyring kept apart
    from the store), and so is the whole of a verdict, its outcome included."""

    def __init__(self, store: Store | None = None, keyring: Keyring | None = None, generation: int = 0) -> None:
        self.store: Store = store if store is not None else MemoryStore(clock=lambda: time.time())
        self.usage = Usage(self.store)
        self._seal = AESGCM((keyring or Keyring.ephemeral()).derive("verifier-requests"))
        self.generation = generation  # of the master secret the seal key comes from: the key id in every row

    def rekey(self, keyring: Keyring, generation: int) -> None:
        """Seal under another master secret from now on (it was rotated, and the process told). Rows sealed under
        the one before no longer open: they live four minutes at most, and the rotation is run outside opening
        hours."""
        self._seal, self.generation = AESGCM(keyring.derive("verifier-requests")), generation

    def _sealed(self, session_id: str, what: str, data: bytes, clear: Any = None) -> str:
        """data sealed under the row seal key, bound to the row it is for: its id, what it is, and its clear
        fields, so that a sealed value moved to another row, or beside other clear fields, does not open."""
        nonce = secrets.token_bytes(12)
        bound = f"{session_id}/{what}|{json.dumps(clear, sort_keys=True)}".encode()
        return b64u(nonce + self._seal.encrypt(nonce, data, bound))

    def _opened(self, session_id: str, what: str, sealed: str, clear: Any = None) -> bytes:
        raw = b64u_decode(sealed)
        bound = f"{session_id}/{what}|{json.dumps(clear, sort_keys=True)}".encode()
        return self._seal.decrypt(raw[:12], raw[12:], bound)

    @staticmethod
    def _beside(created: float) -> float:
        """How long from now a mark beside a session created then is kept."""
        return max(created + MARKS_KEEP - time.time(), 1)

    def new(
        self,
        client: str,
        limit: int | None = PER_CLIENT,
        party: str | None = None,
        query: str | None = None,
        asks: dict[str, Any] | None = None,
        client_id: str = "",
        sign: Callable[[Session], str] | None = None,
        door: str = "till",
        reader: bool = False,
        till: str = "",
        redirect: str = "",
    ) -> Session:
        """A new session. Its request object is built and signed here, once, by sign, and kept with it: every fetch
        gets the same bytes. With reader, the session has one reader of its own: the session returned carries a
        capability secret, which is given once to whoever started it and without which nothing of the session is
        read; its verdict is sealed so that only that secret opens it. With redirect, it is a same-device session:
        its verdict is read only with the response code the wallet is sent back with."""
        now = time.time()
        session = Session(
            secrets.token_urlsafe(16),
            now,
            party,
            door,
            secrets.token_urlsafe(24),
            secrets.token_urlsafe(24),
            client_id,
            ec.generate_private_key(ec.SECP256R1()),
            query,
            asks,
            till=till,
            redirect=redirect,
        )
        secret = projection.new_secret() if reader else ""
        if reader:
            public, kept = projection.reader(secret, session.id)
            session = dataclasses.replace(session, reader=public, reader_hash=kept)
        if sign is not None:
            session = dataclasses.replace(session, request=sign(session))
        inside = {
            "nonce": session.nonce,
            "state": session.state,
            "client_id": session.client_id,
            "key": b64u(session.key.private_numbers().private_value.to_bytes(32, "big")),
            "query": session.query,
            "asks": session.asks,
            "request": session.request,
            "reader": session.reader,
            "reader_hash": session.reader_hash,
            "till": session.till,
            "redirect": session.redirect,
        }
        clear = {"created": now, "party": party, "door": door, "kid": self.generation}
        row = clear | {"sealed": self._sealed(session.id, "session", json.dumps(inside).encode(), clear)}
        with self.store.atomic():
            # With no limit here, whoever starts it has already taken it from a budget of its own (budget.py).
            if limit is not None and len(self.store.items("starts", f"{client}|")) >= limit:
                raise HTTPException(429, "too many requests")
            if party is not None and len(self.store.items("open", f"{party}|")) >= PARTY_OPEN:
                raise HTTPException(429, "too many open requests")
            if party is None and self.store.incr("minute", str(int(now // 60)), 120) > MAX_PER_MINUTE:
                raise HTTPException(503, "busy")
            if limit is not None:
                self.store.put("starts", f"{client}|{now:.6f}|{secrets.token_hex(4)}", True, 60)
            if party is not None:
                self.store.put("open", f"{party}|{session.id}", True, MARKS_KEEP)
            self.store.add("session", session.id, row, SESSION_KEEP)
            self.usage.record(party, "started", now, till)
        # The reader's secret goes with the session only here, to whoever started it: it was not there for the
        # signing of the request, is not in the store, and is not shown when a session is printed.
        return dataclasses.replace(session, secret=secret) if reader else session

    def load(self, session_id: str) -> Session | None:
        """The session, while its row is there: until its verdict is written, or SESSION_KEEP after it began."""
        row = self.store.get("session", session_id)
        if not isinstance(row, dict):
            return None
        try:
            clear = {name: row[name] for name in ("created", "party", "door", "kid")}
            if clear["kid"] != self.generation:
                raise ValueError("sealed under another generation of the master secret")
            inside = json.loads(self._opened(session_id, "session", row["sealed"], clear))
            key = ec.derive_private_key(int.from_bytes(b64u_decode(inside["key"]), "big"), ec.SECP256R1())
            return Session(
                session_id,
                float(row["created"]),
                row["party"],
                row["door"],
                inside["nonce"],
                inside["state"],
                inside["client_id"],
                key,
                inside["query"],
                inside["asks"],
                inside["request"],
                inside.get("reader", ""),
                inside.get("reader_hash", ""),
                till=inside.get("till", ""),
                redirect=inside.get("redirect", ""),
            )
        except (InvalidTag, ValueError, KeyError, TypeError):
            log("a stored session does not open (another secret key, or an earlier version?)")
            return None

    def live(self, session_id: str) -> Session | None:
        """The session, for a response posted now: only within its lifetime and while nothing has ended it."""
        session = self.load(session_id)
        if session is None or time.time() - session.created > SESSION_TTL:
            return None
        return None if self.store.get("ended", session_id) is not None else session

    def fetch(self, session_id: str) -> Session | None:
        """The session, for a wallet to fetch its request object, marked as fetched at the first one. The mark is
        added in one transaction with the look for an ended mark, so of a fetch and a replacement that meet, exactly
        one wins."""
        with self.store.atomic():
            session = self.live(session_id)
            if session is None:
                return None
            if self.store.add("fetched", session_id, True, self._beside(session.created)):
                self.usage.record(session.party, "fetched", time.time(), session.till)
            return session

    def hint(self, session: Session, code: str) -> None:
        """One more posted response that failed the terminal test, counted by its code. The session stays as it is."""
        count = self.store.incr("hint", f"{session.id}|{code}", self._beside(session.created))
        self.usage.record(session.party, f"hint_{code}", time.time(), session.till)
        if code == "internal" and count == 1:  # the session's first error of ours: it counts in the failure share
            self.usage.note(session.party, "first_internal", time.time())

    def hints(self, session_id: str) -> dict[str, int]:
        return {key.partition("|")[2]: int(count) for key, count in self.store.items("hint", f"{session_id}|")}

    def settle(self, session: Session, verdict: dict[str, Any], code: str = "") -> bool:
        """The session's verdict, written once: false when another terminal response wrote one first, or when the
        session ended meanwhile. The block holds no other code: the check ran before it, without a write. With code
        (a same-device session), the row keeps the code's SHA-256, and the verdict is read only with the code."""
        plain = json.dumps(verdict, ensure_ascii=False).encode()
        # Of a till's session the row says only that it is some till's, by a digest that the till's own poll can
        # match and that names no till to anyone who reads the store.
        clear = {"party": session.party, "door": session.door, "till": till_mark(session.till, session.id)}
        if code:
            clear["code"] = response_code_hash(code)
        if session.reader:
            # Sealed to the reader's own key: the verifier keeps nothing that opens it.
            row = clear | {
                "hash": session.reader_hash,
                "projection": projection.seal(session.reader, session.id, plain),
            }
        else:
            row = clear | {"sealed": self._sealed(session.id, "verdict", plain, clear)}
        with self.store.atomic():
            now = time.time()
            if (
                self.store.get("session", session.id) is None
                or self.store.get("ended", session.id) is not None
                or self.store.get("counted", session.id) is not None
                or now - session.created > SESSION_TTL + GRACE
                or not self.store.add("verdict", session.id, row, VERDICT_KEEP)
            ):
                return False
            self.store.delete("session", session.id)
            if session.party is not None:
                self.store.delete("open", f"{session.party}|{session.id}")
            self.usage.record(session.party, verdict["outcome"], now, session.till)
            return True

    def end(self, session_id: str, why: str, page: str | None = None, unless_fetched: bool = False) -> bool:
        """End a session that has no verdict, before its lifetime does: replaced (its till asked for a new code, and
        page says which page did) or flooded. With unless_fetched, a session some wallet already fetched is left
        alone: someone may be using it. False when nothing was ended."""
        with self.store.atomic():
            row = self.store.get("session", session_id)
            if not isinstance(row, dict) or self.store.get("ended", session_id) is not None:
                return False
            if unless_fetched and self.store.get("fetched", session_id) is not None:
                return False
            if row.get("party") is not None:
                self.store.delete("open", f"{row['party']}|{session_id}")
            return self.store.add("ended", session_id, {"why": why, "by": page}, self._beside(float(row["created"])))

    def read(
        self,
        session_id: str,
        party: str | None,
        secret: str | None = None,
        till: str | None = None,
        code: str | None = None,
    ) -> dict[str, Any] | None:
        """What the session's one reader is told, computed and not stored: done, with the verdict, while the verdict
        row lasts; otherwise replaced, expired, fetched or waiting, with the count of hints. None when there is
        nothing to tell this reader: no such session, another party's, or, of a session that has a reader of its
        own, anyone who does not present its capability secret. For GRACE seconds past its lifetime, and
        TOLD_EXPIRED more, a session still reads as fetched or waiting: a verdict is written no later than GRACE,
        so a response that came in time is never given one after its reader was told expired. With till, only a
        session of that hosted till is told. The verdict of a same-device session is told only to a reader who
        presents its response code too: to anyone else, once there is a verdict, it is as if there were none."""
        row = self.store.get("verdict", session_id)
        session = None
        if row is None:
            session = self.load(session_id)
            if session is None:  # its verdict may have been written between the two reads
                row = self.store.get("verdict", session_id)
        if isinstance(row, dict):
            if row.get("party") != party or (till is not None and row.get("till") != till_mark(till, session_id)):
                return None
            if not code_opens(row, code):
                return None
            try:
                if "hash" in row:
                    if secret is None or not projection.is_reader(secret, str(row["hash"])):
                        return None
                    verdict = json.loads(projection.unseal(secret, session_id, str(row["projection"])))
                else:
                    clear = {"party": row.get("party"), "door": row.get("door"), "till": row.get("till", "")}
                    clear |= {"code": row["code"]} if "code" in row else {}
                    verdict = json.loads(self._opened(session_id, "verdict", row["sealed"], clear))
            except (InvalidTag, ValueError, KeyError, TypeError, projection.ProjectionError):
                log("a stored verdict does not open (another secret key?)")
                return None
            if self.store.add("read", session_id, True, VERDICT_KEEP):
                self.usage.record(party, "collected", time.time(), till or "")
            return {"state": "done", "verdict": verdict}
        if session is None or session.party != party or (till is not None and session.till != till):
            return None
        if session.reader_hash and (secret is None or not projection.is_reader(secret, session.reader_hash)):
            return None
        hints = self.hints(session_id)
        told: dict[str, Any] = {
            "hints": sum(hints.values()),
            "ours": hints.get("internal", 0),
            "unlisted": hints.get("issuer_not_listed", 0),
        }
        ended = self.store.get("ended", session_id)
        if isinstance(ended, dict) and ended.get("why") == "replaced":
            return {"state": "replaced", "by": ended.get("by"), **told}
        if ended is not None or time.time() - session.created > SESSION_TTL + GRACE + TOLD_EXPIRED:
            return {"state": "expired", **told}
        fetched = self.store.get("fetched", session_id) is not None
        return {"state": "fetched" if fetched else "waiting", **told}

    def acknowledge(
        self,
        session_id: str,
        party: str | None,
        secret: str | None = None,
        till: str | None = None,
        code: str | None = None,
    ) -> bool:
        """The reader has its verdict: the row goes at once, claims and all. Of a same-device session, only with
        its response code."""
        row = self.store.get("verdict", session_id)
        if not isinstance(row, dict) or row.get("party") != party or not code_opens(row, code):
            return False
        if till is not None and row.get("till") != till_mark(till, session_id):
            return False
        if "hash" in row and (secret is None or not projection.is_reader(secret, str(row["hash"]))):
            return False
        self.store.delete("verdict", session_id)
        return True

    def sweep(self) -> None:
        """What the verifier runs every SWEEP seconds: each session that ended without a verdict (its lifetime, or
        an ended mark) is counted once and frees its party's place; then every row past its time goes, even while no
        request comes in at all, and the write-ahead log lets go of the deleted rows."""
        now = time.time()
        for session_id, row in self.store.items("session"):
            if not isinstance(row, dict):
                continue
            created, party = float(row["created"]), row.get("party")
            with self.store.atomic():
                ended = self.store.get("ended", session_id)
                if ended is None and now - created <= SESSION_TTL + GRACE + TOLD_EXPIRED:
                    continue
                if self.store.get("session", session_id) is None:  # its verdict was written meanwhile
                    continue
                first = self.store.add("counted", session_id, True, self._beside(created))
                if party is None:
                    continue
                self.store.delete("open", f"{party}|{session_id}")
                if not first:
                    continue
                hints = self.hints(session_id)
                fetched = self.store.get("fetched", session_id) is not None
                # Whose till it was is sealed in the row: opened here, for that till's own count.
                opened = self.load(session_id) if row.get("door") == "till" else None
                till = opened.till if opened is not None else ""
                counters = ["expired" if fetched else "idle"]
                counters += ["unfinished"] if hints else []
                counters += ["failed_internal"] if hints.get("internal") else []
                counters += ["flooded"] if isinstance(ended, dict) and ended.get("why") == "flooded" else []
                for counter in counters:
                    self.usage.record(party, counter, now, till)
        self.store.sweep(now)
        self.store.checkpoint()


# The names a wallet's answer may carry under OpenID4VP and its drafts: only these are named in the log, so nothing a
# caller makes up reaches it.
KNOWN_FIELDS = (
    "error",
    "error_description",
    "error_uri",
    "id_token",
    "presentation_submission",
    "response",
    "state",
    "vp_token",
)
KNOWN_TYPES = ("application/json", "application/jwt", "multipart/form-data", "text/plain")


def field_names(fields: dict[str, list[str]]) -> str:
    """The answer's field names for the log: the protocol's own by name, any others only counted."""
    known = sorted(name for name in fields if name in KNOWN_FIELDS)
    others = len(fields) - len(known)
    return ", ".join(known + ([f"{others} other"] if others else [])) or "none"


def who(session: Session) -> str:
    """The party a session is for, for the log line; nothing for the demo till's own."""
    return f" [party {session.party}]" if session.party is not None else ""


def where(exc: BaseException) -> str:
    """An error of ours for the log: its type and the line it came from, never its message (which may quote what
    was being read)."""
    frame = traceback.extract_tb(exc.__traceback__)[-1:]
    return type(exc).__name__ + "".join(f" at {Path(at.filename).name}:{at.lineno}" for at in frame)


def log(line: str, keep: bool = False) -> None:
    """One line on the verifier's log: what kind of answer came and what the till made of it, never its content.
    The same line said again within a minute is counted, not written again (watch.Lines)."""
    say(f"canteen: {line}", keep)


class NewRequest(BaseModel):
    """What a party's backend sends to start a request: which of its queries to ask, and on which device the
    wallet will be. cross (the default) shows the code on another device, a screen at a desk; same opens the link
    on the phone that holds the wallet, and names the one of the party's redirect URIs the wallet sends the person
    back to, with the response code its verdict is read with."""

    model_config = ConfigDict(extra="forbid")
    query: str
    device: Literal["cross", "same"] = "cross"
    redirect_uri: str | None = None


def fetch_routed(
    client: httpx.Client, routes: dict[str, str], uri: str, accept: str = "application/statuslist+jwt", most: int = 0
) -> bytes | None:
    """What is at uri, read from the issuer's internal address when one is configured, and no further than most
    bytes (MAX_RESPONSE unless said), nor for longer than STATUS_DEADLINE seconds in all: a host that sends a byte
    at a time holds nothing."""
    deadline = time.monotonic() + STATUS_DEADLINE
    most = most or MAX_RESPONSE
    url = uri
    for public, internal in routes.items():
        if uri.startswith(public):
            rest = uri[len(public) :]
            # The rest of the path as it was written: no step up, no escape, nothing that leaves the route's folder
            # on the internal host.
            if ".." in rest.split("/") or "%" in rest or "\\" in rest or "?" in rest or "#" in rest:
                return None
            url = internal + rest
            break
    try:
        with client.stream("GET", url, headers={"Accept": accept}) as answer:
            if answer.status_code != 200:
                return None
            body = bytearray()
            for chunk in answer.iter_bytes():
                body += chunk
                if len(body) > most or time.monotonic() > deadline:  # read no further than the limits
                    return None
    except (httpx.HTTPError, httpx.InvalidURL):
        return None
    return bytes(body)


def fetch_status_token(client: httpx.Client, routes: dict[str, str], uri: str) -> str | None:
    """The status list token at uri, as fetch_routed reads it."""
    body = fetch_routed(client, routes, uri)
    return None if body is None else body.decode("ascii", "replace")


def open_store(settings: Settings) -> tuple[Store, Keyring]:
    """The store the open requests are kept in, and the keyring that seals them: Postgres when VERIFIER_STORE_URL
    names one (with a secret key file given, the same on every host), otherwise SQLite in the data directory."""
    clock = lambda: time.time()  # noqa: E731 - read at each call, so the store keeps the verifier's own time
    if settings.store_url:
        if settings.secret_key_file is None:
            raise ConfigError("a Postgres store needs VERIFIER_SECRET_KEY_FILE, the same file on every host")
        return PostgresStore(settings.store_url, clock), Keyring.from_file(settings.secret_key_file, create=False)
    settings.data.mkdir(parents=True, exist_ok=True)
    secret = settings.secret_key_file or settings.data / "secret.key"
    return SqliteStore(settings.data / "requests.db", clock), Keyring.from_file(secret, create=True)


NO_STORE = {"Cache-Control": "no-store"}
# The hosted till (a pilot deployment): the cookie that says which enrolled device calls, and its limits.
TILL_COOKIE = "__Host-till"
TILL_COOKIE_AGE = 400 * 86400
NO_PROBE = 180  # seconds without a session of the probe before the operator is told
FLOODED_SESSIONS = 3  # sessions of one party ended as flooded ...
FLOODED_WINDOW = 600  # ... within this many seconds, before the operator is told
TOO_MANY: tuple[int, dict[str, Any]] = (429, {"error": "too_many_requests"})
UNKNOWN_TILL_CALLS = 5  # calls with a cookie that is no till's, on one party's host ...
UNKNOWN_TILL_WINDOW = 600  # ... within this many seconds, before the operator is told
PAGE_ID = re.compile(r"[A-Za-z0-9_-]{22}")  # 16 random bytes in base64url, made by the page when it loads
# The forms of what a request names, checked before anything of it reaches the store or a log: a session's id (16
# random bytes in base64url), a capability secret, a till's device token and a response code (32), and an
# enrolment code as `till add` makes it. Anything else is unknown, as an id nobody made is.
SESSION_ID = PAGE_ID
SECRET = re.compile(r"[A-Za-z0-9_-]{43}")
ENROL_CODE = re.compile(r"[0-9a-f]{16}\.[A-Za-z0-9_-]{43}")
INTERNAL: tuple[int, dict[str, Any]] = (500, {"error": "internal_error"})
STOPPED = "service_stopped"  # what a start is answered (503) while the service is stopped by itself (guard.py)
# The refusals that come from the card's own state or a party's rule over its claims: one code in the log and on a
# till's screen, so that neither says why (the party's own software is told the code).
NOT_ACCEPTED_CODES = frozenset(
    {"credential_expired", "not_yet_valid", "no_status", "revoked", "suspended", "rule", "issuer_country"}
)
PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}
PAGES = Path(__file__).parent / "pages"
PAGE_FILES = {"till.css": "text/css", "till.js": "text/javascript", "enrol.js": "text/javascript"}


def rendered(name: str, values: dict[str, str]) -> str:
    """A page of the till with its values in place, each one escaped as text. The texts the page's script needs go
    in as JSON inside a script element that is data, where only an opening angle bracket could end it."""
    page = (PAGES / name).read_text(encoding="utf-8")
    data = json.dumps(values, ensure_ascii=False).replace("<", "\\u003c")
    # One pass over the page as it was written: a value that itself holds a marker is text, and stays text.
    return re.sub(r"\{\{(\w+)\}\}", lambda m: data if m[1] == "texts" else html.escape(values.get(m[1], "")), page)


class Unexpected:
    """The one place an error of ours that no route handled ends (an ASGI middleware around the routes): the
    answer is 500 with a fixed body, said is told of it once, and nothing is raised further. The server in front
    would otherwise write the whole traceback, a few kilobytes, for every such request, and anyone who found one
    could rotate the process's log away from outside."""

    def __init__(self, app: ASGIApp, said: Callable[[BaseException], Any]) -> None:
        self.app = app
        self.said = said

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        begun = False

        async def sending(message: Message) -> None:
            nonlocal begun
            begun = begun or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, receive, sending)
        except Exception as exc:  # noqa: BLE001 - every error of ours ends here, as one line and one alert
            with contextlib.suppress(Exception):
                await self.said(exc)
            if not begun:  # an answer half sent is left as it is: the client sees it cut short
                status, body = INTERNAL
                await JSONResponse(body, status_code=status, headers=NO_STORE)(scope, receive, send)


class Ended:
    """How each request ended, told to ended with its status (an ASGI middleware outside every other, so that a
    refusal of Bounded's is seen too): held in the process's memory, never in the store, so that what a store that
    fails did to a request is still known (finding 15 of the third trial: the probe's refusals that the store did not
    write were taken for its revoked card accepted). A request the server ended (a cancellation) is told nothing."""

    def __init__(self, app: ASGIApp, ended: Callable[[Scope, int], None]) -> None:
        self.app = app
        self.ended = ended

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        status = [500]  # (an answer never begun is an error of ours: Unexpected, inside, answers it so)

        async def sending(message: Message) -> None:
            if message["type"] == "http.response.start":
                status[0] = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, sending)
        except Exception:
            with contextlib.suppress(Exception):
                self.ended(scope, 500)
            raise
        with contextlib.suppress(Exception):
            self.ended(scope, status[0])


# A path that names a session, matched whole (fullmatch: F5 of the fourth attack, a path that merely held one was
# counted on that session): a wallet's fetch or post, or the API's read of a verdict.
SESSION_PATH = re.compile(
    r"/(?:response|request)/([A-Za-z0-9_-]{8,64})|/v1/parties/[^/]+/requests/([A-Za-z0-9_-]{8,64})"
)
TAKE = "cunho_verifier.take"  # the scope's key for Bounded's `take`: a further count a route takes
# The one method each of a wallet's session paths takes; any other is refused (405) before anything is counted (N3
# of the fifth attack: PUT, HEAD or OPTIONS on a session's path took a place of the wallets' fetches).
SESSION_METHOD = {"request": "GET", "response": "POST"}


# The two credentials a request may carry, each of the one form the service takes: a party key in its one
# `Authorization: Bearer <key>` header (RFC 6750's b64token, as `secrets.token_urlsafe` makes one: docs/VERIFIER.md),
# and a till's device token in its one till cookie, exactly as the service sets it (SECRET: 43 characters of
# base64url, no quotes, no escapes, no spaces, no percent signs). The one parser (credentials) reads them, in Bounded,
# before anything is counted; every handler takes what it found (PRESENTED on the scope, `presented` in create_app),
# and none reads a header or a cookie for a credential itself: the count and the check never read two values.
AUTHORIZATION = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr] ([A-Za-z0-9._~+/-]{1,256}=*)")
PRESENTED = "cunho_verifier.presented"  # the scope's key for what Bounded found (a Carried)


@dataclass(frozen=True)
class Carried:
    """What a request presents, as the one parser read it (credentials), and what Bounded made of it: the party key
    of its one Authorization header, its one till cookie and its one Probe-Statement header; whether its key or its
    till cookie verified (for its counts and its body's bounds: `verified`); and, on the probe's host, whether a
    statement of the probe's held over its headers, once (`signed`: the probe's own call, with its places and its
    codes, which the cookie alone never has)."""

    bearer: str | None = None
    till: str | None = None
    statement: str | None = None
    verified: bool = False
    signed: bool = False


def credentials(scope: Scope) -> Carried | None:
    """The request's one credential of each kind, parsed once, here, as authentication takes it: the key of its one
    Authorization header, of the one form (AUTHORIZATION), and the value of its one till cookie, of the one form
    the service sets (SECRET); and its one Probe-Statement header, as written. None for anything else, refused (400)
    before anything is counted: two Authorization headers, or two till cookies (in one Cookie header or in several),
    or two statements (N1 of the second attack: the count and the check read different ones); an Authorization header
    of another form; a till cookie in quotes, with escapes, spaces, a name in another case or of another value (R2 of
    the third attack: the count read it as written, the handler as Starlette unquotes it)."""
    authorizations: list[str] = []
    tills: list[str] = []
    statements: list[str] = []
    for name, value in scope.get("headers", []):
        lowered = name.decode("latin-1").lower()
        if lowered == "authorization":
            authorizations.append(value.decode("latin-1"))
        elif lowered == STATEMENT_HEADER:
            statements.append(value.decode("latin-1"))
        elif lowered == "cookie":
            for pair in value.decode("latin-1").split(";"):
                # Any pair that names the till's cookie, in any case or spelling, is the till cookie: of its one form
                # (`__Host-till=<token>`), or none of ours, and refused.
                held = pair.strip()
                if TILL_COOKIE.lower() in held.lower():
                    tills.append(held.removeprefix(f"{TILL_COOKIE}=") if held.startswith(f"{TILL_COOKIE}=") else "")
    if len(authorizations) > 1 or len(tills) > 1 or len(statements) > 1:
        return None
    bearer = AUTHORIZATION.fullmatch(authorizations[0]) if authorizations else None
    if (authorizations and bearer is None) or (tills and not SECRET.fullmatch(tills[0])):
        return None
    return Carried(bearer[1] if bearer else None, tills[0] if tills else None, statements[0] if statements else None)


def full(seen: dict[int, int] | None, now: float) -> bool:
    """Whether a gauge of refusals (a count by the second, Bounded's) says its area is held full: within the last
    FULL_WINDOW seconds, FULL_COUNT refusals or more, the first and the last FULL_AFTER seconds apart or more. A
    spell of refusals is one episode however far apart they come within the window (R3 of the third attack: a
    victim refused every six seconds restarted the earlier count); it ends FULL_WINDOW seconds after the last."""
    held = dict(seen or {})
    within = [second for second in held if second > now - FULL_WINDOW]
    if not within or sum(held[second] for second in within) < FULL_COUNT:
        return False
    return max(within) - min(within) >= FULL_AFTER


BOUND_WORDS = {
    "all": "the whole listener",
    "area": "its share",
    "strangers": "the strangers' part",
    "fetches": "the wallets' fetches",
    "posts": "the wallets' posts",
    "enrolparty": "its enrolments",
    "probe": "the probe's places",
    "probe-others": "the places of others on the probe's host",
}
PARTS = ("area", "strangers", "fetches", "posts", "enrolparty")  # an area's own bounds: they fill its gauge
OWN_BOUNDS = ("key", "till", "range", "enrol", "post", "fetch", "postrange")  # a caller's own: 429, not 503
GAUGES_MOST = 512  # areas a gauge keeps at once (only areas of a party id's form, the probe's, the API's own)


class Bounded:
    """The bound on requests in flight (an ASGI middleware around the routes, outside every other), counted before
    any body is read. The request's credentials are parsed once, here (credentials: anything not of the one form is
    refused, 400, before anything is counted), and what was found goes to the handlers on the scope (PRESENTED).

    A credential earns a count of its own (a party key, IN_FLIGHT_KEY; a till's cookie, IN_FLIGHT_TILL) only once it
    verifies (`verify`: a digest's lookup, run in a worker thread with whatever else that needs the store, never on
    the event loop); a request with no credential, or with one that does not verify, is counted on its client's
    network range (IN_FLIGHT_RANGE; an unfinished enrolment, on IN_FLIGHT_ENROL more; a wallet's post, on its
    range's IN_FLIGHT_POSTS_RANGE on that party's host). A session, named by the whole path on a party's host, has
    its posts and its wallet's fetches counted apart, each IN_FLIGHT_SESSION, on that host, while it is a live
    session of that party (`verify("live", ...)`: any other id is a stranger's call); a method its path does not
    take (SESSION_METHOD) is refused, 405, before anything is counted. The API's own read of a verdict is the key's.
    A route may take a further count once it knows more than the headers (`take`, on the
    scope: an enrolment whose code is pending takes one of its party's IN_FLIGHT_ENROL_PARTY).

    Every request is also counted on its area against IN_FLIGHT_SHARE, a fraction of the whole listener's bound: a
    party's API path on the API's host, a party's host, the API host's other routes are areas apart, so nothing on a
    till host takes the places of that party's backend; a name that is no party's of the set held (`known`) is the
    one area `?`. Inside an area the calls with no verified credential have three parts apart, a quarter each
    (IN_FLIGHT_PART): wallets' fetches, wallets' posts, the rest; over the whole listener two thirds together
    (IN_FLIGHT_STRANGERS). So the verified tills and keys always keep places, and held posts never refuse a fetch.
    The probe's host is apart from the whole: the probe's own calls (its verified till with a statement
    of the probe's that holds over the headers, `stated`, each once; the wallet's calls on a session such a call
    made) have IN_FLIGHT_PROBE places nobody else can take, and every other call there, its cookie alone included,
    IN_FLIGHT_PROBE_OTHERS. /healthz and /readyz are never counted: they never queue behind party work.

    A request over a bound is refused at once: 429 for its own, 503 for an area's or the whole listener's. Every
    refusal is counted by the second on its area's gauge (and the whole listener's, while the whole is full), which
    the look reads (area_full, listener_full), and leaves a log line, one a minute for an area at most, which names
    the area and the bound and never the caller. Each part of an answer must be taken within SEND_SECONDS, or the
    call is dropped and its places freed."""

    def __init__(
        self,
        app: ASGIApp,
        most: int = IN_FLIGHT_MOST,
        probe_host: str = "",
        domain: str = "",
        api_host: str = "",
        verify: Callable[[str, str, str], bool] | None = None,
        gauge: dict[str, dict[int, int]] | None = None,
        stated: Callable[[str, str, str], tuple[str, str] | None] | None = None,
        known: Callable[[], Iterable[str]] | None = None,
    ) -> None:
        self.app = app
        self.most = most
        self.probe_host = probe_host
        self.domain = domain
        self.api_host = api_host
        self.verify = verify or (lambda kind, area, value: False)
        self.stated = stated or (lambda header, host, path: None)
        self.known = known
        self.gauge = gauge if gauge is not None else {}
        self.held: dict[str, int] = {}
        self.placed: dict[str, float] = {}  # the nonces of the probe's statements that took its places, until when
        self.lines: dict[str, tuple[float, int]] = {}  # an area's last line of refusals, and the refusals since
        self.lock = threading.Lock()

    def knows(self, name: str) -> bool:
        """Whether a name is a party's of the set this process holds (`known`; without one, any name of a party
        id's form)."""
        if not ID.fullmatch(name):
            return False
        try:
            return self.known is None or name in self.known()
        except Exception:  # noqa: BLE001 - a set that cannot be read now names no party
            return False

    def area_of(self, host: str, path: str) -> str:
        """Whose part of the listener a request is: the probe's host (`probe`), a party's API path on the API's host
        (`api:<party>`), a party's host (`host:<party>`), the API host's other routes (`-`), or, for any name that is
        no party's of the set held, the one area `?` (F5 of the fourth attack: a made-up name made an area of its
        own, and a line of its own)."""
        if self.probe_host and host == self.probe_host:
            return "probe"
        if path.startswith("/v1/parties/") and (not self.api_host or host == self.api_host):
            party = path.split("/")[3] if path.count("/") >= 3 else ""
            return f"api:{party}" if self.knows(party) else "?"
        if self.domain and host.endswith(f".{self.domain}") and host != self.api_host:
            party = host.removesuffix(f".{self.domain}")
            return f"host:{party}" if self.knows(party) else "?"
        return "-"

    def signed_once(self, header: str | None, host: str, path: str) -> bool:
        """Whether the request carries a statement of the probe's that holds over its headers (`stated`), not seen
        before by this process: each statement takes the probe's places once."""
        held = self.stated(header, host, path) if header is not None else None
        if held is None:
            return False
        now = time.monotonic()
        with self.lock:
            if len(self.placed) > 256:
                self.placed = {nonce: until for nonce, until in self.placed.items() if until > now}
            if self.placed.get(held[0], 0.0) > now:
                return False
            self.placed[held[0]] = now + STATEMENT_KEEP
        return True

    def counted(self, scope: Scope) -> list[tuple[str, int]] | None:
        """The counts a request takes ([(key, bound)]); None for a request whose credentials are not of the one form
        (credentials)."""
        held = credentials(scope)
        return None if held is None else self.judged(scope, held)[0]

    def judged(self, scope: Scope, held: Carried) -> tuple[list[tuple[str, int]], Carried, str]:
        """The counts a request takes, what it presents as verified, and its area. It may look credentials up (the
        store): Bounded runs it in a worker thread wherever the request carries one."""
        host = ""
        for name, value in scope.get("headers", []):
            if name.decode("latin-1").lower() == "host":
                host = value.decode("latin-1").split(":")[0].strip().lower().rstrip(".")
                break
        path, method = str(scope.get("path", "")), str(scope.get("method", ""))
        if path in ("/healthz", "/readyz") and method in ("GET", "HEAD"):
            return [], held, "-"  # (never counted: health never queues behind party work)
        area = self.area_of(host, path)
        kind, _, party = area.partition(":")
        key = till = signed = False
        try:
            key = held.bearer is not None and kind == "api" and self.verify("key", party, held.bearer)
            till = held.till is not None and kind in ("host", "probe") and self.verify("till", party or area, held.till)
            # On the probe's host its till counts as the probe only with the probe's statement: the cookie alone is
            # whoever holds it, counted as a stranger (R4 of the third attack: it held the probe's own places).
            signed = till and area == "probe" and self.signed_once(held.statement, host, path)
        except Exception:  # noqa: BLE001 - a credential that cannot be judged now is no credential
            key = till = signed = False
        own = key or (till and (area != "probe" or signed))
        keys: list[tuple[str, int]] = []
        if key and held.bearer is not None:
            keys.append((f"key|{area}|{hashlib.sha256(held.bearer.encode()).hexdigest()[:24]}", IN_FLIGHT_KEY))
        if till and own and held.till is not None:
            keys.append((f"till|{hashlib.sha256(held.till.encode()).hexdigest()[:24]}", IN_FLIGHT_TILL))
        client = scope.get("client")
        bucket = client_bucket(client[0] if client else None, v6_prefix=48)
        # A wallet's call names its session: the whole path, on a party's host (never a path that merely holds one,
        # nor another host's: F5 of the fourth attack), counted on that session of that host. On a party's host only
        # a live session of that party is a wallet's: any other id is a stranger's call (N3 of the fifth attack: a
        # made-up id took the places of the wallets' fetches).
        found = SESSION_PATH.fullmatch(path) if kind in ("host", "probe") else None
        session = found[1] if found and found[1] else None
        if session is not None and kind == "host":
            try:
                live = self.verify("live", party, session)
            except Exception:  # noqa: BLE001 - a session that cannot be looked up now is no wallet's
                live = False
            session = session if live else None
        call = None if own or session is None else "posts" if method == "POST" else "fetches"
        if session is not None:
            keys.append((f"{'post' if method == 'POST' else 'fetch'}|{area}|{session}", IN_FLIGHT_SESSION))
        if not own:
            keys.append((f"range|{bucket}", IN_FLIGHT_RANGE))
            if call == "posts":  # (F1 of the fourth attack: one range held every post place of a party)
                keys.append((f"postrange|{area}|{bucket}", IN_FLIGHT_POSTS_RANGE))
            if path == "/till/enrol":
                keys.append((f"enrol|{bucket}", IN_FLIGHT_ENROL))
        if area == "probe":
            # The probe's own: its signed calls, and the wallet's calls on a session one of those made (its checks).
            mine = signed or bool(session and self.verify("session", "probe", session))
            keys.append(("probe", IN_FLIGHT_PROBE) if mine else ("probe-others", IN_FLIGHT_PROBE_OTHERS))
        else:
            share = min(IN_FLIGHT_SHARE, max(self.most // 5, 1))
            if not own:
                # Three parts apart, a quarter each: wallets' fetches, wallets' posts, and every other call with no
                # verified credential; held posts never refuse a fetch, nor others a wallet (F1 of the fourth
                # attack), and the verified keep the last quarter whatever the rest hold.
                keys.append((f"{call or 'strangers'}|{area}", max(share // IN_FLIGHT_PART, 1)))
            keys.append((f"area|{area}", share))
            if not own:
                keys.append(("strangers", max(self.most * 2 // IN_FLIGHT_STRANGERS, 1)))
            keys.append(("all", self.most))
        made = Carried(held.bearer, held.till, held.statement, bool(key or till), bool(signed))
        return keys, made, area

    def refused(self, bound: str, area: str) -> None:
        """A request refused at `bound`: counted on its area's gauge where the area's own bound refused it (its
        share, one of its parts, the probe's places), and on the whole listener's while that is full; and a log
        line, one a minute for the area at most (the refusals between are counted), naming the area and the kind of
        bound, never the caller nor its range. Areas are only the parties' of the set held, the probe's, the API's
        own and `?`: GAUGES_MOST of them at most, in the gauge and in the lines alike."""
        now = time.monotonic()
        kind, _, rest = bound.partition("|")

        def gauged(at: str) -> None:
            seen = self.gauge.get(at)
            if seen is None:
                if len(self.gauge) >= GAUGES_MOST:
                    return
                seen = self.gauge[at] = {}
            for second in [second for second in seen if second <= now - FULL_WINDOW]:
                del seen[second]
            seen[int(now)] = seen.get(int(now), 0) + 1

        if area != "?" and ((kind in PARTS and rest) or bound == "probe"):
            gauged(area)
        if bound in ("all", "strangers") or self.held.get("all", 0) >= self.most:
            gauged("all")
        if bound == "strangers":
            which = "the strangers' part of the whole listener"
        else:
            which = BOUND_WORDS.get(kind, f"a caller's own bound ({kind})")
        last, since = self.lines.get(area, (-1e9, 0))
        if now - last < REFUSED_LINE_EVERY:
            self.lines[area] = (last, since + 1)
            return
        if area not in self.lines and len(self.lines) >= GAUGES_MOST:
            return  # (held hard: past GAUGES_MOST areas a refusal is answered, and leaves no line)
        self.lines[area] = (now, 0)
        more = f" ({since} more since the last such line)" if since else ""
        log(f"busy: a call to the area {area} was refused at {which}{more}")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        stalled = {"yes": False}

        async def sent(message: Message) -> None:
            """Each part of an answer is taken by the caller within SEND_SECONDS, or nothing more is sent: the call
            ends, its places with it, and the server ends the connection (F2 of the fourth attack: a caller that
            never read its answers held its place for ever)."""
            if stalled["yes"]:
                return
            try:
                await asyncio.wait_for(send(message), SEND_SECONDS)
            except TimeoutError:
                stalled["yes"] = True

        held = credentials(scope)
        if held is None:
            answer = JSONResponse({"detail": "one credential of a kind, of its one form"}, status_code=400,
                                  headers=NO_STORE | {"Connection": "close"})  # fmt: skip
            await answer(scope, receive, sent)
            return
        path, method = str(scope.get("path", "")), str(scope.get("method", ""))
        named = SESSION_PATH.fullmatch(path)
        if named is not None and named[1] and method != SESSION_METHOD[path.split("/")[1]]:
            allowed = SESSION_METHOD[path.split("/")[1]]
            answer = JSONResponse({"detail": "method not allowed"}, status_code=405,
                                  headers=NO_STORE | {"Allow": allowed, "Connection": "close"})  # fmt: skip
            await answer(scope, receive, sent)
            return
        # A credential, and a session a wallet's call names, are looked up in a worker thread (the store: R9 of the
        # third attack, a transaction held elsewhere held the event loop); a request with neither is counted here,
        # at once.
        if held.bearer is None and held.till is None and (named is None or not named[1]):
            keys, presented, area = self.judged(scope, held)
        else:
            keys, presented, area = await run_in_threadpool(self.judged, scope, held)
        scope[PRESENTED] = presented
        over = next(((key, bound) for key, bound in keys if self.held.get(key, 0) >= bound), None)
        if over is not None:
            own = over[0].partition("|")[0] in OWN_BOUNDS
            status, detail = (429, "too many requests at once") if own else (503, "busy")
            self.refused(over[0], area)
            answer = JSONResponse({"detail": detail}, status_code=status, headers=NO_STORE | {"Connection": "close"})
            await answer(scope, receive, sent)
            return
        for key, _ in keys:
            self.held[key] = self.held.get(key, 0) + 1

        def take(key: str, bound: int) -> bool:
            """A further count a route takes once it knows more than the headers said (an enrolment whose code is
            pending): held until the call ends, as the others."""
            if self.held.get(key, 0) >= bound:
                self.refused(key, area)
                return False
            self.held[key] = self.held.get(key, 0) + 1
            keys.append((key, bound))
            return True

        scope[TAKE] = take
        # An answer given before the request's body arrived whole (a refusal that never read it) ends the
        # connection: the server would otherwise keep it, waiting for the rest of a body that never comes.
        # (a request that announces no body, or an empty one, has all of it: its connection is kept for the next)
        sized = {name.decode("latin-1").lower(): value for name, value in scope.get("headers", [])}
        empty = "transfer-encoding" not in sized and sized.get("content-length", b"0").strip() in (b"", b"0")
        arrived = {"body": scope.get("method") in ("GET", "HEAD", "OPTIONS") or empty}

        async def receiving() -> Message:
            message = await receive()
            if message["type"] == "http.disconnect" or not message.get("more_body", False):
                arrived["body"] = True
            return message

        async def sending(message: Message) -> None:
            if message["type"] == "http.response.start" and not arrived["body"]:
                headers = [(name, value) for name, value in message.get("headers", []) if name.lower() != b"connection"]
                message = dict(message) | {"headers": [*headers, (b"connection", b"close")]}
            await sent(message)

        try:
            await self.app(scope, receiving, sending)
        finally:
            for key, _ in keys:
                left = self.held.get(key, 1) - 1
                if left > 0:
                    self.held[key] = left
                else:
                    self.held.pop(key, None)


async def read_within(request: Request, most: int, seconds: float, first: float | None = None) -> bytearray:
    """A request's body, read no further than `most` bytes (413 past it: at once where its Content-Length says so,
    before any of it is read, and otherwise the moment a byte past it has been read, N1 of the fifth attack), its
    first bytes within `first` seconds where given, and whole within `seconds` (408 after either: the connection then
    ends, its descriptor with it); a client that hangs up first: 400."""
    announced = request.headers.get("content-length", "").strip()
    if announced.isdigit() and int(announced) > most:
        raise HTTPException(413, "too large", headers={"Connection": "close"})

    async def reading() -> bytearray:
        raw = bytearray()
        chunks = request.stream().__aiter__()
        begun = first is None
        while True:
            try:
                chunk = await (chunks.__anext__() if begun else asyncio.wait_for(chunks.__anext__(), first))
            except StopAsyncIteration:
                return raw
            begun = begun or bool(chunk)
            raw += chunk
            if len(raw) > most:
                raise HTTPException(413, "too large")

    try:
        return await asyncio.wait_for(reading(), seconds)
    except TimeoutError:
        raise HTTPException(408, "the body did not arrive in time", headers={"Connection": "close"}) from None
    except ClientDisconnect:
        raise HTTPException(400, "the body did not arrive") from None


SESSION_OVER: tuple[int, dict[str, Any]] = (400, {"error": "session_over"})
INVALID: tuple[int, dict[str, Any]] = (400, {"error": "invalid_request"})


def create_app(
    settings: Settings | None = None,
    fetch_list: Callable[[str], str | None] | None = None,
    send_alert: Callable[[Channel, bytes], bool] | None = None,
    fetch_crl: Callable[[str], bytes | None] | None = None,
    fetch_cwt_list: Callable[[str], bytes | None] | None = None,
    fetch_vc_list: Callable[[str], str | None] | None = None,
    send_callback: Callable[[str, bytes], bool] | None = None,
) -> FastAPI:
    """The verifier. fetch_list, send_alert, fetch_crl, fetch_cwt_list, fetch_vc_list and send_callback stand in
    for the network where a caller gives them (the tests do): how a listed status list is fetched (in JWT form;
    fetch_cwt_list: in CWT form; fetch_vc_list: a W3C status list credential), how an alert is posted to a
    channel, how a certificate revocation list is fetched from its distribution point, and how a party's callback
    is posted to its URL."""
    settings = settings or Settings.from_env()
    pilot = settings.env is not None
    applied: Applied | None = None
    parties: Parties | Applied | None
    if settings.env is not None and settings.domain and settings.wrap_key_file is not None:
        # A pilot deployment: nothing is made here. The keys were made by the operator's commands and are unwrapped
        # under the node key; the parties are those of the applied set, taken only if all of it holds.
        # Until this process can act on it, a signal to reload is set aside, not left to end the process.
        with contextlib.suppress(ValueError):  # (only the main thread may say so; elsewhere no signal arrives)
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
        # The next node key, where a rotation is under way, is the commands' business: the process reads its keys
        # under the one it was given.
        custody = Custody.open(settings.data, settings.wrap_key_file)
        try:
            custody.settle()
            generation, keyring = custody.master()
            applied = Applied(settings.data, custody, env=settings.env, domain=settings.domain)
        except (CustodyError, AppliedError) as exc:
            raise ConfigError(f"this deployment does not start: {exc}") from exc
        parties = applied
        store: Store = SqliteStore(settings.data / "requests.db", lambda: time.time())
        sessions = Sessions(store, keyring, generation)
        # The channel destinations' keys: the master secret in use, and the one before it where there is one.
        channel_keys = [keyring]
        if custody.has("master.prev"):
            with contextlib.suppress(CustodyError):
                channel_keys.append(custody.master("master.prev")[1])
        signer, client_id = None, ""
    else:
        signer = Signer.load_or_make(settings.data, settings.host, name=settings.name)
        client_id = signer.client_id(settings.client_id_prefix, settings.host)
        parties = Parties(settings.parties_path, settings.trusted_authorities) if settings.parties_path else None
        store, keyring = open_store(settings)
        sessions = Sessions(store, keyring)
        channel_keys = [keyring]

    # The budgets, in this process's memory and full at a start: a rate with a burst each, never a total.
    budgets = Buckets(lambda: time.time())  # by till, by party, by session
    strangers = Buckets(lambda: time.time())  # by network range, for requests that name no live session
    ranges = Ranges(lambda: time.time())
    strikes = Strikes(lambda: time.time(), MARKS_KEEP)

    def stranger(request: Request) -> None:
        """A request that names no live session and carries nothing that says whose it is: counted by the network
        range it comes from, in a pilot deployment, and refused while that range is over its rate. The address is
        the one the proxy sets: the process is started so that it takes that header from the proxy alone."""
        if pilot and not strangers.take((ranges.key(request.client.host if request.client else None), ANONYMOUS)):
            raise HTTPException(429, "too many requests")

    def over_rate(session: Session) -> tuple[int, dict[str, Any]]:
        """A fetch or a post over its session's rate: refused, and nothing changes. At the twentieth the session
        is ended early, so that whoever floods it must read the next code from the screen again; several of those
        in ten minutes for one party, and the operator is told."""
        if strikes.strike(session.id) and sessions.end(session.id, "flooded"):
            log(f"flooded: a session was ended early{who(session)}")
            if session.party is not None:
                store.put("floodedat", f"{session.party}|{session.id}", True, FLOODED_WINDOW)
                if len(store.items("floodedat", f"{session.party}|")) > FLOODED_SESSIONS:
                    tell(alerts.event, "sessions_flooded", session.party)
        return TOO_MANY

    def host_of(request: Request) -> str:
        return request.headers.get("host", "").split(":")[0].strip().lower().rstrip(".")

    def presented(request: Request) -> Carried:
        """What the request presents, as Bounded's one parse found it (credentials): its party key, its till cookie
        and its probe's statement. No handler reads a credential another way (R2 of the third attack)."""
        held = request.scope.get(PRESENTED)
        return held if isinstance(held, Carried) else Carried()

    def statement_taken(request: Request, raw: bytes) -> bool:
        """Whether the call carries a statement of the probe's that holds for this very body (watch.statement_nonce,
        over the call's host and path) and was never taken before: its nonce is remembered for STATEMENT_KEEP, past
        the last instant the window could take it again (R8 of the third attack). The one way any route takes a
        statement (F4 of the fourth attack: /till/sessions took one statement again and again). It writes the store:
        called in a worker thread."""
        header, path = presented(request).statement, str(request.scope.get("path", ""))
        nonce = statement_nonce(probe_statement_public, header, host_of(request), raw, time.time(), path)
        return nonce is not None and bool(store.add("probenonce", nonce, True, STATEMENT_KEEP))

    def served_here(request: Request, party_id: str | None) -> bool:
        """In a pilot deployment a party's sessions are served on that party's own host, and nowhere else."""
        return not pilot or (party_id is not None and host_of(request) == f"{party_id}.{settings.domain}")

    def api_here(request: Request) -> bool:
        return not pilot or host_of(request) == settings.host

    def identity(party: Party | None) -> tuple[str, list[str], Callable[[dict[str, Any], dict[str, Any]], str], str]:
        """Who asks, as a wallet is told: the client identifier, the certificates sent, what signs the request,
        and the base URL its endpoints are on. A pilot party has all four of its own; the demo's are the one
        verifier's."""
        if party is not None and party.pilot is not None and applied is not None:
            slot = party.pilot
            own = Signer(slot.signing, list(slot.chain))  # the key that came with this very party, from one set
            sent = own.x5c(True) + (Signer(own.key, [slot.root]).x5c(True) if slot.x5c_root and slot.root else [])
            return own.client_id(slot.prefix, slot.host), sent, own.sign, party_origin(settings.url, slot.host)
        assert signer is not None
        return client_id, signer.x5c(settings.x5c_root), signer.sign, settings.url

    def profile(party: Party | None) -> tuple[bool, bool]:
        """Whether trusted_authorities and the two draft fields go into a request: the party's own settings in a
        pilot deployment, the deployment's otherwise."""
        if party is not None and party.pilot is not None:
            return party.pilot.trusted_authorities, party.pilot.draft_enc_fields
        return settings.trusted_authorities, settings.draft_enc_fields

    def live(party: Party, now: float) -> bool:
        """Whether sessions may be started for the party now: in a pilot deployment, only up to the end of its
        rp.until, and only while the certificate in its slot is within its validity."""
        if party.pilot is None:
            return True
        if party.pilot.signing is None:  # its key is missing or is not its certificate's: nothing can be signed
            return False
        leaf, moment = party.pilot.chain[0], dt.datetime.fromtimestamp(now, dt.UTC)
        return now < party.pilot.ends() and leaf.not_valid_before_utc <= moment <= leaf.not_valid_after_utc

    @contextlib.asynccontextmanager
    async def sweeping(_: FastAPI) -> AsyncIterator[None]:
        async def every_while() -> None:
            while True:
                await asyncio.sleep(SWEEP)
                try:
                    await asyncio.to_thread(sessions.sweep)
                    swept[0] = time.time()
                except Exception as exc:  # noqa: BLE001 - a store that fails once is tried again at the next sweep
                    log(f"the sweep failed ({type(exc).__name__})")
                LINES.flush()  # the counts of lines said again, once their minute has passed

        async def refreshing() -> None:
            said = ""
            while True:
                try:
                    await asyncio.to_thread(statuses.tick)
                    said = ""
                except Exception as exc:  # noqa: BLE001 - a parties file that does not load keeps the copies held
                    if said != type(exc).__name__:  # said once, not every second while it lasts
                        said = type(exc).__name__
                        log(f"the status lists are not being looked at ({said})")
                try:  # the CRLs on their own: a status list that fails does not hold them back
                    await asyncio.to_thread(revocations.tick)
                except Exception as exc:  # noqa: BLE001 - tried again at the next tick
                    log(f"the revocation lists are not being looked at ({type(exc).__name__})")
                await asyncio.sleep(REFRESH_TICK)

        async def watching() -> None:
            while True:
                try:
                    await asyncio.to_thread(look)
                except Exception as exc:  # noqa: BLE001 - a store that fails once is asked again at the next look
                    log(f"the alert rules were not looked at ({type(exc).__name__})")
                await asyncio.sleep(LOOK)

        async def beating() -> None:
            while True:
                watchdog.beat()
                await asyncio.sleep(1)

        # A start nobody announced is told to the operator, with whether the watchdog caused it. The deploy
        # procedure announces one by the host's mark (VERIFIER_DEPLOY_MARK): a value the store has not kept yet, of
        # a moment within START_WINDOW of now; the process can neither write nor delete it, and keeps the value, so
        # the same mark never announces a second start. Several processes of one deployment start together and
        # share one answer: the first reads the marks. A new mark, or the watchdog's, always decides; only a process
        # that finds neither, a moment after another one read them, takes that one's answer. A crash within
        # START_WINDOW seconds of an announced start reads as part of it; one after that is told.
        def kind_of_start() -> str | None:
            now = time.time()
            with store.atomic():
                known = store.get("started", "last")
                value = read_mark(settings.deploy_mark, now, DEPLOY_WITHIN)
                announced = value is not None and value != store.get("marks", "deploy")
                # The host's boot mark: a new value each time the host starts. Seen for the first time, this start
                # is the host's (provider maintenance, an update), told as host_restarted and not guarded; the same
                # value again is a start of the process alone. However old: the host may have run long before.
                # A boot mark counts as the host's own start only when its value is unseen, its moment recent, and the
                # host's uptime (the kernel's, which nothing inside the container changes) agrees: a hand that
                # deletes the store's row cannot make an old mark count again.
                boot = read_mark(settings.host_boot_mark, now, BOOT_WITHIN)
                up, at = settings.uptime(), mark_moment(settings.host_boot_mark)
                agrees = up is not None and at is not None and up <= BOOT_WITHIN and at >= now - up - LEEWAY
                booted = boot is not None and agrees and boot != store.get("marks", "boot")
                # The watchdog's note: where the host keeps it (a pilot), a new value of the last WATCHDOG_WITHIN
                # seconds, and the file in the data folder, which anyone inside the process could plant, counts for
                # nothing; otherwise that file, as the demo's mode keeps it.
                dog: str | None = None
                if settings.watchdog_mark is not None:
                    dog = read_mark(settings.watchdog_mark, now, WATCHDOG_WITHIN)
                    by_watchdog: bool | None = dog is not None and dog != store.get("marks", "watchdog")
                else:
                    by_watchdog = None
                planted = (settings.data / "watchdog").exists() if by_watchdog is None else by_watchdog
                marked = announced or booted or planted
                if isinstance(known, dict) and not marked:
                    return known.get("kind") or None
                kind = started(settings.data, announced, booted, by_watchdog)
                if by_watchdog:
                    store.put("marks", "watchdog", dog, None)
                if announced:
                    store.put("marks", "deploy", value, None)
                if booted:
                    store.put("marks", "boot", boot, None)
                store.put("started", "last", {"kind": kind}, START_WINDOW)
                return kind

        # A restored node starts stopped (fail closed: a mark that cannot be judged stops it all the same). First of
        # all, so that a restored node's first line to each party, `#1 0000000000000000`, is `service_stopped
        # restored`: the line the customers' check takes a restart from.
        try:
            await asyncio.to_thread(restored_start, time.time())
        except Exception as exc:  # noqa: BLE001
            await asyncio.to_thread(fail_closed, time.time(), f"the restore mark could not be judged ({where(exc)})")
        # Then the lines the commands left while no process ran (however long ago): numbered now, in their order,
        # before any line this start makes (a start that cannot does it at its first look).
        try:
            await asyncio.to_thread(caught)
        except Exception as exc:  # noqa: BLE001
            log(f"the commands' waiting lines could not be numbered at the start ({where(exc)})", keep=True)
        # A start whose kind cannot be told (the store busy, a mark that cannot be read) is taken as unannounced:
        # it fails closed, and the operator confirms it. The store is asked again a few times first, and so is the
        # guard's record of it.
        # Each try waits for a busy store START_BUSY seconds at most (brief_waits), so a start takes at most about
        # START_TRIES * (START_BUSY + START_PAUSE) seconds more before it serves, or fails closed.
        unannounced: str | None = "restart_unannounced"
        with brief_waits():
            for attempt in range(START_TRIES):
                try:
                    unannounced = await asyncio.to_thread(kind_of_start)
                    if unannounced == "host_restarted":
                        # The host itself has just started (its boot mark): its clock is not yet synchronised for
                        # some seconds. clock_unsynchronised is not told for settings.boot_clock_grace seconds.
                        boot_grace[0] = time.monotonic() + settings.boot_clock_grace
                    break
                except Exception as exc:  # noqa: BLE001
                    log(f"the kind of start could not be told ({where(exc)}), try {attempt + 1} of {START_TRIES}")
                    await asyncio.sleep(START_PAUSE)
            else:
                log("the kind of start is not known: it is taken as restart_unannounced", keep=True)
            if unannounced:
                for attempt in range(START_TRIES):
                    try:
                        # Each occurrence is the guard's, whether or not the alert was already on (occurred).
                        await asyncio.to_thread(occurred, unannounced)
                        break
                    except Exception as exc:  # noqa: BLE001
                        log(f"the start could not be noted for the operator ({where(exc)}), try {attempt + 1}")
                        await asyncio.sleep(START_PAUSE)
                else:
                    # Its own occurrence lost would be a restart nobody confirms: the service stops instead.
                    await asyncio.to_thread(fail_closed, time.time(), f"the start ({unannounced}) could not be noted")
        # The settings of the automatic stop are said where they changed since the last start.
        try:
            await asyncio.to_thread(settings_told, time.time())
        except Exception as exc:  # noqa: BLE001 - said at the next start
            log(f"the settings of the automatic stop could not be said ({where(exc)})", keep=True)
        try:
            await asyncio.to_thread(channels_seen, time.time())
        except Exception as exc:  # noqa: BLE001 - seen at the next signal or start
            log(f"the customer channels could not be compared with the last ones ({where(exc)})", keep=True)
        try:  # an hour's `more` lines whose hour passed while no process looked (a crash loop): said now
            await asyncio.to_thread(signals_more, time.time())
        except Exception as exc:  # noqa: BLE001 - said at the next look
            log(f"the hour's further signals could not be told ({where(exc)})")
        # A node that has never had a sign of life counts from its first start.
        try:
            await asyncio.to_thread(guard.life, time.time())
        except Exception as exc:  # noqa: BLE001 - asked again at every look
            log(f"the sign of life could not be read ({type(exc).__name__})")
        if applied is not None:
            # The commands tell this process to read the applied set and the keys again, by the id it writes here.
            # First the handler, then the id, then one reading: a set written while this process was starting is
            # not missed, and a signal never finds the process without a handler.
            try:
                asyncio.get_running_loop().add_signal_handler(
                    signal.SIGHUP, lambda: asyncio.ensure_future(asyncio.to_thread(reload))
                )
            except (ValueError, RuntimeError, NotImplementedError):
                log("this process cannot be told to reload by a signal (it does not run in the main thread)")
            beside = settings.data / f".pid.{os.getpid()}"
            beside.write_text(str(os.getpid()))
            os.replace(beside, settings.data / "pid")
            await asyncio.to_thread(reload)
        if clock_synchronised(settings.clock_file) is None:
            log(
                "the clock's state cannot be asked here (no kernel call, no VERIFIER_CLOCK_FILE): taken as synchronised"
            )
        swept[0] = time.time()
        # Every listed status list is fetched at once, before the first request: what the store kept from before
        # is used meanwhile, so a start does not depend on any issuer's host.
        try:
            await asyncio.to_thread(statuses.refresh)
            await asyncio.to_thread(revocations.refresh)  # the points the store kept, and those the lists named
        except Exception as exc:  # noqa: BLE001
            log(f"the status lists were not fetched at the start ({type(exc).__name__})")
        counters = None
        if settings.counters_port:
            try:
                counters = serve_counters(settings.counters_port)
            except OSError:  # another process of this deployment serves them already, from the same store
                log("the counters port is taken: this process does not serve the counters")
        watchdog = Watchdog(settings.data)
        tasks: list[asyncio.Task[None]] = []
        try:
            watchdog.start()
            tasks = [asyncio.create_task(job()) for job in (every_while, refreshing, watching, beating)]
            yield
        finally:
            for task in tasks:
                task.cancel()
            watchdog.stop()
            if counters is not None:
                counters.shutdown()
                counters.server_close()
            if applied is not None:
                # No command is to signal whatever process is given this number next.
                with contextlib.suppress(OSError, ValueError):
                    if (settings.data / "pid").read_text().strip() == str(os.getpid()):
                        (settings.data / "pid").unlink()
            answers.shutdown(wait=False, cancel_futures=True)
            statuses.close()
            revocations.close()
            customer_pool.shutdown(wait=False, cancel_futures=True)

    # No redirect to the path without its trailing slash (L2 of the final attack): such a path is one no route has,
    # the same 404 as any other, and no Location is ever built from the request's Host.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=sweeping, redirect_slashes=False)
    app.state.sessions = sessions  # the open sessions, for an operator's tools and the tests
    client = httpx.Client(timeout=STATUS_DEADLINE)
    answers = concurrent.futures.ThreadPoolExecutor(ANSWER_WORKERS, thread_name_prefix="answer")

    fetcher = Fetcher(None)  # any public host: the URLs given to it are lists an entry names and CRLs a CA named

    def fetch_listed(uri: str) -> str | None:
        """One listed status list, through cunho's hardened fetcher (public addresses only, no redirects, a size
        cap, one deadline); or, where VERIFIER_STATUS_ROUTES gives its prefix an internal address, from there."""
        if any(uri.startswith(public) for public in settings.status_routes):
            return fetch_status_token(client, settings.status_routes, uri)
        try:
            got = fetcher.get(uri, types={"application/statuslist+jwt"}, max_bytes=MAX_TOKEN, budget=STATUS_DEADLINE)
        except FetchError:
            return None
        return got.decode("ascii", "replace")

    def fetch_cwt_listed(uri: str) -> bytes | None:
        """One listed status list in CWT form (an mdoc issuer's), as fetch_listed reads one in JWT form."""
        if any(uri.startswith(public) for public in settings.status_routes):
            return fetch_routed(client, settings.status_routes, uri, accept="application/statuslist+cwt")
        try:
            return fetcher.get(uri, types={"application/statuslist+cwt"}, max_bytes=MAX_TOKEN, budget=STATUS_DEADLINE)
        except FetchError:
            return None

    def fetch_vc_listed(uri: str) -> str | None:
        """One listed W3C status list credential (a jwt_vc_json issuer's), as fetch_listed reads a token: the same
        fetcher, size, time and host rules."""
        if any(uri.startswith(public) for public in settings.status_routes):
            body = fetch_routed(client, settings.status_routes, uri, accept="application/vc+jwt")
            return None if body is None else body.decode("ascii", "replace")
        try:
            got = fetcher.get(uri, types=VC_LIST_TYPES, max_bytes=MAX_TOKEN, budget=STATUS_DEADLINE)
        except FetchError:
            return None
        return got.decode("ascii", "replace")

    def fetch_crl_listed(uri: str) -> bytes | None:
        """A certificate revocation list, through the same fetcher (at most MAX_CRL bytes); or, in the demo's mode
        alone, where VERIFIER_STATUS_ROUTES gives its prefix an internal address, from there. A pilot deployment
        never reads a CRL anywhere but at its public address, routes or not."""
        if not pilot and any(uri.startswith(public) for public in settings.status_routes):
            return fetch_routed(client, settings.status_routes, uri, "application/pkix-crl", MAX_CRL)
        try:
            return fetcher.get(uri, types=CRL_TYPES, max_bytes=MAX_CRL, budget=STATUS_DEADLINE)
        except FetchError:
            return None

    last_everyone: list[IssuerEntry] = []

    def everyone() -> list[IssuerEntry]:
        """Every issuer entry of every party the node holds: a certificate one of them takes as its status lists'
        signer signs no credential of any of them, and one that signs credentials for one signs no list of any
        (check.lists_anywhere, status._signs_cards). Two parties may record one issuer, and one node serves both."""
        try:
            held = parties.current() if parties is not None else {}
        except PartiesError:  # a file that does not load now: the entries it last loaded with
            return list(last_everyone)
        last_everyone[:] = [entry for party in held.values() for entry in party.issuers.values()]
        return list(last_everyone)

    def wanted_lists() -> dict[Key, Wanted]:
        """Every status list some query of some party is judged by, with the strictest age any of them asks."""
        wanted: dict[Key, Wanted] = {}
        for party in (parties.current() if parties is not None else {}).values():
            for query in party.queries.values():
                for entry in party.accepted_by(query) or []:
                    for uri in entry.lists:
                        held = wanted.get((party.id, entry.id, uri))
                        age = min(query.max_status_age, held.max_status_age if held else query.max_status_age)
                        wanted[(party.id, entry.id, uri)] = Wanted(entry, age)
        return wanted

    def tell(call: Callable[..., None], *args: Any, **more: Any) -> None:
        """Tell the alert rules something, never at the cost of what was being done: an alert that cannot be
        written is logged, and the request it came from goes on."""
        try:
            call(*args, **more)
        except Exception as exc:  # noqa: BLE001
            log(f"an alert rule could not be written ({type(exc).__name__})")

    def list_rule(what: str, key: Key) -> str:
        """The rule about one status list: named by its entry and a short digest of its URI, never the URI."""
        return f"status_list_{what}:{key[1]}:{hashlib.sha256(key[2].encode()).hexdigest()[:8]}"

    def on_list(what: str, key: Key, holds: bool) -> None:
        # Already half its allowed age when fetched ("old"), or its signers more than the node keeps for the entry
        # ("keys_full"): an event, told once while it goes on.
        tell(alerts.event, list_rule("old_when_fetched" if what == "old" else what, key), key[0])

    channels = load_channels(settings.alerts_file) if settings.alerts_file else []
    customers = load_customers(settings.alerts_file) if settings.alerts_file else {}
    # The two channels' hosts, and the parties' own channels' hosts: no other.
    every = channels + [channel for held in customers.values() for channel in held]
    hooks = Fetcher({urlsplit(channel.url).hostname or "" for channel in every})

    def post_alert(channel: Channel, body: bytes) -> bool:
        headers = {"Authorization": f"Bearer {channel.bearer}"} if channel.bearer else {}
        try:
            hooks.deliver(channel.url, body, content_type=channel.content_type, headers=headers, budget=ALERT_BUDGET)
        except FetchError:
            return False
        return True

    # The automatic stop (guard.py): it is told of every start of an alert rule, and keeps those of its rules.
    guard = Guard(store, settings.limits)
    app.state.guard = guard

    # A party's callback (callback.py) is posted to the host its own URL names and to no other, under the fetcher's
    # rules: https, public addresses only, no redirect, one time budget.
    reaching: dict[str, Fetcher] = {}

    def post_callback(url: str, body: bytes) -> bool:
        host = urlsplit(url).hostname or ""
        if host not in reaching:
            if len(reaching) >= CALLBACK_HOSTS:
                reaching.clear()
            reaching[host] = Fetcher({host}, per_host_per_minute=CALLBACKS_A_MINUTE)
        try:
            reaching[host].deliver(url, body, content_type="application/json", budget=ALERT_BUDGET)
        except FetchError:
            return False
        return True

    callbacks = Callbacks(send_callback or post_callback, log)
    app.state.callbacks = callbacks

    def signalled(rule: str, party: str | None, now: float) -> None:
        """A rule of guard.SIGNALS started (or a guarded one occurred): the line `signal <rule> <UTC time>` for the
        customer channels, at the same moment as the operator's alert and whether or not he reads it. A rule about
        one party of the set (till_cookie_unknown, issuer_certificate_revoked of its entry) goes to that party; any
        other to every party but the probe (each in its record; pushed where it has a channel). The rule without its
        suffix: no entry, no digest.
        A guarded rule's every occurrence is a line of its own (only the operator, the hosts and the probe make
        them, and each is what the customer is to count); any other rule at most once a SIGNAL_EVERY for each rule
        and party, kept in the store (an outsider can start those: a customer is not flooded). A signal that cannot
        be left is logged; what was noted stays noted."""
        base = rule.partition(":")[0]
        if base == ADMIN_LOGIN and party == SECOND_HOST:
            base = "admin_login_second_host"  # which host: the line says it
        if base not in SIGNALS:
            return
        grouped = base not in UNGROUPED
        try:
            current = [held for held in parties.current() if held != PROBE] if parties is not None else []
            # A rule of the node (no party, or the second host) goes to every party; a rule of one party only ever
            # to that party: the probe's own (ours, with no channel), or one no longer in the set, to nobody.
            to = current if party is None or party == SECOND_HOST else [party] if party in current else []
            # What the second host reports through its probe (M2 of the final attack) is marked as its word, not the
            # node's: `signal <rule> second_host <UTC time>`.
            by = " second_host" if base in PROBE_SIGNALS else ""
            for audience in to:  # (every party's record has it, with or without a channel: has_channel is the push's)
                if grouped:
                    if store.add("signalsent", f"{base}|{audience}", now, SIGNAL_EVERY):
                        guard_tell(store, [audience], f"signal {base}{by} {stamp(now)}", now)
                    continue
                # A guarded rule: each occurrence its own line, up to the hour's cap; the rest counted, and said in
                # one `more` line once the hour is over (signals_more, which takes the count away itself: it is kept
                # until then, a week at most, through any restart or crash loop).
                hour = int(now // 3600)
                if (
                    store.incr("signalhour", f"{base}|{audience}|{hour}", NOTICE_KEEP)
                    <= settings.limits.guarded_signals_hour
                ):
                    guard_tell(store, [audience], f"signal {base} {stamp(now)}", now)
        except Exception as exc:  # noqa: BLE001
            log(f"a signal line could not be left for the parties ({where(exc)})", keep=True)

    def signals_more(now: float) -> None:
        """At the end of each hour, for each guarded rule and party whose occurrences passed the hour's cap: one line
        `signal <rule> more <n> <UTC time>`, n the occurrences not told one by one, at the hour's end. Nothing is
        hidden, and nothing floods. The hour's count goes with it."""
        current = int(now // 3600)
        for key, count in store.items("signalhour"):
            base, _, rest = key.partition("|")
            audience, _, hour = rest.rpartition("|")
            if not hour.isdigit() or int(hour) >= current:
                continue
            with store.atomic():
                if store.get("signalhour", key) is None:
                    continue  # another process said it
                store.delete("signalhour", key)
                more = int(count) - settings.limits.guarded_signals_hour if isinstance(count, int) else 0
                if more > 0:
                    guard_tell(store, [audience], f"signal {base} more {more} {stamp((int(hour) + 1) * 3600)}", now)

    def alert_started(rule: str, party: str | None, now: float) -> None:
        """The hook of every alert start: the guard's record, and the signal line of a rule that is not guarded (a
        guarded one signals at each occurrence the guard notes)."""
        guard.started(rule, party, now)
        if not guarded(rule):
            signalled(rule, party, now)

    guard.signal = signalled
    alerts = Alerts(store, channels, send_alert or post_alert, settings.host, alert_started)
    shares = Shares()

    def occurred(rule: str, party: str | None = None) -> None:
        """One occurrence of a rule the commands or the host bring about: the guard's own record of it first (a
        store that fails raises, for the caller to try again), then the alert rule, whose start line is that same
        occurrence and is not recorded twice."""
        guard.noted(rule, party, time.time())
        with guard.recorded():
            tell(alerts.event, rule, party)

    def has_channel(party: str) -> bool:
        """Whether a party's lines are pushed (its record has every line, whatever this says): in a live deployment
        always (apply refuses a party without one, and its lines wait for it); in any other, only a party the alerts
        file gives one, so that a test deployment's parties do not gather pushes nobody takes."""
        return settings.env == "live" or bool(customers.get(party))

    def audiences() -> list[str]:
        """Who is told that the service stopped: the operator, and every party of the set but the probe (ours): each
        party's record has the line, pushed where has_channel() says."""
        try:
            held = [party for party in parties.current() if party != PROBE] if parties is not None else []
        except PartiesError:
            held = []
        return [OPERATOR, *held]

    def post_customer(channel: Channel, body: bytes) -> bool:
        """A customer channel is the party's: a short budget, so that a slow one costs its own worker little. A
        party's former channel (no longer in the alerts file, told that its channels changed) is reached through a
        fetcher of its own host alone."""
        headers = {"Authorization": f"Bearer {channel.bearer}"} if channel.bearer else {}
        current = any(channel == held for listed in list(customers.values()) for held in listed)  # (a snapshot)
        through = hooks if current else Fetcher({urlsplit(channel.url).hostname or ""})
        try:
            through.deliver(
                channel.url, body, content_type=channel.content_type, headers=headers, budget=CUSTOMER_BUDGET
            )
        except FetchError:
            return False
        return True

    backoff: dict[str, tuple[float, int]] = {}  # a customer channel that failed: when it is tried next, and how often
    customer_job: list[concurrent.futures.Future[None]] = []
    customer_pool = concurrent.futures.ThreadPoolExecutor(1, thread_name_prefix="customers")
    # Each party's lines on a worker of their own within the round (L1 of the final attack), PARTY_WORKERS at once.
    party_pool = concurrent.futures.ThreadPoolExecutor(PARTY_WORKERS, thread_name_prefix="party-lines")

    def deliver_notices(go_on: Callable[[], bool]) -> None:
        """Send what guard.py left for the channels: the operator's lines to the two, here, in the look; a party's
        to its own customer channels and to nothing else, on a worker of their own (a slow customer endpoint never
        holds the look), with a short budget and, for a channel that fails, a growing pause. Each line goes once to
        each channel, in order while it is up (not a promise across failures: the party's record, which it pulls,
        is). A party's line waits for its customer channel (one may be added to the alerts
        file); a line no channel took within NOTICE_KEEP is dropped, never silently: one line in the operator log,
        and the alert customer_line_dropped for the party (or notice_dropped, for the operator's own)."""
        send_rows(lambda audience: audience == OPERATOR, send_alert or post_alert, go_on, None)
        if not customer_job or customer_job[0].done():
            customer_job[:] = [customer_pool.submit(customer_round)]

    def customer_round() -> None:
        """One round of the customer worker. What fails in it is said once (its type and place, in the log) and
        raises internal_error: a worker whose failures nobody hears would leave the parties' lines undelivered.

        The lines that wait to be numbered (`*`, `+<party>`) are numbered first, here; then each party's lines (its
        own and its former addresses') are sent on a worker of their own (party_pool, PARTY_WORKERS at once), so
        that one party's slow endpoint, one that answers just inside its budget, never delays another party's lines
        (L1 of the final attack)."""
        send = send_alert or post_customer
        try:
            send_rows(
                lambda audience: audience == EVERY_PARTY or audience.startswith(LATER), send, lambda: True, backoff
            )
            whose = {
                key.partition("|")[0].removeprefix(FORMER)
                for key, _ in store.items("notice")
                if key.partition("|")[0] not in (OPERATOR, EVERY_PARTY) and not key.startswith(LATER)
            }

            def of(party: str) -> Callable[[str], bool]:
                return lambda audience: audience.removeprefix(FORMER) == party

            # A party whose worker is still busy (a slow channel) is left to it: its next lines go when it ends. The
            # round never waits for it (N9 of the second attack: a line said into a slow party's round waited the
            # round), so every other party's lines go at the next look. A worker that ended with a failure is said.
            failed = None
            for party in sorted(whose):
                job = party_jobs.get(party)
                if job is not None and not job.done():
                    continue
                if job is not None and job.exception() is not None:
                    failed = failed or job.exception()
                party_jobs[party] = party_pool.submit(send_rows, of(party), send, lambda: True, backoff)
            if failed is not None:
                raise failed
        except Exception as exc:  # noqa: BLE001 - tried again at the next look
            log(f"the customer channels' worker failed ({where(exc)})")
            tell(alerts.event, "internal_error")

    party_jobs: dict[str, concurrent.futures.Future[None]] = {}  # each party's worker of the round, while it runs

    def customers_done() -> None:
        """Wait for the customer worker's round, and every party's worker it started (the tests)."""
        if customer_job:
            customer_job[0].result()
        for job in list(party_jobs.values()):
            with contextlib.suppress(Exception):
                job.result()

    app.state.customers_done = customers_done

    def send_rows(
        whose: Callable[[str], bool],
        send: Callable[[Channel, bytes], bool],
        go_on: Callable[[], bool],
        paused: dict[str, tuple[float, int]] | None,
    ) -> None:
        """Each line in its order. A line that fails (a store write, a channel's code) does not hold the others
        back, nor their seven days: the first failure is raised once every line was seen."""
        down: set[str] = set()
        failed: Exception | None = None
        seen: set[str] = set()
        # Twice at most: a line for every party (`*`), or a command's line for a party (`+<party>`), becomes a
        # numbered row of the party's in the first pass, and those rows are sent in the same round, not one round
        # later (whenever the next look comes).
        for _ in range(2):
            # In the order they were said (their noticenumber), whoever said them.
            listed = sorted(store.items("notice"), key=lambda held: (held[0].rpartition("|")[2], held[0]))
            rows = [(key, row) for key, row in listed if key not in seen]
            expanded = False
            for key, row in rows:
                seen.add(key)
                if not go_on():
                    break
                audience = key.partition("|")[0]
                if not whose(audience):
                    continue
                expanded = expanded or audience == EVERY_PARTY or audience.startswith(LATER)
                try:
                    send_row(key, row, audience, send, paused, down)
                except Exception as exc:  # noqa: BLE001 - the next line is sent, and dropped in its time, all the same
                    failed = failed or exc
            if not expanded:
                break
        if failed is not None:
            raise failed

    def send_row(
        key: str,
        row: Any,
        audience: str,
        send: Callable[[Channel, bytes], bool],
        paused: dict[str, tuple[float, int]] | None,
        down: set[str],
    ) -> None:
        """One line: dropped first if its seven days are over (whatever its channels do), else sent to each of its
        channels that has not taken it, and kept with those that did. What became of a party's line is kept in its
        record too (pushed): which channel took it and when, and whether its push ended taken or dropped.

        A channel's delivery state (down for this round, paused after a failure) is its party's and its entry's
        (entry_mark: the URL, the bearer, the type and the body together), never one URL's: a token rotated on the
        same URL is a new entry, which starts clean, and a former entry that fails never holds a current one. What
        a channel took is kept by its URL (taken_mark): an endpoint that took a line is never sent it again, whatever
        entry gave it."""
        line = row.get("line") if isinstance(row, dict) else None
        if not isinstance(line, str):
            store.delete("notice", key)
            return
        if audience == EVERY_PARTY or audience.startswith(LATER):
            # A line for every party held now (`*`), or a command's for one party (`+<party>`): numbered now, by the
            # process, with every line that waits for that party, in the order they were left (caught_up). Never
            # dropped unnumbered: a `*` row whose set does not read just now waits for the next round.
            caught(audience)
            return
        elif audience.startswith(FORMER):
            pass  # a party's former channels: their destination is in the row (sealed), below
        elif audience != OPERATOR and not has_channel(audience):  # a test deployment's party with no channel
            store.delete("notice", key)
            pushed(audience, line, [], set(), "no_channel")
            return
        at = row.get("at") if isinstance(row.get("at"), int | float) else time.time()
        if at + NOTICE_KEEP - time.time() <= 0:
            store.delete("notice", key)
            party = audience.removeprefix(FORMER)
            whose = "the operator's channels" if audience == OPERATOR else f"the customer channel of {party}"
            whose += " (its former one)" if audience.startswith(FORMER) else ""
            sent = set(row.get("sent", [])) if isinstance(row.get("sent"), list) else set()
            mine = [] if audience == OPERATOR or audience.startswith(FORMER) else customers.get(audience, [])
            missed = sorted({urlsplit(c.url).hostname or "" for c in mine if taken_mark(c) not in sent})
            if sent and missed:  # some took it: only those that did not are named
                said = (f"dropped: a line for {whose} was not taken by {', '.join(missed)} in "
                        f"{NOTICE_KEEP // 86400} days (another of its channels took it): {line}")  # fmt: skip
            else:
                said = f"dropped: a line for {whose} was not taken in {NOTICE_KEEP // 86400} days: {line}"
            if audience != OPERATOR and not audience.startswith(FORMER):
                pushed(audience, line, mine, sent, "dropped")
            log(said, keep=True)
            with contextlib.suppress(OSError):
                operator_line(settings.data, said, time.time())
            if audience == OPERATOR:
                tell(alerts.event, "notice_dropped")
            else:
                tell(alerts.event, "customer_line_dropped", party)
            return
        if audience.startswith(FORMER):
            party = audience.removeprefix(FORMER)
            mine = former_channels(party, row.get("to"))
            if not mine:
                store.delete("notice", key)
                said = f"dropped: a line for the former customer channel of {party} could not be opened: {line}"
                log(said, keep=True)
                with contextlib.suppress(OSError):
                    operator_line(settings.data, said, time.time())
                tell(alerts.event, "customer_line_dropped", party)
                return
        else:
            mine = channels if audience == OPERATOR else customers.get(audience, [])
        if audience == OPERATOR and not mine:
            log(f"to the operator: {line}")  # without channels, the log is where alerts go too
        # Which channels took it, by a digest of their address: an address (which may hold a secret) is never kept.
        sent = set(row.get("sent", [])) if isinstance(row.get("sent"), list) else set()
        tried: dict[str, bool] = {}  # (the channels this line was offered to now, for `alerts test`)
        before = set(sent)
        for channel in mine:
            entry = f"{audience}|{entry_mark(channel)}"  # its delivery state: this party's, this entry's
            waits = paused.get(entry, (0.0, 0)) if paused is not None else (0.0, 0)
            if taken_mark(channel) in sent or entry in down:
                continue
            if time.time() < waits[0]:
                # Paused: down for the rest of this round, so that, when it can be, a channel gets its lines in
                # number order (its pause may end while the round goes on). Not a promise: the record is (the pull).
                down.add(entry)
                continue
            tried[entry] = True
            try:
                taken = bool(send(channel, channel.render(line)))
            except Exception:  # noqa: BLE001 - a channel that fails is tried again
                taken = False
            if taken:
                sent.add(taken_mark(channel))
                if paused is not None:
                    paused.pop(entry, None)
            else:
                down.add(entry)
                if paused is not None:
                    tries = waits[1] + 1
                    paused[entry] = (time.time() + min(6 * 2 ** (tries - 1), 300), tries)
        if row.get("test") is True:  # `alerts test <party>`: its answer, once its turn came and it was tried
            asked = store.get("customertest", audience)
            if isinstance(asked, dict) and "taken" not in asked:
                took = [taken_mark(channel) in sent for channel in mine]
                hosts = [urlsplit(channel.url).hostname or "" for channel in mine]
                # A channel not tried now (paused after a failure, or down in this round): said as such, with when
                # it is tried next, never as one that did not take it.
                entries = [f"{audience}|{entry_mark(channel)}" for channel in mine]
                waiting = [
                    None if taken_mark(channel) in sent or tried.get(entry) or paused is None
                    else max(paused.get(entry, (time.time(), 0))[0], time.time())
                    for channel, entry in zip(mine, entries, strict=True)
                ]  # fmt: skip
                store.put("customertest", audience, {"taken": took, "hosts": hosts, "waiting": waiting}, 300)
        done = (mine or audience == OPERATOR) and all(taken_mark(channel) in sent for channel in mine)
        if audience != OPERATOR and (sent != before or done):
            party = audience.removeprefix(FORMER)
            pushed(party, line, mine, sent, None if audience.startswith(FORMER) or not done else "taken",
                   former=audience.startswith(FORMER))  # fmt: skip
        if done:
            store.delete("notice", key)
        else:
            left = at + NOTICE_KEEP - time.time()
            kept = {"line": line, "sent": sorted(sent), "at": at} | {
                name: row[name] for name in ("to", "test") if name in row
            }
            store.put("notice", key, kept, max(left, 1.0) + NOTICE_KEEP)

    def caught(audience: str = EVERY_PARTY) -> None:
        """The lines that wait for the process to number them (guard.caught_up): for one party (`+<party>`), or for
        every party of the set (`*`, or at a start); a `*` row goes once every party of the set has it. Nothing is
        done while the set does not read (the rows wait)."""
        if audience.startswith(LATER):
            guard_caught_up(store, audience.removeprefix(LATER))
            return
        try:
            held = [party for party in parties.current() if party != PROBE] if parties is not None else []
        except PartiesError:
            return
        for party in held:
            guard_caught_up(store, party)
        with store.atomic():
            for key, row in store.items("notice", f"{EVERY_PARTY}|"):
                if not isinstance(row, dict):
                    continue
                meant = set(held) & set(row["for"]) if isinstance(row.get("for"), list) else set(held)
                if meant <= set(row.get("done") or []):
                    store.delete("notice", key)

    def every_party(line: str, now: float) -> None:
        """A line for every party of the set as it is now (and never for one applied later: guard.tell)."""
        try:
            held = [party for party in parties.current() if party != PROBE] if parties is not None else []
        except PartiesError:
            held = None  # (the set does not read: to every party that has it when it reads again)
        guard_tell(store, [EVERY_PARTY], line, now, held)

    def taken_mark(channel: Channel) -> str:
        """What a channel took is kept by its URL (a digest: an address may hold a secret, and is never kept)."""
        return hashlib.sha256(channel.url.encode()).hexdigest()[:16]

    def entry_mark(channel: Channel) -> str:
        """A channel entry, whole (URL, bearer, type, body): its delivery state is kept by this, with its party's."""
        entry = json.dumps(dataclasses.asdict(channel), sort_keys=True)
        return hashlib.sha256(entry.encode()).hexdigest()[:16]

    def pushed(
        party: str, line: str, mine: list[Channel], sent: set[str], ending: str | None, former: bool = False
    ) -> None:
        """What the push did with a party's line, in its record (guard.numbered wrote it, namespace `custlines`):
        each channel it was for, by the digest of its URL (taken_mark: no address, not even a host, is kept; the
        answer names the host of a channel the party still has), whether it is a former address (told that the
        channels changed), and when it took it; and how its push ended, once it did (`taken` by every channel,
        `dropped` after seven days, `no_channel`). Written only when something changed; nothing for a line the
        record no longer holds (past its time)."""
        found = re.match(r"#([0-9]{1,12}) ", line)
        if found is None:
            return
        key, now = f"{party}|{int(found[1]):012d}", time.time()
        with store.atomic():
            held = store.get("custlines", key)
            if not isinstance(held, dict) or held.get("line") != line or not isinstance(held.get("at"), int | float):
                return
            listed = held.get("to")
            to = dict(listed) if isinstance(listed, dict) else {}
            for channel in mine:
                mark = ("@" if former else "") + taken_mark(channel)
                kept = dict(to.get(mark) or {"taken": None})
                if former:
                    kept["former"] = True
                if kept.get("taken") is None and taken_mark(channel) in sent:
                    kept["taken"] = now
                to[mark] = kept
            fresh = dict(held) | {"to": to} | ({"push": ending} if ending is not None else {})
            # Its end was fixed when it was numbered (`until`): a push never moves it.
            until = held.get("until") if isinstance(held.get("until"), int | float) else None
            left = (until if until is not None else float(held["at"]) + lines_kept(store)) - now
            if fresh != held and left > 0:
                store.put("custlines", key, fresh, left)

    def channel_state(party: str, held: list[Channel]) -> dict[str, Any]:
        """What is kept of a party's customer channels: a digest of their entries, to see a change; and the entries
        themselves sealed under the master secret in use (watch.seal_channels, a purpose of their own; never in the
        clear: they may hold a secret), for a line to reach them once they are gone from the alerts file."""
        entries = [dataclasses.asdict(channel) for channel in held]
        digest = hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()[:32] if held else "none"
        sealed = seal_channels(channel_keys[0], party, entries) if held else None
        return {"digest": digest, "sealed": sealed}

    def former_channels(party: str, sealed: Any) -> list[Channel]:
        """Opened under the master secret in use, or the one before it (a rotation the process did not see:
        made while it was stopped, or just before a restart); nothing for a row neither opens."""
        return open_channels(channel_keys, party, sealed) or []

    def channels_opened() -> dict[tuple[str, str], tuple[str, list[Channel]]]:
        """Before the master secret's rotation: every sealed channel destination the store holds (the last channels
        of each party, and those a line for a former channel waits for), opened under the seal key in use."""
        opened: dict[tuple[str, str], tuple[str, list[Channel]]] = {}
        for party, row in store.items("channelstate"):
            if isinstance(row, dict) and isinstance(row.get("sealed"), str):
                opened[("channelstate", party)] = (party, former_channels(party, row["sealed"]))
        for key, row in store.items("notice"):
            if key.startswith(FORMER) and isinstance(row, dict) and "to" in row:
                party = key.partition("|")[0].removeprefix(FORMER)
                opened[("notice", key)] = (party, former_channels(party, row["to"]))
        return opened

    def channels_resealed(opened: dict[tuple[str, str], tuple[str, list[Channel]]]) -> None:
        """After the rotation: each sealed again under the new key, so that a former channel is still reached."""
        for (namespace, key), (party, held) in opened.items():
            row = store.get(namespace, key)
            if not isinstance(row, dict) or not held:
                continue
            sealed = channel_state(party, held)["sealed"]
            if namespace == "channelstate":
                store.put(namespace, key, dict(row) | {"sealed": sealed}, None)
            else:
                store.put(namespace, key, dict(row) | {"to": sealed}, 2 * NOTICE_KEEP)

    def channels_seen(now: float) -> None:
        """A party's customer channels as the alerts file gives them now, against those last used (kept in the
        store: channel_state). The first time, kept, and nothing said. Where they changed (one added, changed or
        removed, or all of them), `change channel <party> <UTC time>` goes to the current ones, and to the former
        entries whose URL is no longer among the current (with their destination in the line's row): an address the
        party kept gets the line once, from its current entry, and no copy of it that could overtake a line it is
        still owed. The operator log says so; no address in either.

        A former entry's delivery state goes at once (paused after a failure: a token rotated on the same URL is a
        new entry, which starts clean), and with it what that entry was still owed: the lines that wait for the
        party go on to its current channels (an endpoint that took one is never sent it again: what was taken is
        kept by URL). The operator log counts those lines, as no longer owed to the removed entries."""
        for party in sorted(set(list(customers)) | {key for key, _ in store.items("channelstate")}):
            if party == PROBE:
                continue
            held = store.get("channelstate", party)
            fresh = channel_state(party, customers.get(party, []))
            if not isinstance(held, dict):
                if fresh["sealed"] is not None:
                    store.put("channelstate", party, fresh, None)
                continue
            if held.get("digest") == fresh["digest"]:
                continue
            current = customers.get(party, [])
            urls = {channel.url for channel in current}
            before = former_channels(party, held.get("sealed")) if isinstance(held.get("sealed"), str) else []
            gone = [channel for channel in before if channel.url not in urls]  # addresses no longer the party's
            ended = {entry_mark(channel) for channel in before} - {entry_mark(channel) for channel in current}
            owed = sum(1 for key, _ in store.items("notice", f"{party}|"))
            with store.atomic():
                # One numbered line, the same to the former addresses and the current: one number of the party's,
                # after the lines that wait for the process (guard.caught_up: the record's order is the order said).
                guard_caught_up(store, party)
                said = numbered(store, party, f"change channel {party} {stamp(now)}", now)
                if gone:
                    number = store.incr("noticenumber", "next", None)
                    row = {"line": said, "at": now, "to": channel_state(party, gone)["sealed"]}
                    store.put("notice", f"{FORMER}{party}|{number:012d}", row, 2 * NOTICE_KEEP)
                if current:
                    number = store.incr("noticenumber", "next", None)
                    store.put("notice", f"{party}|{number:012d}", {"line": said, "at": now}, 2 * NOTICE_KEEP)
                if fresh["sealed"] is None:
                    store.delete("channelstate", party)
                else:
                    store.put("channelstate", party, fresh, None)
            if not current:  # no channel left: the line is in the record, and no current channel is to take it
                pushed(party, said, [], set(), "no_channel")
            for entry in list(backoff):  # (a copy: the customer worker may change it meanwhile)
                if entry.partition("|")[0] == party and entry.partition("|")[2] in ended:
                    backoff.pop(entry, None)  # its pause goes with it
            dropped = (f"; {len(ended)} removed entries are owed nothing more ({owed} lines waiting go to the "
                       "current channels only)") if ended else ""  # fmt: skip
            with contextlib.suppress(OSError):
                operator_line(
                    settings.data,
                    f"change channel: the customer channels of {party} changed; told at the current ones and "
                    f"{len(gone)} former addresses{dropped}",
                    now,
                )

    def watched_marks(now: float) -> None:
        """An administrator's login on the host, by its mark (VERIFIER_ADMIN_LOGIN_MARK): a value not seen before,
        of the last hour, starts the guarded rule admin_login. The host's own hook told the channels: nothing is
        sent from here."""
        value = read_mark(settings.admin_login_mark, now, float("inf"))  # an unseen login counts, however late
        if value is None:
            return
        with store.atomic():
            if store.get("marks", "admin_login") == value:
                return
            store.put("marks", "admin_login", value, None)
            guard.noted(ADMIN_LOGIN, None, now, signal=False)
        guard.signal(ADMIN_LOGIN, None, now)  # (out of the transaction)
        log("an administrator's login on the host was noted (admin_login), to be confirmed", keep=True)

    def guarding(now: float) -> None:
        """Stop the service when guard.py says it is due; the lines go out with the next delivery. Nothing is judged
        while the clock is not known to be synchronised (clock_unsynchronised holds then): a clock far ahead would
        stop the service, and one set back would put the stop off."""
        if not clock_ok():
            return
        watched_marks(now)
        over = guard.absence_over(now)
        if over is not None:
            with contextlib.suppress(OSError):  # the log of the host's disk: the absence is over all the same
                operator_line(settings.data, f"absence over: the absence until the end of {over.get('day')} ended", now)
            # The parties hear of it as of an `absence off` (the customers audit the automatic stop).
            # A `*` row like the commands' `absence off`: numbered for each party after every line left before it
            # (guard.caught_up, in the order of noticenumber), before any line the process numbers later.
            every_party(f"absence off {minute(now)}", now)
        why = guard.due(now)
        if (
            why is not None
            and guard.stopped() is None
            and guard.stop(now, why, audiences(), highest_stop(settings.data))
        ):
            log(f"service_stopped {why}: no new session is started until the operator runs resume", keep=True)
            number = (guard.stopped() or {}).get("id")
            try:
                operator_line(settings.data, f"stop#{number}: the service stopped by itself ({why})", now)
            except OSError as exc:
                log(f"the stop could not be written in the operator log ({type(exc).__name__})")

    # The automatic stop never fails open. A guard that cannot judge (a store that fails, anything else) holds the
    # kept alert guard_failed; after GUARD_FAILURES_MOST looks in a row, or when the start's own occurrence cannot
    # be noted, the service stops as for an unconfirmed alert: in the store if it can be written, and in this
    # process (halt) until it can.
    guard_trouble = {"failures": 0, "halted": False}

    def halted() -> bool:
        """Whether no new session is to be started: the stop in the store, or this process's own (fail_closed). A
        stop that cannot be read is a stop."""
        if guard_trouble["halted"]:
            return True
        try:
            return guard.stopped() is not None
        except Exception:  # noqa: BLE001
            return True

    def fail_closed(now: float, why: str) -> None:
        log(f"the automatic stop fails closed: {why}; no new session is started", keep=True)
        guard_trouble["halted"] = True
        tell(alerts.hold, "guard_failed", None, True, now)
        try:
            if guard.stopped() is None and guard.stop(
                now, "unconfirmed_alert", audiences(), highest_stop(settings.data)
            ):
                number = (guard.stopped() or {}).get("id")
                with contextlib.suppress(OSError):
                    operator_line(settings.data, f"stop#{number}: the service stopped by itself (unconfirmed_alert)"
                                  f" because the guard could not judge ({why})", now)  # fmt: skip
            guard_trouble["halted"] = False  # the store holds the stop now: resume ends it
        except Exception as exc:  # noqa: BLE001 - held in this process until the store takes it
            log(f"the stop could not be kept in the store ({where(exc)}): this process holds it", keep=True)

    def judge_guard(now: float) -> None:
        try:
            if guard_trouble["halted"]:
                fail_closed(now, "a stop held in this process only")
            guarding(now)
        except Exception as exc:  # noqa: BLE001
            guard_trouble["failures"] += 1
            log(f"the automatic stop could not judge ({where(exc)}), {guard_trouble['failures']} in a row", keep=True)
            tell(alerts.hold, "guard_failed", None, True, now)
            if guard_trouble["failures"] >= GUARD_FAILURES_MOST:
                fail_closed(now, f"{guard_trouble['failures']} looks in a row could not judge")
            return
        guard_trouble["failures"] = 0
        if not guard_trouble["halted"]:
            tell(alerts.hold, "guard_failed", None, False, now)

    app.state.judge_guard = judge_guard
    app.state.fail_closed = fail_closed  # (the tests: the guard_failed path's stop)

    def restored_start(now: float) -> None:
        """A start after the restore procedure (its mark, VERIFIER_RESTORED_MARK, with a value not seen before:
        the store of a restored node is new, so any value there is): the service starts stopped, with the reason
        `restored`, and its line goes to every channel. What the guard held and the backup did not (occurrences that
        waited, a stop) is gone; the operator reads what is there, writes a note and resumes.

        The first number of a restored store is this line's for every party: the commands never number a party's
        line (theirs wait, guard.LATER, for the process to number them as it sends them, after this), and a store
        stopped already (`cv stop` run before the first start) still says `service_stopped restored` first.

        Before anything is numbered, the period a party's record is kept (VERIFIER_LINES_KEPT_DAYS) is put in the
        store, for every line numbered from now on (guard.lines_kept)."""
        lines_period(now)
        value = read_mark(settings.restored_mark, now, float("inf"))
        if value is None:
            if settings.restored_mark is None or not os.path.lexists(settings.restored_mark):
                return  # no mark: not restored
            # There, and not a mark that reads (too long, garbled, a directory, unreadable): a restore cannot be
            # ruled out, so the service starts stopped all the same, once for each state of the file.
            try:
                held = os.lstat(settings.restored_mark)
                value = f"unreadable:{held.st_ino}:{held.st_size}:{held.st_mtime_ns}"
            except OSError:
                value = "unreadable"
        with store.atomic():
            if store.get("marks", "restored") == value:
                return
            store.put("marks", "restored", value, None)
            made = guard.stopped() is None and guard.stop(now, "restored", audiences(), highest_stop(settings.data))
            if not made:  # stopped already (by a command before this start): the restore is said all the same
                guard_tell(store, audiences(), f"service_stopped restored {stamp(now)}", now)
        if made:
            log("service_stopped restored: a restored node starts stopped, until the operator runs resume", keep=True)
            number = (guard.stopped() or {}).get("id")
            with contextlib.suppress(OSError):
                operator_line(settings.data, f"stop#{number}: the service stopped by itself (restored)", now)

    def lines_period(now: float) -> None:
        """The record's period (VERIFIER_LINES_KEPT_DAYS) against the one in force, at a start. The first start
        puts it in force. A longer one is put in force at once: told to every party (`change settings`) and in the
        operator log, and applied to the rows kept in the background (rekeeping), from a mark kept first, so a start
        cut short finishes it at the next. A shorter one deletes nothing: it is told (`change settings`, once for
        each value asked) and waits for the operator's `lines shorten` (after a `log note`), the operator log saying
        how many lines of which parties it would take out (counted in the background); the period in force stays
        until then, so a typo cannot erase a customer's record. Asked again as it is, the shorter one waits no
        more."""
        want = float(settings.lines_kept_days * 86400)
        held = store.get("guard", "lineskept")
        days = settings.lines_kept_days
        if isinstance(store.get("guard", "rekeeping"), dict):
            return  # a change being applied: finished first (rekeeping), whatever the setting says now
        if not isinstance(held, int | float):
            store.put("guard", "lineskept", want, None)
            return
        if want == held:
            store.delete("guard", "linesasked")
            return
        if want > held:
            store.delete("guard", "linesasked")
            rekeep_begin(store, want, now)
            every_party(f"change settings {stamp(now)}", now)
            with contextlib.suppress(OSError):
                operator_line(settings.data, f"lines kept: {days} days from {round(held / 86400)}: longer, in force "
                              "now, being applied to the lines kept", now)  # fmt: skip
            return
        asked = store.get("guard", "linesasked")
        if isinstance(asked, dict) and asked.get("period") == want:
            return  # told already
        store.put("guard", "linesasked", {"period": want, "at": now, "counted": False}, None)
        every_party(f"change settings {stamp(now)}", now)

    def rekeeping(now: float) -> None:
        """In the background (rekeep_job, never before the API serves): a change of the record's period being
        applied, batch by batch, until done, and its counts said in the operator log (rows set again, rows deleted,
        by party, and how long it took); and a shorter period asked for, counted and said, never applied here."""
        began = time.monotonic()
        while (done := rekeep_step(store, time.time())) is None:
            pass
        if done:
            deleted = done.get("deleted") or {}
            said = ", ".join(f"{party} {count}" for party, count in sorted(deleted.items())) or "none"
            with contextlib.suppress(OSError):
                operator_line(settings.data, f"lines kept: {round(float(done['period']) / 86400)} days in force: "
                              f"{done.get('rewritten', 0)} rows set again, {sum(deleted.values())} rows deleted "
                              f"({said}), in {time.monotonic() - began:.0f} s", time.time())  # fmt: skip
        asked = store.get("guard", "linesasked")
        if isinstance(asked, dict) and not asked.get("counted") and isinstance(asked.get("period"), int | float):
            gone = would_go(store, float(asked["period"]), now)
            said = ", ".join(f"{party} {count}" for party, count in sorted(gone.items())) or "none"
            store.put("guard", "linesasked", dict(asked) | {"counted": True, "gone": gone}, None)
            held = store.get("guard", "lineskept")
            with contextlib.suppress(OSError):
                operator_line(settings.data, f"lines kept: VERIFIER_LINES_KEPT_DAYS asks "
                              f"{round(float(asked['period']) / 86400)} days, shorter than the "
                              f"{round(float(held) / 86400) if isinstance(held, int | float) else '?'} in force: "
                              f"{sum(gone.values())} lines would go ({said}); nothing is deleted until `lines "
                              "shorten`, after a log note", now)  # fmt: skip

    rekeep_job: list[concurrent.futures.Future[None]] = []
    rekeep_pool = concurrent.futures.ThreadPoolExecutor(1, thread_name_prefix="rekeeping")

    def rekeep_soon() -> None:
        """Start the background job of the record's period (rekeeping) when there is anything for it and it is not
        running: at the start, after the API serves, and at each look (a `lines shorten` from the command)."""
        pending = isinstance(store.get("guard", "rekeeping"), dict)
        asked = store.get("guard", "linesasked")
        pending = pending or (isinstance(asked, dict) and not asked.get("counted"))
        if pending and (not rekeep_job or rekeep_job[0].done()):
            rekeep_job[:] = [rekeep_pool.submit(rekeeping_safely)]

    def rekeeping_safely() -> None:
        try:
            rekeeping(time.time())
        except Exception as exc:  # noqa: BLE001 - tried again at the next look, from where it got to
            log(f"the record's period could not be applied ({where(exc)}): tried again", keep=True)

    def rekeep_done() -> None:
        """Wait for the background job of the record's period (the tests)."""
        if rekeep_job:
            rekeep_job[0].result()

    app.state.rekeep_soon = rekeep_soon
    app.state.rekeep_done = rekeep_done

    def settings_told(now: float) -> None:
        """The settings that decide the automatic stop, as this process runs with them: kept in the store for
        `alerts` to print, and told to every party as `change settings <UTC time>` at a start whose settings differ
        from the last start's. The last start's are its own `settings:` line (`<stamp> settings: confirm_within=…`,
        which only this process writes: a `log note` is `<stamp> note: …` and never reads as one) in the operator
        log, or, after a year's closing, in the newest closed year's file; or else the store's row (a restore keeps
        the log, a closing keeps the closed file, and the store keeps the row through both of the other). Only a
        node that never had any of them (its first start) tells nobody. The current log always holds the line: the
        first one this process writes after a closing is it. (The operator is root: this is for the customers to
        see a change, not a lock against him.)"""
        limits = settings.limits
        values = (
            f"confirm_within={int(limits.confirm_within)} life_within={int(limits.life_within)} "
            f"absence_most={int(limits.absence_most)} crl_age_most={int(settings.crl_age_most)}"
        )
        data = settings.data
        held = store.get("guard", "settings")
        current = last_settings(data / "operator.log")
        last = current
        if last is None:
            years = sorted(
                entry.name for entry in data.iterdir() if re.fullmatch(r"operator-[0-9]{4}\.log", entry.name)
            )
            last = last_settings(data / years[-1]) if years else None
        if last is None and isinstance(held, str):
            last = held
        store.put("guard", "settings", values, None)
        if current != values:
            operator_line(data, f"settings: {values}", now)
        if last is not None and last != values:
            every_party(f"change settings {stamp(now)}", now)

    @contextlib.contextmanager
    def brief_waits() -> Iterator[None]:
        """While a start asks the store what kind of start it is: a store that is busy is waited for START_BUSY
        seconds, not its own thirty (SQLite's busy timeout, PostgreSQL's lock timeout), so the tries end soon and
        the start fails closed instead of hanging."""
        db, held = getattr(store, "_db", None), getattr(store, "_lock_timeout", None)
        try:
            with contextlib.suppress(Exception):
                if db is not None and hasattr(db, "execute"):
                    db.execute(f"PRAGMA busy_timeout={int(START_BUSY * 1000)}")
                if isinstance(held, str):
                    store._lock_timeout = f"{int(START_BUSY * 1000)}ms"  # type: ignore[attr-defined]
            yield
        finally:
            with contextlib.suppress(Exception):
                if db is not None and hasattr(db, "execute"):
                    db.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT * 1000)}")
                if isinstance(held, str):
                    store._lock_timeout = held  # type: ignore[attr-defined]

    def noted(party: str | None, counter: str, now: float) -> None:
        if party == PROBE and counter == "started":
            # In the store, which every process of the deployment shares: whichever of them judges the rule.
            with contextlib.suppress(Exception):
                store.put("probe", "seen", now, None)
        shares.note(party, counter, now)

    sessions.usage.note = noted
    swept = [time.time()]  # when the last sweep completed

    # The revocation of the issuers' own certificates, where one names a CRL distribution point (crl.py).
    def points_full(owner: str) -> None:
        party, _, entry = owner.partition("|")
        tell(alerts.event, f"revocation_points_full:{entry}", None if party == "-" else party)

    revocations = Revocations(store, fetch_crl or fetch_crl_listed, points_full, settings.crl_age_most)

    def chains_of(party: str | None) -> Any:
        """The revocation check of a session's party: its points are looked after for that party's entries."""
        return lambda chain, anchors, now, entry: revocations.state(chain, anchors, now, f"{party or '-'}|{entry}")

    def revocation_try_again(now: float) -> list[tuple[str, str | None, bool]]:
        """The rule revocation_try_again:<entry>, for each party's issuer entry, holding while a distribution point
        of its chains cannot say that a certificate is not revoked (crl.failing): every card of it is try_again.
        It is a flag for the operator (alerts, and /ready on the loopback), and readiness stays as it is: a point is
        learned from a card's chain, so a holder of any card of a listed CA could make one named by an unreachable
        host count; a readiness it could turn off would let a stranger turn a party's tills off."""
        rules = []
        for owner, bad in revocations.failing(now).items():
            party, _, entry = owner.partition("|")
            rules.append((f"revocation_try_again:{entry or party}", None if party == "-" or not entry else party, bad))
        return rules

    app.state.revocations = revocations
    statuses = Statuses(
        store,
        fetch_list or fetch_listed,
        wanted_lists,
        on_list,
        revocations.state,
        fetch_cwt_list or fetch_cwt_listed,
        everyone,
        fetch_vc_list or fetch_vc_listed,
    )
    app.state.statuses = statuses  # the verified status lists, for an operator's tools and the tests
    app.state.parties = parties
    if isinstance(parties, Parties):
        # A key the node saw sign a list is no card key of any entry, from the next look at the file (parties.load).
        parties.remember_from(lambda: ListKeys.seen_keys(store))
    app.state.alerts = alerts

    async def unexpected(exc: BaseException) -> None:
        """What an error of ours that nothing else handled leaves: one line (its type and place, never its message
        nor anything of the request), and the event internal_error, which holds ten minutes after the last one, so
        a flood of them is one alert. The line itself, said again, is counted (watch.Lines)."""
        log(f"an error of ours answered a request with 500 ({where(exc)})", keep=True)
        await run_in_threadpool(tell, alerts.event, "internal_error")

    app.add_middleware(Unexpected, said=unexpected)
    # The listener's refusals by the second, for each area and the whole (`all`): Bounded's gauge, which the look
    # reads (area_full, listener_full).
    refusals: dict[str, dict[int, int]] = {}
    probe_sessions: dict[str, float] = {}  # sessions the probe's signed calls made here, and until when (monotonic)
    # area_full, listener_full: told since, full at the last look, the episodes after the first, when the last
    # episode ended, the last refusal
    spells: dict[str, dict[str, float]] = {}
    probe_statement_public: Any = None  # the probe's statement key (its public half): none set, none is taken
    if settings.probe_statement_key is not None:
        try:
            held_key = serialization.load_pem_public_key(settings.probe_statement_key.read_bytes())
            if not isinstance(held_key, ec.EllipticCurvePublicKey) or not isinstance(held_key.curve, ec.SECP256R1):
                raise ValueError("not an EC P-256 key")
            probe_statement_public = held_key
        except (OSError, ValueError) as exc:
            log(f"VERIFIER_PROBE_STATEMENT_KEY does not read as the probe's EC P-256 public key "
                f"({type(exc).__name__}): the second host's statements are refused", keep=True)  # fmt: skip

    def verified_credential(kind: str, area: str, value: str) -> bool:
        """Whether a credential is one that would be taken (for its own in-flight count, Bounded): a party key of
        that party (an API key or an audit key: a digest's lookup), or the cookie of an enrolled, unblocked till of
        the area's party (the probe's host: the probe's own till), a session of the probe's that one of its signed
        calls made (in this process's memory), or a live session of the area's party (`live`: its row, unended, within
        its lifetime; no session is opened). Nothing is counted, logged or stored here. It may read the
        store: Bounded calls it in a worker thread, never on the event loop (R9 of the third attack)."""
        if kind == "key":
            if parties is None or not ID.fullmatch(area):
                return False
            return parties.authenticate(area, value, audit=True) is not None
        if kind == "session":  # (a session one of the probe's signed calls made: its wallet's calls on its host)
            return probe_sessions.get(value, 0.0) > time.monotonic()
        if kind == "live":  # (a live session of the host's party: its wallet's fetch or post, N3 of the fifth attack)
            row = store.get("session", value) if SESSION_ID.fullmatch(value) else None
            return (
                isinstance(row, dict)
                and row.get("party") == area
                and time.time() - float(row.get("created", 0.0)) <= SESSION_TTL
                and store.get("ended", value) is None
            )
        if kind == "till" and applied is not None and SECRET.fullmatch(value):
            till = applied.tills.get(token_hash(value)) or {}
            party = PROBE if area == "probe" else area
            return till.get("party") == party and store.get("tillblock", str(till.get("id"))) is None
        return False

    # Outside every other: requests in flight, counted before any body is read (Bounded). The probe's host has a
    # bound of its own, apart from the whole listener's.
    app.add_middleware(
        Bounded,
        most=settings.in_flight_most,
        probe_host=f"{PROBE}.{settings.domain}" if pilot else "",
        domain=settings.domain or "",
        api_host=settings.host if pilot else "",
        verify=verified_credential,
        gauge=refusals,
        stated=lambda header, host, path: statement_holds(probe_statement_public, header, host, path, time.time()),
        known=lambda: parties.current() if parties is not None else (),
    )
    # The probe's presentations that ended with no verdict, since its last signed call: in this process's memory, so
    # that the count never depends on the store working (finding 15 of the third trial). The pilot runs one worker.
    probe_round = {"errors": 0}
    probe_round_lock = threading.Lock()

    def probe_ended(scope: Scope, status: int) -> None:
        """One presentation of the probe's that ended in an error (an error of ours, a store that failed, a refusal
        for a bound, a body not in time) is counted: a code its signed call asked for, a poll of its, a fetch or a
        post of its wallet's on a session such a call made. Any other request, and a refusal of a malformed call,
        counts for nothing here."""
        if status < 500 and status not in (408, 429):
            return
        path = str(scope.get("path", ""))
        named = SESSION_PATH.fullmatch(path)
        held = scope.get(PRESENTED)
        ours = (named is not None and named[1] is not None and named[1] in probe_sessions) or (
            isinstance(held, Carried) and held.signed and path in ("/till/sessions", "/till/poll")
        )
        if ours:
            with probe_round_lock:
                probe_round["errors"] += 1

    # Outside Bounded too: a refusal of its own is how a request ended.
    app.add_middleware(Ended, ended=probe_ended)

    @app.exception_handler(StarletteHTTPException)
    async def refused(request: Request, exc: StarletteHTTPException) -> Response:
        """A refusal as every route gives it: a path no route has, and a method a route does not take, answer the
        same 404 as a route that refused, so the answers do not map which routes exist."""
        if exc.status_code in (404, 405):
            detail = "not found" if exc.detail in ("Not Found", "Method Not Allowed") else exc.detail
            return JSONResponse({"detail": detail}, status_code=404)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    boot_grace = [0.0]  # until when (monotonic) clock_unsynchronised is not told: the grace after a boot of the host

    def clock_ok() -> bool:
        """Whether the clock may be trusted: only a clock known to be unsynchronised says no."""
        return clock_synchronised(settings.clock_file) is not False

    def deployment_ready() -> bool:
        """The parties file is loaded (a pilot deployment always holds an applied set) and the clock is
        synchronised."""
        try:
            if parties is not None:
                parties.current()
        except PartiesError:
            return False
        return clock_ok()

    def entry_ready(party: Party, query: Query, entry: IssuerEntry, now: float) -> bool:
        """Whether a credential of this issuer entry can be judged for this query: every list of the entry has a
        copy that is fresh for the query, or stopped being fresh less than a minute ago."""
        for uri in entry.lists:
            until = statuses.fresh_until((party.id, entry.id, uri), entry, query.max_status_age, now)
            if until is None or now > until:
                return False
        return True

    def query_ready(party: Party, query: Query, now: float) -> bool:
        """Whether a presentation for this query can be judged: at least one issuer entry it names has a fresh
        copy of every one of its lists (entry_ready). One issuer whose lists cannot be read (a country's status
        service that is down, a list that came unsigned) leaves the query open for the holders of every other
        issuer's credentials; a credential of that one issuer is then answered try_again, never accepted, as a list
        that goes stale during a session always was (check.judge). With no entry that can be judged, nothing is
        asked of a wallet at all. At a start an entry is not ready until its lists are fresh, which the copies the
        store kept can satisfy at once (they get no such minute)."""
        entries = party.accepted_by(query)
        if entries is None:
            return False
        return any(entry_ready(party, query, entry, now) for entry in entries)

    def issuers_waiting(party: Party, query: Query, now: float) -> list[str]:
        """The ids of the query's issuer entries whose credentials cannot be judged now (entry_ready), for the
        party's own page: whose holders are answered try_again until their issuer's lists are read again."""
        entries = party.accepted_by(query) or []
        return [entry.id for entry in entries if not entry_ready(party, query, entry, now)]

    me = secrets.token_hex(8)  # this process, where several share a store
    born = time.time()

    def my_look(now: float) -> bool:
        """Whether this process is the one that judges the rules now, and if so for LOOK_LEASE seconds more. What
        a rule is judged from is partly in a process's own memory (its sweeper, its copies, the sessions it saw):
        two processes writing one row would start and stop a rule against each other. One holds the look, and
        another takes it when that one stops. A lease that does not read, or that runs further ahead than a lease
        can (its holder's clock was wrong), is free."""
        with store.atomic():
            held = store.get("alertlook", "holder")
            try:
                until = float(held["until"]) if isinstance(held, dict) and held.get("by") != me else 0.0
            except (KeyError, TypeError, ValueError):
                until = 0.0
            if now < until <= now + LOOK_LEASE:
                return False
            store.put("alertlook", "holder", {"by": me, "until": now + LOOK_LEASE}, None)
            return True

    def look(now: float | None = None) -> None:
        """What the verifier checks of itself every LOOK seconds, and tells the operator when it starts and stops:
        its clock, its sweeper, its parties file, its disk, each party's failure share, lists that are down or
        grow old, and the dates on which the certificates it depends on end. Then what is due is sent. A rule that
        cannot be judged is logged, is left as it was, and stops no other, nor the sending. (The sweeper and the
        failure share are this process's own: where several share a store, the one that looks tells of its own.)"""
        given, now = now, time.time() if now is None else now
        # The record's period, in the background: never before the API serves, never holding it up. Whichever
        # process looks (each batch is one transaction, and two that run it at once only share the work).
        with contextlib.suppress(Exception):  # (a store that fails now: the next look starts it)
            rekeep_soon()
        if not my_look(now):
            return
        seen: set[str] = set()
        complete: set[tuple[str, str]] = set()  # the kinds of rule every one of which this look judged

        def judged(rule: str, party_id: str | None, holds: bool, more: int = 0) -> None:
            alerts.hold(rule, party_id, holds, now, more=more)
            seen.add(f"{rule}|{party_id or '-'}")

        told_now: list[set[str]] = []

        def refused_at(names: list[str]) -> float | None:
            """The clock's time of the last refusal the gauge holds of these areas (by the second), if any."""
            seconds = [second for name in names for second in (refusals.get(name) or {})]
            return None if not seconds else now - (time.monotonic() - max(seconds))

        def spelled(rule: str, party_id: str | None, is_full: bool, last: float | None = None) -> None:
            """area_full and listener_full: told at its first episode, and held FULL_HOLD seconds from then however
            often the area fills and empties meanwhile (F6 of the fourth attack: an outsider made it start and end
            every 45 s); the episodes after the first are counted into its stop (`more <n>`). Inside the hour an
            episode that begins AGAIN_QUIET seconds or more after the last one ended is told once, `again ... more
            <n>`, and the rule's row says whether the area is full now, the episodes and the last refusal (`last`,
            the clock's time), which `alerts` lists (N2 of the fifth attack: the hold hid a second attack)."""
            key = f"{rule}|{party_id or '-'}"
            if not told_now:
                told_now.append(alerts.held())
            state = spells.get(key)
            if state is None and key in told_now[0]:  # (told before this process looked: held an hour from now)
                state = spells[key] = {"since": now, "was": float(is_full), "more": 0.0, "quiet": now, "last": 0.0}
            if state is None:
                if is_full:
                    spells[key] = state = {"since": now, "was": 1.0, "more": 0.0, "quiet": now, "last": 0.0}
                judged(rule, party_id, is_full)
                if state is not None:
                    state["last"] = last or now
                    alerts.note(rule, party_id, {"full": True, "episodes": 1, "last": float(int(state["last"]))})
                return
            begun = is_full and not state["was"]
            if begun and now - state["quiet"] >= AGAIN_QUIET and now - state["since"] < FULL_HOLD:
                alerts.again(rule, party_id, now, more=int(state["more"]) + 1)
            if state["was"] and not is_full:
                state["quiet"] = now
            state["more"] += float(begun)
            state["was"] = float(is_full)
            state["last"] = max(state["last"], last or (now if is_full else 0.0))
            if is_full or now - state["since"] < FULL_HOLD:
                judged(rule, party_id, True)
                said = {"full": is_full, "episodes": int(state["more"]) + 1, "last": float(int(state["last"]))}
                alerts.note(rule, party_id, said)
                return
            del spells[key]
            judged(rule, party_id, False, more=int(state["more"]))

        def each(kind: str, rules: list[tuple[str, str | None, bool]], within: str = "") -> None:
            """Judge each rule by itself; the kind (the rules that begin with it and hold `within`) is complete
            only if none failed."""
            whole = True
            for rule, party_id, holds in rules:
                try:
                    judged(rule, party_id, holds)
                except Exception as exc:  # noqa: BLE001
                    whole = False
                    log(f"an alert rule could not be judged ({where(exc)})")
            if whole:
                complete.add((kind, within))

        def pilot_own() -> None:
            """What only a pilot deployment has: a set that verified only under the master secret before this one
            (its rotation was cut short), and the dates that can stop a party or the whole deployment."""
            if applied is None:
                return
            judged("applied_set_under_previous_master", None, applied.previous_master)
            # The probe asks for a code every minute: three minutes without one, and the probe is down, or nothing
            # from outside reaches this node, or the party probe is not ready and gets no code. (Only where that
            # party exists; counted from this process's start until the probe has come once.)
            seen_at = store.get("probe", "seen")
            last_probe = max(float(seen_at) if isinstance(seen_at, int | float) else 0.0, born)
            judged("no_probe_session", None, PROBE in applied.current() and now - last_probe > NO_PROBE)
            # A party held without its key (a certificate load was cut short): told until the load is run again.
            each("slot_key_unusable", [("slot_key_unusable", p, p in applied.unusable) for p in applied.current()])
            # A live party with neither an API key nor an audit key (applied before apply refused that): it cannot
            # pull its record nor hold its switch. Told from the first look, and named by `alerts`, until a key is
            # given and applied.
            keyless: list[tuple[str, str | None, bool]] = [
                ("party_without_key", p.id, settings.env == "live" and not p.keys_sha256 and not p.audit_sha256)
                for p in applied.current().values()
                if p.id != PROBE
            ]
            each("party_without_key", keyless)
            rules: list[tuple[str, str | None, bool]] = []
            ends: list[tuple[str, str | None, float]] = []
            for party in applied.current().values():
                slot = min(cert.not_valid_after_utc for cert in party.pilot.chain).timestamp()
                ends += [("slot_certificate", party.id, slot), ("party_until", party.id, party.pilot.ends())]
            if settings.pilot_root is not None:
                try:
                    root = x509.load_pem_x509_certificates(settings.pilot_root.read_bytes())[0]
                    ends.append(("pilot_root", None, root.not_valid_after_utc.timestamp()))
                    judged("pilot_root_unreadable", None, False)
                except (OSError, ValueError, IndexError):
                    # Its date cannot be watched: said by a rule of its own, and the other dates are watched still.
                    judged("pilot_root_unreadable", None, True)
            if settings.domain_expires is not None:
                after = dt.datetime.combine(settings.domain_expires, dt.time(), dt.UTC).timestamp()
                ends.append(("domain_registration", None, after))
            for what, party_id, at in ends:
                for days in BOARD_DAYS:
                    rules.append((f"expires_in_{days}_days:deployment_{what}", party_id, days_left(at, now) <= days))
            each("expires_in_", rules, ":deployment_")

        def own() -> None:
            def disk_low() -> bool:
                disk = shutil.disk_usage(settings.data)
                return disk.total > 0 and disk.free / disk.total < DISK_LEAST

            for rule, holds in (
                # (not within the grace after a boot of the host: trials-2, about 30 s of it at every boot)
                ("clock_unsynchronised", lambda: not clock_ok() and time.monotonic() >= boot_grace[0]),
                # The whole public listener has refused calls (503 busy) over LISTENER_FULL_AFTER seconds or more of
                # the last FULL_WINDOW: the node is held full from outside (Bounded's gauge, `full`).
                ("listener_full", lambda: full(refusals.get("all"), time.monotonic())),
                ("sweep_stalled", lambda: now - swept[0] > SWEEP_STALLED),
                ("disk_low", disk_low),
            ):
                try:
                    if rule == "listener_full":
                        spelled(rule, None, holds(), refused_at(["all"]))
                    else:
                        judged(rule, None, holds())
                except Exception as exc:  # noqa: BLE001
                    log(f"an alert rule could not be judged ({where(exc)})")

        def by_party() -> None:
            each("failure_share_high", [("failure_share_high", p, high) for p, high in shares.high(now).items()])
            if now - born < SHARE_WINDOW:
                # Too soon after this process started to say that a party's sessions no longer fail: what was
                # said before the start stands until a whole window has been seen.
                complete.discard(("failure_share_high", ""))

        def areas(current: dict[str, Party]) -> None:
            # An area of the listener held full (Bounded's gauge, by the rule `full`): a party's API path or its
            # host, the probe's host, or the API's own routes (party -). Told to the operator, naming the party, from
            # the start of the episode to its end (R3 of the third attack: one party's refusals raised nothing).
            moment = time.monotonic()
            names: dict[str, str | None] = {"-": None, "probe": PROBE}
            names |= {f"{kind}:{party_id}": party_id for party_id in current for kind in ("api", "host")}
            held: dict[str | None, bool] = {}
            for name, party_id in names.items():
                held[party_id] = held.get(party_id, False) or full(refusals.get(name), moment)
            whole = True
            for party_id, holds in held.items():
                try:
                    of = [name for name, owner in names.items() if owner == party_id]
                    spelled("area_full", party_id, holds, refused_at(of))
                except Exception as exc:  # noqa: BLE001
                    whole = False
                    log(f"an alert rule could not be judged ({where(exc)})")
            if whole:
                complete.add(("area_full", ""))

        def lists() -> None:
            known = {key: down for key, down in statuses.down().items() if down is not None}
            unknown = [key for key, down in statuses.down().items() if down is None]
            each("status_list_down:", [(list_rule("down", key), key[0], down) for key, down in known.items()])
            for key in unknown:  # not known yet since the start: left as it was
                seen.add(f"{list_rule('down', key)}|{key[0]}")
            each("status_list_old:", [(list_rule("old", k), k[0], old) for k, old in statuses.aging(now).items()])
            # The CRL distribution points the issuers' certificates name: one that has not refreshed through its
            # retries is down, for the whole deployment (several parties may trust one CA).
            points = revocations.down()
            each("revocation_list_down:", [(rule, None, down) for rule, down in points.items() if down is not None])
            for rule, down in points.items():
                if down is None:
                    seen.add(f"{rule}|-")
            each("revocation_list_unusable:", [(rule, None, bad) for rule, bad in revocations.unusable().items()])
            each("revocation_list_old:", [(rule, None, aged) for rule, aged in revocations.old().items()])
            for what in ("scope", "rolled_back"):  # a CRL of a scope not for its point, and one that goes back
                each(f"revocation_list_{what}:", [(r, None, bad) for r, bad in revocations.troubled(what).items()])
            # A party's issuer entry one of whose points cannot say now that a certificate is not revoked: its
            # cards are try_again. A flag for the operator, not a readiness (revocation_try_again(), below).
            each("revocation_try_again:", revocation_try_again(now))

        def board(current: dict[str, Party]) -> None:
            rules: list[tuple[str, str | None, bool]] = []
            for party in current.values():
                for entry in party.issuers.values():
                    ends = {"issuer_root": min(root.not_valid_after_utc for root in entry.anchors).timestamp()}
                    if entry.status_anchors:  # the root its status lists are signed under, where it is another
                        ends["status_root"] = min(r.not_valid_after_utc for r in entry.status_anchors).timestamp()
                    row = store.get("issuercert", f"{party.id}|{entry.id}")
                    for name, at in row.items() if isinstance(row, dict) else ():
                        if isinstance(at, int | float):
                            ends[f"issuer_{name}_certificate"] = float(at)
                    for what, at in ends.items():
                        for days in BOARD_DAYS:
                            rule = f"expires_in_{days}_days:{what}:{entry.id}"
                            rules.append((rule, party.id, days_left(at, now) <= days))
            each("expires_in_", rules, ":issuer_")

        def guarded() -> None:
            judge_guard(now)
            try:
                signals_more(now)
            except Exception as exc:  # noqa: BLE001 - said at the next look
                log(f"the hour's further signals could not be told ({where(exc)})")

        def gone() -> None:
            # A rule about a party, a list or a certificate that this look did not meet (it was taken out, or the
            # process that knew of it was restarted) stops; but only of a kind this look judged in full, so that a
            # rule nobody could judge just now is left as it was.
            for held in alerts.held():
                rule, _, party_id = held.rpartition("|")
                judged_in_full = any(rule.startswith(kind) and within in rule for kind, within in complete)
                if judged_in_full and held not in seen:
                    alerts.hold(rule, None if party_id == "-" else party_id, False, now)

        try:
            loaded: dict[str, Party] | None = parties.current() if parties is not None else {}
        except PartiesError:
            loaded = None
        jobs: list[Callable[[], None]] = [own, lambda: judged("configuration_not_loading", None, loaded is None)]
        jobs.append(guarded)
        if loaded is not None:  # what depends on the parties file is left as it was until the file loads again
            current = loaded
            jobs += [by_party, lists, lambda: board(current), lambda: areas(current), pilot_own, gone]
        try:
            for job in jobs:
                try:
                    job()
                except Exception as exc:  # noqa: BLE001
                    log(f"an alert rule could not be judged ({where(exc)})")
        finally:
            # The sending goes on only while the look is this process's, which each rule's turn renews.
            alerts.run(given, lambda: my_look(time.time() if given is None else given))
            try:
                deliver_notices(lambda: my_look(time.time() if given is None else given))
            except Exception as exc:  # noqa: BLE001 - what is left is sent at the next look
                log(f"the service's own lines could not be sent ({where(exc)})")

    app.state.look = look

    def customer_channels() -> None:
        """Read the customer channels of the alerts file again (the signal the commands send), and answer each
        `alerts test <party>` the operator asked for: the test line from this very process, to each channel of the
        party, and whether each took it, kept for the command to read. A test that passes means this process can
        deliver to that channel."""
        nonlocal hooks
        if settings.alerts_file is not None:
            try:
                fresh = load_customers(settings.alerts_file)
            except ConfigError as exc:
                log(f"the customer channels were not read again, and those held stay ({exc})")
            else:
                # Never empty in between: the customer worker reads it meanwhile.
                customers.update(fresh)
                for gone in [party for party in customers if party not in fresh]:
                    customers.pop(gone, None)
                every = channels + [channel for held in customers.values() for channel in held]
                hooks = Fetcher({urlsplit(channel.url).hostname or "" for channel in every})
                try:
                    channels_seen(time.time())  # a party whose channels changed is told, at the former and the new
                except Exception as exc:  # noqa: BLE001 - seen at the next signal or start
                    log(f"the customer channels could not be compared with the last ones ({where(exc)})", keep=True)
        # The test line takes the party's next number like any line and waits its turn in the queue (a later number
        # is never sent before an earlier one); the customer worker answers the command once it has tried it.
        for party, asked in store.items("customertest"):
            if not isinstance(asked, dict) or "taken" in asked or asked.get("queued"):
                continue
            now = time.time()
            with store.atomic():
                guard_caught_up(store, party)  # (after the lines that wait: the record's order is the order said)
                line = numbered(store, party, f"test {party} {stamp(now)}")
                number = store.incr("noticenumber", "next", None)
                store.put("notice", f"{party}|{number:012d}", {"line": line, "at": now, "test": True}, 2 * NOTICE_KEEP)
                store.put("customertest", party, dict(asked) | {"queued": True}, 300)
        if not customer_job or customer_job[0].done():
            customer_job[:] = [customer_pool.submit(customer_round)]

    reloading = threading.Lock()

    def reload() -> bool:
        """Read the applied set and the keys again, as a command asked (SIGHUP). The new set is taken whole, with
        its keys, only if all of it holds; otherwise what was held stays, and the operator is told, whatever the
        reason the set could not be read. One at a time: each signal starts a thread of its own, and two that
        overlap wait for each other (the customer channels are replaced while the other reads them)."""
        with reloading:
            return reload_once()

    def reload_once() -> bool:
        mark = settings.data / "alert-test"
        if mark.exists():  # the operator's `alerts test`: one line to every channel, ended a minute later
            try:
                mark.unlink()
            except OSError as exc:  # a mark that stays would be read as asked again at every reload
                log(f"a test alert was asked for and its mark could not be taken away ({type(exc).__name__})")
            else:
                log("a test alert was asked for by the operator")
                tell(alerts.event, "test_alert", None, TEST_ALERT_HOLDS)
        customer_channels()
        if applied is None:
            return False
        try:
            applied.reload()
            generation, keyring = applied.custody.master()
            if generation != sessions.generation:  # the master secret was rotated: rows are sealed under the new one
                held = channels_opened()
                sessions.rekey(keyring, generation)
                channel_keys[:] = [keyring, *channel_keys[:1]]
                channels_resealed(held)
        except Exception as exc:  # noqa: BLE001 - a set nobody foresaw is a set that is not taken
            said = str(exc) if isinstance(exc, AppliedError) else where(exc)
            log(f"the applied set was not taken, and the one held stays: {said}")
            tell(occurred, "applied_set_not_taken")  # each occurrence, not the alert's edge
            return False
        log(f"applied set of generation {applied.generation} taken")
        return True

    app.state.reload = reload
    app.state.applied = applied

    def serve_counters(port: int) -> http.server.ThreadingHTTPServer:
        """Every party's counters as text, one `party month counter value` a line, on 127.0.0.1 only; and at
        /ready, the deployment's readiness with what only the operator is told (readiness()), as JSON."""

        class Counters(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def send_response(self, code: int, message: str | None = None) -> None:
                # No Server header: the listener does not say what it runs on.
                self.send_response_only(code, message)
                self.send_header("Date", self.date_time_string())

            def do_GET(self) -> None:
                if self.path == "/ready":
                    body, kind = json.dumps(readiness()).encode(), "application/json"
                else:
                    lines = [f"{key.replace('|', ' ')} {int(value)}" for key, value in sorted(store.items("usage"))]
                    body, kind = ("\n".join(lines) + "\n").encode(), "text/plain; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Counters)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, name="counters", daemon=True).start()
        return server

    app.state.serve_counters = serve_counters

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        """200 while the process serves."""
        return JSONResponse({"ok": True}, headers=NO_STORE)

    def readiness() -> dict[str, Any]:
        """Whether the deployment is ready, with what only the operator is told: how many alert messages have not
        reached every channel, and the generation of the applied set. Asked on the loopback port (the counters'
        listener, /ready) and by the operator's commands, never on a public name: that the alerts are not getting
        through is the moment someone outside would wait for."""
        told: dict[str, Any] = {"ready": deployment_ready(), "undelivered": alerts.undelivered()}
        told["stopped"] = halted()
        # The issuer entries (`party|entry`) whose cards are try_again for a distribution point (revocation_try_
        # again): said, and the readiness is not turned off for them.
        told["revocation_try_again"] = sorted(owner for owner, bad in revocations.failing(time.time()).items() if bad)
        if applied is not None:
            told["generation"] = applied.generation
        return told

    app.state.readiness = readiness

    @app.get("/readyz")
    def readyz(request: Request) -> JSONResponse:
        """Whether the deployment is ready, and nothing more: the details are the operator's (readiness()). On a
        party's host of a pilot deployment: whether that party is ready. In the demo's mode a party reads its own
        queries' readiness with its key (GET /v1/parties/{party})."""
        ready = deployment_ready()
        if applied is not None and not api_here(request):
            # On a party's host: whether that party is ready, which is every one of its queries.
            party = applied.current().get(host_of(request).removesuffix(f".{settings.domain}"))
            if party is None or not served_here(request, party.id):
                raise HTTPException(404, "not found")
            now = time.time()
            whole = ready and live(party, now) and all(query_ready(party, q, now) for q in party.queries.values())
            whole = whole and not suspended(party.id)
            return JSONResponse({"ready": whole}, status_code=200 if whole else 503, headers=NO_STORE)
        return JSONResponse({"ready": ready}, status_code=200 if ready else 503, headers=NO_STORE)

    def stored_path(step: Any) -> claim_paths.Path:
        """A path as a session stores it (a list), or a name (a session begun before paths)."""
        return tuple(step) if isinstance(step, list) else (step,)

    def options_of(session: Session) -> list[dict[str, Any]]:
        """What a session asks, one query each: its one query, or every query of the choice it was started for."""
        asks = session.asks or {}
        return list(asks["any_of"]) if "any_of" in asks else [asks]

    def card_ids(session: Session) -> list[str]:
        """The ids of the credentials a session's request asks for, in the order of options_of: card for a session
        of one query (as every request before choices named it), card1, card2 and so on for a choice's."""
        if session.asks is None or "any_of" not in session.asks:
            return ["card"]
        return [f"card{number}" for number in range(1, len(session.asks["any_of"]) + 1)]

    def asked_all(session: Session) -> list[tuple[Party, Query, list[IssuerEntry]]] | None:
        """asked, for every query the session asks (options_of); None when the party no longer stands behind any
        one of them: the request a wallet was shown offered them all."""
        if session.party is None or session.asks is None or parties is None:
            return None
        found = [asked_one(session.party, asks) for asks in options_of(session)]
        return None if any(one is None for one in found) else [one for one in found if one is not None]

    def asked(session: Session, pick: int = 0) -> tuple[Party, Query, list[IssuerEntry]] | None:
        """The party a session is for, as the parties file says now, the query as it was when the session began
        (of a choice's queries, the one at pick), and the issuer entries that query accepts; None when the party
        is gone, is no longer registered for everything the session asks, or no longer holds one of those entries
        for that type."""
        found = asked_all(session)
        return None if found is None else found[pick]

    def asked_one(party_id: str, asks: dict[str, Any]) -> tuple[Party, Query, list[IssuerEntry]] | None:
        try:
            party = parties.current().get(party_id) if parties is not None else None
        except PartiesError:
            return None
        path = stored_path
        equal = asks["equal"]
        query = Query(
            asks["id"],
            asks["vct"],
            tuple(path(step) for step in asks["claims"]),
            tuple((path(k), v) for k, v in (equal.items() if isinstance(equal, dict) else equal)),
            tuple(path(step) for step in asks["dates"]),
            tuple(asks.get("issuers", ())),
            int(asks.get("max_status_age", 0)),
            tuple(path(step) for step in asks.get("till_display", ())),
            str(asks.get("format", "dc+sd-jwt")),
            str(asks.get("namespace", "")),
            tuple((path(step), str(kind)) for step, kind in asks.get("value_types", ())),
            tuple(tuple(str(kind) for kind in held) for held in asks.get("type_values", ())),
            asks.get("live_status") is True,
        )
        if party is None:
            return None
        entries = party.accepted_by(query)
        # The rule apply holds a query to (parties.unregistered: a PID's claims by typed entries alone), held again
        # at every answer: a session opened before a registration was withdrawn is over.
        if entries is None or unregistered(party.registered, query.format, query.vct, query.claims, entries)[0]:
            return None
        return (party, query, entries) if entries is not None else None

    def gone(session: Session) -> bool:
        """Whether the session's party no longer stands behind what it asked: the session is then treated as ended."""
        return session.party is not None and asked_all(session) is None

    Known = tuple[Party, Query, list[IssuerEntry]]

    def request_object(session: Session, known: Known | list[Known] | None = None) -> str:
        """The request object, built and signed once, when the session begins (Sessions.new). known is the party,
        the query and its issuer entries as the start call read them (for a choice, those of each of its queries):
        the request is then made from that one reading, whatever a reload does meanwhile. A choice's request asks
        for one credential of each of its queries and says, in credential_sets, that any one of them answers it
        (OpenID4VP 1.0 §6.2)."""
        party = None
        found: list[Known] | None = None
        if session.party is not None:
            found = ([known] if isinstance(known, tuple) else known) or asked_all(session)
            if found is None:
                raise HTTPException(400, "this request is over")
            party = found[0][0]
        name = party.name if party is not None else DEMO_NAME
        _, sent, sign, base = identity(party)
        _, with_draft_fields = profile(party)
        ids = card_ids(session)
        cards = [card_of(session, one, ids[number]) for number, one in enumerate(found or [None])]
        formats = {one[1].format for one in found or []}
        dcql: dict[str, Any] = {"credentials": cards}
        if len(cards) > 1:
            dcql["credential_sets"] = [{"options": [[card["id"]] for card in cards]}]
        metadata: dict[str, Any] = {
            "jwks": {
                "keys": [
                    {
                        **jwk_from_public_key(session.key.public_key()),
                        "use": "enc",
                        "alg": "ECDH-ES",
                        "kid": session.kid,
                    }
                ]
            },
            "encrypted_response_enc_values_supported": ["A128GCM", "A256GCM"],
            "vp_formats_supported": {
                "dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"]},
                # OpenID4VP 1.0 B.2.2: COSE algorithm identifiers for issuerAuth and deviceAuth (mdoc.ALGORITHMS).
                MDOC: {
                    "issuerauth_alg_values": list(mdoc.ALGORITHMS),
                    "deviceauth_alg_values": list(mdoc.DEVICE_ALGORITHMS),  # signatures only: no MAC is taken
                },
            },
            "client_name": name,
        }
        if jwtvc.FORMAT in formats:
            # Advertised only to a wallet asked for one (B.1.3.1.1): the algorithms taken for the issuer's and the
            # holder's signatures.
            metadata["vp_formats_supported"][jwtvc.FORMAT] = {"alg_values": list(jwtvc.ALGORITHMS)}
        if with_draft_fields:
            # What wallets that follow the drafts before 1.0 read.
            metadata["authorization_encrypted_response_alg"] = "ECDH-ES"
            metadata["authorization_encrypted_response_enc"] = "A128GCM"
        payload = {
            "iss": session.client_id,
            "aud": "https://self-issued.me/v2",
            "iat": int(session.created),
            "exp": int(session.created) + SESSION_TTL,
            "client_id": session.client_id,
            "response_type": "vp_token",
            "response_mode": "direct_post.jwt",
            "response_uri": f"{base}/response/{session.id}",
            "nonce": session.nonce,
            "state": session.state,
            "dcql_query": dcql,
            "client_metadata": metadata,
        }
        return sign({"alg": "ES256", "typ": "oauth-authz-req+jwt", "x5c": sent}, payload)

    def card_of(session: Session, found: Known | None, card_id: str) -> dict[str, Any]:
        """One credential of a request's DCQL query: the demo till's own card (found None), or what one query of a
        party asks, with the roots of the issuer entries it accepts."""
        vct = settings.vct
        wanted: list[claim_paths.Path] = [(claim,) for claim in WANTED]
        anchors: Iterable[x509.Certificate] = [] if pilot else settings.current_anchors()
        party, query = None, None
        if found is not None:
            party, query = found[0], found[1]
            vct, wanted = found[1].vct, list(found[1].claims)
            anchors = [root for entry in found[2] for root in entry.anchors]
        with_authorities, _ = profile(party)
        card: dict[str, Any] = {
            "id": card_id,
            "format": "dc+sd-jwt",
            "meta": {"vct_values": [vct]},
            "claims": [{"path": list(claim)} for claim in wanted],  # claims path pointers (OpenID4VP 1.0 §7)
        }
        if query is not None and query.format == MDOC:
            # OpenID4VP 1.0 B.2.3, B.2.4: an mdoc is asked by its doctype_value, each claim by [namespace, element],
            # and nothing is kept past the verdict's sixty seconds (intent_to_retain false).
            card = {
                "id": card_id,
                "format": MDOC,
                "meta": {"doctype_value": vct},
                "claims": [{"path": list(claim), "intent_to_retain": False} for claim in wanted],
            }
        if query is not None and query.format == jwtvc.FORMAT:
            # OpenID4VP 1.0 B.1.3: a W3C credential is asked by the sets of types it must hold (type_values), each
            # claim by its path into the credential, under credentialSubject.
            card = {
                "id": card_id,
                "format": jwtvc.FORMAT,
                "meta": {"type_values": [list(held) for held in query.type_values]},
                "claims": [{"path": ["credentialSubject", *claim]} for claim in wanted],
            }
            if found is not None and any(not entry.iss.startswith("https://") for entry in found[2]):
                # An entry whose issuer signs with a pinned key has no root a wallet could match a credential by:
                # trusted_authorities would make it offer none of that issuer's.
                with_authorities = False
        authorities = authority_ids(anchors) if with_authorities else []
        if authorities:
            card["trusted_authorities"] = [{"type": "aki", "values": authorities}]
        return card

    def wallet_link(session: Session) -> str:
        base = party_origin(settings.url, f"{session.party}.{settings.domain}") if pilot else settings.url
        return (
            f"openid4vp://?client_id={quote(session.client_id, safe='')}"
            f"&request_uri={quote(f'{base}/request/{session.id}', safe='')}"
        )

    def made(session: Session) -> dict[str, Any]:
        link = wallet_link(session)
        svg = segno.make(link, error="m", micro=False).svg_inline(
            scale=1, border=4, dark="#000", light="#fff", omitsize=True, title="QR code"
        )
        return {"id": session.id, "link": link, "qr": svg}

    def known_id(session_id: str) -> str:
        """A session id as a request names it, if it has the form of one; otherwise 404, as an unknown id: nothing
        else reaches the store."""
        if not SESSION_ID.fullmatch(session_id):
            raise HTTPException(404, "unknown request")
        return session_id

    def told(session_id: str, party: str | None, secret: str | None = None, code: str | None = None) -> JSONResponse:
        """What a session's reader is told: its state while it is open, with the count of hints; once it has a
        verdict, the outcome as the state, with its code, the sentence for a screen and, when accepted, the claims.
        The same answer at every read while the verdict lasts."""
        view = sessions.read(session_id, party, secret, code=code)
        if view is None:
            raise HTTPException(404, "unknown request")
        if view["state"] == "done":
            verdict = dict(view["verdict"])
            view = {"state": verdict.pop("outcome"), **verdict}
            if "code" in view:
                view["reason"] = sentence(view["code"], *words_of(party))
        elif view["state"] in ("waiting", "fetched"):
            session = sessions.load(session_id)
            if session is not None and gone(session):
                view["state"] = "expired"
        return JSONResponse({name: value for name, value in view.items() if value is not None}, headers=NO_STORE)

    def words_of(party_id: str | None) -> tuple[str, str]:
        """The language a party's sentences are in, and its word for the place: its own in a pilot deployment."""
        held = applied.current().get(party_id) if applied is not None and party_id is not None else None
        if held is None or held.pilot is None:
            return language_of(), ""
        language = language_of(held.pilot.languages)
        return language, held.pilot.words.get(language, {}).get("place", "")

    def demo_only() -> None:
        """The demo till, its sessions and its CA are served only where the deployment asks for them
        (VERIFIER_DEMO_TILL), and never by a pilot deployment."""
        if pilot or not settings.demo_till:
            raise HTTPException(404, "not found")

    @app.get("/", response_class=HTMLResponse)
    def till_page() -> str:
        demo_only()
        return PAGE

    @app.post("/tx")
    def new_tx(request: Request) -> JSONResponse:
        demo_only()
        if halted():  # the demo till stops with the service, as every till does
            raise HTTPException(503, STOPPED)
        # A client is its network, as cunho's own limits count it: one IPv4 address, or one IPv6 /64.
        session = sessions.new(
            client_bucket(request.client.host if request.client else None), client_id=client_id, sign=request_object
        )
        return JSONResponse(made(session), headers=NO_STORE)

    @app.get("/tx/{session_id}")
    def tx_state(session_id: str) -> JSONResponse:
        demo_only()
        # A party's verdict goes to its backend alone: the id is in the QR code, which anyone nearby can read.
        return told(known_id(session_id), None)

    def party_for(party_id: str, request: Request, audit: bool = False) -> Party:
        """The party that holds the API key the request carries, or 401: a wrong key and an unknown party alike. With
        audit (the switch, the state, the record of lines), the party's audit key is taken too; anywhere else an
        audit key is answered as no key is."""
        if parties is None or not api_here(request):  # in a pilot deployment the API is on its own host only
            raise HTTPException(404, "this verifier serves no parties")
        key = presented(request).bearer or ""
        # A party id that is not of the form of one is an unknown party, compared all the same, so both take as long.
        party_id = party_id if ID.fullmatch(party_id) else ""
        try:
            party = parties.authenticate(party_id, key, audit)
        except PartiesError as exc:
            log(f"the parties file does not load: {exc}")
            raise HTTPException(503, "the verifier's configuration is being fixed") from None
        if party is None:
            stranger(request)
            raise HTTPException(401, "unknown party or key", headers={"WWW-Authenticate": "Bearer"})
        return party

    @app.post("/v1/parties/{party_id}/requests", status_code=201)
    async def party_request(party_id: str, request: Request) -> JSONResponse:
        # The store and the parties file are read in a thread: the event loop is never held by a write lock.
        party = await run_in_threadpool(party_for, party_id, request)
        # The body is read only once the key is known to be the party's, and no further than MAX_START.
        raw = await body_of(request)
        try:
            body = NewRequest.model_validate_json(bytes(raw))
        except ValidationError:
            raise HTTPException(400, 'send {"query": "<one of the party\'s queries>"}') from None
        # One of the party's queries, or one of its choices (any_of): a request a wallet answers with a credential
        # of any one of the choice's queries.
        choice = party.any_of.get(body.query)
        asking = [party.queries.get(body.query)] if choice is None else [party.queries.get(q) for q in choice.queries]
        if any(one is None for one in asking):
            raise HTTPException(400, "the party has no such query")
        queries = [one for one in asking if one is not None]
        # A same-device session sends the wallet back to one of the party's own redirect URIs, exactly as it
        # registered it; a cross-device one, to none.
        if (body.device == "same") != (body.redirect_uri is not None) or (
            body.redirect_uri is not None and body.redirect_uri not in party.redirect_uris
        ):
            raise HTTPException(400, "a same-device request names one of the party's redirect_uris, and only it")
        redirect = body.redirect_uri or ""

        # No presentation is collected for a check that cannot be made (the clock, a status list of this query), nor
        # for a party past its last day or whose certificate is outside its validity.
        def ready() -> bool:
            # A choice is ready while one of its queries is: a credential of another is answered try_again.
            now = time.time()
            return deployment_ready() and live(party, now) and any(query_ready(party, q, now) for q in queries)

        # The service stopped by itself (guard.py): no new session, whatever else holds; nor for a party that
        # suspended itself.
        if await run_in_threadpool(halted):
            raise HTTPException(503, STOPPED)
        if await run_in_threadpool(suspended, party.id):
            raise HTTPException(503, "party_suspended")
        accepted = [party.accepted_by(query) for query in queries]
        if any(entries is None for entries in accepted) or not await run_in_threadpool(ready):
            raise HTTPException(503, "not_ready")
        known = [(party, query, entries) for query, entries in zip(queries, accepted, strict=True) if entries]
        asks = dataclasses.asdict(queries[0])
        if choice is not None:
            asks = {
                "id": choice.id,
                "any_of": [dataclasses.asdict(query) for query in queries],
                "names": [[name, [list(path) for path in paths]] for name, paths in choice.names],
            }
        # The party's own number a minute, over both of its doors, with a burst of the same number.
        if not budgets.take((f"party:{party.id}", party_sessions(party.per_minute or PER_PARTY))):
            raise HTTPException(429, "too many requests")
        try:
            session = await run_in_threadpool(
                sessions.new,
                f"party:{party.id}",
                None,
                party.id,
                body.query,
                asks,
                identity(party)[0],
                lambda made_: request_object(made_, known),
                "api",
                pilot,  # a pilot session has one reader: whoever holds the handle returned here, once
                redirect=redirect,
            )
        except BaseException:
            budgets.give(f"party:{party.id}")  # no session was made (600 open, a store that failed): nothing is spent
            raise
        answer = {**made(session), "expires_at": int(session.created) + SESSION_TTL, "device": body.device}
        if redirect:
            del answer["qr"]  # the link is opened on the phone itself: a code for another device is not offered
        if session.secret:
            answer["handle"] = session.secret
        return JSONResponse(answer, status_code=201, headers=NO_STORE)

    def secret_of(request: Request, header: str) -> str | None:
        """A capability the reader presents in a header (Request-Handle, Response-Code): None without one, and one
        not of the form of one is as wrong as a wrong one."""
        value = request.headers.get(header)
        return None if value is None else value if SECRET.fullmatch(value) else ""

    @app.get("/v1/parties/{party_id}/requests/{session_id}")
    def party_verdict(party_id: str, session_id: str, request: Request) -> JSONResponse:
        # In a pilot deployment the request is read with the handle its start returned (Request-Handle); a wrong
        # party, a wrong handle and an unknown id are all 404. The verdict of a same-device session is read only
        # with the response code its wallet was sent back with (Response-Code), and is otherwise 404 too.
        party = party_for(party_id, request)
        code = secret_of(request, "response-code")
        if not api_door(known_id(session_id)):  # a till's session is read by its till alone (neutral code)
            raise HTTPException(404, "unknown request")
        return told(known_id(session_id), party.id, secret_of(request, "request-handle"), code)

    def api_door(session_id: str) -> bool:
        """Whether a session is one the API started (L3 of the final attack): a till's session, live or with its
        verdict, is never read nor acknowledged through the API, whatever secret comes with the call, so that its
        real refusal code reaches nobody but the till's own neutral answer."""
        row = sessions.store.get("verdict", session_id)
        if isinstance(row, dict) and "door" in row:
            return row.get("door") == "api"
        held = sessions.load(session_id)
        return held is None or held.door == "api"

    @app.delete("/v1/parties/{party_id}/requests/{session_id}")
    def party_acknowledge(party_id: str, session_id: str, request: Request) -> Response:
        """The party has its verdict: it goes from the store at once, instead of VERDICT_KEEP seconds after."""
        party = party_for(party_id, request)
        handle, code = secret_of(request, "request-handle"), secret_of(request, "response-code")
        if not api_door(known_id(session_id)) or not sessions.acknowledge(
            known_id(session_id), party.id, handle, code=code
        ):
            raise HTTPException(404, "unknown request")
        return Response(status_code=204, headers=NO_STORE)

    @app.get("/v1/parties/{party_id}")
    def party_itself(party_id: str, request: Request) -> JSONResponse:
        """What the party may ask, as the parties file holds it now: a party's own software lists its queries from
        here, so its administrators pick one instead of typing a name."""
        party = party_for(party_id, request)
        queries = {
            # An mdoc query by its format, doctype and namespace, as the party file writes it; an SD-JWT VC's as before.
            query.id: (
                {"format": MDOC, "doctype": query.vct, "namespace": query.namespace}
                if query.format == MDOC
                else {"format": jwtvc.FORMAT, "type": query.vct, "type_values": [list(t) for t in query.type_values]}
                if query.format == jwtvc.FORMAT
                else {"vct": query.vct}
            )
            | {
                # A claim asked by name is described by its name, as before paths; any other by its path.
                "claims": [claim_paths.written(claim) for claim in query.claims],
                "equal": {claim_paths.label(claim): value for claim, value in query.equal},
                "dates": [claim_paths.written(claim) for claim in query.dates],
            }
            for query in party.queries.values()
        }
        now = time.time()
        up = deployment_ready() and live(party, now)
        ready = {query.id: up and query_ready(party, query, now) for query in party.queries.values()}
        # For each query, the issuers whose credentials are answered try_again now: their lists are not read.
        waiting = {query.id: issuers_waiting(party, query, now) for query in party.queries.values()}
        return JSONResponse(
            {
                "id": party.id,
                "name": party.name,
                "purpose": party.purpose,
                "queries": queries,
                "ready": ready,
                "issuers_waiting": waiting,
                # The issuers it accepts, as the operator recorded each (its class, its format and, where
                # recorded, its country), and for each query the ids of those it takes a credential from.
                "issuers": {
                    entry.id: {"class": entry.kind, "format": entry.format}
                    | ({"country": entry.country} if entry.country else {})
                    for entry in party.issuers.values()
                },
                "accepts": {query.id: list(query.issuers) for query in party.queries.values()},
                "callback": bool(party.callback),
                # Its choices: the queries a wallet may answer each with, the names its verdict's claims come
                # under, and whether a request for it would be taken now (one of its queries is ready).
                "any_of": {
                    choice.id: {
                        "queries": list(choice.queries),
                        "claims": [name for name, _ in choice.names],
                        "ready": any(ready[query] for query in choice.queries),
                    }
                    for choice in party.any_of.values()
                },
            },
            headers=NO_STORE,
        )

    @app.get("/v1/parties/{party_id}/usage")
    def party_usage(party_id: str, request: Request) -> JSONResponse:
        party = party_for(party_id, request)
        return JSONResponse({"months": sessions.usage.months(party.id)}, headers=NO_STORE)

    # The stop switch a party holds, with its own API key and without the operator: it suspends itself (no new
    # session for it or its tills), resumes, blocks and unblocks one of its tills (a runtime block in the store, not
    # a change of the applied set: the till is answered as a revoked one), and reads where it stands. Each change is
    # one line to the party's own channel and to the operator's (`change <what> <party> <UTC time>`) and one in the
    # operator log. Kept in the store: through restarts, not in a backup (a restored node starts stopped, and the
    # party sets it again). A key of another party, or none, is answered 404, as a party with no such switch.

    def own_party(party_id: str, request: Request) -> Party:
        """The party of the switch, the state and the record: its API key or its audit key (another key, or none:
        404). Which of the two it was is kept on the request (`request.state.key`: "api" or "audit"), for the
        switch's record of who changed it, which `party switch-reset` reads to say which key to replace."""
        try:
            party = party_for(party_id, request, audit=True)
        except HTTPException as exc:
            if exc.status_code == 401:
                raise HTTPException(404, "not found") from None
            raise
        key = presented(request).bearer or ""
        request.state.key = "api" if party.holds(key) else "audit"
        # The key by the first 8 hex digits of its digest (the party file's own): the log and switch-reset name it.
        request.state.key_id = hashlib.sha256(key.encode()).hexdigest()[:8]
        return party

    def key_of(request: Request) -> str:
        """The key own_party took: `<kind> <first 8 hex of its digest>`, kind api or audit."""
        return f"{request.state.key} {request.state.key_id}"

    def suspended(party_id: str) -> bool:
        held = store.get("partystate", party_id)
        return isinstance(held, dict) and held.get("suspended") is True

    def party_tills(party: Party) -> set[str]:
        return {str(till.get("id")) for till in (applied.tills.values() if applied is not None else []) if
                till.get("party") == party.id}  # fmt: skip

    def party_state(party: Party) -> dict[str, Any]:
        held = store.get("partystate", party.id)
        held = held if isinstance(held, dict) else {}
        blocked = sorted(till for till in party_tills(party) if store.get("tillblock", till) is not None)
        since = held.get("since")
        return {
            "suspended": held.get("suspended") is True,
            "since": stamp(since) if held.get("suspended") is True and isinstance(since, int | float) else None,
            "reason": held.get("reason") if held.get("suspended") is True else None,
            "blocked_tills": blocked,
            "last_sequence": last_number(store, party.id),
            "record": record_id(store),  # the id of this store's record of lines: another one is a restore
        }

    def party_switch(
        party: Party, what: str, change: Callable[[float], bool], limited: bool, till: str = "", key: str = "api"
    ) -> JSONResponse:
        """One change of the switch. The protective direction (suspend, block) is NEVER refused by a limit: a
        stolen key cannot spend the owner's emergency stop (M1 of the final attack). What is limited is the giving
        back (resume, unblock: limited): past PARTY_SWITCHES_HOUR of them this hour by one kind of key, a further one
        is refused (429) and the party stays suspended, or the till blocked: the safe state; so a suspend and resume
        cycle (the flood of lines) is bounded too. `party switch-reset` clears the counts with the state. A call that
        changes nothing (suspend twice) counts for nothing and says nothing. A till's change names the till, in its
        line and in the log. Which key made a change (its API key or its audit key, `<kind> <first 8 hex of its
        digest>`) is in the log line, and kept (`partykeyused`) for `party switch-reset` to name the key to replace.
        Each kind of key has its own count: the audit key's never takes from the API key's, nor the reverse."""
        now = time.time()
        kind, _, key_id = key.partition(" ")
        # Resume and unblock each have their count (N8 of the second attack: a thief's block and unblock cycles
        # spent the owner's resume), checked and counted in one transaction with the change (never one more than
        # the bound under a race); and past it, RESTORE_RESERVE more an hour, only after RESTORE_QUIET seconds with
        # no change of the party's switch: the owner's restoring of its service, after a thief's flapping stopped.
        counted = f"{party.id}|{kind}|{what}|{int(now // 3600)}"
        with store.atomic():
            if limited:
                count = int(store.get("partyswitch", counted) or 0)
                last = store.get("partyswitchlast", party.id)
                quiet = not isinstance(last, int | float) or now - float(last) >= RESTORE_QUIET
                if count >= PARTY_SWITCHES_HOUR + (RESTORE_RESERVE if quiet else 0):
                    raise HTTPException(
                        429, "too many resumptions this hour: the party stays as it is (the safe state)"
                    )
            made = change(now)
            if made:
                store.put("partyswitchlast", party.id, now, 7200)
                if limited:
                    store.incr("partyswitch", counted, 7200)
        if made:
            named = f" {till}" if till else ""
            line = f"change {what} {party.id}{named} {stamp(now)}"
            guard_tell(store, [OPERATOR, party.id], line, now)
            with store.atomic():
                used = store.get("partykeyused", party.id)
                kinds = sorted({*(used if isinstance(used, list) else []), key})
                store.put("partykeyused", party.id, kinds, None)
            by = f"its own API key {key_id}" if kind == "api" else f"its audit key {key_id}"
            with contextlib.suppress(OSError):
                operator_line(settings.data, f"party {party.id}: {what}{named} (by {by})", now)
            log(f"the party {party.id} changed its switch: {what}{named}", keep=True)
        return JSONResponse(party_state(party), headers=NO_STORE)

    async def switch_reason(request: Request) -> str | None:
        raw = await body_of(request)
        if not raw.strip():
            return None
        try:
            reason = json.loads(bytes(raw)).get("reason")
        except (ValueError, AttributeError):
            reason = ""
        if reason not in SUSPEND_REASONS:
            raise HTTPException(400, f'send nothing, or {{"reason": one of {list(SUSPEND_REASONS)}}}')
        return str(reason)

    @app.post("/v1/parties/{party_id}/suspend")
    async def party_suspend(party_id: str, request: Request) -> JSONResponse:
        party = await run_in_threadpool(own_party, party_id, request)
        reason = await switch_reason(request)

        def change(now: float) -> bool:
            if suspended(party.id):
                return False
            store.put("partystate", party.id, {"suspended": True, "since": now, "reason": reason}, None)
            return True

        return await run_in_threadpool(party_switch, party, "suspended", change, False, "", key_of(request))

    @app.post("/v1/parties/{party_id}/resume")
    async def party_resume(party_id: str, request: Request) -> JSONResponse:
        party = await run_in_threadpool(own_party, party_id, request)

        def change(now: float) -> bool:
            if not suspended(party.id):
                return False
            store.put("partystate", party.id, {"suspended": False, "since": now}, None)
            return True

        return await run_in_threadpool(party_switch, party, "resumed", change, True, "", key_of(request))

    @app.post("/v1/parties/{party_id}/tills/{till_id}/{action}")
    async def party_till_switch(party_id: str, till_id: str, action: str, request: Request) -> JSONResponse:
        party = await run_in_threadpool(own_party, party_id, request)
        if action not in ("block", "unblock") or till_id not in party_tills(party):
            raise HTTPException(404, "not found")

        def change(now: float) -> bool:
            held = store.get("tillblock", till_id) is not None
            if (action == "block") == held:
                return False
            if action == "block":
                store.put("tillblock", till_id, {"party": party.id, "at": now}, None)
            else:
                store.delete("tillblock", till_id)
            return True

        what = "till_blocked" if action == "block" else "till_unblocked"
        gives_back = action == "unblock"  # (only the giving back is limited: a block is never refused)
        return await run_in_threadpool(party_switch, party, what, change, gives_back, till_id, key_of(request))

    @app.get("/v1/parties/{party_id}/state")
    def party_state_of(party_id: str, request: Request) -> JSONResponse:
        party = own_party(party_id, request)
        # Its own limit, apart from the switch's: reading never takes from what a change may use.
        hour = int(time.time() // 3600)  # (each kind of key its own budget)
        if store.incr("partyreads", f"{party.id}|{request.state.key}|{hour}", 7200) > PARTY_READS_HOUR:
            raise HTTPException(429, "too many readings this hour")
        return JSONResponse(party_state(party), headers=NO_STORE)

    # The record of a party's lines: every line it was given (numbered, chained), in number order, whether or not a
    # channel took it, kept VERIFIER_LINES_KEPT_DAYS. The push to its channels is a notice; this is what it checks.

    def line_number(request: Request, name: str, default: int, low: int, high: int) -> int:
        """One query value, ASCII digits only, given once at most, within its bounds; 400 otherwise."""
        given = request.query_params.getlist(name)
        if not given:
            return default
        value = given[0]
        if (
            len(given) > 1
            or not (value.isascii() and value.isdigit())
            or len(value) > 12
            or not low <= int(value) <= high
        ):
            raise HTTPException(400, f"{name} must be given once, a whole number from {low} to {high}")
        return int(value)

    def kept_rows(party: str, after: int, most: int) -> list[tuple[int, Any]]:
        """Up to `most` rows of the party's record kept now, numbered above `after`, in number order: one ordered
        reading of the store's keys (Store.scan), which cannot land on a wrong row and skips any hole."""
        rows = store.scan("custlines", f"{party}|{after:012d}", most, f"{party}|~")
        return [(int(key.rpartition("|")[2]), row) for key, row in rows if key.rpartition("|")[2].isdigit()]

    def record_line(number: int, held: Any, hosts: dict[str, str]) -> dict[str, Any] | None:
        """One line of the record as served: its channels named by host where the party still has them (hosts, by
        taken_mark), null for one it no longer has."""
        line = held.get("line") if isinstance(held, dict) else None
        found = re.fullmatch(r"#([0-9]{1,12}) ([0-9a-f]{16}) (.*)", line, re.S) if isinstance(line, str) else None
        if found is None or int(found[1]) != number:
            return None
        to = held.get("to") if isinstance(held.get("to"), dict) else {}
        at = held.get("queued") if isinstance(held.get("queued"), int | float) else held.get("at")
        return {
            "sequence": number,
            "chain": found[2],
            "text": found[3],
            "line": line,
            "queued": stamp(at) if isinstance(at, int | float) else None,
            "push": held.get("push") if held.get("push") in ("taken", "dropped", "no_channel") else "waiting",
            "channels": [
                {
                    "host": hosts.get(mark.removeprefix("@")) if kept.get("former") is not True else None,
                    "taken": stamp(kept["taken"]) if isinstance(kept.get("taken"), int | float) else None,
                    "former": kept.get("former") is True,
                }
                for mark, kept in sorted(to.items())
                if isinstance(kept, dict)
            ],
        }

    @app.get("/v1/parties/{party_id}/lines")
    def party_lines(party_id: str, request: Request) -> JSONResponse:
        """The party's record, from the line after `after` (0 for its first kept), `limit` lines at most (LINES_PAGE
        unless said, LINES_PAGE_MOST at most), with its own API key (another key, or none: 404). `last_sequence` is
        the last number given; `next_after` is the `after` of the next page (the last number this page covered), and
        `more` is true while it is below `last_sequence`. `record` is the id of this store's record: another id than
        the one the party holds is a store that began anew (a restore), whose #1 is `service_stopped restored`."""
        party = own_party(party_id, request)
        after = line_number(request, "after", 0, 0, 10**12 - 1)
        limit = line_number(request, "limit", LINES_PAGE, 1, LINES_PAGE_MOST)
        # Its own limit, apart from the switch's and its state's.
        hour = int(time.time() // 3600)  # (each kind of key its own budget)
        if store.incr("partylines", f"{party.id}|{request.state.key}|{hour}", 7200) > LINES_READS_HOUR:
            raise HTTPException(429, "too many readings of the record this hour")
        last = last_number(store, party.id)
        first = kept_rows(party.id, 0, 1)
        hosts = {taken_mark(channel): urlsplit(channel.url).hostname or "" for channel in customers.get(party.id, [])}
        rows = [(number, row) for number, row in kept_rows(party.id, after, limit) if number <= last]
        lines = [made for number, row in rows if (made := record_line(number, row, hosts)) is not None]
        # The page covers every number up to its last row, or, with fewer rows than asked, up to the last given.
        covered = rows[-1][0] if len(rows) == limit else max(after, last)
        return JSONResponse(
            {
                "party": party.id,
                "record": record_id(store),
                "first_sequence": first[0][0] if first else None,
                "last_sequence": last,
                "kept_days": round(lines_kept(store) / 86400),
                "lines": lines,
                "next_after": covered,
                "more": covered < last,
            },
            headers=NO_STORE,
        )

    def till_party(request: Request) -> Party:
        """The party whose host the request came to, in a pilot deployment: the hosted till lives nowhere else."""
        if applied is None:
            raise HTTPException(404, "not found")
        host = host_of(request)
        party = applied.current().get(host.removesuffix(f".{settings.domain}"))
        if party is None or party.pilot is None or party.pilot.host != host:
            raise HTTPException(404, "not found")
        return party

    def same_origin(request: Request, party: Party) -> None:
        """A till call comes from the party's own page: SameSite=Strict alone does not stop a page on a sibling
        host name of the same domain."""
        site = request.headers.get("sec-fetch-site")
        own = party_origin(settings.url, party.pilot.host)
        if request.headers.get("origin") != own or (site is not None and site != "same-origin"):
            raise HTTPException(403, "forbidden")

    def till_of(request: Request, party: Party) -> dict[str, Any]:
        """The enrolled till whose device calls, by its cookie; 401 without one. A cookie that is neither a till's
        nor a pending enrolment's is counted, and past a few in ten minutes the operator is told: the page of a
        revoked device, or someone trying tokens."""
        assert applied is not None
        token = presented(request).till  # (of the one form the service sets: credentials, in Bounded)
        if not token:
            stranger(request)
            raise HTTPException(401, "not_enrolled")
        digest = token_hash(token)
        till = applied.tills.get(digest)
        if till is not None and till.get("party") == party.id:
            if store.get("tillblock", str(till.get("id"))) is not None:
                raise HTTPException(401, "not_enrolled")  # blocked by its own party: answered as a revoked one
            return till
        stranger(request)
        pending = any(isinstance(row, dict) and row.get("token") == digest for _, row in store.items("enrol"))
        if not pending:
            seen = len(store.items("tillunknown", f"{party.id}|"))
            if seen <= UNKNOWN_TILL_CALLS:  # one more than the rule needs is all that is ever kept
                store.put("tillunknown", f"{party.id}|{secrets.token_hex(8)}", True, UNKNOWN_TILL_WINDOW)
            if seen >= UNKNOWN_TILL_CALLS:
                tell(alerts.event, "till_cookie_unknown", party.id)
        raise HTTPException(401, "not_enrolled")

    async def body_of(request: Request) -> bytearray:
        """A small body (a start, a till's call), read no further than MAX_START. A client that hangs up before it
        has sent it all is gone: a plain 400, quietly, as for any body that is not one, never an error of ours. One
        that does not arrive whole within settings.body_seconds: 408, and the connection ends (read_within). Without a
        verified credential: UNVERIFIED_BODY_MOST bytes, within UNVERIFIED_BODY_SECONDS."""
        if presented(request).verified:
            return await read_within(request, MAX_START, settings.body_seconds)
        # A caller with no verified credential (an enrolment, a stranger): a small body, whole within a short time,
        # so that strangers who never finish theirs hold their places a moment only (R1 of the third attack).
        return await read_within(request, UNVERIFIED_BODY_MOST, min(UNVERIFIED_BODY_SECONDS, settings.body_seconds))

    async def till_body(request: Request) -> dict[str, Any]:
        raw = await body_of(request)
        request.state.raw_body = bytes(raw)  # (the very bytes a probe's statement is signed over: till_probe)
        try:
            body = strict_json(bytes(raw))
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            raise HTTPException(400, "send a JSON object")
        return body

    async def till_call(request: Request) -> tuple[Party, dict[str, Any], dict[str, Any]]:
        """Who calls, for the three calls of a till's page: the party of this host, from its own origin, with the
        cookie of one of its enrolled tills; then the body."""
        party = till_party(request)
        same_origin(request, party)
        till = await run_in_threadpool(till_of, request, party)
        return party, till, await till_body(request)

    def named(body: dict[str, Any]) -> tuple[str, str]:
        """The session a poll or an acknowledgement names, and its secret: each of the form the till was given
        it in, or the call is refused before either reaches the store."""
        session_id, secret = body.get("id"), body.get("secret")
        if not isinstance(session_id, str) or not isinstance(secret, str):
            raise HTTPException(400, 'send {"id", "secret"}')
        if not SESSION_ID.fullmatch(session_id) or not SECRET.fullmatch(secret):
            raise HTTPException(404, "unknown request")
        return session_id, secret

    def is_till(request: Request, party: Party) -> bool:
        """Whether the request carries the cookie of an enrolled till of this party, not blocked by it: a blocked
        till is no till from its own side either (its cookie is not set again), as a revoked one."""
        token = presented(request).till
        if not token or applied is None:
            return False
        till = applied.tills.get(token_hash(token)) or {}
        return till.get("party") == party.id and store.get("tillblock", str(till.get("id"))) is None

    def with_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            TILL_COOKIE, token, max_age=TILL_COOKIE_AGE, path="/", secure=True, httponly=True, samesite="strict"
        )

    def till_page_of(name: str, party: Party) -> HTMLResponse:
        slot = party.pilot
        # A party's own lines are said in each of its languages, its first one first, like the catalogue's.
        spoken = [language for language in slot.languages if language in slot.fallback]
        places = {language: slot.words.get(language, {}).get("place", "") for language in spoken}
        values = page_texts(spoken, party.name, places)
        values |= {
            "name": party.name,
            "fallback": "\n".join(slot.fallback[language] for language in spoken),
            "support": slot.support,
            "privacy_url": slot.privacy_url,
            "notice": "\n".join(slot.notice[language] for language in spoken if slot.notice.get(language)),
        }
        return HTMLResponse(rendered(name, values), headers=PAGE_HEADERS)

    @app.get("/till")
    def hosted_till(request: Request) -> HTMLResponse:
        """The till's page, with the party's own texts in it. It is the same for anyone: what makes a device a
        till is its cookie, which every call of the page's script carries, and which is set again here, for an
        enrolled till, so that it does not run out on a device in use."""
        party = till_party(request)
        enrolled = is_till(request, party)
        if not enrolled:  # an enrolled till's own page is never counted by where it comes from
            stranger(request)
        page = till_page_of("till.html", party)
        if enrolled:
            with_cookie(page, presented(request).till or "")
        return page

    @app.get("/till/enrol")
    def enrol_page(request: Request) -> HTMLResponse:
        party = till_party(request)
        stranger(request)
        return till_page_of("enrol.html", party)

    @app.post("/till/enrol")
    async def enrol(request: Request) -> JSONResponse:
        """A device opens its enrolment link: the code is taken once, the device gets its token, and six digits
        are shown on it. Nothing is a till yet: the operator confirms those digits (till confirm). A second use
        of the code is told so, and changes nothing.

        The code is read first, and only then is a place of the party's enrolments taken (IN_FLIGHT_ENROL_PARTY),
        for a code that matches one pending: strangers with no code never keep a device with the right one out (F3 of
        the fourth attack). The body is short and arrives whole within ENROL_BODY_SECONDS, or 408; and the answer is
        the same, after the same reading, whether or not an enrolment is pending (it was 404 at once with none, and
        408 after two seconds with one: anyone could tell when `till add` had been run)."""
        party = till_party(request)
        same_origin(request, party)
        stranger(request)
        raw = await read_within(request, ENROL_MOST, min(ENROL_BODY_SECONDS, settings.body_seconds))
        try:
            body = strict_json(bytes(raw))
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            raise HTTPException(400, "send a JSON object")
        code = body.get("code")
        if not isinstance(code, str):
            raise HTTPException(400, 'send {"code"}')
        if not ENROL_CODE.fullmatch(code):  # not of the form `till add` makes: no code of ours, and not looked for
            raise HTTPException(404, "unknown code")
        till_id = code.partition(".")[0]
        assert TILL_ID.fullmatch(till_id)

        def pending() -> bool:
            row = store.get("enrol", till_id)
            return (
                isinstance(row, dict)
                and row.get("party") == party.id
                and secrets.compare_digest(token_hash(code), str(row.get("code")))
            )

        if not await run_in_threadpool(pending):
            raise HTTPException(404, "unknown code")
        take = request.scope.get(TAKE)
        if callable(take) and not take(f"enrolparty|host:{party.id}", IN_FLIGHT_ENROL_PARTY):
            raise HTTPException(503, "busy")

        def taken() -> tuple[str, str] | None:
            with store.atomic():
                row = store.get("enrol", till_id)
                if not isinstance(row, dict) or row.get("party") != party.id:
                    raise HTTPException(404, "unknown code")
                if not secrets.compare_digest(token_hash(code), str(row.get("code"))):
                    raise HTTPException(404, "unknown code")
                if row.get("token"):
                    return None
                token, digits = secrets.token_urlsafe(32), f"{secrets.randbelow(10**6):06d}"
                left = max(float(row["until"]) - time.time(), 1)
                store.put("enrol", till_id, dict(row) | {"token": token_hash(token), "digits": digits}, left)
                return token, digits

        made_ = await run_in_threadpool(taken)
        if made_ is None:
            raise HTTPException(409, "already_used")
        answer = JSONResponse({"confirm": made_[1]}, headers=NO_STORE)
        with_cookie(answer, made_[0])
        log(f"till enrolment: the link for {till_id} was opened on a device of {party.id}")
        return answer

    @app.get("/till/{name}")
    def till_file(name: str, request: Request) -> Response:
        if not is_till(request, till_party(request)):
            stranger(request)
        if name not in PAGE_FILES:
            raise HTTPException(404, "not found")
        return Response((PAGES / name).read_bytes(), media_type=PAGE_FILES[name], headers=PAGE_HEADERS)

    @app.post("/till/sessions")
    async def till_session(request: Request) -> JSONResponse:
        """A new code for the till, which holds one session at a time: the one before, if still open, is ended as
        replaced by this page. With rotate, the page asks to replace a code nobody fetched in a minute: a session
        some wallet has fetched is left alone, because someone may be using it."""
        party, till, body = await till_call(request)
        page, rotate = body.get("page"), body.get("rotate")
        if not isinstance(page, str) or not PAGE_ID.fullmatch(page) or not isinstance(rotate, str | None):
            raise HTTPException(400, 'send {"page": "<16 random bytes in base64url>"}')
        # A hosted till shows its code to a wallet on another device, and is nothing else: a session on the same
        # device (a redirect, a response code) is neither offered nor taken here.
        if body.get("device", "cross") != "cross" or "redirect_uri" in body:
            raise HTTPException(400, "a till's sessions are cross-device")
        if rotate is not None and not SESSION_ID.fullmatch(rotate):
            raise HTTPException(404, "unknown request")
        till_id = str(till["id"])
        # The probe's till: its own codes only with its statement over this very call (the codes the probe's checks
        # need). Its cookie alone has a budget of its own, so whoever holds the cookie never spends the probe's (R4
        # of the third attack: twelve codes a minute with the cookie failed every round of the probe).
        signed = party.id == PROBE and await run_in_threadpool(statement_taken, request, request.state.raw_body)
        budget = f"till:{till_id}" if party.id != PROBE or signed else f"till:{till_id}|unsigned"
        shown = till_id if party.id != PROBE or signed else f"{till_id}|unsigned"  # (nor ends the probe's code)
        query = party.queries.get(str(till["query"]))
        entries = party.accepted_by(query) if query is not None else None
        if query is None or entries is None:
            raise HTTPException(503, "not_ready")
        known = (party, query, entries)

        def begin() -> tuple[int, dict[str, Any]]:
            now = time.time()
            # Stopped, or suspended by its own party: the till says it is not available, and the cashier uses the card.
            if halted() or suspended(party.id):
                raise HTTPException(503, STOPPED)
            if not (deployment_ready() and live(party, now) and query_ready(party, query, now)):
                raise HTTPException(503, "not_ready")
            # One block: of two pages of one till that ask at once, the second ends the first one's session, and a
            # call that is refused (429) leaves the code on screen as it was.
            with store.atomic():
                current = store.get("tillnow", shown)
                if rotate is not None:
                    if current != rotate:
                        raise HTTPException(404, "unknown request")
                    still = store.get("session", rotate) is not None and store.get("ended", rotate) is None
                    if still and store.get("fetched", rotate) is not None:
                        return 200, {"state": "fetched"}
                # Twelve codes a minute for the till, and the party's own number a minute over both of its doors:
                # taken from both or from neither, and given back if the code is then not made.
                mine = (f"party:{party.id}", party_sessions(party.per_minute or PER_PARTY))
                if not budgets.take((budget, TILL_CODES), mine):
                    raise HTTPException(429, "too many requests")
                session = made_or_given_back(till_id)
                if isinstance(current, str):
                    sessions.end(current, "replaced", page)
                store.put("tillnow", shown, session.id, MARKS_KEEP)
            if signed:  # (its wallet's calls on this session take the probe's own places: Bounded)
                moment = time.monotonic()
                for made_id, until in list(probe_sessions.items()):
                    if until <= moment:
                        probe_sessions.pop(made_id, None)
                probe_sessions[session.id] = moment + SESSION_TTL
            told_ = {**made(session), "secret": session.secret, "expires_at": int(session.created) + SESSION_TTL}
            return 201, told_

        def made_or_given_back(till_id: str) -> Session:
            try:
                return sessions.new(
                    f"till:{till_id}",
                    None,
                    party.id,
                    query.id,
                    dataclasses.asdict(query),
                    identity(party)[0],
                    lambda made_: request_object(made_, known),
                    "till",
                    True,
                    till_id,
                )
            except BaseException:
                budgets.give(budget, f"party:{party.id}")
                raise

        status, said = await run_in_threadpool(begin)
        return JSONResponse(said, status_code=status, headers=NO_STORE)

    @app.post("/till/poll")
    async def till_poll(request: Request) -> JSONResponse:
        """What the till's page is told of the session it made: its state with the counts of hints, or its result.
        A result carries its outcome, its code and, when accepted, the claims the query lets a till show."""
        party, till, body = await till_call(request)
        session_id, secret = named(body)

        def polled() -> dict[str, Any]:
            view = sessions.read(session_id, party.id, secret, str(till["id"]))
            if view is None:
                raise HTTPException(404, "unknown request")
            if view["state"] == "done":
                verdict = view["verdict"]
                result = {name: verdict[name] for name in ("outcome", "code") if name in verdict}
                if result.get("code") in NOT_ACCEPTED_CODES and party.id != PROBE:
                    # The screen is read by the cashier and the queue: why a card was not accepted is the holder's
                    # business, and the party's software's (its API), never the till's. The probe's till is no person's
                    # screen: it is told the real code, so that it proves a revoked card is refused as revoked.
                    result["code"] = "not_accepted"
                if verdict["outcome"] == "accepted":
                    result["claims"] = verdict.get("claims", {})
                return {"state": "done", "result": result}
            if view["state"] in ("waiting", "fetched"):
                session = sessions.load(session_id)
                if session is not None and gone(session):
                    view["state"] = "expired"
            return {name: value for name, value in view.items() if value is not None}

        return JSONResponse(await run_in_threadpool(polled), headers=NO_STORE)

    @app.post("/till/probe")
    async def till_probe(request: Request) -> JSONResponse:
        """The probe's own call, as an enrolled till of the party probe and nothing else: it says whether its
        revoked card was accepted (a wrong yes, which starts the guarded rule probe_refuse_failed here without a
        line to the channels: the probe sent its own), and is told what only the operator and the probe are: how
        many alert messages have not reached every channel, and whether the service is stopped. And, where the
        second host's login hook wrote its mark (the probe reads it there), that an administrator logged in on the
        second host, which holds the readable backups: `"second_host_login": "<32 hex> <UTC seconds>"`, the mark's
        line. A value not seen before is the guarded rule admin_login for `second-host` (no line to the operator's
        channels: the hook sent one; the signal line to the parties); the same value again counts for nothing.
        The answer gives each item of `second_host_alerts` its own result, `[rule, start, result]`: `taken` (now),
        `known` (at an earlier call), `too_old` (more than seven days: never taken), `ahead` (of this clock), `later`
        (past PROBE_STARTS_HOUR), so that the probe remembers only what was taken; and the login's, as
        `"second_host_login": "taken" | "known" | "refused" | "later"` (refused: not of the last day, never taken;
        later: past SECOND_LOGINS_MINUTE, sent again). Every login not told yet comes as `second_host_logins`
        (SECOND_LOGINS_CALL at most, oldest first), each answered `[line, result]` in `second_host_logins`, each taken
        one its own occurrence, with the login's moment. A value the node does not take never refuses the call: the
        answer, `stopped` with it, always comes to a signed call (a call of another form is still 400). A call with
        the till's cookie and no signature that holds is told nothing but that each statement was `unsigned`: neither
        the backlog nor `stopped` (R4 of the third attack: the cookie alone read the moment the alerts did not get
        through). Signed calls have PROBE_CALLS, those with the cookie alone PROBE_UNSIGNED_CALLS of their own."""
        party = till_party(request)
        if party.id != PROBE:
            raise HTTPException(404, "not found")
        same_origin(request, party)
        await run_in_threadpool(till_of, request, party)
        # The rate, before the body is read: the probe's signed calls (a statement that holds over the headers,
        # Bounded's) apart from the cookie's alone, so that the cookie's holder never spends the probe's.
        rate = ("tillprobe", PROBE_CALLS) if presented(request).signed else ("tillprobe|unsigned", PROBE_UNSIGNED_CALLS)
        if not budgets.take(rate):
            raise HTTPException(429, "too many requests")
        body = await till_body(request)

        # The second host's statements in the call are taken only signed by the probe's statement key (N6 and N7 of
        # the second attack: the till cookie alone authorises none of them), each statement once (its nonce kept
        # for STATEMENT_KEEP, past the last instant the window could take it again: R8 of the third attack). Without
        # the key set, or a signature that holds, every statement is refused (each item answered `unsigned`, and the
        # alert probe_statement_refused).
        signed = await run_in_threadpool(statement_taken, request, request.state.raw_body)
        wrong = body.get("wrong_yes", False)
        if not isinstance(wrong, bool):
            raise HTTPException(400, 'send {"wrong_yes": true or false}')
        login = body.get("second_host_login")
        if login is not None and not (isinstance(login, str) and MARK_LINE.fullmatch(login)):
            raise HTTPException(400, 'second_host_login is the mark\'s line, "<32 hex digits> <UTC seconds>"')
        # Every login on the second host the probe has not told yet, oldest first (SECOND_LOGINS_CALL at most).
        logins = body.get("second_host_logins", [])
        if not (isinstance(logins, list) and len(logins) <= SECOND_LOGINS_CALL and all(
            isinstance(line, str) and MARK_LINE.fullmatch(line) for line in logins
        )):  # fmt: skip
            raise HTTPException(400, f"second_host_logins is a list of mark lines, {SECOND_LOGINS_CALL} at most")
        if login is not None and not logins:
            logins = [login]  # (a probe of an earlier release: one login, its result also as `second_host_login`)
        # The second host's own rules that hold (evidence or backups may be affected; the probe saw the node down):
        # a short list of [rule, start moment]; each start is signalled to every party once.
        held = body.get("second_host_alerts", [])
        well = (
            isinstance(held, list)
            and len(held) <= len(PROBE_SIGNALS)
            and all(
                isinstance(item, list) and len(item) == 2 and item[0] in PROBE_SIGNALS and type(item[1]) is int
                for item in held
            )
        )
        if not well:
            raise HTTPException(400, f"second_host_alerts is a list of [rule, start moment], rules of {PROBE_SIGNALS}")
        # The parties the probe measures (M2 of the final attack): it is told, of those alone, which suspended
        # themselves, never the whole list.
        measuring = body.get("measuring", [])
        if not (isinstance(measuring, list) and len(measuring) <= 64 and all(
            isinstance(item, str) and ID.fullmatch(item) for item in measuring
        )):  # fmt: skip
            raise HTTPException(400, "measuring is a list of party ids, 64 at most")

        def witnessed() -> bool:
            """Whether the node itself saw its probe's revoked card accepted (M2 of the final attack: the node, not
            the probe's word, is the witness): since the probe's last call, its till's sessions ended accepted at
            least twice and more often than refused. Each round has the probe present one valid and one revoked card
            of each format; accepted as often as refused is a round as it should be.

            A round is judged only when every presentation of the probe's in it ended in a verdict, accepted or
            refused (finding 15 of the third trial: with the disk full, the revoked cards' requests failed, and two
            accepted with none refused were taken for a wrong yes). One that ended in an error (counted in this
            process's memory as it ended: probe_ended), or a session started with no verdict of the two (try_again,
            or none at all), leaves the round not judged, neither way, and the operator is told (probe_round_unjudged).
            Every count starts again here, together: the store's at its write, the memory's once it is written."""
            counts = sessions.usage.months(PROBE)
            counted = {
                name: sum(month.get(name, 0) for month in counts.values())
                for name in ("started", "accepted", "refused")
            }
            with probe_round_lock:
                errors = probe_round["errors"]
            with store.atomic():
                before = store.get("probeverdicts", "last")
                store.put("probeverdicts", "last", counted, 7 * 86400)
            with probe_round_lock:  # (what ended since it was read counts in the next round)
                probe_round["errors"] -= errors
            if not isinstance(before, dict):
                return False
            more = counted["accepted"] - int(before.get("accepted", 0))
            refused = counted["refused"] - int(before.get("refused", 0))
            # (a count kept before `started` was: the round's sessions with no verdict are not known, only its errors)
            started = counted["started"] - int(before.get("started", counted["started"]))
            unended = max(started - more - refused, 0)
            if errors or unended:
                tell(alerts.event, "probe_round_unjudged")
                log(f"the probe's round was not judged: {errors} of its presentations ended in an error, {unended} "
                    f"of its sessions with no verdict (probe_round_unjudged)", keep=True)  # fmt: skip
                return False
            return more >= 2 and more > refused

        def told() -> dict[str, Any]:
            now = time.time()
            stated = bool(wrong or logins or held or measuring or presented(request).statement)
            if not signed:
                # No statement of the second host is taken: none counts, none resets the node's own count of its
                # probe's verdicts, and the operator is told (once a while: an event).
                if stated:
                    tell(alerts.event, "probe_statement_refused")
                    log("a call of the probe's till carried statements without a signature that holds: refused")
                return (
                    {"second_host_alerts": [[rule, since, "unsigned"] for rule, since in held], "suspended_parties": []}
                    | ({"second_host_logins": [[line, "unsigned"] for line in logins]} if logins else {})
                    | ({"second_host_login": "unsigned"} if login is not None else {})
                )
            # A wrong yes the node itself saw is an occurrence of the guarded rule, at most one a minute (the probe
            # reports once a round): more within the minute are counted, not taken. The node counts its probe's
            # verdicts between two signed statements only (a round of the probe's own). The probe's bare word is an
            # alert to the operator only (probe_says_wrong_yes): it never stops the service.
            seen = witnessed()
            if seen and store.add("probewrong", str(int(now // 60)), True, 120):
                guard.noted(PROBE_WRONG_YES, None, now)
                log("the node accepted its probe's revoked card (probe_refuse_failed), to be confirmed", keep=True)
            elif seen:
                store.incr("probewrongmore", str(int(now // 60)), 3600)
                log("a further probe_refuse_failed within the minute: counted, not taken")
            elif wrong:
                tell(alerts.event, "probe_says_wrong_yes")
                log("the probe says its revoked card was accepted, and the node did not see it: told, not taken")
            # The login's own result, in the answer (never a refusal of the whole call: finding 8 of the first
            # installation, where a refused login lost the answer's `stopped` while the service was stopped).
            # Each login its own result, oldest first: taken (its own occurrence of admin_login for second-host,
            # keeping the login's moment), known (taken before), refused (not of the last day, or ahead of this
            # clock: never taken), later (past SECOND_LOGINS_MINUTE: the probe sends it again; never dropped).
            login_results: list[list[str]] = []
            taken = 0
            for line in sorted(logins, key=lambda each: (int(each.split(" ")[1]), each)):
                value, moment = line.split(" ")[0], int(line.split(" ")[1])
                if not now - SECOND_LOGIN_WITHIN <= moment <= now + LEEWAY:
                    login_results.append([line, "refused"])
                    continue
                with store.atomic():  # (each value once, however often the probe sends it again)
                    if store.get("secondlogin", value) is not None:
                        login_results.append([line, "known"])
                    elif store.incr("secondloginminute", f"{int(now // 60)}", 120) > SECOND_LOGINS_MINUTE:
                        login_results.append([line, "later"])
                    else:
                        store.put("secondlogin", value, now, SECOND_LOGIN_KEEP)
                        guard.noted(ADMIN_LOGIN, SECOND_HOST, now, signal=False, at=float(moment))
                        login_results.append([line, "taken"])
                        taken += 1
            if taken:  # (the signal out of the transaction: one line to the parties for each login)
                for _ in range(taken):
                    guard.signal(ADMIN_LOGIN, SECOND_HOST, now)
                log(f"{taken} administrator's logins on the second host were noted (admin_login), to be confirmed",
                    keep=True)  # fmt: skip
            login_result = login_results[0][1] if login is not None and login_results else None
            results: list[list[Any]] = []  # each item's own result, for the probe to keep only what was taken
            for rule, since in held:
                # A start of the last week, not ahead of the clock, once each (the probe sends it at every call); at
                # most PROBE_STARTS_HOUR new ones an hour, so the rows stay bounded whoever holds the probe's cookie.
                if since < now - 7 * 86400:
                    results.append([rule, since, "too_old"])  # never taken: the probe says so to the operator
                elif since > now + LEEWAY:
                    results.append([rule, since, "ahead"])  # (the second host's clock ahead: sent again later)
                elif store.get("probesignal", f"{rule}|{since}"):
                    results.append([rule, since, "known"])
                elif store.incr("probesignalhour", str(int(now // 3600)), 7200) > PROBE_STARTS_HOUR:
                    results.append([rule, since, "later"])
                else:
                    if store.add("probesignal", f"{rule}|{since}", now, 8 * 86400):
                        log(f"the second host says {rule} (since {stamp(since)}): told to the parties", keep=True)
                        signalled(rule, None, now)
                    results.append([rule, since, "taken"])
            # The parties suspended by their own switch, among those the probe measures (`measuring`) and no other:
            # it counts those minutes apart, never against the service (a stop of the service, the operator's or
            # its own, is `stopped` and counts as unavailable).
            # (only parties the node itself holds, the probe aside: a name it does not know says nothing)
            try:
                known = set(parties.current()) - {PROBE} if parties is not None else set()
            except PartiesError:
                known = set()
            own = sorted(party for party in set(measuring) & known if suspended(party))
            return (
                {
                    "undelivered": alerts.undelivered(),
                    "stopped": halted(),
                    "second_host_alerts": results,
                    "suspended_parties": own,
                }
                | ({"second_host_login": login_result} if login_result is not None else {})
                | ({"second_host_logins": login_results} if login_results else {})
            )

        return JSONResponse(await run_in_threadpool(told), headers=NO_STORE)

    @app.post("/till/ack")
    async def till_ack(request: Request) -> Response:
        """The till has shown its result: the verdict goes from the store at once."""
        party, till, body = await till_call(request)
        session_id, secret = named(body)
        if not await run_in_threadpool(sessions.acknowledge, session_id, party.id, secret, str(till["id"])):
            raise HTTPException(404, "unknown request")
        return Response(status_code=204, headers=NO_STORE)

    @app.get("/request/{session_id}")
    def get_request(session_id: str, request: Request) -> Response:
        known = sessions.load(session_id) if SESSION_ID.fullmatch(session_id) else None
        if known is not None and not served_here(request, known.party):
            known = None  # another party's host: nothing of this session is here
        # A party taken out of the parties file, or no longer registered for what was asked, stops at once.
        if known is None or not known.request or gone(known) or sessions.live(session_id) is None:
            stranger(request)  # it names no live session: counted by where it comes from
            raise HTTPException(404, "this request is over")
        # A live session's request object: four fetches a second and a burst of twelve, whoever asks.
        if not budgets.take((f"fetch:{session_id}", FETCHES)):
            status, said = over_rate(known)
            return JSONResponse(said, status_code=status, headers=NO_STORE)
        session = sessions.fetch(session_id)
        if session is None:
            raise HTTPException(404, "this request is over")
        return Response(session.request, media_type="application/oauth-authz-req+jwt", headers=NO_STORE)

    def hinted(
        session: Session, code: str, said: str = "", answer: tuple[int, dict[str, Any]] = INVALID
    ) -> tuple[int, dict[str, Any]]:
        """A response that fails the terminal test: counted by its code, and one line in the log that names what
        came, never what it carried. The session stays open: its holder may still answer it."""
        sessions.hint(session, code)
        log(f"hint: {code}{f' ({said})' if said else ''}{who(session)}")
        return answer

    def unlisted(session: Session, hint: Hint) -> None:
        """A card from an issuer the query does not list. Anyone with the code can cause these, so a party hears of
        them at most once an hour; but a card whose issuer is listed and whose certificate has run out is every
        holder of that issuer being turned away, and is told at once, by issuer entry."""
        if session.party is None:
            return
        if hint.flag == "issuer_cert_revoked":
            # A card signed under a certificate its CA revoked: the key may be in someone else's hands. Told at once,
            # by issuer entry, and held while such cards keep coming.
            tell(alerts.event, f"issuer_certificate_revoked:{hint.entry}", session.party)
        elif hint.entry:
            tell(alerts.event, f"issuer_certificate_ended:{hint.entry}", session.party)
        else:
            tell(alerts.event, "issuer_not_listed", session.party, 3600, False)

    @app.post("/response/{session_id}")
    async def post_response(session_id: str, request: Request) -> JSONResponse:
        # direct_post.jwt: one form field, response, with the JWE (OpenID4VP 1.0 §8.3.1). Every store call runs in a
        # thread, so a write lock held elsewhere never holds this process's event loop.
        try:
            status, said = await respond(session_id, request)
        except HTTPException:  # a refusal that was decided (a stranger over the rate), not a failure of ours
            raise
        except Exception as exc:  # noqa: BLE001 - a store that fails before the check is ours too: never a 500
            log(f"a response could not be taken ({where(exc)})")
            await run_in_threadpool(tell, alerts.event, "hint_internal")  # a store write: never on the event loop
            status, said = 503, {"error": "try_again"}
        return JSONResponse(said, status_code=status, headers=NO_STORE)

    async def respond(session_id: str, request: Request) -> tuple[int, dict[str, Any]]:
        session = await run_in_threadpool(sessions.live, session_id) if SESSION_ID.fullmatch(session_id) else None
        if session is None or not served_here(request, session.party):
            stranger(request)
            return SESSION_OVER
        # Two posts a second and a burst of eight for one session: a wallet needs one.
        if not budgets.take((f"post:{session_id}", POSTS)):
            return await run_in_threadpool(over_rate, session)
        try:
            # Its first bytes within FIRST_BYTES_SECONDS: a wallet sends its answer at once (F1 of the fourth attack);
            # and whole within UNVERIFIED_BODY_SECONDS, as any body of a caller with no verified credential (behind
            # the proxy, which takes it whole first, it arrives at once), else settings.body_seconds (H1 of the final
            # attack: a post never finished held a descriptor; N1 of the fifth: one held a place for five seconds).
            whole = settings.body_seconds
            if not presented(request).verified:
                whole = min(UNVERIFIED_BODY_SECONDS, whole)
            body = await read_within(request, POST_MOST, whole, FIRST_BYTES_SECONDS)
        except HTTPException as exc:
            if exc.status_code == 413:
                return 413, {"error": "invalid_request"}
            if exc.status_code == 408:
                raise
            # The wallet (or whoever read the code) hung up before its answer was sent: it is gone, and nothing of
            # ours failed. Nothing is counted, said or alerted, and the session stays as it was.
            return INVALID
        kind = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if kind != "application/x-www-form-urlencoded":
            sent = f"sent as {kind if kind in KNOWN_TYPES else 'another type'}"
            return await run_in_threadpool(hinted, session, "malformed", sent)
        try:
            fields = parse_qs(bytes(body).decode("ascii", "replace"), max_num_fields=4)
        except ValueError:
            return await run_in_threadpool(hinted, session, "malformed", "too many form fields")
        names = f"fields: {field_names(fields)}"
        if "response" not in fields and len(fields.get("error", [])) == 1:
            # A wallet that cannot answer says so in the clear (OpenID4VP 1.0 §8.3.1). It is a hint like any other:
            # the state proves only that the sender read the request object, which anyone with the code can.
            state = fields.get("state", [])
            if len(state) != 1 or not secrets.compare_digest(state[0].encode(), session.state.encode()):
                return await run_in_threadpool(hinted, session, "state", names)
            return await run_in_threadpool(hinted, session, "wallet_error", names, (200, {}))
        if set(fields) != {"response"} or len(fields["response"]) != 1:
            return await run_in_threadpool(hinted, session, "malformed", names)
        # The check reads the status list over the network: off the event loop, so other tills are not held.
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(answers, answer, session, fields["response"][0])

    def answer(session: Session, response: str) -> tuple[int, dict[str, Any]]:
        try:
            return checked(session, response)
        except Exception as exc:  # noqa: BLE001 - a failure of ours is never shown as a refusal, and ends nothing
            log(f"hint: internal ({where(exc)}){who(session)}")
            with contextlib.suppress(Exception):
                sessions.hint(session, "internal")
            tell(alerts.event, "hint_internal", session.party)
            return 503, {"error": "try_again"}

    def mdoc_authenticate(
        session: Session, presented: str, entries: list[IssuerEntry], now: float
    ) -> mdoc.MdocPresented:
        """The terminal test of an mdoc (mdoc.authenticate), for this session as its signed request object says it:
        its client_id, nonce and response_uri, and the thumbprint of the key the response was encrypted to (the
        response decrypted under it, OpenID4VP 1.0 B.2.6.1)."""
        signed = json.loads(b64u_decode(session.request.split(".")[1]))
        key = signed["client_metadata"]["jwks"]["keys"][0]
        # What the node signed is what the session holds; anything else is an error of ours (hint_internal), never
        # a verdict: the transcript is built from the stored request alone, never from the response or settings.
        if (signed["client_id"], signed["nonce"], thumbprint(key)) != (session.client_id, session.nonce, session.kid):
            raise RuntimeError("the stored request is not the session's")
        return mdoc.authenticate(
            presented,
            nonce=signed["nonce"],
            client_id=signed["client_id"],
            response_uri=signed["response_uri"],
            thumbprint=b64u_decode(thumbprint(key)),
            entries=entries,
            now=now,
            revocation=chains_of(session.party),
            everyone=everyone() if session.party is not None else (),
        )

    def ours_too(session: Session, hint: Hint) -> tuple[int, dict[str, Any]]:
        """A hint, told to the wallet as such. One flagged mdoc.INTERNAL (an exception none of the mdoc checks
        expected, once the credential's trust was decided: a listed issuer's signer, a device signature over this
        session) is an error of ours, and is told as the SD-JWT VC path tells one: raised again, so answer() gives
        the wallet 503 try_again, counts it internal and raises hint_internal. One flagged "unexpected" (before
        that point: the sender's doing) stays a hint, and the log says where it was raised (type and place only)."""
        if hint.flag == mdoc.INTERNAL:
            raise hint.__cause__ if hint.__cause__ is not None else hint
        if hint.flag == "unexpected":
            log(f"an mdoc check raised on a sender's input ({where(hint.__cause__ or hint)}){who(session)}")
        return hinted(session, hint.code, hint.flag)

    def checked(session: Session, response: str) -> tuple[int, dict[str, Any]]:
        """The rest of the terminal test, and for a response that passes it, the verdict."""
        try:
            plain = RequestKeys({session.kid: session.key}, True).decrypt(response)
        except (JweError, JoseError, ValueError) as exc:
            return hinted(session, "undecryptable", type(exc).__name__)
        try:
            opened = strict_json(plain)
        except (JoseError, ValueError, RecursionError) as exc:
            return hinted(session, "malformed", type(exc).__name__)
        if not isinstance(opened, dict):
            return hinted(session, "malformed", "not an object")
        said = opened.get("state")
        if not isinstance(said, str) or not secrets.compare_digest(said.encode(), session.state.encode()):
            return hinted(session, "state")
        if "error" in opened:
            return hinted(session, "wallet_error", "encrypted", (200, {}))
        # The answer holds one credential: the one the request asked for or, of a choice's, exactly one (a wallet
        # that sends two has not chosen, and which query it would be held to is not its to leave open).
        token = opened.get("vp_token")
        ids = card_ids(session)
        named = next(iter(token)) if isinstance(token, dict) and len(token) == 1 else None
        pick = ids.index(named) if isinstance(named, str) and named in ids else -1
        presented = token[named] if isinstance(token, dict) and pick >= 0 else None
        if not isinstance(presented, list) or len(presented) != 1 or not isinstance(presented[0], str):
            return hinted(session, "malformed", "vp_token")
        # The demo till's own entry: any issuer under its roots whose certificate names the iss of its credential.
        # Its status list is fetched now, at the https URL the card names, through the guarded fetcher.
        vct, entries = settings.vct, [demo_entry(settings.current_anchors())]
        wanted: list[claim_paths.Path] = [(claim,) for claim in WANTED]
        equal: Any = CARD_EQUAL
        dates: Any = CARD_DATES
        status = fetched_status(fetch_list or fetch_listed, chains_of(session.party))
        signer_pending: list[bool] = []  # a list signer's distribution point not fetched yet (status.lookup)
        shown: tuple[claim_paths.Path, ...] | None = None  # for a hosted till: the claims it may show, no other
        typed: tuple[tuple[claim_paths.Path, str], ...] = ()  # the value types the query declares
        found: tuple[Party, Query, list[IssuerEntry]] | None = None
        if session.party is not None:
            found = asked(session, pick)
            if found is None:
                return SESSION_OVER
            _, query, entries = found
            vct, wanted, equal, dates = query.vct, list(query.claims), query.equal, query.dates
            # A party's credentials are judged from the lists fetched and verified before; a query with live_status
            # first has them fetched again when they are more than a second old.
            if query.live_status:
                statuses.live(session.party, [entry.id for entry in entries])
            status = statuses.lookup(session.party, query.max_status_age, lambda: signer_pending.append(True))
            shown = query.till_display if session.till else None
            typed = query.value_types
        now = time.time()
        try:
            authentic: Presented
            if found is not None and found[1].format == MDOC:
                authentic = mdoc_authenticate(session, presented[0], entries, now)
            elif found is not None and found[1].format == jwtvc.FORMAT:
                # A Verifiable Presentation the holder signed for this session's nonce and client_id (OpenID4VP 1.0
                # B.1.3.1.3), as the session holds them.
                authentic = jwtvc.authenticate(
                    presented[0],
                    nonce=session.nonce,
                    client_id=session.client_id,
                    entries=entries,
                    now=now,
                    revocation=chains_of(session.party),
                    everyone=everyone(),
                )
            else:
                authentic = authenticate(
                    presented[0],
                    nonce=session.nonce,
                    client_id=session.client_id,
                    entries=entries,
                    now=now,
                    revocation=chains_of(session.party),
                    everyone=everyone() if session.party is not None else (),
                )
        except Hint as hint:
            if hint.code == "issuer_not_listed":
                unlisted(session, hint)
            return ours_too(session, hint)
        try:
            if isinstance(authentic, mdoc.MdocPresented):
                accepted = mdoc.judge(authentic, doctype=vct, status=status, wanted=wanted, now=now, value_types=typed)
            elif isinstance(authentic, jwtvc.JwtPresented) and found is not None and session.party is not None:
                purposed = statuses.purposed(
                    session.party, found[1].max_status_age, lambda: signer_pending.append(True)
                )
                accepted = jwtvc.judge(
                    authentic,
                    types=found[1].type_values,
                    status=purposed,
                    wanted=wanted,
                    now=now,
                    value_types=typed,
                )
            else:
                accepted = judge(authentic, vct=vct, status=status, wanted=wanted, now=now, value_types=typed)
            check_rules(accepted.claims, equal, dates, dt.datetime.fromtimestamp(now, dt.UTC).date())
            verdict: dict[str, Any] = {"outcome": "accepted", "claims": accepted.claims, "issuer": accepted.issuer}
            if shown is not None:
                # A hosted till's verdict holds what its screen shows, as the screen shows it, and nothing else.
                # Each by its path as one line (a name, for a claim asked by name).
                seen = {claim_paths.label(p): claim_paths.at(accepted.claims, p) for p in shown}
                verdict = {
                    "outcome": "accepted",
                    "claims": {k: displayed(v[0] if v else None) for k, v in seen.items()},
                }
            elif session.party is None:
                verdict["checks"] = CHECKS
            else:
                verdict["issuer_id"] = accepted.entry  # who the issuer is, as the party's entry names it
                if accepted.country:
                    # Which country's issuer signed: the entry's record, never what the credential says of itself.
                    verdict["issuer_country"] = accepted.country
                names = (session.asks or {}).get("names")
                if names:
                    # A choice's own names: the claims read the same whichever of its queries was answered.
                    by_name = {name: claim_paths.at(accepted.claims, stored_path(paths[pick])) for name, paths in names}
                    verdict["claims"] = {name: seen[0] if len(seen) == 1 else None for name, seen in by_name.items()}
        except Refused as refused:
            verdict = {"outcome": refused.outcome, "code": refused.code}
            if refused.claim:
                verdict["claim"] = refused.claim
        except Hint as hint:  # (mdoc.judge's rule: what none of its checks expected is a hint, never a raise)
            return ours_too(session, hint)
        if found is not None and session.asks is not None and "any_of" in session.asks:
            verdict["query"] = found[1].id  # which of the choice's queries the wallet answered
        # A same-device session: the wallet sends the person back to the party's page with a code of this verdict's
        # own, and only that code reads it (OpenID4VP 1.0, the response code). Whoever started the session on
        # another browser, and sent the link to someone else, never has it.
        code = secrets.token_urlsafe(32) if session.redirect else ""
        if not sessions.settle(session, verdict, code):
            log(f"a verdict came too late to be written{who(session)}")
            return SESSION_OVER
        if found is not None and session.door == "api" and found[0].callback:
            # The party's backend is told that this request has a verdict, and nothing of it (callback.py).
            callbacks.tell(found[0].callback, found[0].id, session.id)
        took = round((time.time() - now) * 1000)  # from the answer opened to the verdict written
        # The log does not say which of the card's own states it was (revoked, suspended, ended, a rule): one code.
        said = "not_accepted" if verdict.get("code") in NOT_ACCEPTED_CODES else verdict.get("code")
        log(f"{verdict['outcome']}{': ' + said if said else ''} in {took} ms{who(session)}")
        # A card whose chain named a distribution point not fetched yet is try_again, and the refresher fetches it
        # now: nothing the operator is to look at, so no alert for it (crl.py, pending). The same for the chain of
        # the status list's signer (I7 of the fourth review).
        pending = (authentic.revocation == "pending" or bool(signer_pending)) and verdict.get(
            "code"
        ) == "status_unavailable"
        if str(verdict.get("code", "")).startswith("status_") and not pending:
            tell(alerts.event, f"verdict_{verdict['code']}", session.party)
        below = [cert for cert in authentic.chain if cert not in authentic.entry.anchors]
        # (A W3C credential signed by a key its entry pins has no certificate, and no end to show.)
        if verdict["outcome"] == "accepted" and session.party is not None and below:
            # When the issuer's certificates end, for the operator's expiry board: dates only.
            ends = min(cert.not_valid_after_utc for cert in below).timestamp()
            with contextlib.suppress(Exception), store.atomic():
                row = f"{session.party}|{accepted.entry}"
                held = store.get("issuercert", row)
                store.put("issuercert", row, (dict(held) if isinstance(held, dict) else {}) | {"presented": ends}, None)
        if code:
            return 200, {"redirect_uri": f"{session.redirect}#response_code={code}"}
        return 200, {}

    @app.get("/certs/verifier-ca.pem")
    def ca_pem() -> Response:
        demo_only()
        assert signer is not None
        return Response(signer.chain[-1].public_bytes(serialization.Encoding.PEM), media_type="application/x-pem-file")

    return app


PAGE = (Path(__file__).parent / "till.html").read_text(encoding="utf-8")
