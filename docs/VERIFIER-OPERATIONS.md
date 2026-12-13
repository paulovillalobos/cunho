# Operating the hosted verifier: the pilot node

For the one person who runs it. What the software does is in `docs/VERIFIER.md`. This file says what you do.

The verifier checks, for any relying party (a party), the credentials a person's wallet presents, SD-JWT VCs and
mdocs alike (a university's student card at its canteen, the PID at a bank's desk, a driving licence at a car
hire), at a hosted till on a device of the party's or through the party's own system. The pilot is one rented Linux node that runs the verifier and its proxy, and nothing else. A second host, at
another provider, tests it every minute and holds the copy of the operator log and the backups. You are the only
operator. You can read everything on the node, and only you can repair it.

Two rules come before everything else.

- **The node shares nothing with any other stack.** A container attached to a network that another stack also
  uses answers to its compose service name on that network. A second service with the same name then takes half
  of the first one's requests. So a service name is unique across every stack on a host, the pilot's services are
  named `pilot-verifier` and `pilot-proxy`, and no other stack is ever started on this node. `install.sh`,
  `restore.sh` and every `deploy.sh release` stop if a container of another stack is on the host.
- **Every restart you cause is announced.** The scripts write root's mark `/srv/pilot/marks/deploy` (a new random
  value; read-only in the container at `/run/marks/deploy`) before they start the process. A start without a new
  mark is alerted as `restart_unannounced`, which stops the service unless you confirm it (7.1); a start after a
  new boot of the host (its own mark, `/run/marks/host-boot`) is `host_restarted`, an alert only. Never restart the
  verifier with a bare `docker compose restart`; use `deploy.sh restart`, which stops the old container, writes the
  mark, and starts the new one at once (the process counts a mark for 120 seconds). The container's user can
  neither write nor remove these marks. It can still choose how a restart of its own making is classed: it can end
  itself with code 70, which the host notes as the watchdog's (`restart_by_watchdog`, an alert only); see Gaps 12.

## 1. Words used here

Commands on the node are run as root. Never read what the containers write, or the operator log, with a bare
`docker compose logs`, `cat` or `tail`: an escape sequence in a line can rewrite what you read, or, in some
terminals, write the clipboard you then paste into a root shell. Three short forms are used below. Put the first two
in root's `~/.bash_aliases` on the node, and the third in `~/.bash_aliases` of the probe's user (`cunho-probe`) on the
second host (Ubuntu's `~/.bashrc` reads that file). They are for an interactive shell: a command sent by
`ssh host '...'` reads neither file; there, write the command in full, as below.

```bash
# on the node: one operator command of the verifier, in its container
# (its output goes through a filter: what the container prints, from the store and the party files, reaches the
#  terminal as printable UTF-8, accented letters as they are, and every control, escape or format character as ?;
#  its exit status is the command's)
cv() { docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -m cunho_verifier "$@" 2>&1 \
  | python3 -I /srv/pilot/src/deploy/pilot/printable.py; return "${PIPESTATUS[0]}"; }
# on the node: the release script, and with it what the containers write (`deploy logs [docker compose logs
# options] [service]`) and the operator log (`deploy oplog [<n> | all]`), both through the same filter
alias deploy=/srv/pilot/src/deploy/pilot/deploy.sh
# on the second host, as the probe's user (cunho-probe): the verified tree's code, in the probe's own Python
# environment (section 2)
probe() { PYTHONPATH=/srv/cunho-src/src PROBE_DIR=/srv/cunho-probe /opt/cunho-probe-venv/bin/python -m cunho_verifier.probe "$@"; }
```

To use the shorthand, become the probe's user with `sudo -iu cunho-probe` (a login shell, bash, which reads
`~/.bash_aliases`; section 2 gives the account bash as its shell). As root on the second host, without it, the
same command is `sudo -u cunho-probe PYTHONPATH=/srv/cunho-src/src
PROBE_DIR=/srv/cunho-probe /opt/cunho-probe-venv/bin/python -m cunho_verifier.probe <command>`.

`<domain>` is `VERIFIER_DOMAIN`. A party's host is `<party id>.<domain>`. The API host is the host of
`VERIFIER_URL`, written `api.<domain>` below.

A command of `cv` either does all it says, or prints `nothing was changed: <why>` and exits 1. Exit 2 means it
changed something and could not finish: it says what is so and what to do next.
Every command of `cv` that changes something adds a line to the operator log; `till list`, `backup check` and
`alerts` only read and add none. `deploy`, `install.sh`, `restore.sh` and `docker` commands add none either:
write what you did with `cv log note`.

What a till shows, in the words of this file:

- **a code**: the normal state. A QR code, then a result (green, red or amber), then the next code.
- **amber line**: a short amber sentence under the code ("our fault, read the code again", or "this credential is
  not from an issuer accepted here"). The code stays.
- **not available**: the notice "Indisponível: use a alternativa" ("Not available: use the alternative") with the
  party's support contact; the alternative is the party's own `fallback` (a document shown at the desk, say). No
  code is shown, so no credential is presented. The page returns to a code by itself. Nobody needs to touch the device.

Here a *credential* is whatever a wallet presents: an SD-JWT VC or an mdoc, of any issuer a party accepts (a
university's student card, the PID, a driving licence). A *party* is any relying party the node serves.

## 2. The layout

### The node

| Where | What | In the backup |
|---|---|---|
| `/srv/pilot/compose.yaml` | the two services (from `deploy/pilot/compose.yaml`) | yes |
| `/srv/pilot/Caddyfile` | the proxy: one site block for each name | yes |
| `/srv/pilot/pilot.env` | the verifier's settings; no secret | yes |
| `/srv/pilot/release` | the tag that runs (`current=`) and the one before (`previous=`) | yes |
| `/srv/pilot/src` | a clone of the repository; images are built from its tags | no (it is the repository) |
| `/srv/pilot/data` | `VERIFIER_DATA`: `applied.json`, `keys/` (wrapped), `operator.log`, `requests.db`, `pid`, `lock`, the marks `deploy` and `watchdog` | `applied.json`, `keys/`, `operator.log` only |
| `/srv/pilot/parties` | `VERIFIER_PARTIES`: one `<id>.json` for each party, and the files it names | yes |
| `/srv/pilot/secrets` | `k0`, `alerts.json`, `pilot-root.pem`, `test-roots.pem` (the container sees it read-only as `/run/keys`) | the two `.pem` only |
| `/srv/pilot/rollback` | the applied set as it was before each release (made anew at every release) | no |
| `/srv/pilot/kept-logs` | what releases before the journal kept of a replaced container (root only); emptied by the daily retention as its files pass 31 days | no |
| the journal (`/var/log/journal`) | the technical logs: the verifier's and the proxy's lines (journald log driver), and the host's own; at most 2 GiB, no line older than `CUNHO_LOG_DAYS` (31) | no |
| `/srv/pilot/marks/` | root's marks, read-only in the container at `/run/marks`: `deploy` (a start the scripts announce), `admin-login` (an SSH login), `host-boot` (a new boot, written before Docker starts) | no |
| `/usr/local/sbin/cunho-login-alert`, `/usr/local/lib/cunho/alert-line.py`, `/etc/cunho/login-alerts.json`, `/etc/cunho/host-role` | the login alert: PAM runs it at every SSH session; root's copy of the two channels | no |
| `cunho-log-retention.timer` | daily at 02:40 UTC: the technical logs' retention (`log-retention.sh`) | no |
| volume `pilot-caddy-data` | the proxy's TLS certificates and their keys | no |
| `/etc/cunho/timers.env`, `/etc/cunho/timer_key` | the timers' settings and their SSH key | no |
| `/srv/pilot/public-keys/probe-statement.pub` | root's, 644, in root's folder (755), mounted read-only at `/run/public-keys` (`VERIFIER_PROBE_STATEMENT_KEY`): the public half of the probe's statement key, brought from the second host by your own hands (4.2 step 1); in no backup | no |
| `/etc/cunho/probe-statement.sha256` | root's, 644: the sha256 of the probe's statement key as your offline record holds it (4.2 step 1), written there by your own hands; install, restore and host-check compare the key in `public-keys` with it, so a file left from before never passes for the right key | no |
| `/etc/cunho/second_known_hosts`, `/usr/local/lib/cunho/ssh-line.py` (with `common.sh` and `printable.py` beside it) | the second host's key, the one file `CUNHO_SECOND` takes it from (written from the offline record); and the check of that line by `ssh -G`, at install, at each run of the timers and in host-check | no |
| `/usr/local/bin/cunho-backup`, `cunho-log-copy` | the two timer scripts (`backup.sh`, `log-copy.sh`) | no |
| `/usr/local/lib/cunho/hostfiles.py` | what root's scripts read the container's folders with (`deploy/pilot/hostfiles.py`) | no |
| `cunho-backup.path`, `cunho-backup-soon.service` | a backup ten minutes after `data/applied.json` is written (one for a burst of writes; a write while a backup runs gets a later one: the path watches again once the backup is queued, and backup.sh starts one more wait when the set changed while it ran) | no |
| `cunho-boot-mark.service`, `cunho-watchdog-mark.service` | the boot mark at each boot, before Docker; the watchdog's mark when the verifier ends with code 70 (`/srv/pilot/marks/watchdog`) | no |
| `cunho-alert-retry.timer`, `cunho-failed@.service`, `/var/spool/cunho-alerts` | the hosts' own lines a channel missed, sent again for seven days; a failed unit of the pilot told to the channels | no |
| `/usr/local/sbin/cunho-egress`, `cunho-egress.service` | the firewall rules for the pilot's network (`egress.sh`), at every boot | no |

The verifier runs as uid 10001, with a read-only root, no capabilities and 512 MiB of memory; its `/tmp` runs no
program. Its port is not published. Only the proxy publishes ports: 80 and 443. The usage counters are served on
the container's own 127.0.0.1, port 9100. The host's firewall keeps both networks of the stack (the bridges
`br-pilot-in` and `br-pilot-edge`: the verifier's and the internet-facing proxy's) from the link-local range, where
the provider's metadata address is (169.254.0.0/16; fe80::/10 and fd00:ec2::254 in IPv6), and from new connections
to the host itself (`egress.sh`; `host-check.sh` checks each rule). Anywhere else on the internet the containers can
still reach: the verifier fetches the issuers' status lists and posts to the alert webhooks.

**The data and party folders belong to the container's user**, and root never opens a path inside them by name:
a link, a device or a pipe planted there would be followed. Root's scripts (the backup, the log copy, the deploy
mark, the rollback copy and `deploy put-back`) go through `hostfiles.py`: it follows no link at any depth, takes
only regular files of uid 10001, reads and writes as uid 10001, and caps what it reads. Something else found there
stops the script, which says what.

**The limits on clients** (final attack, service.md H1: one key, one till cookie, or an outsider reading till
screens could hold every descriptor with bodies never finished). From the outside in:

| Where | Bound | Past it |
|---|---|---|
| Caddy (both Caddyfiles) | headers within 5 s (`read_header`), the whole request within 10 s (`read_body`), the answer within 30 s (`write`), an idle kept-alive connection 30 s (`idle`); headers 16 KiB; a body 256 KiB at most on the node (`max_size`; the verifier takes a little less, 255 KiB, so a body passed on whole is never one byte short of its limit); the whole body taken before the verifier is called (`request_buffers 320KiB`: larger than `max_size`, never the same, since a body that fills a buffer of exactly its size is passed on with the rest still to come, and `check_caddyfile` refuses a Caddyfile otherwise), and the whole answer taken from it at once (`response_buffers 1MiB`), so a client that sends or reads slowly holds the proxy, never the verifier | the connection closed; 413 for a larger body |
| uvicorn (`compose.yaml`) | 600 connections at once (`--limit-concurrency`), an idle kept-alive connection 5 s, headers 16 KiB (`--h11-max-incomplete-event-size 16384`); forwarded headers believed from the proxy's address 172.31.250.2 alone | 503 |
| the verifier's container | 4096 descriptors (`ulimits: nofile`); the proxy's 8192 | (never reached: the 600 above come first) |
| the verifier, per till cookie | 4 requests in flight | 429 |
| per party key (an API key and an audit key are two keys) | 16 | 429 |
| per session id (what an outsider reads from a till's screen), on its own party's host, posts and fetches apart, while it is a live session of that party (any other id counts with every other call with no credential) | 4 each | 429 |
| a method a session's path does not take (`/request/<id>` takes `GET`, `/response/<id>` `POST`) | none | 405, before anything is counted |
| unfinished posts of one client range on one party's host, over all its sessions | 4 | 429 |
| per client network range (an IPv4 address, an IPv6 /48), calls with no credential | 32 | 429 |
| the whole public listener (`VERIFIER_IN_FLIGHT_MOST`, 256 unless set, 16 to 4096) | 256 | 503 |
| the probe's host | 8 of its own, apart from the 256: the probe's calls are always answerable | 429 |
| every body (`VERIFIER_BODY_SECONDS`, 5 unless set, 1 to 60) | arrives whole within 5 s | 408, and the connection ends |
| one area of the listener (a party's API path on the API host, a party's host, the API's own routes; every name that is no party's is one area, `?`) | 48 of the whole | 503 (`area_full` past 10 s) |
| calls with no verified credential, in an area | three parts apart, 12 of 48 each: wallets' fetches, wallets' posts, every other call (so held posts never stop a fetch, and the tills and keys keep 12 whatever the rest hold); two thirds of the whole listener | 503 |
| enrolments | one unfinished from one range; the code read first, whole within 1 s; 4 at once on one party's host for codes that match a pending enrolment only; the same answer whether or not one is pending | 429 / 408 / 503 |
| a wallet's post | 255 KiB at most (a `Content-Length` past it refused before any of the body is read, a body past it the moment the byte past it is read); its first body bytes within 1 s, all of it within 2 s, chunked or not (behind the proxy it arrives at once) | 413 / 408 |
| a body with no verified credential (a wallet's answer aside) | 2048 bytes at most, whole within 2 s | 413 / 408 |
| an answer | each part taken by the client within 5 s, or the call is dropped and its places freed | the connection ends |
| a key that is not `Bearer <b64token>`, or a till cookie of another form (quoted, escaped, spaces, two of them) | | 400, before anything is counted |

Each bound is counted from the request's headers, before its body is read. The loopback listener (the counters
and `/ready`) is a server of its own, which none of this reaches. What is not enforced anywhere: how many
connections one client opens to Caddy (Caddy has no such cap without a plugin; its timeouts and the verifier's
bounds above are what limit what those connections can hold), and the provider's own network in front of the node.
A party's switch: resumptions and unblocks are limited to 12 an hour per party and per kind of key; a suspension
and a block never are (a stolen key cannot leave its owner without the emergency stop), and `cv party
switch-reset <party>` clears the hour's counts. A till's session is never readable through the API.

What these bounds leave: straight at uvicorn's port, callers that never read their answers and posts never
finished would hold places as long as the bounds above let them; port 8000 is reached only through the proxy (it is
not published, and the provider's firewall closes it: 7.2, "The provider's firewall"). Many addresses at once are a
flood, which no count of the verifier's meets. Behind the proxy a post or an enrolment that is never finished never reaches the verifier at all (`request_buffers`); what
reaches it are whole requests, answered in milliseconds. A range's bounds hold one address, and the parts of an area
hold strangers apart from one another and from the verified; but enough addresses sending whole requests fast
enough fill a part of one party (its wallets' fetches, say) for as long as they keep it up. That is met in front of
the node, by the provider's firewall (or its DDoS protection) and the proxy, not by these counts; `area_full` tells
you it is happening, and which party. The probe's till cookie alone states nothing and is told nothing (a call without the
`Probe-Statement` signature of the probe's statement key is `probe_statement_refused`, 4.2 step 1, and its answer
carries no backlog and no `stopped`); it has only its own code budget and its own `/till/probe` rate (one call
each 30 s), and none of the probe's places. Every call of the probe's tills is signed. Whoever holds both the cookie and
`statement.key` (files of the second host) can report a made-up second-host login, which is a guarded event (7.1)
and can stop the service during an absence; and a wrong verdict, which is the alert `probe_says_wrong_yes` (an
alert only, not guarded: the guarded `probe_refuse_failed` comes from the node's own verdicts on the probe's revoked
card). So the second host is kept as carefully as the node: its own fingerprint pinned, keys-only SSH, every login
told (section 2), and the statement key rotated after any doubt (4.2).

### The second host

| Where | What |
|---|---|
| `/usr/local/bin/cunho-receive` | `deploy/pilot/receive.sh`: the only command the node's timer key may run |
| `/etc/ssh/authorized_keys/cunho-recv` | one line: `from="<the node's address>",restrict,command="/usr/local/bin/cunho-receive /srv/cunho" ssh-ed25519 ...` |
| `/srv/cunho/operator.log` | the copy of the operator log: whole lines of UTF-8 text only, the receiver refusing an append with any control character but tab (C0 and C1), a format character (the bidi overrides and isolates, zero-width ones), a line or paragraph separator (U+2028, U+2029), a surrogate, a private-use or unassigned character; append-only (`chattr +a`) where the file system allows it |
| `/srv/cunho/log.seen` | an empty file whose age is the moment the node's log copy last ran; the probe reads it (`log_copy_missing`) |
| `/srv/cunho/retention.seen` | an empty file whose age is the moment the node's daily log retention last told it ran (`retained`); the retention watch reads it (`log_retention_missing`) |
| `/etc/cunho/backup-pin`, `/usr/local/sbin/cunho-backup-pin` | root's, 644: your pin, the name and sha256 of the newest archive you verified with the node key (`backup-pin.sh`, by your own login, weekly: section 7); the daily retention keeps it and all after it, and deletes nothing without it. The receiver has no request that touches it |
| `/srv/cunho/backups/backup-<moment>.tar.gz` and `.tar.gz.seal` | the backups and their seals; none replaces another; immutable (`chattr +i`) where the file system allows it |
| `/srv/cunho-probe/` | `PROBE_DIR`: `probe.json`, `alerts.json`, `pilot-root.pem`, and what `probe init` and `probe enrol` made (the probe's root and keys, its two cards, its till token), `public/status.jwt`, `minutes.log`, `probe.db` |
| `cunho-probe.service` | `deploy/pilot/cunho-probe.service`: `probe run`, one round a minute, as `cunho-probe`, sandboxed |
| `cunho-immutable.timer` | `deploy/pilot/cunho-immutable.{sh,service,timer}`: as root, every five minutes, sets the attributes above |
| `/usr/local/sbin/cunho-second-retention`, `cunho-second-retention.timer`, `/etc/cunho/retention.env` | daily at 03:10 UTC: the retention periods of this host (archives, closed years' log copies, fetch files left behind), each run's moment kept for the retention watch |
| `/var/lib/cunho-marks/` | root's, 755: the marks the probe reads (`admin-login`, and `log_retention_missing`, `second_retention_missing`, `unit_failed` when this host tells them), passed on to the node for the customers |
| `/var/lib/cunho-marks/logins/` | root's, 755: one file for each login, `<UTC seconds>-<value>`, root's, 644, the admin-login mark's one line (the hook makes the folder at the first login); the probe reads each and passes it on, so that every login reaches the node as its own event, not the newest alone; the daily retention removes those older than a week |
| `/usr/local/sbin/cunho-fetch`, `cunho-backups-expire`, `cunho-year-close` | `fetch.sh`, `backups-expire.sh`, `year-close.sh`: the routine's commands on this host (a fetch for a restore or a check, the monthly deletion, the yearly closing), run by you as root |
| a public https address | serves `public/status.jwt` at the `status_url` of `probe.json`, with the type `application/statuslist+jwt` |

**Two accounts, not one.** `cunho-recv` receives: it owns `/srv/cunho` (mode 2750, group `cunho-probe`), and the node's
key line is in root's `/etc/ssh/authorized_keys/cunho-recv` (644), which sshd reads instead of the account's own
`~/.ssh`. Its sessions are not told (`login-quiet`), so sshd holds it to the receiver alone, whatever key it is
given (`host-check.sh second-host` checks this block in `/etc/ssh/sshd_config`):

```
Match User cunho-recv
    ForceCommand /usr/local/bin/cunho-receive /srv/cunho
    PermitTTY no
    AllowTcpForwarding no
    X11Forwarding no
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    ClientAliveInterval 30
    ClientAliveCountMax 4
```

(The ClientAlive lines end a connection whose client stopped answering, a dead or stopped one, within about two
minutes; they do not end a live client that simply sends nothing: its own keepalives answer them. The receiver
therefore ends a request itself when nothing arrives for 60 seconds (`CUNHO_RECEIVE_IDLE`), and when what is sent
takes more than fifteen minutes in all; it waits for its lock five minutes at most. So one stalled or silent request
never holds every later one for long. Tried for real on 2026-11-25: a stopped client was cut after about two
minutes; the idle limit is new since, to be tried again, 7.2 "The running sshd on the second host".)
`cunho-probe` runs the probe: it owns `/srv/cunho-probe`, and reads
only the dates of what is in `/srv/cunho` through the group: `/srv/cunho` is setgid (2750), so `backups` takes the
probe's group on Linux too, and the receiver refuses to run if it has another (each archive stays 600). The
receiver sets `backups` to 750 each time; the kernel may clear its setgid bit then (the receiving account is not in
the group), which changes nothing, since the folder already has the probe's group: `750` or `2750` are both right.
The probe parses what the node answers every minute; a fault there cannot reach the log copy or the backups. On
the node, `CUNHO_SECOND` (in `/etc/cunho/timers.env`) is the whole ssh command that reaches the receiver, not a
host name: keep `timers.env.example`'s line and change only the host at its end, `...  cunho-recv@<second host>`
(the scripts refuse a value whose first word is not a command, and host-check.sh on the node runs it with
`hello`: the receiver must answer). Set `"received": "/srv/cunho"` in `probe.json`.

**Before the first login to the second host** (this comes first of all, before the block below; section 3 step 0
says the same for every machine): in the provider's console, read the new machine's boot log (cloud-init's
`-----BEGIN SSH HOST KEY FINGERPRINTS-----` block), and write its ED25519 fingerprint in the offline record (where
the console does not show that block, as Hetzner's web console does not: the fingerprint read from two independent
networks and compared, section 3 step 0). Then, on your own machine, pin it before any login:

```bash
ssh-keyscan -t ed25519 <second host> > /tmp/second.key && ssh-keygen -lf /tmp/second.key   # the record's? only then:
cat /tmp/second.key >> ~/.ssh/known_hosts && rm /tmp/second.key
ssh-keygen -lf ~/.ssh/known_hosts -F <second host>    # the line you keep: the console's fingerprint, once more
ssh -o StrictHostKeyChecking=yes root@<second host>  # the first login: a key that differs is refused, never offered
```

```bash
# on the second host, once, as root (a fresh Ubuntu 24.04, logged in as root with your key, over the connection
# pinned just above). First the host itself,
# as section 3 step 1 does on the node (the second host runs no Docker): keys only for SSH, no swap, no core files,
# ptrace scope 2, the security updates, the journal alone
apt-get update                                 # a fresh image knows no package lists yet
apt-get install -y git python3-venv caddy unattended-upgrades
install -d -m 700 /etc/cunho
printf '%s\n' 'PasswordAuthentication no' 'KbdInteractiveAuthentication no' > /etc/ssh/sshd_config.d/10-cunho.conf
swapoff -a && sed -i '/\sswap\s/d' /etc/fstab
systemctl disable --now apport.service 2>/dev/null || true
systemctl mask systemd-coredump.socket 2>/dev/null || true
printf 'kernel.core_pattern=|/bin/false\n' > /etc/sysctl.d/60-no-core.conf
printf 'kernel.yama.ptrace_scope=2\n' > /etc/sysctl.d/61-ptrace.conf && sysctl --system > /dev/null
dpkg-reconfigure -f noninteractive unattended-upgrades          # the security origin, daily
apt-get purge -y rsyslog && rm -f /var/log/syslog* /var/log/auth.log* /var/log/kern.log*   # the journal alone
# Ubuntu 24.04's own /etc/pam.d/sshd lets pam_env read each account's ~/.pam_environment into its sessions (the
# login hook's included): that option out, the line kept (host-check refuses it otherwise; on the node install.sh
# does the same). An edit of a conffile, as the hook's two lines below: a later openssh-server package asks.
sed -i -E 's/^([[:space:]]*session[[:space:]]+[^#]*pam_env\.so[^#]*)[[:space:]]user_readenv=1([[:space:]]|$)/\1\2/' \
  /etc/pam.d/sshd && grep -n pam_env /etc/pam.d/sshd                        # no user_readenv left
# your own account, with your key, for the routine's commands (cunho-fetch pack <you>, the copies through your
# machine: runbook 5, 4.5, section 7). Root keeps its key too. A login as you is an admin_login like root's (told,
# and a guarded start on the node): you go to root with sudo -i, with no password (the account has none).
adduser --disabled-password --gecos '' <you>
install -d -o <you> -g <you> -m 700 /home/<you>/.ssh
install -o <you> -g <you> -m 600 /root/.ssh/authorized_keys /home/<you>/.ssh/authorized_keys   # (your key only: check)
printf '%s ALL=(ALL) NOPASSWD: ALL\n' <you> > /etc/sudoers.d/90-<you> && chmod 440 /etc/sudoers.d/90-<you> \
  && visudo -cf /etc/sudoers.d/90-<you>
# (this host's SSH key was pinned on your machine from the console before this login, above. A look at the key
#  from inside this session proves nothing: whoever relayed it would show the real host's file. What shows a
#  relay is the line in YOUR known_hosts, `ssh-keygen -lf ~/.ssh/known_hosts -F <second host>`, against the record.)
# Then the code, verified before any of it runs: the release key in root's keyring, its fingerprint pinned (as
# section 3 step 1), and bootstrap.sh compared with YOUR OFFLINE RECORD:
gpg --import <the release key's public half>
gpg --with-colons --fingerprint <its id> | awk -F: '$1 == "fpr" { print $10; exit }' > /etc/cunho/release-key.fpr
chmod 644 /etc/cunho/release-key.fpr && cat /etc/cunho/release-key.fpr     # the 40 hex digits of your record
git clone --no-checkout <the repository> /srv/cunho-src && tag=<release tag>
git -C /srv/cunho-src show "refs/tags/$tag:deploy/pilot/bootstrap.sh" > /root/bootstrap.sh
sha256sum /root/bootstrap.sh                     # must equal the digest in your offline record (section 3 step 3)
bash /root/bootstrap.sh /srv/cunho-src "$tag" && cd /srv/cunho-src/deploy/pilot     # "verified: <tag>, ..."
# then, from that verified tree:
# (cunho-probe with bash as its shell: `sudo -iu cunho-probe` then reads its ~/.bash_aliases, the `probe` shorthand;
#  useradd --system alone gives /bin/sh, which reads neither)
useradd --system --create-home cunho-recv && useradd --system --create-home --shell /bin/bash cunho-probe
install -d -o cunho-recv -g cunho-probe -m 2750 /srv/cunho /srv/cunho/backups
# 711: others may pass through to public/ (Caddy, as user caddy, serves public/status.jwt) but list nothing; every
# secret file the probe writes in it is its own, 600
install -d -o cunho-probe -g cunho-probe -m 711 /srv/cunho-probe
# the probe's Python environment: the packages the lock deploy/requirements.txt names, each checked by its hash
# (Ubuntu's own are too old for it); made again by 4.8 after each release
bash /srv/cunho-src/deploy/pilot/probe-env.sh /srv/cunho-src /opt/cunho-probe-venv
install -m 755 receive.sh /usr/local/bin/cunho-receive && install -m 755 cunho-immutable.sh /usr/local/bin/cunho-immutable
install -m 644 cunho-probe.service cunho-immutable.service cunho-immutable.timer /etc/systemd/system/
# the login alert and the watch of the node's log retention (both send with root's own copy of the channels)
install -d -m 755 /usr/local/lib/cunho && install -m 644 alert-line.py hostfiles.py /usr/local/lib/cunho/
install -m 755 login-alert.py /usr/local/sbin/cunho-login-alert
install -m 755 retention-watch.sh /usr/local/sbin/cunho-retention-watch
install -m 755 unit-failed.sh /usr/local/sbin/cunho-unit-failed
# the routine's own commands there: the fetch for a restore or a check, the monthly deletion, the yearly closing
install -m 755 fetch.sh /usr/local/sbin/cunho-fetch && install -m 755 backups-expire.sh /usr/local/sbin/cunho-backups-expire
install -m 755 backup-pin.sh /usr/local/sbin/cunho-backup-pin   # your pin of a verified archive (section 7)
install -m 755 year-close.sh /usr/local/sbin/cunho-year-close
# the daily retention there (archives, closed years' log copies, fetch files left behind), with the contract's
# periods, and the journal's own retention (31 days, as on the node)
install -m 755 second-retention.sh /usr/local/sbin/cunho-second-retention
install -m 644 retention.env.example /etc/cunho/retention.env && ${EDITOR:-nano} /etc/cunho/retention.env
install -m 644 cunho-second-retention.service cunho-second-retention.timer /etc/systemd/system/
install -d -m 755 /etc/systemd/journald.conf.d && install -m 644 journald.conf /etc/systemd/journald.conf.d/60-cunho.conf
systemctl restart systemd-journald
install -m 644 cunho-retention-watch.service cunho-retention-watch.timer cunho-failed@.service \
  cunho-alert-retry.service cunho-alert-retry.timer /etc/systemd/system/
install -d -m 700 /var/spool/cunho-alerts && echo second-host > /etc/cunho/host-role
# the host's marks folder (root's; the probe reads it, PROBE_MARKS_DIR in cunho-probe.service): the login mark,
# and the marks of the lines this host sends itself (log_retention_missing, second_retention_missing, unit_failed)
install -d -m 755 /var/lib/cunho-marks && echo /var/lib/cunho-marks > /etc/cunho/login-mark-dir
install -d -m 755 /var/lib/cunho-marks/logins   # one file per login, for the probe (removed after a week)
# root's copy of YOUR two alert channels (the form of docs/VERIFIER.md), written with an editor, mode 600:
( umask 077; ${EDITOR:-nano} /etc/cunho/login-alerts.json )
echo cunho-recv > /etc/cunho/login-quiet       # the node's timers log in as cunho-recv every minute: not told
# PAM has no drop-in folder for sshd: these two lines go at the end of /etc/pam.d/sshd, in this order (the first
# skips the second for cunho-recv's sessions), once. It is a conffile of openssh-server: when a later package
# changes it, the automatic update waits for you, and host-check.sh says so ("conffile prompt").
grep -q cunho-login-alert /etc/pam.d/sshd || printf '%s\n' \
  'session [success=1 default=ignore] pam_succeed_if.so quiet user = cunho-recv' \
  'session optional pam_exec.so quiet /usr/local/sbin/cunho-login-alert' >> /etc/pam.d/sshd
# sshd's block for the receiving account (above), at the very end of sshd_config, once (not in sshd_config.d:
# whether a Match block there ends with its file depends on the OpenSSH version), root's key file folder, and sshd
# started anew with them:
install -d -m 755 /etc/ssh/authorized_keys
grep -qx 'Match User cunho-recv' /etc/ssh/sshd_config || printf '%s\n' 'Match User cunho-recv' \
  '    ForceCommand /usr/local/bin/cunho-receive /srv/cunho' '    PermitTTY no' \
  '    AllowTcpForwarding no' '    X11Forwarding no' '    AuthorizedKeysFile /etc/ssh/authorized_keys/%u' \
  '    ClientAliveInterval 30' '    ClientAliveCountMax 4' >> /etc/ssh/sshd_config
sshd -t && systemctl restart ssh               # sshd reads its files when it starts: host-check.sh checks that
systemctl daemon-reload
systemctl enable --now cunho-immutable.timer cunho-retention-watch.timer cunho-alert-retry.timer \
  cunho-second-retention.timer
# the probe's list served by Caddy (the block below, with the global option first) in /etc/caddy/Caddyfile:
${EDITOR:-nano} /etc/caddy/Caddyfile && caddy validate --config /etc/caddy/Caddyfile && systemctl reload caddy
bash host-check.sh second-host                  # every line "holds" but two, which come later; then log in again and see second-host: admin_login
# (the two: `units: not enabled: cunho-probe.service`, enabled by 4.2 step 5 once the party probe exists, and
#  `receiver: /etc/ssh/authorized_keys/cunho-recv is missing ...`, written at the node's install, section 3 step 4.
#  Run it again after both: every line holds)
# (once the node runs: each login here is a guarded admin_login there; cv alerts, cv alerts confirm <code> on the node)
```

(`probe-lists.<domain>` needs its DNS record, pointing at the second host, before Caddy can get its certificate;
the provider's firewall of the second host opens 22, 80 and 443 for that, and nothing else.)

What the second host enforces, and what it does not:

- The node's key runs `cunho-receive` and nothing else, and only from the node's address (`from=`). The receiver
  appends and stores; it reads, lists and replaces nothing, and removes only the half-written files of a killed
  connection, under the lock of their kind (when nothing can be writing them).
- It caps one request (1 MiB of log, 512 MiB of backup) and all of them: 20 GiB of backups, 160 backups in 24
  hours (the node sends one a day, and at most one every ten minutes after writes of its applied set: 144 in a day
  of writes, plus the one more a backup that saw a write while it ran starts), counted among the archives smaller
  than 4 KiB; the archives of real size (a real one holds the compose file, the proxy configuration, the pilot root
  and the applied set, and is larger) are counted by their bytes instead, 2 GiB in 24 hours, so junk of a few bytes
  sent with a stolen timer key never uses up the day of the real backup; 256 MiB of
  log copy, and 1 GiB and 100 000 files (inodes) that must stay free on the disk (settings at the head of `receive.sh`). One backup and one log
  append at a time (a lock each): requests sent together cannot pass a cap one at a time cannot. A refusal fails the
  node's backup, and the node tells its channels (`node: unit_failed cunho-backup.service`). A stolen key can still
  use up a quota (2 GiB of junk a day, or the 20 GiB of all backups), and so stop real backups from arriving: that
  is told the same way, and `backup_missing` follows (section 7, "Junk is arriving through the timer key").
- The archive's moment is one that exists, and is at most ten minutes ahead of this host's clock.
- `chattr` makes the log copy append-only and each archive immutable, but only where the file system has those
  attributes (ext4, xfs) and `cunho-immutable.timer` runs; where it fails, the second host tells the channels
  (`second-host: unit_failed cunho-immutable.service`). Until it has run (five minutes at most), and on a file system without them, the only guard is
  the forced command. Root on the second host can undo all of it.
- It cannot check a seal: it has no node key. So nothing the timer key sends decides what the second host deletes:
  that is decided by your **pin** (`/etc/cunho/backup-pin`, root's), the name and sha256 of the newest archive
  whose seal you verified with the node key (`deploy backup-check`, weekly, section 7), written by your own login
  (`sudo cunho-backup-pin ...`). The receiver has no request that reads or writes it. The daily retention never
  deletes the pinned archive nor anything that arrived after it, deletes only what arrived before it and past
  `BACKUP_DAYS`, and deletes nothing at all without a pin whose archive is there with that sha256 (a new second
  host: none until the first backup-check pins one). The node also names each backup it sends in its operator log
  (`backup: sent backup-<moment>.tar.gz sha256 <digest>`): an archive that arrived after the pinned one without a
  well-formed seal or such a line is named `backup_unknown` (after six hours, so that a line a minute behind is not),
  for information only: the timer key can write a seal and a line as well as the node can, and push the node's own
  lines out of any window, so it is never a reason to keep or delete, fails nothing, and is never said of the
  pinned archive or of one that arrived before it. A file whose name is not an archive's is `backup_odd_name`, and
  the daily run fails for it. (The probe's own
  `backup_missing` still looks at the newest archive's arrival alone: section "Gaps".)

**A host that serves a static file** (the probe's `public/status.jwt`, or any other) serves it with Caddy's own
`file_server`, for that one path, matched case-sensitively, GET and HEAD only, and 404 for every other path; never
with a Python `http.server` or another development server (which tells its version, answers every method, and
serves every case variant of the path). The whole of `/etc/caddy/Caddyfile` on the second host is the global
option block, then this site block: without the global option Caddy also offers HTTP/3 on UDP 443, which
host-check refuses ("UDP listens on 443"), as on the node (`deploy/pilot/Caddyfile`):

```
{
	servers {
		protocols h1 h2
	}
}

probe-lists.<domain> {
	@list {
		# path_regexp, not path: Caddy's path matcher ignores case, a regular expression does not.
		path_regexp ^/probe/status\.jwt$
		method GET HEAD
	}
	handle @list {
		root * /srv/cunho-probe/public
		rewrite * /status.jwt
		file_server
		header Content-Type application/statuslist+jwt
	}
	handle {
		respond 404
	}
}
```

(The `rewrite` names the one file: nothing else of the folder can be reached, however the path is spelt.)

### Which secret lives where

| Secret | Lives | Never |
|---|---|---|
| The node key K0 (32 bytes) | `/srv/pilot/secrets/k0` on the node, readable by root and by the verifier's user (uid 10001, in the container, which reads it at each start); **one** offline copy, kept by the owner | in the data directory, in a backup, on the second host, in a repository, on a command line |
| The key that seals backups | derived from K0 (HMAC-SHA-256 of a fixed label), never stored: the node seals with it, a restore checks with the offline K0 | anywhere: it is K0's to make |
| The master secret, and each party's request-signing key | wrapped under K0 in `/srv/pilot/data/keys/`; in the backup, still wrapped | unwrapped outside the node's memory. A party's key is made on the node and never leaves it |
| The pilot root's key | the offline machine only, under a passphrase, with the K0 copy | on the node. Only the root's certificate is on the node |
| The alert tokens | `/srv/pilot/secrets/alerts.json` on the node; the probe's `alerts.json` on the second host | in a backup. If lost, make new ones at the two providers |
| The proxy's TLS keys | the volume `pilot-caddy-data` | in a backup. After a restore the proxy gets new certificates |
| The timers' SSH key | `/etc/cunho/timer_key` on the node's host | in a backup. A restore makes a new one |
| The probe's statement key (EC P-256) | `/srv/cunho-probe/statement.key` on the second host, the probe's, 600; its public half on the node, `/srv/pilot/public-keys/probe-statement.pub` (root's, 644, read-only in the container) | the private half on the node, or in any backup of it (it is never there); the public half in no backup either: a restored node gets it again from the second host (4.2 step 1, restore.sh stops for it) |
| A till's token | the cookie `__Host-till` on that till device; the node keeps only its SHA-256 | anywhere else |
| The probe's root key, card keys and till token | the second host, in `PROBE_DIR` | on the node |

What a thief gets from each:

- **A backup, without K0**: no key of the node's. The master secret and every request-signing key in it are
  wrapped (AES-256-GCM under K0). The rest is **in the clear**: the customer list and every party's host name, every
  till's id, party, query, place and token hash, each party's API and audit key DIGESTS (plain SHA-256 of the
  customers' keys: a key that is guessable can be found from its digest offline, which is why a customer's key must
  be random and long, 4.1), the usage counters (each party's volume), and the operator log with every note
  written into it (write no name or phone number with `cv log note`). The archive is sealed, not encrypted: its seal
  shows whether it was changed, and keeps nobody from reading it. Keep the second host as private as the node.
- **The data directory or the database, without K0**: the same, and the sealed copies of results (60 seconds).
- **Root on the running node, or the verifier's own user in its container**: everything, K0 included.
- **A snapshot of the whole disk by the hosting provider**: K0 and the data together.

**A backup made before backups were sealed** has no `.seal` beside it. `restore.sh` refuses it unless told
`--unsealed <that one archive>`, and then says a WARNING: nothing shows that such an archive is this node's, and
whoever could write on the second host could have written it. It still refuses links, devices and names a backup
never has, and still takes nothing but data from it. Before it puts the archive's party files back (step 6), it
stops and names each of them: compare them with the private repository of the node's configuration
(`diff -r /srv/pilot/restore/backup/parties <your copy>`), and only when they are the same, say so with
`touch /srv/pilot/restore/unsealed-parties-looked-at` and run the same command again. Once the first sealed
backup is on the second host, the unsealed ones are kept only until their retention ends.

Keep a copy of the node's configuration in a private repository as well: `compose.yaml`, `Caddyfile`,
`pilot.env`, `release`, the party files, `pilot-root.pem`, `test-roots.pem`. Never `k0`, never `alerts.json`.
A restore takes the Caddyfile, `pilot.env` and the two `.pem` files from there, never from the archive: keep the
copy current after each change.

## 3. First install

Not started before the contract is signed (nothing is paid before the service goes live). The node is not the demo machine.

0. **What you need before the first command** (the first real installation, 2026-11-25, had to improvise each):
   - **The release key and a signed tag**, on your own machine: a gpg key used for nothing else (its public half
     goes to both hosts; its fingerprint into the offline record), and the release as an annotated tag signed by it:
     `git tag -s <release tag> -m <release tag> <commit>`; then `deploy/pilot/deploy.sh bootstrap-digest <release
     tag>` on that machine, its digest into the offline record (4.8).
   - **`<the repository>`**: what both hosts clone. Nothing is trusted because of where it comes from (the tag's
     signature is checked against the pinned key, step 3), so any git URL both hosts can read will do: the
     project's private repository with a read-only deploy key, or, with no repository host at all, a bare
     repository on each host that you push to from your machine:
     ```bash
     # on each host, as root, once
     git init --bare /srv/git/cunho.git
     # on your machine, for each release: the branch and the signed tag
     git push root@<host>:/srv/git/cunho.git <branch> refs/tags/<release tag>
     ```
     `<the repository>` is then `/srv/git/cunho.git`, and a release's `bootstrap.sh ... fetch` fetches from it
     after your push.
   - **The offline machine** (the pilot root's key, the K0 copy): Python 3.10 or later (`tools/pilot_root.py`
     uses `match`: macOS's own `/usr/bin/python3` is 3.9 and cannot read it) with the package `cryptography`
     (43 or later), run in a terminal (it asks the root's passphrase with getpass, which needs one; it cannot be
     run from a script or a pipe). For example, with a Python from python.org or Homebrew:
     `python3.12 -m venv ~/pilot-root-env && ~/pilot-root-env/bin/pip install 'cryptography>=43'`, then
     `~/pilot-root-env/bin/python tools/pilot_root.py ...` from a checkout of the release tag.
   - **The names.** `<domain>` (a domain you hold, with its registration date for `VERIFIER_DOMAIN_EXPIRES`), and
     DNS records you can change: `api.<domain>`, `probe.<domain>` and one per party, pointing at the node (step 2);
     `probe-lists.<domain>` pointing at the second host (section 2). The certificates are not yours to make: each
     host's Caddy gets them from Let's Encrypt once the name points at it and ports 80 and 443 are open there.
   - **Each new machine's SSH host key, from the provider's console, before the first login.** A man in the middle
     of a first SSH session is root on that machine and receives K0 when it is copied. So for each new machine (the
     node, the second host, a restored node, a rehearsal's scratch machine): open the provider's web console (its
     serial or VNC console, or the cloud-init log it shows, where Ubuntu prints `ci-info: ... ssh-ed25519 ...` or
     the `-----BEGIN SSH HOST KEY FINGERPRINTS-----` block), read the ED25519 fingerprint there, and write it in the
     offline record. Then pin it on your machine before any login, a `known_hosts` line written from the record
     (the key itself, from `ssh-keyscan -t ed25519 <host>`, kept only if `ssh-keygen -lf` of it shows the console's
     fingerprint), and connect only with `-o StrictHostKeyChecking=yes` (or `StrictHostKeyChecking yes` for those
     hosts in your `~/.ssh/config`): a key that differs is refused, never offered for acceptance.
     **Where the console does not show it** (Hetzner's web console, 2026-11-30: cloud-init writes the fingerprint
     block to the serial console, which the web console does not show; first look in the console's own log view, if
     the provider has one): read the key from two independent networks instead, before any login, and compare.
     From your machine `ssh-keyscan -t ed25519 <host> > /tmp/k && ssh-keygen -lf /tmp/k`, and from a host of yours
     on another provider's network, reached over a connection already pinned, `ssh <you>@<that host> ssh-keyscan -t
     ed25519 <host> | ssh-keygen -lf -`. Only when the two fingerprints are the same is it written in the offline
     record (with the words "two networks, <date>") and the line kept; when they differ, nothing is sent to that
     machine: delete it at the provider and rent another. (A relay would have to sit on both paths at once; the
     console is still the better witness where it works.) K0, the alert
     tokens and every other secret cross only connections so pinned. (The node's timers to the second host use the
     same rule: `CUNHO_SECOND` takes the second host's key from `/etc/cunho/second_known_hosts` alone, written
     from the record, with `StrictHostKeyChecking=yes`; install.sh, backup.sh, log-copy.sh and host-check.sh judge
     the line by what `ssh -G` says ssh will do with it, and refuse any other file, a `KnownHostsCommand`, a proxy
     or a second, weaker value; 7.2 "Host keys from the console".)
   - **Your two alert channels** (two webhooks at different providers, https names, not addresses:
     `docs/VERIFIER.md`, "Health, readiness and alerts"), the second host (section 2, done first), and a scratch
     machine for the rehearsal (step 8).

1. **Rent the node.** Before the first login, its SSH host key from the provider's console into the offline record,
   and pinned (step 0); every session below, and the K0 copy of step 4, over that pinned connection only. In the
   provider's firewall, open TCP 22, 80 and 443 and nothing else. SSH takes keys only:
   `PasswordAuthentication no` and `KbdInteractiveAuthentication no` in a file of their own,
   `/etc/ssh/sshd_config.d/10-cunho.conf` (Ubuntu's `sshd_config` reads that folder first, and the first value of a
   setting wins; `sshd_config` itself, a conffile, stays as the package made it), then `sshd -t && systemctl
   restart ssh`. Install Docker Engine
   with its compose plugin, git, python3, iptables and a time-sync client. Run nothing else on it. Docker comes from
   Docker's own repository (host-check and `deploy docker-update` know its packages by those names), the rest from
   Ubuntu's:
   ```bash
   apt-get update && apt-get install -y ca-certificates curl git python3 iptables systemd-timesyncd
   install -m 0755 -d /etc/apt/keyrings
   curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
   printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' \
     "$(dpkg --print-architecture)" "$(. /etc/os-release && echo "$VERSION_CODENAME")" > /etc/apt/sources.list.d/docker.list
   apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
   timedatectl show -p NTPSynchronized --value          # yes
   ```
   Before anything of the pilot is on it, so that what is in the process's memory is never written to a disk,
   copied by the provider, or read by another process:
   ```bash
   swapoff -a && sed -i '/\sswap\s/d' /etc/fstab && swapon --show          # prints nothing
   systemctl disable --now apport.service 2>/dev/null || true   # first: Ubuntu's apport writes its pattern back as it stops
   systemctl mask systemd-coredump.socket 2>/dev/null || true
   printf 'kernel.core_pattern=|/bin/false\n' > /etc/sysctl.d/60-no-core.conf
   printf 'kernel.yama.ptrace_scope=2\n' > /etc/sysctl.d/61-ptrace.conf && sysctl --system > /dev/null
   printf '%s\n' '{"no-new-privileges": true, "live-restore": true, "icc": false, "log-driver": "journald"}' \
     > /etc/docker/daemon.json && systemctl restart docker      # the same as deploy/pilot/daemon.json
   apt-get install -y unattended-upgrades && dpkg-reconfigure -f noninteractive unattended-upgrades   # security origin
   apt-get purge -y rsyslog && rm -f /var/log/syslog* /var/log/auth.log* /var/log/kern.log*  # the journal alone
   # Ubuntu 24.04's own /etc/pam.d/sshd: pam_env reads each account's ~/.pam_environment into its sessions (the
   # login hook's too). install.sh takes that option out itself (and says so); this is the same, for a host-check
   # run before it. A conffile: a later openssh-server package asks about it.
   sed -i -E 's/^([[:space:]]*session[[:space:]]+[^#]*pam_env\.so[^#]*)[[:space:]]user_readenv=1([[:space:]]|$)/\1\2/' \
     /etc/pam.d/sshd
   # The pilot's folder on a file system of its own, of a fixed size (16 GiB; more if the contract's volumes need
   # it): the verifier's data and party files are written by the container, which could otherwise fill the host's
   # root file system and stop the journal, the backups and Docker. host-check.sh checks it is its own mount.
   # The image holds only what was written in it (mkfs gives the rest back to the disk under it, and so does
   # Ubuntu's weekly fstrim.timer): its 16 GiB are a bound, not a reservation. Keep that much free on / besides;
   # host-check.sh checks that the room under it holds what the image may still take, and a GiB more.
   fallocate -l 16G /srv/pilot.img && mkfs.ext4 -q -m 0 -L cunho-pilot /srv/pilot.img
   install -d -m 755 /srv/pilot
   echo '/srv/pilot.img /srv/pilot ext4 loop,nodev,nosuid 0 2' >> /etc/fstab && mount /srv/pilot
   rmdir /srv/pilot/lost+found && findmnt /srv/pilot                         # its own file system
   install -d -m 700 /etc/cunho
   gpg --import <the release key's public half>                             # only tags it signed are built
   gpg --with-colons --fingerprint <its id> | awk -F: '$1 == "fpr" { print $10; exit }' > /etc/cunho/release-key.fpr
   cat /etc/cunho/release-key.fpr          # compare the 40 hex digits with the ones you hold offline
   ```
   **The offline record** is yours, on paper or on the offline medium, never on either host and never only in a
   repository: the release key's fingerprint; the sha256 of `bootstrap.sh` of the release you install (step 3; you
   write it when you sign a release that changes that file, 4.8); the SSH host key fingerprint of every machine,
   the node and the second host (and each new node and scratch machine), each read in the provider's console before
   the first login (step 0), never from a session to that machine. Every first contact and every first run below is
   compared with it.
   (The compose file also sets the verifier's core size to zero.) `install.sh` and `restore.sh` first put in place
   the firewall rules of `egress.sh`, the journal's retention (`journald.conf`, 31 days) and the login alert (the
   PAM line in `/etc/pam.d/sshd`, `/usr/local/sbin/cunho-login-alert`, and root's copy of the alert channels,
   `/etc/cunho/login-alerts.json`, copied from `secrets/alerts.json`, or written by you when that is not there
   yet); then they run `deploy/pilot/host-check.sh` and stop until it says that each of these holds: keys-only SSH,
   no swap, the core pattern, coredump masked, apport off, ptrace scope 2, nothing listening but 22, 80 and 443
   (loopback aside), the egress rules, Docker's settings, the login hook, the journal's retention, and automatic
   security updates (with no package held back, and no update of Docker's own packages waiting: those are yours,
   section 7, "Docker's own packages"). Log in once more afterwards: both channels must show `node: admin_login at ...`. Two things no
   script on the node can see stay yours, written in the installation record: the provider's firewall (22, 80,
   443 only), and, in the provider's panel, no snapshots and no provider backups of this disk. Reboot, run
   `host-check.sh` again, and put its output in the record too.
2. **DNS.** One record for each name, pointing at the node, with a lifetime of 300 seconds: `api.<domain>`,
   `probe.<domain>`, and one for each party. Add a CAA record on `<domain>` that names the certificate
   authorities the proxy uses (Caddy uses Let's Encrypt, and ZeroSSL when that fails; take each one's CAA value
   from its own documentation). A party's host name becomes public in certificate transparency logs.
3. **The code, verified before any of it runs.** Root runs no script of the repository before the tag is checked
   with git and gpg alone, against the key pinned in `/etc/cunho/release-key.fpr`. One script does that,
   `deploy/pilot/bootstrap.sh`, and it is not run from the clone as it stands: it is taken out of the clone as a
   file, and its sha256 compared with the one in **your offline record**:
   ```bash
   git clone --no-checkout <the repository> /srv/pilot/src
   tag=<release tag>
   git -C /srv/pilot/src show "refs/tags/$tag:deploy/pilot/bootstrap.sh" > /root/bootstrap.sh
   sha256sum /root/bootstrap.sh     # must equal the digest in your offline record
   bash /root/bootstrap.sh /srv/pilot/src "$tag"                  # verified: <tag>, signed by <fpr>; ... commit <id>
   ```
   It checks that the tag is an annotated tag object, that the object's own `tag` line is the name asked for (an
   older signed release under a newer name is refused), that its signature is good and made by exactly the pinned
   key (VALIDSIG), and only then checks the clone out on it. If the digest differs, or it prints anything but
   "verified", stop: nothing of that clone runs. The digest is never taken from this guide, nor from any page the
   repository's host serves: this guide is a file of the very repository the script checks, and whoever could
   serve a tag of his own could serve a guide whose digest matches his script. You computed it on the machine
   where you signed the release (`deploy/pilot/deploy.sh bootstrap-digest <tag>`, 4.8) and wrote it in the
   offline record beside the release key's fingerprint. (A later release on a node uses the `bootstrap.sh` of the
   verified tree that runs, 4.8.) Then install.sh, restore.sh and every command of deploy.sh (the read-only ones,
   `logs`, `oplog`, `status`, `backup-verify`, `backup-check`, too; all but `bootstrap-digest`, which runs on your
   signing machine) refuse to run unless they run from `/srv/pilot/src`, its HEAD is exactly that tag's commit
   (for an installed node, the release that runs), the tag passes the same check, and `git status` shows nothing
   changed or added. `fetch.sh`, as root, refuses a tree whose HEAD is not a tag or that has changes.
   `host-check.sh` reads and changes nothing, and runs from any tree. Host files are installed from the verified
   tree only, and the timers run those installed copies.
4. **Install.** Run it, do what it asks, run it again. It stops with "YOUR TURN" each time.
   ```bash
   /srv/pilot/src/deploy/pilot/install.sh <release tag>
   ```
   It stops, in this order, for:
   - the release key, if `/etc/cunho/release-key.fpr` is not there yet (step 1);
   - root's copy of your two alert channels, `/etc/cunho/login-alerts.json` (mode 600), for the hosts' own lines,
     while `secrets/alerts.json` is not there yet to copy from (it comes a few stops later): write your two channels
     there, the same as they will be in `alerts.json`. (It is copied only from an `alerts.json` of exactly your two
     channels: once a customer's channel is in it, root's copy is never made from it again. On a restore, or when a
     token changes, write root's copy by hand, your two channels only;)
   - what `host-check.sh` says DOES NOT hold (section 3 step 1 mends each; the `user_readenv=1` of Ubuntu's own
     pam_env line install.sh mends itself, saying so);
   - a clock that is not synchronised (`timedatectl set-ntp true`, then wait for "synchronized: yes");
   - the names: edit `/srv/pilot/pilot.env` (`VERIFIER_URL`, `VERIFIER_DOMAIN`, `VERIFIER_DOMAIN_EXPIRES`) and
     `/srv/pilot/Caddyfile` (replace every name ending in `pilot.example`);
   - the node key: `( umask 077; head -c 32 /dev/urandom > /srv/pilot/secrets/k0 )`;
   - the alert tokens: write `/srv/pilot/secrets/alerts.json` with an editor. Exactly two webhooks of yours at
     different providers (the form is in `docs/VERIFIER.md`, "Health, readiness and alerts"), and, for each
     customer's party, its customer channel (`"party": "<id>"`, 4.1; the probe needs none). root's copy for the
     hosts' own lines, `/etc/cunho/login-alerts.json`, holds your two only;
   - (not a stop: set it with the names, when you edit `pilot.env`) the automatic stop's settings, only if the
     contract asks for other figures than the defaults (four hours to
     confirm, 48 hours of life, 3 days of absence at most): `VERIFIER_CONFIRM_WITHIN`, `VERIFIER_LIFE_WITHIN`
     (seconds), `VERIFIER_ABSENCE_MOST` (days) and `VERIFIER_CRL_AGE_MOST` (seconds a revocation list is used after
     its thisUpdate, seven days by default) in `/srv/pilot/pilot.env`; write any change in the installation
     record. Set `VERIFIER_CRL_AGE_MOST` there for each issuer whose CA publishes CRLs, at about twice the CA's
     publishing period (a CA that publishes daily: two days, 172800); a monthly publisher needs about two months,
     and that is then how long a replayed CRL can hide a revocation. Write the CA's period and the figure in the
     installation record. `VERIFIER_LINES_KEPT_DAYS` (days each customer's record of lines is kept, 8 to 400, 35
     unless set) is the contract's figure: set it there when the contract says another, and write it in the
     installation record (the record holds your activity too: the table "What is deleted, and when"). A change
     is read at the next start (`deploy restart`). A longer period is in force from that start (the lines already
     kept are given their new ends in the background). A shorter one deletes nothing by itself: the start writes
     in the operator log `lines kept: VERIFIER_LINES_KEPT_DAYS asks <n> days, shorter than the <m> in force: <N>
     lines would go (<party> <count>, ...)`; read it (`deploy oplog 5`), and only if that is what you meant,
     `cv log note "<why the customers' record is shortened>"` then `cv lines shorten`, which puts it in force and
     deletes those lines (so a typo in the setting cannot erase a customer's record). The marks' paths (`VERIFIER_DEPLOY_MARK`, `VERIFIER_ADMIN_LOGIN_MARK`, `VERIFIER_HOST_BOOT_MARK`) are
     set in `compose.yaml` and are not changed;
   - `pilot-root.pem` (the pilot root's certificate, from the offline machine: `python tools/pilot_root.py make
     <folder>`, run there once, in a terminal, with the Python of step 0: it asks the root's passphrase and writes
     the root's certificate and its encrypted key into `<folder>`; copy only the certificate, `pilot-root.pem`) and
     `test-roots.pem`, both into `/srv/pilot/secrets`. `test-roots.pem` is the roots of the test issuers you know
     of (your own test issuer's, the reference wallet ecosystem's test issuers'), PEM certificates, at least one: a
     live deployment refuses any issuer entry anchored on one of them, so that a test credential is never
     accepted live (a test deployment trusts only these);
   - the offline copy of K0. Copy `/srv/pilot/secrets/k0` over SSH to your own machine, straight onto a removable
     medium (never onto its own disk), and unplug the medium when the copy is compared: it is online only for
     that moment. Compare `sha256sum /srv/pilot/secrets/k0` with the copy's. Then
     `date -u +%F > /srv/pilot/k0-offline-copy.noted`. (Nothing on the node can check where the copy went: write
     the medium and the date in the installation record);
   - the second host: set `CUNHO_SECOND` in `/etc/cunho/timers.env`, add the printed key line (with the node's
     address in `from=`) to `/etc/ssh/authorized_keys/cunho-recv` there, and put the second host's key in
     `/etc/cunho/second_known_hosts` only after comparing it with the offline record, the very key compared being
     the one kept (the install's YOUR TURN prints these three commands): `ssh-keyscan -t ed25519 <second host> >
     /root/second.key`, `ssh-keygen -lf /root/second.key` (the fingerprint the record holds?), then `install -m
     644 /root/second.key /etc/cunho/second_known_hosts && rm /root/second.key`. A scratch node never does this with the production second host. (The node holds no other credential for the
     second host than this timer key, which runs the receiver alone: archives are fetched through your own machine,
     runbook 5 step 3.) A settings file made by an earlier release also needs the `CUNHO_SEAL`, `CUNHO_CHECK`
     and `CUNHO_LOG_DAYS` lines of `deploy/pilot/timers.env.example` (and `CUNHO_UID`, `CUNHO_AGAIN`, which it does
     not stop for): the install stops until it has the first three.

   Between the stops it makes the folders, builds the image at the tag (signed: `git verify-tag`), runs `init`
   once on the empty data directory, runs `apply` if party files are there (each live party with an API key or an
   audit key, `key_sha256` or `audit_key_sha256`: `apply` refuses one with neither, 4.1 step 2), checks the Caddyfile, writes the
   deploy mark, starts both services, waits for `/readyz`, and installs and enables the two timers and the path
   unit that backs up ten minutes after the applied set is written.
5. **Look at the first start's log** for the line "the clock's state cannot be asked here". If it is there, the
   verifier takes the clock as synchronised without knowing: see "Gaps found while writing this".
   ```bash
   deploy logs pilot-verifier | grep -i clock
   ```
6. **The first backup, at once**, and check that it arrived.
   ```bash
   systemctl start cunho-backup.service && journalctl -u cunho-backup.service -n 5 --no-pager   # "..., sealed"
   # on the second host, as root
   sudo ls -l /srv/cunho/backups | tail -n 2                                  # the archive and its .seal
   ```
   Then check it and pin it at once, as section 7's weekly check does (`deploy backup-check`, then from your own
   machine the line it printed, `ssh <you>@<second host> sudo /usr/local/sbin/cunho-backup-pin <name> <sha256>
   checked-<...>`, as it is: never typed from `ls` or `sha256sum` on the second host): until a pin exists the
   second host deletes no archive at all, and after ten days without one it says `backup_pin_old`.
7. **Check from outside**: `curl -sS https://api.<domain>/readyz` answers `{"ready": true}` and nothing more.
   What only you are told (the alert messages still owed to a channel, the applied set's generation) is on the
   container's loopback: `deploy status` shows it (GET /ready on the counters port), and `cv alerts` lists what
   is owed.
   **And the alert channels**: `cv alerts test` (the running process sends it: the verifier must be up), then
   look at both channels: each shows a line with `test_alert` within a minute, and its end a minute after. The
   process reads the two operator channels of `alerts.json` only when it starts: after one's address or token
   changes, `deploy restart` (outside opening hours) and then `cv alerts test`. (Customer channels are read
   again on the commands' signal: no restart for those, 4.1.) The
   probe has its own channels file: on the second host, `probe alert-test` sends one line to each and says
   which took it. Each host also has root's copy of the channels, `/etc/cunho/login-alerts.json`, for the lines
   the hosts send themselves (`admin_login`, `log_retention_missing`): when a token changes, change it there too,
   and test it with `python3 -I /usr/local/lib/cunho/alert-line.py /etc/cunho/login-alerts.json "node: test at
   <time>"`.
8. **The party `probe`** (section 4.2: from the start with both formats, its SD-JWT VC till and its mdoc till), then **the customer's party** (4.1), then **the rehearsal** of a restore
   (runbook 5, "The rehearsal": `restore.sh --rehearsal` on a scratch machine, which never touches the production
   second host, and is destroyed after) before any customer's till is confirmed.

## 4. Procedures

A backup runs by itself ten minutes after the applied set is written (one for a burst of writes; a write while a
backup runs gets a later one): after `till confirm`, `till revoke`,
`apply`, `cert load`, `till revoke-again` and `key rotate master` (`cunho-backup.path`), so that a restore never
brings back older keys, or a till that was revoked. After `key rotate k0` and `key forget`, which do not write the
set, run it by hand:

```bash
systemctl start cunho-backup.service
```

(A restore or a rollback still revokes again every till the operator log says was revoked: runbook 5, 4.8.)

### 4.1 Onboarding a party

On paper first. No till of a customer's party is confirmed on the live node before these five are on file, and
their dates are written into the operator log (`cv log note`): the customer's signed declaration that it was
informed (contract, clause 5.3), with the letter to the authorities sent; the contract in effect; the signed
data-processing agreement; the records of the wallet acceptance test and of the alignment with the issuer, and
the rehearsed restore. (The one till labelled "acceptance", on your own device, needs the first three only, and
is revoked when its record is written.)

1. **DNS**: the record `<party>.<domain>`, lifetime 300 seconds.
2. **The party's file**: `/srv/pilot/parties/<party>.json`, with the files it names beside it (the issuer's
   roots, one sample credential of the issuer). The fields are in `src/cunho_verifier/applied.py` and
   `src/cunho_verifier/parties.py`. Set `rp.until` as the contract says. Read the party's `name`, `words`,
   `fallback`, `support` and `notice` yourself, as a person at the till will read them.
   **Its key.** The customer makes its key and gives you only the key's SHA-256 (never the key): `key_sha256` for
   an API key (a system of its own starts sessions and reads verdicts), or `audit_key_sha256` for an audit key (a
   till-only customer: its record and its stop switch, nothing else; the table under step 2's onboarding text), or
   both (never the same digest in both, never the digest of an empty key: both refused). A live party needs one of
   the two: `cv apply` and `cv cert load` refuse a party with neither, naming it, and `cv apply` lists the parties
   that have an audit key; check yours is among them. Tell the customer, when it makes an audit key, that this key
   can also suspend its whole service and block its tills (step 2's onboarding text).
   ```bash
   chown -R 10001:10001 /srv/pilot/parties
   ```
   **Its issuers, of either format, and its claims by path** (`docs/VERIFIER.md`, "Issuers", "mdoc presentations",
   "Claims by path"; a file written before paths needs no change: a claim written as a name means what it always did):
   - An issuer entry is an SD-JWT VC issuer (`"format": "dc+sd-jwt"`, the default: `anchors`, `name`, `iss`,
     `types` of vct, `sample` an SD-JWT VC) or an mdoc issuer (`"format": "mso_mdoc"`): `anchors` the issuer's IACA
     (one certificate, PEM), `types` its document types, `sample` the IssuerSigned of one mdoc in base64url (as the
     issuer's credential response gives it), `name` optional (where given, the document signer must carry it), and
     no `iss` (an entry that names one does not load).
     Or a W3C credential issuer (`"format": "jwt_vc_json"`, `docs/VERIFIER.md` "W3C credentials as JWT"): `types`
     of W3C credential types, `iss` an https URL with `name` as for an SD-JWT VC, or a `did:key`/`did:jwk` with no
     `name` and its key pinned in `signer_keys` (`cunho-verifier key fingerprint <did>` prints it) and either
     `status.signer_keys` (its own list key, never its card key) or `status.anchors` for its lists, `status.form`
     `"vc"` for W3C status list credentials, and a query that names `type` (and `type_values`) in place of `vct`.
   - `class` is `pid`, `eaa`, `qeaa` or `pub-eaa`: a record of what the issuer is, never a trust decision. A `pid`
     entry loads in a live deployment too; what a party may ask of it is bounded by its `registered` list.
   - `status`, for either format: `lists` (the exact URIs), `max_issued_age`, `signers` (the names a list's signing
     certificate may carry: names of its own, never an entry's `name`; always give them), `form` (`"jwt"`, the default, or `"cwt"`, the
     Token Status List in CWT form an mdoc issuer serves), and `anchors` (optional: the root the issuer's status
     lists are signed under, where it is not the entry's own, as an IACA's commonly is not). That root's file is
     kept in the applied set and so in the backup; in a test deployment it is among `VERIFIER_TEST_ROOTS` too.
   - A query of an mdoc names `"format": "mso_mdoc"`, `doctype` (in place of `vct`) and, for claims written as bare
     names, the `namespace` they are in; its claims are paths `[namespace, element]`, of as many namespaces as it
     needs. An SD-JWT VC query's claims may be paths too (`["address", "locality"]`, `["nationalities", null]`).
     `value_types` (optional) declares a claim's type (`string`, `full-date`, `tdate`, `uint`, `int`, `bool`,
     `bytes`, `array`, `object`), checked in the credential's own encoding.
   - `registered` (the party's entry in the register of relying parties) may stay names, or list typed entries,
     `{"format": ..., "type": <vct or doctype>, "path": [...]}`, which register that path of that type and format
     and nothing else. A query that asks for a path no entry registers does not load.

   Two complete files to start from (fill in each `<...>` from the customer's papers and the issuer's own
   documents; the files each names go beside it). A customer that asks for the EUDI PID in both formats, the
   holder's choice of wallet answering in either:
   ```json
   {"id": "banco", "name": "Banco Exemplo", "purpose": "Abertura de conta: identificação do titular",
    "key_sha256": ["<SHA-256 of the customer's API key, hex>"],
    "registered": [
      {"format": "dc+sd-jwt", "type": "urn:eudi:pid:1", "path": ["family_name"]},
      {"format": "dc+sd-jwt", "type": "urn:eudi:pid:1", "path": ["given_name"]},
      {"format": "dc+sd-jwt", "type": "urn:eudi:pid:1", "path": ["birthdate"]},
      {"format": "mso_mdoc", "type": "eu.europa.ec.eudi.pid.1", "path": ["eu.europa.ec.eudi.pid.1", "family_name"]},
      {"format": "mso_mdoc", "type": "eu.europa.ec.eudi.pid.1", "path": ["eu.europa.ec.eudi.pid.1", "given_name"]},
      {"format": "mso_mdoc", "type": "eu.europa.ec.eudi.pid.1", "path": ["eu.europa.ec.eudi.pid.1", "birth_date"]}],
    "issuers": [
      {"id": "pid-pt", "class": "pid", "country": "PT", "anchors": "pid-pt-root.pem", "name": "<the name its signing certificate carries>",
       "iss": "https://<the PID provider's issuer URL>", "types": ["urn:eudi:pid:1"], "eku": [],
       "sample": "pid-pt-sample.txt",
       "status": {"lists": ["https://<its status list>"], "signers": ["<the list signer's own name, not the entry's name>"],
                  "max_issued_age": 3600}},
      {"id": "pid-pt-mdoc", "class": "pid", "country": "PT", "format": "mso_mdoc", "anchors": "pid-pt-iaca.pem",
       "types": ["eu.europa.ec.eudi.pid.1"], "eku": [], "sample": "pid-pt-mdoc-sample.txt",
       "status": {"form": "cwt", "lists": ["https://<its status list in CWT form>"], "anchors": "pid-pt-status-root.pem",
                  "signers": ["<the list signer's own name>"], "max_issued_age": 3600}}],
    "queries": {
      "pid": {"vct": "urn:eudi:pid:1", "claims": ["family_name", "given_name", "birthdate"],
              "issuers": ["pid-pt"], "max_status_age": 600},
      "pid-mdoc": {"format": "mso_mdoc", "doctype": "eu.europa.ec.eudi.pid.1", "namespace": "eu.europa.ec.eudi.pid.1",
                   "claims": ["family_name", "given_name", "birth_date"], "value_types": {"birth_date": "full-date"},
                   "issuers": ["pid-pt-mdoc"], "max_status_age": 600}},
    "languages": ["pt"],
    "words": {"pt": {"place": "balcão", "role": "titular"}},
    "fallback": {"pt": "Sem carteira digital? Mostre o documento de identificação ao balcão."},
    "support": "<the customer's support line>",
    "privacy_url": "https://<the customer's privacy page>",
    "notice": {"pt": "O Banco Exemplo lê o seu nome e a data de nascimento para abrir a conta. Nada fica guardado aqui."},
    "opening_hours": {"tz": "Europe/Lisbon", "days": [1, 2, 3, 4, 5], "from": "08:30", "to": "15:00"},
    "rp": {"until": "<the contract's last day, YYYY-MM-DD>", "chain": "banco-access.pem", "key": "banco-access"}}
   ```
   (The PID's date of birth is `birthdate` in SD-JWT VC and `birth_date` in mdoc: each query names the claims of
   its own format. A list signer carries a name of its own, or `apply` refuses the file: `status.signers` names
   the list certificate's own name, never the entry's `name` (the entry's own name among `status.signers` loads
   only with `"one_key": true`), nor the `name` of any other entry in any party, of either format: it is checked
   across every entry of every party. `status.anchors` does not replace the name. An SD-JWT VC issuer that really
   signs both with one key is `"one_key": true` in `status`, and `apply` warns of it at every run
   (`docs/VERIFIER.md`). `one_key` is that entry's alone: another party's entry of the same issuer without it
   refuses the cards that key signs, and `apply` warns of the two.)
   **An issuer that changes its list signer** (one whose list certificate carried the issuer's own name, as the
   old default did): the new list certificate gets a name of its own, named in `status.signers`; the key of the
   old one goes into `status.former`, `["<64 hex digits>"]`, which `cunho-verifier key fingerprint
   <old-list-certificate.pem>` prints (only that command: another tool's hash may match no key; `apply` notes each
   `former` key the node never saw sign a list); and the issuer has the old certificate revoked. Ask every issuer, before its
   entry is taken, whether a certificate of its name ever signed its lists; where its history is not known, pin
   its card signers' keys in `signer_keys` (the same digests, one per key in use) (`docs/VERIFIER.md`, "Changing
   the list signer" and "Pinning the card signers"). A root rollover needs nothing of the kind: one issuing CA
   certified under two roots, for cards and for lists, works. A customer that asks for an mDL (ISO/IEC 18013-5), the holder of age with a valid licence:
   ```json
   {"id": "rentacar", "name": "Aluguer Exemplo", "purpose": "Aluguer de viatura: carta de condução válida",
    "key_sha256": [], "audit_key_sha256": ["<SHA-256 of the customer's audit key, hex>"],
    "registered": [
      {"format": "mso_mdoc", "type": "org.iso.18013.5.1.mDL", "path": ["org.iso.18013.5.1", "family_name"]},
      {"format": "mso_mdoc", "type": "org.iso.18013.5.1.mDL", "path": ["org.iso.18013.5.1", "age_over_18"]},
      {"format": "mso_mdoc", "type": "org.iso.18013.5.1.mDL", "path": ["org.iso.18013.5.1", "driving_privileges"]},
      {"format": "mso_mdoc", "type": "org.iso.18013.5.1.mDL", "path": ["org.iso.18013.5.1", "expiry_date"]}],
    "issuers": [
      {"id": "mdl-pt", "class": "eaa", "format": "mso_mdoc", "anchors": "mdl-pt-iaca.pem",
       "types": ["org.iso.18013.5.1.mDL"], "eku": [], "sample": "mdl-pt-sample.txt",
       "status": {"form": "cwt", "lists": ["https://<its status list in CWT form>"], "anchors": "mdl-pt-status-root.pem",
                  "signers": ["<the list signer's own name>"], "max_issued_age": 3600}}],
    "queries": {
      "mdl": {"format": "mso_mdoc", "doctype": "org.iso.18013.5.1.mDL", "namespace": "org.iso.18013.5.1",
              "claims": ["family_name", "age_over_18", "driving_privileges", "expiry_date"],
              "equal": {"age_over_18": true}, "dates": ["expiry_date"],
              "value_types": {"age_over_18": "bool", "expiry_date": "full-date"},
              "till_display": ["family_name"], "issuers": ["mdl-pt"], "max_status_age": 600}},
    "languages": ["pt"],
    "words": {"pt": {"place": "balcão", "role": "condutor"}},
    "fallback": {"pt": "Sem carteira digital? Mostre a carta de condução ao balcão."},
    "support": "<the customer's support line>",
    "privacy_url": "https://<the customer's privacy page>",
    "notice": {"pt": "A Aluguer Exemplo lê o seu nome, a maioridade e a validade da carta. Nada fica guardado aqui."},
    "opening_hours": {"tz": "Europe/Lisbon", "days": [1, 2, 3, 4, 5, 6], "from": "09:00", "to": "19:00"},
    "rp": {"until": "<the contract's last day, YYYY-MM-DD>", "chain": "rentacar-access.pem", "key": "rentacar-access"}}
   ```
   **What `cv apply` prints for it**: the subject and SHA-256 fingerprint of every root it takes, an mdoc entry's
   root marked `(IACA)` and a status lists' root marked `(status lists)`: compare both fingerprints with the ones
   the issuer publishes or sends you in writing, at the first apply and whenever they change. For an mdoc entry it
   also prints **warnings**, which never stop it: what ISO/IEC 18013-5 Annex B asks of the IACA (Table B.1) and of
   the sample's document signer (Table B.3) that they lack. Read them, and ask the issuer (a foreign authority's
   certificates may differ in form; what trust needs is checked at every presentation all the same). The status
   lists' root's end is on the expiry board (`expires_in_<n>_days:status_root:<entry>`, section 5).
   **Its customer channel first.** In a live deployment every party but `probe` needs a channel of its own in
   `/srv/pilot/secrets/alerts.json`, `{"party": "<party>", "url": "https://...", ...}` (the customer's webhook: it
   receives `service_stopped`, `service_resumed`, `signal <rule> <time>` when a rule of the signals list starts, a
   line for each `present`, `alerts confirm`, `absence on`/`off` and `change settings` (your routine is visible to
   the customer: section 7), and a `change` line for each command that changed the party, in
   fixed words, nothing personal); `cv apply` refuses a live party without one. The running process reads the
   customer channels again when a command signals it (`cv apply` does): no restart. A change of a customer's
   channel (its address or token, later on) sends `change channel <party> <time>` to the current channels and to
   each former address no longer among them: the customer sees that it changed, on both (an address it kept gets
   the line once). Delivery is kept per channel entry (URL, bearer, type and body together): a token rotated on the
   same URL is a new entry that starts clean, and the old entry is owed nothing more from then (its waiting lines
   go to the current channels; an address that took a line is never sent it again). The operator log says it:
   `change channel: the customer channels of <party> changed; told at the current ones and <n> former addresses`,
   followed, when entries were removed, by `; <k> removed entries are owed nothing more (<m> lines waiting go to the
   current channels only)`. After a restore the first reading is "unknown before": a channel changed at a restore is
   not told at its former address; tell that customer yourself. Then test it (the running
   process sends the line, so the verifier must be up), and have the customer confirm the line arrived:
   ```bash
   cv alerts test <party>
   ```
   **Tell the customer, in writing, at onboarding** (the names are those of `docs/VERIFIER.md`; check them there):
   - **its record is pulled, the push is a notice.** Every line for its party is `#<n> <chain> <line>`: `n` its
     party's own number, from 1, one more each time; `chain` the first 16 hex digits of the SHA-256 of its party's
     previous line as numbered (`#<n> <chain> <line>`, UTF-8, no line end), whether or not that line was ever
     delivered. The authoritative record is `GET /v1/parties/<party>/lines?after=<n>&limit=<m>` with its API key or
     its audit key (below), over TLS (`after`: the last number it holds, 0 the first time; `limit` 500 unless given,
     1 to 1000; at most 600 pages an hour); each next page is `after=<next_after>` of the page before (it always
     advances, across any gap), while `more` is true. The record holds every line the party was given, in number
     order, kept `VERIFIER_LINES_KEPT_DAYS` days (35 unless set), with how the push of each ended. Each page, and
     `GET /v1/parties/<party>/state`, gives the store's `record` id: the customer keeps it with the last line it
     checked. Another id means a restore (the store began anew): it pulls again from `after=0`, and its new `#1` is
     `service_stopped restored`; the lines pushed to its channel after its last pull and before the restore are in no
     record any more (it keeps what it received of them). The customer pulls with the documented
     `pull(get, after=<last number it holds>, held_id=<the record id it holds>)` of `docs/VERIFIER.md` (`held_id`
     None the first time), which starts again from `after=0` by itself when the record id is not the one held, and
     runs the reference check of `docs/VERIFIER.md` over the record, not over what its channel received (numbers that follow, each chain over the
     line before, `#1 0000000000000000` only as its first line ever, the first of a new record id, or `service_stopped
     restored <time>`). Where its channel and the record differ, it trusts the record and reports the difference to
     you: a line received that is not in the record is not the node's. The push to its channels is a notice, sent as soon as it
     can be: in number order while a channel is up, but NO order is promised across failures, pauses and channel
     changes, a line a channel had not taken within seven days is dropped for that channel (never from the record), and one
     dead channel never holds up its other channel. So it pulls the record regularly, and at once on any notice it
     does not expect; `GET /v1/parties/<party>/state` gives `last_sequence`, the last number the node gave. A line
     said for every party (`present`, `confirm`, `absence`) goes only to the parties that existed when it was
     said: a party onboarded later never finds earlier ones in its record;
   - it receives, besides the changes of its party, a `signal <rule> <time>` for each start of the security rules
     (each guarded occurrence a line of its own), and the second host's own alerts, passed on by the probe:
     `backup_missing`, `log_copy_missing`, `node_unreachable`, `log_retention_missing`,
     `second_retention_missing`, `unit_failed` (`node_unreachable` reaches it once the node answers again, and only
     for an outage shorter than seven days: after a longer one, you tell it yourself);
   - **what its own system reads in a verdict** (a customer whose backend calls the API): an SD-JWT VC verdict's
     `claims` are as they always were, top-level names (`{"family_name": "Silva"}`), and a claim asked by a path is
     nested along it (`{"address": {"locality": "Porto"}}`); an mdoc verdict's `claims` are nested by namespace,
     `{"<namespace>": {"<element>": <value>}}` (`{"org.iso.18013.5.1": {"age_over_18": true}}`), dates as their
     text (`"1990-07-04"`), and a byte string (a portrait) as `{"bytes": "<base64url>"}`;
   - **what its tills say**: they speak of a *credential* (`credencial`), not a card, and, when the service cannot
     answer, "Indisponível: use a alternativa" ("Not available: use the alternative"). Its own `fallback` line is the
     alternative the till names: have the customer re-read it (one written for a physical student card may need new
     words for what it accepts now);
   - **its keys**: its API key starts sessions and reads verdicts, and may do all the audit key may. A customer that
     only has tills (no system of its own calling the API) holds an **audit key** instead (or besides): it makes the
     key itself and gives you only its SHA-256, which you write as `audit_key_sha256` in its party file (as
     `key_sha256` for the API key). What each may do (`docs/VERIFIER.md`, "Two keys a party may hold"):

     | Endpoint | API key | Audit key |
     |---|---|---|
     | `POST …/requests`, `GET` and `DELETE …/requests/<id>`, `GET …/usage`, `GET /v1/parties/<party>` | yes | no: answered as no key is |
     | `POST …/suspend` (stops every session of the party), `…/resume`, `…/tills/<till>/block` (any of its tills), `…/unblock` | yes | yes: it can stop the party's whole service |
     | `GET …/state`, `GET …/lines` | yes | yes |

     **The audit key can suspend the party's whole service and block any of its tills**: it is the customer's
     emergency key as well as its reading key, to be given only to whom the customer would give that stop. Each key
     is 32 random bytes or more from a cryptographic generator, written as 43 characters of base64url or 64 hex
     digits (for example `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`), never a password or a
     phrase: its digest is in every backup (section 2, "What a thief gets"), and a guessable key is found from it
     offline. The node sees only the digest, so it cannot check that a key is random: it refuses the digest of an
     empty key (`e3b0c442…`) in either list, and the same digest as both an API key and an audit key, and nothing
     more; the randomness is the customer's to keep, written in the contract. Each kind of key has its own limits
     (12 suspensions and blocks an hour, 600 readings of the state, 600 pages of the record), so the holder of one
     never uses up what the other needs. A live party must have an API key or an audit key (so that it can pull its
     record and hold its switch): `cv apply` and `cv cert load` refuse one with neither, naming it, and `cv apply`
     lists the parties that have an audit key;
   - **its own stop switch**, with its API key or its audit key, without you:
     `POST /v1/parties/<party>/suspend` (optional `{"reason": "incident" | "maintenance" | "contract" | "other"}`)
     and `.../resume`; `POST /v1/parties/<party>/tills/<till id>/block` and `.../unblock`; `GET
     /v1/parties/<party>/state`. Suspend and block together are limited to 12 changes an hour (429 past it); resume
     and unblock, which only give back, are never refused by that limit; reading the state is limited apart, to 600
     an hour. A call that changes nothing (suspend twice) counts for nothing and sends no line. A suspended party
     starts no session (its tills show "not available"); a blocked till is answered as a revoked one. Each change
     is a line `change suspended|resumed <party> <time>` or `change till_blocked|till_unblocked <party> <till id>
     <time>` to its channel and to yours. After a restore the switch is off again: the customer sets it again if it
     still wants it.
3. **The proxy**: add a site block for `<party>.<domain>` to `/srv/pilot/Caddyfile` (copy the example block).
   Then, outside the opening hours of every live party and announced a day ahead:
   ```bash
   deploy proxy
   ```
4. **The certificate.** The key is made on the node; only the request and the chain travel.
   ```bash
   cv cert request <party> --out /parties/<party>-request.pem
   ```
   (`--out` writes the request alone into the file; the hint for the next step, `# offline: python
   tools/pilot_root.py sign ... --not-after-utc <instant>`, is shown on the terminal only: keep the instant it
   names. The path is the container's: `cv` runs the command inside the verifier's container, whose only folders
   you can reach from the host are `/parties` (the host's `/srv/pilot/parties`) and `/data`; `/root` is not there.
   So the request is `/srv/pilot/parties/<party>-request.pem` on the host. Never `> file`: the shorthand merges
   what the command says into its output, and the hint would land in the file.)
   Carry the request to the offline machine. There, in a terminal (it shows what it certifies, asks before it
   signs, and asks the root's passphrase), with the Python of section 3 step 0:
   ```bash
   python tools/pilot_root.py sign <folder> <party>-request.pem <party>-signed.pem --not-after-utc <instant>
   ```
   Carry the chain back, into `/srv/pilot/parties/`, and load it:
   ```bash
   cv cert load <party> /parties/<party>-signed.pem
   rm /srv/pilot/parties/<party>-signed.pem /srv/pilot/parties/<party>-request.pem
   ```
   `cert load` validates the whole set with the new party in it, and prints `+ <party>: added`. If it was cut
   short (exit 2), run the same command again.
5. **Check**: `curl -sS https://<party>.<domain>/readyz` answers `{"ready": true}`. It needs every status list
   of the party fresh, which takes a few seconds after the load.
6. **The probe's list of parties**: on the second host add `{"id", "host", "opening_hours"}` for the party to
   `parties` in `/srv/cunho-probe/probe.json`, and `systemctl restart cunho-probe`.
7. **The tills** (4.3), **one request shown to each wallet the contract names**, and the checks of the
   onboarding checklist at each point of use.
8. **Backup at once.** Copy the party's files to the private repository.

A date for the operator log that no other command writes is added as one line (it is copied to the second host
like every line, and cannot be taken back):

```bash
cv log note "<party>: contract in effect <date>, DPA signed <date>, ..."
```

### 4.2 The party `probe`

The probe's party is a party like any other, onboarded once, before the customer's.

1. On the second host, as root, write the probe's three files, each the probe's own and readable by it alone
   (`probe.json`, its fields at the head of `src/cunho_verifier/probe.py`; the alert channels, which hold the
   tokens; and `pilot-root.pem`), written first in `/root` and then put in place:
   ```bash
   install -o cunho-probe -g cunho-probe -m 600 /root/probe.json /root/alerts.json /root/pilot-root.pem /srv/cunho-probe/
   rm /root/probe.json /root/alerts.json /root/pilot-root.pem
   sudo -iu cunho-probe     # then, as the probe's user (section 1's shorthand):
   probe init
   [ -e /srv/cunho-probe/statement.key ] || probe init-statement-key   # once: it never makes a second one
   ls -l /srv/cunho-probe/statement.key /srv/cunho-probe/statement.pub  # -rw------- cunho-probe; the .pub readable
   sha256sum /srv/cunho-probe/statement.pub                             # write it in the OFFLINE RECORD
   ```
   (The probe writes its folder's files 600, statement.pub and `public/status.jwt` 644, whatever the shell's
   umask. A probe made by a release before that, under a login umask of 002, has its certificates and statement.pub
   664 and its store and minutes 644, which host-check refuses ("a file in it is open to others"): as root, `cd
   /srv/cunho-probe && chmod 600 list.pem probe-root.pem signing.pem minutes.log probe.db* && chmod 644
   statement.pub`.)
   The statement key (EC P-256) signs every statement the second host makes to the node: each `/till/probe` call
   carries a `Probe-Statement` header, over its logins, its alerts, a wrong yes, what it measured. The private half
   (`statement.key`, 600, the probe's) never leaves this host and is in no backup. Its public half goes to the node
   **by your own hands, never through the receiver**: from your machine `scp <you>@<second host>:/srv/cunho-probe/statement.pub .`,
   `sha256sum statement.pub` (the same as above), `scp statement.pub root@<node>:/root/`, and on the node, as root:
   ```bash
   install -d -o root -g root -m 755 /srv/pilot/public-keys
   install -o root -g root -m 644 /root/statement.pub /srv/pilot/public-keys/probe-statement.pub && rm /root/statement.pub
   sha256sum /srv/pilot/public-keys/probe-statement.pub        # the same digest again
   # and the digest itself, typed from the offline record (never copied from the file above): which key is right
   printf '%s\n' <the 64 hex digits of the record> > /etc/cunho/probe-statement.sha256 && chmod 644 /etc/cunho/probe-statement.sha256
   deploy restart                                              # the process reads it at its start
   ```
   host-check prints the key's sha256 on its `statements:` line, and fails, as install.sh and restore.sh stop,
   when the key in place is not the one of `/etc/cunho/probe-statement.sha256`: a key left from before (a node
   restored in place, a scratch node reused) never passes for the right one. After a rotation of the statement key
   (below), write the new digest in the record and in that file.
   (compose.yaml mounts `/srv/pilot/public-keys` read-only and sets `VERIFIER_PROBE_STATEMENT_KEY` to it.) Without
   it the node takes no statement of the second host at all, the cookie alone never being enough, and says
   `probe_statement_refused`; host-check on the node fails once the party `probe` exists, and install.sh and
   restore.sh stop for it before the start.
   It makes the probe's cards in both formats (two SD-JWT VCs and two mdocs of the document type
   `app.foaap.probe.1`, one valid and one revoked of each), prints the issuer entry for the party file (`probe`, and
   the mdoc entry `probe-mdoc`), and names the files to give the node: `probe-root.pem`, `probe-sample.txt` and
   `probe-mdoc-sample.txt`. Its status list is signed by a key and certificate of their own, apart from the cards'
   signer: the printed `probe` entry names that signer in `status.signers` (an SD-JWT entry that does not tell the
   two apart is refused by `apply`). Serve `public/status.jwt` at the `status_url`.
2. On the node, write `/srv/pilot/parties/probe.json`: the id `probe`, those two issuer entries, and two queries
   that each ask the one claim `probe`, with no rule and a `max_status_age` of 600; and every other field a party
   file must have (`src/cunho_verifier/applied.py` and `parties.py`: `cert load` refuses a file that lacks one,
   naming it). The whole file, with `<...>` filled in (the issuer entries as `probe init` printed them; `<vct>` the
   `vct` of `probe.json`; the hours every day, the whole day, so that each of the probe's minutes counts):
   ```json
   {"id": "probe", "name": "Probe", "purpose": "Verificação contínua do serviço",
    "key_sha256": [], "registered": ["probe"],
    "issuers": [<the issuer entry probe init printed, its id "probe">,
                <the mdoc issuer entry probe init printed, its id "probe-mdoc">],
    "queries": {"probe": {"vct": "<vct>", "claims": ["probe"], "issuers": ["probe"], "max_status_age": 600},
                "probe-mdoc": {"format": "mso_mdoc", "doctype": "app.foaap.probe.1", "namespace": "app.foaap.probe.1",
                               "claims": ["probe"], "issuers": ["probe-mdoc"], "max_status_age": 600}},
    "languages": ["pt"],
    "words": {"pt": {"place": "verificação", "role": "sonda"}},
    "fallback": {"pt": "Sem carteira, nada a fazer: esta parte é a sonda do serviço."},
    "support": "<your phone or address>",
    "privacy_url": "https://<your domain's page on privacy>",
    "notice": {"pt": "A sonda do serviço lê o atributo probe do seu próprio cartão de teste. Nada fica guardado."},
    "opening_hours": {"tz": "Europe/Lisbon", "days": [1, 2, 3, 4, 5, 6, 7], "from": "00:00", "to": "23:59"},
    "rp": {"until": "<the last day of the pilot, YYYY-MM-DD>", "chain": "probe-access.pem", "key": "probe-access"}}
   ```
   The probe calls no API (its till does): `key_sha256` stays empty, and it needs no audit key (the probe is
   ours). Put the three files beside it (`probe-root.pem`, `probe-sample.txt`, `probe-mdoc-sample.txt`, the names
   the issuer entries give; `probe-root.pem` is the mdoc entry's IACA too). No other party may trust the probe's
   root; `apply` refuses it.
3. Steps 1, 3 and 4 of 4.1 for the host `probe.<domain>`.
4. Enrol the probe's two tills, one for each query. On the node:
   ```bash
   cv till add probe probe "probe"
   ```
   On the second host, with the link it printed: `probe enrol '<link>'`. It prints six digits. On the node:
   ```bash
   cv till confirm <till id> <six digits>
   cv till add probe probe-mdoc probe-mdoc
   ```
   On the second host, with that link: `probe enrol-mdoc '<link>'`; on the node, `cv till confirm <its till id>
   <six digits>`. Without the mdoc till the rounds present SD-JWT VCs only, and an mdoc that should be refused is
   never tried.
5. On the second host: `probe once` must print `"accept": true` and `"refuse": true` (each holds only if it holds
   for both formats). Then `systemctl enable --now cunho-probe`. Backup at once on the node.

**A probe made before it had mdocs** (a release from before de2e640), in this order, the same day as the release:
1. On the second host: `probe init-mdoc` (its document signer under the probe's root, which is the mdocs' IACA,
   and its two mdocs; it prints the mdoc issuer entry), then `probe sign` (the list signed again, so that the
   revoked mdoc's index is revoked in it at once, not at the next ten-minute signing).
2. Copy `/srv/cunho-probe/probe-mdoc-sample.txt` to the node's `/srv/pilot/parties/`; add the printed `probe-mdoc`
   entry and the `probe-mdoc` query (step 2's file above) to `/srv/pilot/parties/probe.json`; `chown -R 10001:10001
   /srv/pilot/parties`; `cv apply`.
3. `cv till add probe probe-mdoc probe-mdoc`; on the second host `probe enrol-mdoc '<link>'`; on the node `cv till
   confirm <till id> <six digits>`.
4. `probe once` on the second host: `"accept": true`, `"refuse": true`; then `systemctl restart cunho-probe`.

**A probe whose list is signed by its cards' signer** (made before the list had a signer of its own), the same day
as the release that refuses such an entry, before its `cv apply`:
1. On the second host, as the probe's user: `probe init-list-signer` (a list signer of its own under the probe's
   root; it prints the new `probe` entry, its `status.signers` naming it), then `probe sign` (the list signed again
   by it).
2. On the node, put the printed entry in place of the `probe` entry in `/srv/pilot/parties/probe.json`; `chown
   10001:10001 /srv/pilot/parties/probe.json`; `cv apply`.
3. `probe once`: `"accept": true`, `"refuse": true`.

**The probe's statement key: a probe made before it, its rotation, and a rebuilt second host.**
- A probe made before the key existed: on the second host, as the probe's user, `probe init-statement-key` (it
  refuses to make a second one), then carry `statement.pub` to the node as step 1 says, `deploy restart`, and
  `systemctl restart cunho-probe` there. Until both are done the node says `probe_statement_refused` and the
  probe `probe_statement_unsigned`.
- Rotation (a suspicion about the second host, or yearly): as root on the second host `mv /srv/cunho-probe/statement.key
  /root/statement.key.old && mv /srv/cunho-probe/statement.pub /root/statement.pub.old`, then as the probe's user
  `probe init-statement-key`; carry the new `statement.pub` to the node (step 1), `deploy restart`, `systemctl
  restart cunho-probe`, `probe once`; then `shred -u /root/statement.key.old && rm /root/statement.pub.old`. In
  between the node refuses the probe's statements (the old key's are no longer taken once the new public half is
  in place): do it outside opening hours, in one go.
- A second host rebuilt (section 2 again, a new machine): its probe is new, and so is its key. Do 4.2 step 1 again
  (a new key; carry the new public half to the node), re-enrol the probe's tills (step 4), and the node takes the
  old key's statements no more. A node restored (runbook 5) keeps the second host's key: its public half is in no
  backup (it lives outside the data), so restore.sh stops before its start for `/srv/pilot/public-keys/probe-statement.pub`:
  carry it again from the second host, as step 1 does.

### 4.3 Enrolling a till, and replacing one

You place the call. The party's named contact stands at the device.

```bash
cv till add <party> <query> "<where the device stands>"     # prints the till id and a link, good for ten minutes
```

The contact opens the link once on the device. The device shows six digits. The contact reads them to you.

```bash
cv till confirm <till id> <six digits>                       # three wrong codes void the enrolment
```

(The backup follows by itself: `journalctl -u cunho-backup.service -n 3` shows it.)

The device then opens `https://<party>.<domain>/till`. Have it restarted once, to see that the code returns by
itself.

To replace a till, or when a device is lost: revoke first, then enrol the new device as above.

```bash
cv till list                  # every till by id, party, query and place, and every enrolment that waits
cv till revoke <till id>                                     # a backup follows at once, by itself
```

A revoked device shows "not available". A till's cookie lasts 400 days and is set again each time the till's page is opened:
a till in use does not run out; a device left switched off for more than a year is enrolled again.

### 4.4 Renewing a party's certificate

A party certificate is valid **90 days**, and never past the party's last day (`rp.until`): `cv cert request`
prints the command to run on the offline machine (`cv cert load` refuses a certificate that lives more than 90
days), with `--not-after-utc <instant>` in it: the end of the party's
last day in the party's own time zone, as the node computes it, in UTC. So renewal comes every
quarter: the alert `expires_in_30_days:deployment_slot_certificate` starts 60 days after the certificate was
issued, then `..._14_...` and `..._3_...`. Renew when the first one comes. It needs the offline pilot root. No
restart, and requests already signed stay valid.

```bash
cv cert request <party> --out /parties/<party>-request.pem   # a new key, kept beside the one in use; the request
                                                             # is /srv/pilot/parties/<party>-request.pem on the host
# offline:  python tools/pilot_root.py sign <folder> <party>-request.pem <party>-signed.pem --not-after-utc <instant>
#           (cert request shows this line on the terminal: copy it from there. By hand only, --not-after <day>
#           ends that day in Lisbon; never both)
cv cert load <party> /parties/<party>-signed.pem             # after copying the chain into /srv/pilot/parties
rm /srv/pilot/parties/<party>-signed.pem /srv/pilot/parties/<party>-request.pem
systemctl start cunho-backup.service
```

Then show one request to a wallet the contract names, and see it accepted. If a request is already waiting for
its chain, `cert request` refuses; `cert request <party> --new` makes another, and the first chain then no longer
fits. After an interrupted `cert load` (exit 2, or the alert `slot_key_unusable`), run the same `cert load`
again.

### 4.5 Rotating the node key K0

Yearly, and on any suspicion about the node. Outside opening hours, announced as a deploy.

```bash
cd /srv/pilot/secrets
( umask 077; head -c 32 /dev/urandom > k0.next ) && chown 10001:10001 k0.next
```

Add `/srv/pilot/secrets/k0.next` to `CUNHO_NEVER` in `/etc/cunho/timers.env`. Then write every key again under
the next node key. The setting is given to this one command:

```bash
docker compose -f /srv/pilot/compose.yaml exec -T -e VERIFIER_WRAP_KEY_NEW_FILE=/run/keys/k0.next \
  pilot-verifier python -m cunho_verifier key rotate k0 2>&1 | python3 -I /srv/pilot/src/deploy/pilot/printable.py
echo "key rotate k0 ended with ${PIPESTATUS[0]}"     # 0, and only then the swap below
```

(The status is the command's, not the filter's: anything but 0, and the swap is not done: the keys would not
unwrap under the new file.)

Nothing the process reads has changed yet. Run no `cert request` and no `cert load` until the next step is
done. Swap the two files and start the process anew:

```bash
mv k0 k0.old && mv k0.next k0
deploy restart
```

In `CUNHO_NEVER`, replace `k0.next` by `/srv/pilot/secrets/k0.old`. Make the new offline copy of `k0` and compare
its `sha256sum`. Then:

```bash
systemctl start cunho-backup.service
```

Check that this backup is sealed under the new K0 and that its keys open under it. Fetch the newest archive as
runbook 5 step 3 does (one file, through your own machine, its sha256 checked on the node), and check it:

```bash
cunho-fetch pack <you> --newest --no-log         # on the second host, as root (sudo -i): prints its sha256
scp -3 <you>@<second host>:fetch.tar root@<node>:/root/fetch.tar             # on your own machine
/srv/pilot/src/deploy/pilot/fetch.sh get --local /root/fetch.tar <sha256> /root/check-k0      # on the node
deploy backup-check /root/check-k0 && rm -rf /root/check-k0
cunho-fetch clean <you>                          # on the second host
```

`backup-check` verifies the seal under the K0 in place, then opens every key of the archive and verifies its
applied set, in a container of its own with no network, no capability, and an empty scratch `/data` instead of the
live one. It must end "the seal verifies, every key opens, the applied set verifies", with the generation you
expect. (The same check, before a restore, tells whether the K0 in place is the one an archive was made under.)

Then the old key. **Every backup made before this rotation opens only with the old K0**: its seal and its keys
are under it. So the old offline copy is kept, labelled with the date of the rotation, until the retention of the
last backup made before it has ended (or until those archives are deleted); runbook 4 may need one of them. Only
the copy on the node goes now:

```bash
rm /srv/pilot/secrets/k0.old        # and take k0.old out of CUNHO_NEVER
```

(`shred` gives no guarantee on a journaling or copy-on-write file system, on an SSD, or on a provider's virtual
disk: the node's copy is really gone only when the node's disk is destroyed at the provider. That is why a
suspected compromise ends with a new node, runbook 4. The offline copy is destroyed by destroying its medium.)

To abandon a rotation before the swap: delete `/srv/pilot/data/keys/*.newk0` and `k0.next`.

### 4.6 Rotating the master secret

Yearly, outside opening hours. Sessions live at most four minutes, so do it when no till is in use.

```bash
cv key rotate master
systemctl start cunho-backup.service
```

If the alert `applied_set_under_previous_master` starts, the command was cut short: run it again.

**What the previous master secret still does.** A rotation keeps the secret before it, wrapped, as `master.prev`:
an applied set authenticated under it is still taken (with the alert `applied_set_under_previous_master`, not a
guarded rule), and the customers' sealed channel destinations are opened under it, until the next rotation
replaces it; it is in every backup, wrapped under K0. In a routine rotation that is what lets a rotation cut short
go on. After a compromise (runbook 4) it is a key the intruder may hold: there, rotate twice, one right after the
other (`cv key rotate master`, a backup, `cv key rotate master` again, a backup): the second rotation pushes the
compromised secret out of `master.prev`, and nothing authenticates under it any more. (No command forgets
`master.prev` alone yet.)

### 4.7 Taking a party out, and destroying its key

1. Tell the party the date. Take the party out of the probe's `probe.json` on the second host.
2. Revoke each of its tills (`cv till revoke <till id>`). `apply` fails while a till still names the party, and
   says which.
3. Move `<party>.json` and its files out of `/srv/pilot/parties` (keep them in the private repository).
4. `cv apply`. It prints `- <party>: removed` and the command that destroys its key.
5. `cv key forget <key>` (the `rp.key` of the party's file). After it nothing on the node can sign in the party's
   name. Copies in earlier backups open only with K0.
6. Remove its site block from the Caddyfile, `deploy proxy` (outside opening hours), remove its DNS record.
7. Backup at once.

To end a party on a date without taking it out, set `rp.until` to the last day and `cv apply`. No session is
created after the end of that day in the party's time zone. To stop at once (a suspension), set it to
yesterday; the alerts `expires_in_30_days`, `_14_` and `_3_days:deployment_party_until` then start for that party
and are expected. While a party is suspended, take it out of the probe's `probe.json` (`systemctl restart cunho-probe`
on the second host) and put it back when it resumes: otherwise `party_not_ready` holds and the suspended days
are counted as not available.

When the party's retention time is over: `cv counters --forget <party>` deletes its counters (it refuses while
the party is in the set), and its party files leave the private repository's working copy.

### 4.8 A release, and a rollback

Deploys happen outside every live party's opening hours and are announced a day ahead. The one exception is a
security fix that cannot wait: write it into the operator log and tell the party the same day. (These two are
your rule: no script checks the hour or the announcement.)

Before the tag is made, on the developer's machine: the tests pass, and `python tools/shipped_keys.py --check`
passes (the list of keys the verifier refuses is current). Then the tag is signed with the release key
(`git tag -s <tag>`: an annotated tag). On that same machine, from your working copy:
`deploy/pilot/deploy.sh bootstrap-digest <tag>`; when the digest it prints is not the one in your offline record
(`bootstrap.sh` changed), write the new one there, beside the release key's fingerprint, with the tag's name. A
restore of a node that ran an older tag uses the digest recorded for that tag. Nothing on the node can see that the tests passed; what it checks is the
signature: an image is built only from an annotated tag signed by exactly the key whose fingerprint is pinned in
`/etc/cunho/release-key.fpr` (section 3, step 1); a lightweight tag, a tag signed by any other key of root's
keyring, and a tag named like an object id are refused. The release prints the tag's commit, to compare with the
one you tagged.

**A tag planted early.** Whoever serves the repository can push a tag under the name of a release you have not
made yet. `bootstrap.sh ... fetch` fetches the one tag asked for and replaces a local tag of that name
(`+refs/tags/<tag>:refs/tags/<tag>`), so a planted one already in the clone never stays in the way; it is then
checked as any tag is, and refused unless the release key signed it. If a release is refused as "not by the
release key" when you know you signed it: look at the tag the server holds (`git ls-remote --tags origin <tag>`
against the commit you tagged), and if it is not yours, make the release under a new name rather than waiting.

**The host side goes with the release.** `deploy release <tag>` also installs the node's own scripts and units from
the verified tree (backup, log copy, retention, `hostfiles.py`, the login hook and its sender, egress, the marks'
units), says which changed, and runs `host-check.sh`; `deploy host` does that alone, for the release that runs.

**Upgrade notes.** The release of the third attack on the hosts changes `CUNHO_SECOND` (`/etc/cunho/timers.env`):
the line now begins `ssh -F none` (no configuration file is read: no `Match`, `Include` or `Host` block of root's
`~/.ssh/config` or `/etc/ssh/ssh_config` can change it) and carries `-o GlobalKnownHostsFile=/dev/null` (only the
pinned file's key is taken), each option a word of its own, and the timers run only the very words that were
judged. `deploy release` brings a line that is exactly the earlier example's, with only its host changed, to the
new one by itself, the host kept (it says so); any other line is refused at the next backup (`unit_failed`):
write timers.env.example's line again with your host at its end, then `bash host-check.sh` (its `second:` line).
The same release makes the node keep the digest of the probe's statement key (4.2 step 1): write it from your
offline record into `/etc/cunho/probe-statement.sha256` before the release, or host-check says `statements: ...
DOES NOT` and a restore stops for it. And the pin line of `deploy backup-check` now has a third word
(`checked-...`): `cunho-backup-pin` refuses the two words alone.

A release can bring a rule a party file applied before does not meet; the set in force is kept,
and the process says which party by an alert. The first such rule: a live party needs an API key or an audit key
(4.1 step 2). A party applied before that rule with neither raises `party_without_key` from the process's first
look after the release (and `cv alerts` lists it): have the customer make an audit key, write its digest as
`audit_key_sha256` in the party file, and `cv apply`.

The release that reads mdoc as well as SD-JWT (0.3.0) changes nothing a party file already says (a claim written
as a name means what it did) and nothing an SD-JWT VC verdict holds. Tell each customer before it: an mdoc verdict's
`claims` are nested `{"<namespace>": {"<element>": <value>}}` and a byte string arrives as `{"bytes":
"<base64url>"}`, for a backend that will ask for an mdoc; the tills now say *credential* and "use the alternative"
(its `fallback` line to re-read, 4.1). After it, the probe takes its mdoc cards as 4.2 says ("A probe made
before").

**The second host and the probe go with the node, the second host FIRST, then the node at once.** Node and second
host are upgraded in ONE window: the second host (its receiver, its scripts and the probe) first, then the node
right after it, with nothing in between. This release changes the form of the probe's `Probe-Statement` header
(`t=; n=; d=<sha256 of the body>; s=`): between the two steps the old node refuses every statement of the new probe
(`probe_statement_refused` on your channels, and the probe's calls count as a stranger's, so `no_probe_session` and
the probe's own alerts may start), and a login on the second host in that time reaches the node only after both run
the release (the probe keeps it until the node takes it). Once the node runs the release, `probe once` says the
call was taken and those alerts end; confirm what is guarded (`cv alerts`). A new
receiver takes every request an older node sends, and a new probe still works with an older node (it reads every
answer an older node gives; for the second host's login, a node of before the per-value answer refused the whole
call when it refused a value, and the probe then said the minute's checks failed instead of the node stopped: one
more reason not to leave them apart). The other order leaves the node sending what the old receiver refuses (the
`retained` of the daily log retention: log-retention.sh passes over that refusal once, says so in its journal, and
fails the run after, `node: unit_failed cunho-log-retention.service`). First, then, on the second host, as root:
the same bootstrap for the tag, in its own clone, from the copy its verified tree holds, then, from that
verified tree, every file section 2 installs, installed again (they are each the release's), the probe's Python
environment made again from the release's lock, and the units started anew:

```bash
# the bootstrap is copied only from a tree that is still the verified one: HEAD at the tag that runs, and nothing
# changed or added (the output of the first two lines: that tag, and nothing at all); otherwise take it from the
# object store as section 2 does, and compare its digest with the offline record
git -C /srv/cunho-src describe --tags --exact-match HEAD && git -C /srv/cunho-src status --porcelain --untracked-files=all
install -m 700 /srv/cunho-src/deploy/pilot/bootstrap.sh /root/bootstrap.sh \
  && bash /root/bootstrap.sh /srv/cunho-src <tag> fetch && cd /srv/cunho-src/deploy/pilot     # "verified: <tag>"
install -m 755 receive.sh /usr/local/bin/cunho-receive && install -m 755 cunho-immutable.sh /usr/local/bin/cunho-immutable
install -m 644 alert-line.py hostfiles.py /usr/local/lib/cunho/
install -m 755 login-alert.py /usr/local/sbin/cunho-login-alert
install -m 755 retention-watch.sh /usr/local/sbin/cunho-retention-watch
install -m 755 unit-failed.sh /usr/local/sbin/cunho-unit-failed
install -m 755 fetch.sh /usr/local/sbin/cunho-fetch && install -m 755 backups-expire.sh /usr/local/sbin/cunho-backups-expire
install -m 755 backup-pin.sh /usr/local/sbin/cunho-backup-pin   # your pin of a verified archive (section 7)
install -m 755 year-close.sh /usr/local/sbin/cunho-year-close
install -m 755 second-retention.sh /usr/local/sbin/cunho-second-retention
install -m 644 journald.conf /etc/systemd/journald.conf.d/60-cunho.conf
install -m 644 cunho-probe.service cunho-immutable.service cunho-immutable.timer cunho-second-retention.service \
  cunho-second-retention.timer cunho-retention-watch.service cunho-retention-watch.timer cunho-failed@.service \
  cunho-alert-retry.service cunho-alert-retry.timer /etc/systemd/system/
[ -d /var/lib/cunho-marks ] || { install -d -m 755 /var/lib/cunho-marks && echo /var/lib/cunho-marks > /etc/cunho/login-mark-dir; }
bash probe-env.sh /srv/cunho-src /opt/cunho-probe-venv        # the release's lock, each file by its hash
systemctl daemon-reload && systemctl restart systemd-journald
systemctl enable --now cunho-immutable.timer cunho-retention-watch.timer cunho-alert-retry.timer cunho-second-retention.timer
systemctl restart cunho-probe
bash host-check.sh second-host                   # every line holds
sudo -u cunho-probe PYTHONPATH=/srv/cunho-src/src PROBE_DIR=/srv/cunho-probe /opt/cunho-probe-venv/bin/python \
  -m cunho_verifier.probe once                   # "accept": true, "refuse": true
```

(`/etc/cunho/retention.env` stays as you wrote it; a release that adds a setting says so in its notes.) The probe's
code is the verified clone itself (`cunho-probe.service` sets `PYTHONPATH=/srv/cunho-src/src`), so the checkout is
its release, and its packages are the release's lock.
(The probe expects `revoked` for its own revoked card: only the probe's enrolled till is told the real code.) Until
both run the same release, `probe_refuse_failed` may start: it is guarded, so confirm it (`cv alerts confirm`) once
`probe once` says `"refuse": true`.

```bash
tag=<tag>
# the bootstrap of the release that runs (its tree was verified when it was released, and every deploy command
# checks it is unchanged), copied out first: the checkout replaces the clone's files
deploy verify && install -m 700 /srv/pilot/src/deploy/pilot/bootstrap.sh /root/bootstrap.sh
bash /root/bootstrap.sh /srv/pilot/src "$tag" fetch && deploy release "$tag"
```

It checks that no other stack runs on the host, builds the image from a clean export of the signed tag (a tag
without `deploy/pilot/Dockerfile` is refused), keeps the image that runs, copies the applied set to
`/srv/pilot/rollback/applied.json.before-<tag>` (anew at every release), says where the old container's lines
are (the journal keeps them, 31 days), writes the deploy mark, starts the new container, waits for
`/readyz`, and prints what changed. The proxy is not touched. Sessions, verdicts and the status lists are in the
store and outlive it; tills show "not available" for a few seconds and return by themselves.

If it does not become ready, or the probe's checks fail after it:

```bash
deploy rollback
```

That starts the image of the release before. It takes minutes, well under the thirty of the contract. It also puts
the clone on the older tag (verified the same way, key and name) and says so: every later command (`put-back`,
`restart`, `proxy`, `host`) runs from the tree of the release that runs. If the older release cannot read the
applied set the newer one wrote, `rollback` prints the command that puts the kept copy back:
`deploy put-back <newer tag>`. Only the three newest kept copies stay in `/srv/pilot/rollback` (each holds every
till's token hash); older ones are removed at each release. It writes the copy into the data directory by renaming (never through
a link that may stand there), then revokes again every till the operator log says was revoked (`cv till
revoke-again`: the copy is of its own moment, and a till revoked since would otherwise work again), and restarts. A
till enrolled since that copy must then be enrolled again. After a rollback the host's own scripts and units are
still the newer release's: `deploy host` (which the rollback prints) puts the older release's in place.

A release that fails part way ends with what the release file says and whether the verifier runs, and what to do
depends on where it stopped. **Before the switch** (the build, the host files: the release file still names the old
tag, and the old container still runs): there is nothing to roll back, and `rollback` would go back one release too
far. It prints the two commands that put the clone and the host files back on the release that runs
(`git -C /srv/pilot/src checkout --detach refs/tags/<current>`, then `deploy host`). **After the switch** (the new
container does not start, or is not ready): `deploy rollback`.

After a change of `pilot.env`, or to restart on purpose: `deploy restart`. To see the state: `deploy status`.

## 5. The alert table

An alert is one line, sent to both channels: `<start|stop> <rule> <party or -> <deployment> <UTC time>`. The
deployment is the API host for the node's alerts and `probe` for the probe's. Every `start` is followed, some
time, by a `stop`. A rule about an event stops ten minutes after the last such event. `area_full` and
`listener_full` alone may say `again` between the two (a new episode inside their hour, after 10 minutes of quiet:
the table below). To see what the node said lately: `deploy status`.

In a rule's name, `<entry>` is an issuer entry of the party, and `<digest>` is the first eight hex digits of the
SHA-256 of the status list's URI: `printf %s '<uri>' | sha256sum | cut -c1-8`. `<n>` is 30, 14 or 3 (10 or 3 for
TLS certificates).

### Sent by the node

An alert that names an issuer entry (`issuer_certificate_ended:<entry>`, `issuer_certificate_revoked:<entry>`) is
raised only by a presentation whose holder proof verified: the SD-JWT VC's key binding, or the mdoc's device
signature over this very session, is checked before any issuer entry is looked for. Someone who only copied an
issuer's signed credential cannot raise it.

| Rule | It means | First thing to do | The tills meanwhile |
|---|---|---|---|
| `clock_unsynchronised` | The node's clock is not synchronised. The whole deployment is not ready. | `timedatectl`; restart the time-sync client. Runbook 2. | Not available, at every party. |
| `sweep_stalled` | No sweep of the store completed for 30 seconds. | `deploy logs --tail 50 pilot-verifier` (look for "the sweep failed"), `df -h /srv/pilot/data`. If it does not stop: `deploy restart`. | A code. Ended sessions are not counted until it stops. |
| `disk_low` | Less than 15% of the data disk is free. | `df -h /srv/pilot/data; docker system df`. Remove images older than the release before: `docker image ls cunho-verifier-pilot`. | A code, until the disk is full; then amber lines. |
| `listener_full` | The whole public listener has refused calls (503 busy) for 10 seconds or more of the last 30: the node is held full from outside, every party at once. Told once an hour at most, as `area_full`. | `deploy logs --since 10m pilot-verifier \| grep -i refused` (each area's line names the area and the bound, never the caller); `ss -tn state established '( sport = :443 )' \| wc -l` on the node. Many addresses: a flood, at the provider's firewall or its DDoS protection. One party's area behind it: `area_full` says which. | Amber "try again" or "not available" for some calls, at every party, while it lasts. |
| `area_full` (party, or `-` for the API's own routes, `probe` for the probe's host) | One area of the listener (a party's API path or its host, the probe's host, or the API's own routes) has refused calls for 10 seconds or more of the last 30: its share of the listener (48 calls at once) is held full, or one part of it for calls with no verified credential (12 of the 48 each: the wallets' fetches, the wallets' posts, every other call), or, on a party's host, its enrolments (4 at once). The rest of the node is served. Told once an hour at most: it holds an hour from its start however often the area fills and empties, and its stop says how many episodes came after the first (`more <n>`). Inside the hour, an episode that begins after 10 minutes or more of quiet is told once, `again area_full <party> ... more <n>` (six an hour at most): a second attack is not hidden by the first. `cv alerts` says beside it whether the area is full now, the episodes so far and the time of the last refusal. | `deploy logs --since 10m pilot-verifier \| grep 'busy: a call to the area'`: each line is `busy: a call to the area <area> was refused at <bound>` (one a minute for an area at most; it names the area and the bound, never the caller). A party's API at its share: call the customer (a loop in its backend, a key used from many places). The strangers' part: calls with no credential, a flood from outside. Its enrolments: someone enrols tills there, or tries to (who stands at its tills; `sessions_flooded` beside it). The probe's host: the probe's own places are apart, so `no_probe_session` would follow only if it holds. If it lasts and nobody explains it: runbook 4. | That party's calls (or the API's) refused 503 while it lasts; the others are served. |
| `configuration_not_loading` | The process cannot read the set of parties it holds. | `deploy status`, then the log. `cv apply`. If it stays: `deploy rollback`. | Not available, at every party. |
| `restart_unannounced` | **Guarded** (7.1): the process started with neither a new deploy mark nor a new boot mark: a crash, an out-of-memory kill, or a hand. Confirm it within four hours, or the service stops. | `deploy logs --tail 200 pilot-verifier`; `docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' cunho-pilot-pilot-verifier-1`; `uptime`. | Not available for seconds, then a code by itself. |
| `restart_by_watchdog` | The watchdog ended a process whose event loop stood still for 30 seconds (exit 70, noted by the host in `/srv/pilot/marks/watchdog`, which the process reads at `/run/marks/watchdog`; a `watchdog` file in its own data folder counts for nothing in a pilot); Docker started it again. Alert only. | The same log. Note the time. Twice after a release: `deploy rollback`. | Not available for up to a minute, then a code. |
| `host_restarted` | The node was rebooted (its boot mark is new): the provider's maintenance, or the security updates. Alert only: it never stops the service, during an absence neither. | `uptime`; `cat /var/run/reboot-required` before, `journalctl --list-boots`. If you did not expect it, ask the provider. For about 30 s after a boot the clock is not yet synchronised: the deployment is not ready that long, and `clock_unsynchronised` is not told within `VERIFIER_BOOT_CLOCK_GRACE` (120 s unless set) of the boot; told after it, it is a real fault (`timedatectl`). | Not available while the node boots and for the first half minute (not ready until the clock is synchronised), then a code. |
| `test_alert` | You ran `cv alerts test`. | Nothing: look that both channels show it. It ends by itself after a minute. | Nothing. |
| `applied_set_not_taken` | **Guarded** (7.1). A command wrote a set and the process refused it. It keeps the old set and keys. | The log line "the applied set was not taken, and the one held stays: ..." says why. Mend, and run the command again. | A code, on the old set. |
| `applied_set_under_previous_master` | A rotation of the master secret was cut short. | `cv key rotate master` again. | A code. |
| `slot_key_unusable` (party) | The party's key is missing or is not the one its certificate names: a `cert load` was cut short. | Run the same `cert load` again. | Not available at that party. Others: a code. |
| `pilot_root_unreadable` | `/srv/pilot/secrets/pilot-root.pem` does not read; its end date is not watched. | `openssl x509 -in /srv/pilot/secrets/pilot-root.pem -noout -enddate`; put the file back from the private repository. | A code. |
| `no_probe_session` | Three minutes without a session of the party `probe`: the probe is down, or nothing from outside reaches the node, or the party `probe` is not ready. | From your own machine: `curl -sS https://api.<domain>/readyz`. On the second host: `systemctl status cunho-probe`. Runbook 1 if the node does not answer. | Unknown until you have looked: nobody is measuring. |
| `hint_internal` (party or `-`) | An error of ours while an answer was checked. For an mdoc, raised only when the holder's device signature over the session had verified (the log says `an mdoc check raised what it did not expect (<file:line>)` and `hint: malformed (internal_after_binding)`): from anyone else's post the same is only a refusal. | `deploy logs --since 1h pilot-verifier \| grep -E 'hint: internal\|internal_after_binding\|did not expect'` gives the file and line. Repeated after a release: `deploy rollback`. | An amber line ("our fault"); the holder scans again. |
| `verdict_status_unmapped` (party) | A credential names a status list the issuer entry does not list: the issuer started a new list. | Ask the issuer for the new list's URI. Add it to `status.lists`; `cv apply`. Runbook 3. | Amber for those credentials. Others: a result. |
| `verdict_status_unavailable` (party) | A credential was presented and no usable copy of its status list is held. | `deploy status`; look for `status_list_down`. Runbook 3. | Amber "try again" for that credential. |
| `verdict_status_stale` (party) | The copy held was checked longer ago than the query allows. | The same. Runbook 3. | Amber "try again"; within a minute, not available. |
| `failure_share_high` (party) | More than 5% of at least 20 fetched sessions in ten minutes ended as try again or met an error of ours. | `deploy logs --since 15m pilot-verifier \| grep -E 'try_again\|internal'` shows which. Then runbook 2 or 3. | Many amber results at that party. |
| `issuer_not_listed` (party) | A credential from an issuer the query does not list was presented. At most once an hour; anyone with a credential can cause it. | `deploy logs --since 1h pilot-verifier \| grep -c issuer_not_listed`. A few: nothing. Many, from real holders: runbook 3. **`hint: issuer_not_listed (root_in_chain)`** in the log is an mdoc whose issuer put its own IACA (a self-signed certificate) into the chain it signs with: ISO/IEC 18013-5 forbids it and every holder of that issuer is refused: tell the issuer, in writing, to take it out. | An amber line ("not from an issuer accepted here"). |
| `issuer_certificate_ended:<entry>` (party) | A listed issuer's signing certificate has run out. Every credential of that issuer is turned away. | Call the issuer. Runbook 3. | An amber line for every credential of that issuer. |
| `status_list_down:<entry>:<digest>` (party) | A refresh of that list and its three retries failed. | From the node: `curl -sS -m 5 -o /dev/null -w '%{http_code} %{content_type}\n' -H 'Accept: application/statuslist+jwt' '<list URI>'`. Call the issuer. Runbook 3. | A code while the copy held is fresh enough; then not available. |
| `status_list_old_when_fetched:<entry>:<digest>` (party) | A fetched list was already half its allowed age: the issuer publishes late, or its host serves an old token. | Ask the issuer whether its publication runs. | A code. |
| `status_list_keys_full:<entry>:<digest>` (party) | The entry's lists came with more list signers than the node keeps for one entry (64), all of their certificates still valid: the list was not taken, and no key was forgotten. | Ask the issuer why its lists change signer so often (a certificate per token?); it should keep one list signer for months. Once the old certificates run out the list is taken again. | The entry's credentials are `try_again` once the copy held is older than the query allows. |
| `status_list_old:<entry>:<digest>` (party) | The copy held has passed five sixths of its allowed age: the issuer has stopped publishing. It will soon not be believed. | Call the issuer now. Runbook 3. | A code now; not available soon. |
| `revocation_list_down:<digest>` (party) | A CRL point an issuer's certificate names did not answer, after its retries. The digest is of the point's URL (`deploy status` names it). | From the node: `curl -sS -m 5 -o /dev/null -w '%{http_code}\n' '<CRL URL>'`. Call the issuer's CA. Runbook 3. | A code while the CRL held is in force and younger than `VERIFIER_CRL_AGE_MOST`; then amber "try again" for that issuer's cards. |
| `revocation_list_unusable:<digest>` (party) | The point's host answers, with a CRL the verifier refuses for its form (a delta, an indirect CRL, a critical extension it does not know, another URL in its distribution point). The CA's publishing, not its host. | The log line names what was refused. Tell the CA. Runbook 3. | As above. |
| `revocation_list_scope:<digest>` (party) | The point's CRL changed scope (complete to partitioned, or back) against what was seen there. | Ask the CA, by a contact you already know, whether it changed how it publishes. If it confirms: runbook 3 step 6 (`cv crl forget`). | As above. |
| `revocation_list_rolled_back:<digest>` (party) | The point served a CRL older (a lower number) than the newest one seen of that scope: a replay over plain http, or the CA started its numbering again. | Ask the CA, by a contact you already know, whether it renumbered (a new CRL signer, a migration). Only if it confirms: runbook 3 step 6 (`cv crl forget`). Otherwise runbook 4. | As above. |
| `revocation_list_old:<digest>` (party) | The CRL held was issued longer ago than `VERIFIER_CRL_AGE_MOST`: the CA has stopped publishing, or someone on the path keeps serving the old one. | Fetch it from the node and look at its thisUpdate (`openssl crl -inform DER -noout -lastupdate -nextupdate`). Call the CA. Runbook 3. | Amber "try again" for that issuer's cards. |
| `revocation_points_full:<entry>` (party) | The issuer entry's chains named more than sixteen CRL points; credentials naming a new one are not judged. | Ask the issuer why its certificates name so many points. | Amber "try again" for the credentials that name a new point. |
| `till_cookie_unknown` (party) | More than five till calls in ten minutes with a cookie that is no till's: a revoked device still open, or someone trying tokens. | Ask the party whether a replaced device is still switched on. If not: runbook 4. | That device: not available. Real tills: a code. |
| `sessions_flooded` (party) | More than three sessions of the party were ended early in ten minutes, each after twenty refused requests: someone floods codes read from a screen. | Call the party: who stands at the till. Nothing to change on the node. | A new code each time; the queue is slower. |
| `party_without_key` (party) | A live party applied before this rule has neither an API key nor an audit key: it cannot pull its record nor hold its switch. From the process's first look, and in `cv alerts`. | Have the customer make an audit key (4.1 step 2) and give you its digest; `audit_key_sha256` in its party file; `cv apply`. | Unaffected. |
| `customer_line_dropped` (party) | A line one of the party's channels had not taken in seven days was dropped for that channel (it stays in the party's record). The operator log says which: `dropped: … was not taken in 7 days` when no channel took it, `… was not taken by <hosts> in 7 days (another of its channels took it)` when only some did. | `deploy oplog 50 \| grep dropped`; call the customer: that channel is dead or refuses (a token revoked, a URL moved). Have it pull its record (`GET /v1/parties/<party>/lines`) and mend or replace the channel (4.1). | Unaffected. |
| `expires_in_<n>_days:deployment_slot_certificate` (party) | The party's certificate ends in n days (30, 14, 3: a certificate lives 90 days, so the first comes 60 days after it was issued, every quarter). | Renew it (4.4). It needs the offline root. | A code until the date; then not available. |
| `expires_in_<n>_days:deployment_party_until` (party) | The party's `rp.until` is n days away. | Read the contract. To go on: set the new `rp.until`, `cv apply`. Else tell the customer the date. | A code until the end of that day; then not available. |
| `expires_in_<n>_days:deployment_pilot_root` | The pilot root's certificate ends in n days. No party certificate can be issued under it after that. | Make the next root offline, name it beside the old one in `pilot-root.pem`, move the parties one at a time (4.4). | A code. |
| `expires_in_<n>_days:deployment_domain_registration` | The domain's registration ends in n days. | Renew the domain. Set `VERIFIER_DOMAIN_EXPIRES` in `pilot.env`; `deploy restart` outside opening hours. | A code. If the domain lapses: nothing works. |
| `expires_in_<n>_days:issuer_root:<entry>` (party) | A root the issuer entry pins ends in n days (for an mdoc entry, its IACA). | Ask the issuer for its next root; add it to the entry's `anchors` file; `cv apply`. | A code until the date; then amber for every credential. |
| `expires_in_<n>_days:status_root:<entry>` (party) | The root the entry's status lists are signed under (`status.anchors`) ends in n days. | Ask the issuer for its next status root; put it in the file `status.anchors` names (compare its fingerprint, printed `(status lists)` by `cv apply`, with the issuer's); `cv apply`. | A code until the date; then a new list of that entry no longer verifies, and once the copy held is older than the query allows every credential of it is `try_again`. |
| `expires_in_<n>_days:issuer_presented_certificate:<entry>` (party) | The certificate the issuer was last seen to sign a credential with (an mdoc's document signer) ends in n days. On that day every credential it signed stops. | Tell the issuer and the party now: credentials must be issued again under a new certificate. Runbook 3. | A code until the date; then an amber line for every credential. |
| `expires_in_<n>_days:issuer_status_certificate:<entry>` (party) | The certificate the issuer was last seen to sign its status list with ends in n days. | Tell the issuer. Runbook 3. | A code until the date; then not available. |

### Sent by the probe

`backup_missing`, `log_copy_missing` and `node_unreachable` do not stay with you: the probe passes each start to the
node on its next call, and the node sends `signal <rule> second_host <time>` to every customer (at most once an hour each). The
node takes a start of the last seven days only: `node_unreachable` reaches the customers for an outage shorter than
seven days; after a longer one, tell them yourself.

| Rule | It means | First thing to do | The tills meanwhile |
|---|---|---|---|
| `node_unreachable` | The probe got no answer from the API host. Sent after one failed round, not two, and never held back while the probe starts. | Runbook 1. | Not available if the node is down; a code if only the probe's route is cut. |
| `probe_accept_failed` | The probe's valid card was not accepted, twice in a row. | On the second host: `probe once` (its `why` says what failed). On the node: `deploy status`. | Probably failing too: check a party's `/readyz`. |
| `second_host_login_refused` | The node refused the login value the probe passed on from the second host's mark (a value more than 8 days old, ahead of the node's clock, or not the probe's till): the node did not note that login. (A call not signed with the probe's statement key is `probe_statement_refused`, not this.) | On the second host: `date -u` against the node's `date -u`; `cat /var/lib/cunho-marks/admin-login`; the probe's log (`journalctl -u cunho-probe -n 20`). A login you did not make: runbook 4, "The second host". | Nothing changes. |
| `host_mark_refused` | The node will never take a mark of the second host the probe passed on (`too_old`: its moment more than seven days before the node's clock): that `unit_failed`, `log_retention_missing` or `second_retention_missing` (or other second-host line) did NOT reach the customers. Raised once. | **Tell the customers yourself** what the second host said (its own line reached your two channels), and why it came late (a long outage, a probe that did not run). `timedatectl` on both hosts if the clocks may differ. | Unaffected. |
| `probe_refuse_failed` | **Guarded** (7.1): the probe's revoked card was not refused, twice in a row (it expects `revoked`). Judged from the node's own verdicts on the probe's sessions, not from what the probe reports: a stolen probe cookie cannot raise it. | `probe once`. If the revoked card was **accepted**: `deploy rollback` at once, and tell the customer (a revoked card may pass). | A code; results may be wrong until this is understood. |
| `probe_statement_refused` | The node refused a call of the probe's that stated something (a login, an alert, a wrong yes): no `Probe-Statement` signature, one that does not verify under `VERIFIER_PROBE_STATEMENT_KEY`, or no such key on the node at all. Nothing of that call is taken: the till cookie alone never states anything. | On the node: `bash host-check.sh` (its `statements:` lines), `sha256sum /srv/pilot/public-keys/probe-statement.pub` against the second host's `statement.pub`; on the second host `journalctl -u cunho-probe -n 20`. A key that differs, or a call you cannot explain: someone holds the probe's cookie, runbook 4, "The second host" (rotate the statement key and replace the probe's tills, 4.2). | Nothing changes; what the second host said is not heard until it is mended. |
| `probe_statement_unsigned` (from the probe) | The probe has no statement key (`/srv/cunho-probe/statement.key` missing): its calls go unsigned, and the node takes none of their statements. | On the second host: `ls -l /srv/cunho-probe/statement.*`; `probe init-statement-key` (4.2 step 1) and carry the public half to the node. | As above. |
| `probe_says_wrong_yes` | The probe reported that its revoked card was accepted, while the node's own verdicts do not say so. An alert only, never guarded: what the probe reports is only its word (whoever holds its till cookie can send it). | Compare `probe once` on the second host with `cv alerts`; if the probe is right, the node's verdicts are wrong: as `probe_refuse_failed`. If not, someone holds the probe's cookie: runbook 4, "The second host" (replace the probe's till, 4.2). | Nothing changes. |
| `probe_round_unjudged` | Since the probe's last signed call, at least one of its presentations ended in an error of ours (5xx, a store that failed, a refusal for a bound, a body not in time) or a session of the probe's got no verdict. The node did not judge that round either way: no `probe_refuse_failed` came from it. An alert only, never guarded; the next whole round is judged as usual. The log line `the probe's round was not judged: N ... error, M ... with no verdict` gives the counts. | On the node: `df -h /srv/pilot` (a full disk is the usual cause), `cv alerts` for `internal_error` at the same time, `deploy logs --since 10m pilot-verifier`; on the second host `journalctl -u cunho-probe -n 20`. Mend the cause. If the probe also says `probe_says_wrong_yes`, watch the next round: a real wrong yes comes back there as `probe_refuse_failed`. | Nothing changes; the service keeps running. |
| (none: a client refused by a limit) | A bound of "The limits on clients" (section 2) refused a request: 429 (a till cookie, a party key, a session or a client range past its count), 503 (the whole listener past `VERIFIER_IN_FLIGHT_MOST`, or uvicorn past 600 connections), 408 (a body not whole within `VERIFIER_BODY_SECONDS`), 413 (a body over 256 KiB, from Caddy; a wallet's post over 255 KiB, from the verifier). The node raises no alert for them: a customer sees its calls refused, a till "not available". | No line says which client (there is no access log). Look at `docker stats --no-stream` and at the proxy's connections by address, looked at and never written down: `docker compose -f /srv/pilot/compose.yaml exec -T pilot-proxy netstat -tn \| awk '$4 ~ /:443$/ {sub(/:[0-9]+$/, "", $5); print $5}' \| sort \| uniq -c \| sort -rn \| head` (the proxy's image has busybox's netstat). One address holding hundreds: block it at the provider's firewall for the time of the incident, and note it in the record. | Calls past the bound refused; the others, the probe and `/ready` keep answering. |
| `party_not_ready` (party) | The party's `/readyz` did not say ready, twice in a row. | Runbook 2. | Not available at that party. |
| `clock_differs` | The node's clock and the probe's differ by more than 5 seconds. | `timedatectl` on both hosts; mend the one that is wrong. | A code; a wrong node clock misjudges dates. |
| `node_alerts_undelivered` | The node holds alerts that did not reach every channel. | `cv alerts` shows how many and which (`deploy status` too, from the loopback /ready); the public `/readyz` no longer says it. Test both webhooks; check `alerts.json`. | A code. |
| `probe_list_not_served` | The host that serves the probe's own status list does not give it. Minutes are "not measured". | Mend the web server on the second host; `probe sign`. | A code. |
| `probe_broken` | The probe's own files do not read (its till token, its key, its cards). | `probe once` says which. | A code. Nothing is measured. |
| `probe_cannot_write` | The probe could not write the minute: the second host's disk is full. | `df -h /srv/cunho` on the second host. | A code. |
| `probe_not_measuring` | Past its start, the probe has measured nothing for a quarter of an hour, whatever the reason: its list, its own files, or the party `probe` never ready. | `probe once` on the second host; `curl -sS https://probe.<domain>/readyz`. | Probably a code; nobody is measuring. |
| `backup_missing` | The newest backup on the second host is more than 26 hours old. (It tells that an archive arrived, not that it is a real one: the probe holds no node key and cannot check a seal.) | On the node: `journalctl -u cunho-backup.service -n 30 --no-pager`, then `systemctl start cunho-backup.service`. A refusal by the receiver (a cap) is in the node's journal, not the second host's: `journalctl -u cunho-backup.service`, and `du -sh /srv/cunho/backups` there. | A code. |
| `log_copy_missing` | For ten minutes the second host has had neither new lines of the operator log nor the word that the copy ran: the newest lines exist on the node alone. | On the node: `journalctl -u cunho-log-copy.service -n 30 --no-pager`; test `CUNHO_SECOND` by hand; `df -h` on the second host. If the journal says "held by the yearly closing": a `deploy year-close <year>` was cut short and holds the copy (`/var/lib/cunho-timers/log-copy.hold`, which does not expire, so that no copy runs in the middle of a closing): run the same `deploy year-close <year>` again to its end. | A code. |
| `expires_in_<n>_days:tls_certificate:<host>` | The TLS certificate that name presents ends in 10 or 3 days: the proxy's own renewal has failed. | `deploy logs --tail 100 pilot-proxy`; check the name's DNS and CAA records and that port 80 is open. | A code until the date; then the device shows a browser error. |

The probe can also send a line that is not a rule and has no `stop`: `probe: <what> at <UTC time>`, at most one
every ten minutes. It means the probe's own store cannot be written, so nothing kept there would ever be sent:
"the probe cannot keep its alerts", "the probe cannot write its minutes", "the probe cannot send from its store",
or "a round failed". First thing to do: `df -h /srv/cunho` on the second host, then
`journalctl -u cunho-probe -n 30 --no-pager`. The tills are not affected; nothing is measured meanwhile.

### Sent by the verifier when it stops or resumes by itself (7.1)

| Line | It means | First thing to do | The tills meanwhile |
|---|---|---|---|
| `service_stopped` | The Paragem automática: a start of a guarded rule unconfirmed for 4 hours, or 48 hours without `cv present` outside an absence, or a guarded start during an absence, or the first start of a restored node (`restored`). No new session is started. Every party's customer channel gets the line too. | 7.1, "After an automatic stop". | Not available, at every party. |
| `service_resumed` | `cv resume` was run: sessions are started again (every party's customer channel gets it too). | Check each party's `/readyz` and one probe round. | A code. |

### Sent by the hosts themselves (not by the verifier, and with no `stop`)

These lines are sent by root's own scripts on each host, with `/etc/cunho/login-alerts.json` (root's copy of the two
channels) and `deploy/pilot/alert-line.py`: the verifier's container can neither stop nor change them, and they are
sent whether it runs or not. (What it can do is write lines into its own operator log, which the log copy carries
to the second host; so the retention watch counts no `log-retention:` line at all, only the node's own `retained`
request, which root's log-retention.sh sends with the timer key, a key the container cannot read: no line it
plants, dated today or in the future, can mute `log_retention_missing`. Whoever holds the node's root holds that
key too, and could send `retained` every day; that is root on the node, for which runbook 4 is.)
On the second host, `log_retention_missing`, `second_retention_missing` and `unit_failed` also leave a mark in
`/var/lib/cunho-marks/` that the probe passes to the node, which signals them to every customer; `admin_login` there
reaches them as `signal admin_login_second_host`. `backup_pin_old`, `backup_pin_broken`, `backup_odd_name`,
`backup_pile` and `logins_overflow` leave their mark there too (the retention watch's, one file a rule, the same
form), reach your two channels at once, and are passed on and signalled to every customer like the three above,
at most once an hour each (a probe of an earlier release passes on only the rules it knows: update it with the
node).

| Line | It means | First thing to do |
|---|---|---|
| `node: admin_login at <UTC time>` | Someone logged in over SSH to the node (sent at the opening of the session by `cunho-login-alert`; no address and no account name in it). | If it was you: `cv alerts`, then `cv alerts confirm <code>`, within four hours (it is a guarded `admin_login`). If not: runbook 4, at once. |
| `second-host: admin_login at <UTC time>` | The same, on the second host. The probe tells the node within a minute, in a call signed with its statement key: on the node it is a **guarded** `admin_login` (`second-host`), four hours to confirm counted from when the node took it (a login up to 8 days old is still taken), at once during an absence. | If it was you: on the node, `cv alerts`, then `cv alerts confirm <code>`, within four hours of the node taking it (`cv alerts` shows it), after the login (a confirm before it does not count). If not: runbook 4, "The second host". |
| `<role>: unit_failed <unit> at <UTC time>` | A unit of the pilot failed on that host: the backup (a cap of the receiver, the second host away, `CUNHO_SECOND` not a command), the log retention, the immutable attributes (or the receiver's log lock held five minutes), the retention watch, the second host's daily retention (`backup_odd_name`, `backup_pin_broken`, `backup_pile`: each also its own line below), the node's daily log retention (`retained` refused twice by a receiver of an earlier release: 4.8, the second host first). | `systemctl status <unit>`, `journalctl -u <unit> -n 30 --no-pager` on that host. A `backup_unknown: <names>` in `cunho-second-retention`'s journal is for information only, never the cause of a failure and never a reason to delete anything: section 7, "Backups on the second host". |
| `second-host: log_retention_missing at <UTC time>` | The node's daily log retention has not told the second host for 48 hours that it ran (its `retained` request, which root's log-retention.sh sends with the timer key after a run that removed all it had to; the receiver keeps the moment it arrived, `/srv/cunho/retention.seen`). A `log-retention:` line in the log copy is not counted: the verifier's container writes the operator log too. Sent again every 24 hours while it lasts. Technical log lines older than 31 days may be on the node. | On the node: `systemctl status cunho-log-retention.timer`, `journalctl -u cunho-log-retention -n 20` ("the second host was not told": `CUNHO_SECOND`), then `systemctl start cunho-log-retention.service`. |
| `second-host: backup_pin_old at <UTC time>` | No archive was pinned for ten days (since the last pin, or since the retention watch first ran on a new second host): no recent archive was checked against the node key, and nothing older than the pin is being deleted. Sent again every 24 hours. | The weekly backup check and its pin (section 7): `deploy backup-check` on the folder of `cunho-fetch pack <you> --newest`, then from your machine the line it printed, as it is (`... cunho-backup-pin <name> <sha256> checked-<...>`). `sudo cunho-backup-pin --show` says what is pinned. If backup-check passes over newer archives, or finds none that verifies: pin nothing else, and follow section 7, "Junk is arriving through the timer key". |
| `second-host: backup_pin_broken at <UTC time>` | The pinned archive is gone from `/srv/cunho/backups`, or its sha256 is no longer the pinned one, or the pin file is not root's own: someone with more than the timer key was on the second host, or a disk fault. Nothing is deleted while it lasts (the daily run fails). Sent at once, then every 24 hours. | Runbook 4, "The second host": `ls -l --time-style=full-iso /srv/cunho/backups`, `lsattr` of the pinned archive, `journalctl -u cunho-immutable`, the logins of the last days. Then check and pin a newer archive. |
| `second-host: backup_odd_name at <UTC time>` | A file in `/srv/cunho/backups` whose name is not an archive's or a seal's (a line end in it, say), or that is not a regular file. Never deleted, never counted; the daily retention fails (`unit_failed`) while it is there. Sent at once, then every 24 hours. | `journalctl -u cunho-second-retention -n 5` (the name, quoted), `ls -la --time-style=full-iso /srv/cunho/backups`. The receiver makes no such name: someone with more than the timer key was on the second host, or a hand's mistake. Runbook 4, "The second host". |
| `second-host: backup_pile at <UTC time>` | More than 1000 archives, or 16 GiB, arrived after the pinned one: all kept, whatever their age, and the daily retention fails. Either the weekly pin was missed for months, or junk is arriving through the timer key. Sent at once, then every 24 hours. | The weekly check of section 7 on `cunho-fetch pack <you> --newest`: if backup-check passes over newer archives, "Junk is arriving through the timer key" (section 7). Otherwise pin what it verified, with its line. |
| `second-host: logins_overflow at <UTC time>` | More than 5000 logins' files were waiting in the login spool (`/var/lib/cunho-marks/logins`): the hook removed the oldest before the probe read them, so some logins were never passed to the node (each was told on your two channels at its opening all the same). Sent once for each overflow. | `journalctl -u cunho-probe -n 50` (is the probe running?), `ls /var/lib/cunho-marks/logins \| wc -l`, `last -n 50`. Thousands of logins are no normal day: runbook 4, "The second host". |

A login line never delays a login: the hook hands the sending to a process of its own, which gives up after 30
seconds. A channel that is down gets the line later: it is kept in root's spool (`/var/spool/cunho-alerts`) and sent
again every five minutes for seven days (`cunho-alert-retry.timer`).

## 6. Runbooks

### Runbook 1: the node is unreachable

**How you learn of it.** `start node_unreachable - probe`. Or a call from the party. If the node and the second
host fail together, nobody is alerted.

**Confirm, in two commands.**

```bash
curl -sS -m 8 https://api.<domain>/healthz                              # from your own machine
ssh root@<node> /srv/pilot/src/deploy/pilot/deploy.sh status
```

**Steps.**

1. Tell the customer now, if it is inside opening hours (the words are below).
2. SSH does not answer: open the provider's console. Is the node running? Restart it there. A node that
   restarts is alerted as `restart_unannounced`; that is right. If the node is gone: runbook 5.
3. SSH answers, the verifier is not running or keeps restarting: read
   `deploy logs --tail 100 pilot-verifier`. "this deployment does not start"
   says why (the node key file, the applied set, a full disk). Mend it, then `deploy restart`.
4. The verifier is ready and the proxy is not running:
   `docker compose -f /srv/pilot/compose.yaml up -d pilot-proxy`, then its log.
5. Both run and `deploy status` says ready, but nothing answers from outside: `dig +short api.<domain>`, the
   provider's firewall and network status, `curl -v https://api.<domain>/healthz` for the certificate.
6. It began with a release: `deploy rollback`.
7. Thirty minutes without a cure: start runbook 5 on a new node.

**It is over when** `stop node_unreachable` arrives and `probe once` on the second host shows both checks true.

**Tell the customer.** At the start: "The credential check is down since HH:MM. Please use the alternative (<the party's fallback>). Next
news by HH:MM." At the end: the cause in one sentence, from when to when, and that the minutes count against
the month's availability as measured.

### Runbook 2: tills show "not available"

**How you learn of it.** `start party_not_ready <party> probe`, or the party calls. Often another alert came
first and names the cause.

**Confirm, in two commands.**

```bash
curl -sS -m 8 https://<party>.<domain>/readyz        # 503 {"ready": false}; 404 means the party is not applied
deploy status                                        # on the node: the deployment, each party, the last alerts
```

**Steps.** Find which of five it is.

1. **The clock.** The API host is not ready either, and `clock_unsynchronised` was sent. `timedatectl`; restart
   the time-sync client. Readiness returns by itself.
2. **A status list is not fresh.** `status_list_down`, `status_list_old` or `verdict_status_*` was sent. Go to
   runbook 3.
3. **A certificate.** The party's certificate has ended:
   `python3 -I /usr/local/lib/cunho/hostfiles.py read --in /srv/pilot/parties --uid 10001 <rp.chain file> 0 65536 |
   openssl x509 -noout -enddate` (read as the container's user, no link followed: never `openssl -in` on a path in
   that folder as root, section 2); renew it now (4.4). Or
   `slot_key_unusable` was sent: run the same `cert load` again. Or the party's `rp.until` has passed: if the
   contract goes on, set the new date and `cv apply`.
4. **The applied set.** `applied_set_not_taken` was sent after a command: the log says why; mend the file and
   `cv apply`. A party whose `/readyz` answers 404 was left out by `apply` ("its certificate has not been
   loaded yet"): `cert load`.
5. **One device only.** The other tills of the party show a code. That device lost its cookie, or was revoked,
   or it was not opened for 400 days: enrol it again (4.3). A device with no network shows the browser's own error.

**It is over when** the party's `/readyz` answers 200, `stop party_not_ready` arrives, and the till shows a code.
Nobody needs to touch the device.

**Tell the customer.** "The tills show 'not available' since HH:MM because <cause>. Use the alternative (<the party's fallback>). They
return by themselves; I will confirm." Afterwards: cause and duration.

### Runbook 3: a party's issuer certificate or status host fails

**How you learn of it.** `status_list_down`, `status_list_old`, `status_list_old_when_fetched`,
`verdict_status_unmapped`, `verdict_status_unavailable`, `verdict_status_stale`, `issuer_certificate_ended`,
many `issuer_not_listed`, an `expires_in_<n>_days:issuer_...` alert, or a `revocation_list_...` alert.

**Confirm, in two commands** (on the node).

```bash
curl -sS -m 5 -o /dev/null -w '%{http_code} %{content_type}\n' \
  -H 'Accept: application/statuslist+jwt' -H 'Accept-Encoding: identity' '<list URI>'
deploy logs --since 1h pilot-verifier | grep -E 'a list of|status_|issuer_not_listed'
```

The first must print `200 application/statuslist+jwt`.

**Steps.**

1. **The status host does not answer, answers another type, or serves an old token.** It is the issuer's host.
   Call the issuer's contact. We cannot mend it. Change no age in the party's file to hide it. The tills go on
   while the copy held is fresh enough for the query, then show "not available". A credential is never accepted
   without its status. (An mdoc issuer's lists may be in CWT form, `status.form: "cwt"`: the same rules.)
2. **`verdict_status_unmapped`.** The issuer started a new list. The verifier's log names the URI the credential
   carried (`grep status_unmapped`: one line an hour for each list, and for at most 64 different lists in an hour); have the issuer confirm it, in writing,
   through a contact you already know: a URI is never added on a credential's word alone. Add it to the entry's `status.lists`; `cv apply`. The list is fetched within
   seconds.
3. **`issuer_certificate_ended`, or the alert for the presented certificate.** The issuer's signing certificate
   (an mdoc's document signer) has run out, or will. Credentials signed under it stop on that day. The issuer
   must issue them again under a
   new certificate. When it has: get a new sample credential, replace the entry's `sample` file (and the
   `anchors` file if the root changed), `cv apply`.
4. **Many `issuer_not_listed` from real holders.** The issuer changed its certificate. Ask for a fresh sample
   and put it in place; `cv apply` checks it against the entry and says what does not fit (the name, the root,
   the key usage). Correct the entry only after the issuer confirmed the change by a contact you already know.
6. **`revocation_list_rolled_back` or `revocation_list_scope`, and the CA confirms the change.** A CRL point keeps
   its floor (the newest CRL seen of its scope) for 400 days, so an older list cannot take a revocation back. When
   the CA confirms, in writing and through a contact you already know, that it started its numbering again or
   changed between complete and partitioned CRLs, forget the point (its digest is the alert's):
   ```bash
   cv crl forget <digest>       # the parties whose issuers use it get `change crl_forget`; it is in the operator log
   ```
   The CA's next CRL is then taken as on a first sight. Never forget a point on the alert alone: that is what a
   replay looks like.
7. **Know this trap.** `apply` checks every sample against the time of the run. From the day an issuer's
   certificate ends, every `apply` fails for the whole set until that sample is renewed. Nothing breaks: the
   running set stays. But no other change can be applied until then.

**It is over when** the `stop` lines arrive, the party's `/readyz` answers 200, and the party confirms one real
credential accepted at a till.

**Tell the customer.** "Your issuer's <status host / certificate> fails since HH:MM. The tills show <amber /
'not available'>. Please use the alternative (<the party's fallback>) and call <issuer contact>. We cannot mend it from here. I will
confirm when checks work again."

### Runbook 4: a suspected compromise of the node or of a till device

**How you learn of it.** `till_cookie_unknown`, `sessions_flooded`, a `restart_unannounced` you cannot
explain, a line in the operator log you did not cause, a notice from the provider, or the party reports a lost
or stolen device.

**Confirm, in two commands.**

```bash
deploy oplog 40          # on the node; compare: sudo tail -n 60 /srv/cunho/operator.log | cat -v on the second host
last -n 20; docker ps -a                       # logins and containers you did not start
```

(`deploy oplog` reads the node's log as the verifier's user, never following a link or opening a pipe by name as
root, and through the filter: the log is the verifier's to write, and a line of it must never reach your terminal
as it is. On the second host, `cat -v` does the same for the copy.)
The copy on the second host is append-only where `chattr +a` holds (section 2): the node's key can only add to
it, and nobody but root there can change it. A line that is in the copy and not on the node, or the reverse, is
evidence; so is a line `log-copy: the operator log on the node is not the one copied so far`, which the log copy
writes when the node's log was rewritten or replaced. (A node that was taken over can still add lines of its own
to the copy, and can write the node's log as it pleases: what the copy proves is what was there before the
intruder came.)

**A till device, or its token.** What a thief has: he can start sessions for that till from anywhere and read
only their results. He has no key and no past result.

1. `deploy oplog all | grep 'till confirm'` for the till id (after a 1 January closing, the year before too:
   `deploy oplog all operator-<year>.log | grep 'till confirm'`); `cv till revoke <till id>` (the backup
   follows at once, by itself).
2. Enrol the replacement (4.3).
3. The old device, if still switched on, shows "not available", and `till_cookie_unknown` may start. That is
   expected.

**The node.** Root on the node yields everything it holds. Do not repair it in place.

1. Tell the customer now. If in doubt, stop serving, through the service's own stop first, so that every
   customer's channel is told (`service_stopped operator`):
   ```bash
   cv log note "incident: <what is suspected, since when>"
   cv stop
   ```
   The tills show "not available"; the party's alternative is used. Only if the container itself must not run a moment longer
   (code you do not trust is running in it), stop it after that, through the proxy and the verifier:
   `docker compose -f /srv/pilot/compose.yaml stop pilot-proxy pilot-verifier`. If even `cv stop` cannot be
   trusted or run (the process does not answer), stop the containers at once with that command: the customers then
   get no line at all; what they see is the tills' "not available", and no `present` from you that day. Tell them
   yourself, at once, by the channel of the contract.
2. Rent a fresh node and restore onto it (runbook 5) from the last backup made before the suspicion. A node that was
   taken over held K0: it could seal an archive of its own state under any moment, and name it as it liked. Only
   the second host's arrival time (the mtime the receiver set, which `chattr +i` keeps) is not the intruder's to
   choose. So, with `<since>` the earliest moment the compromise may have begun (UTC):
   ```bash
   # on the second host, as root: the archives that ARRIVED before it, their seals and the log copy
   cunho-fetch pack <you> --not-after <since as YYYY-MM-DDTHHMMSSZ, UTC, e.g. 2026-11-20T080000Z>   # restore's form
   # through your own machine to the new node (runbook 5 step 3), then restore, taking no later seal either:
   /srv/pilot/src/deploy/pilot/fetch.sh get --local /root/fetch.tar <sha256 pack printed> /root/backups
   /srv/pilot/src/deploy/pilot/restore.sh --not-after <since as YYYY-MM-DDTHHMMSSZ> /root/backups
   ```
   If that backup was made before a K0 rotation, it needs the old offline copy (4.5 keeps it for that).
   `fetch.sh get` keeps each file's arrival time, and `restore.sh --not-after` refuses an archive that ARRIVED
   after the bound, whatever moment its seal names (an archive copied any other way has the copy's time, and is
   refused). Give `--not-after` to both, the same moment: the pack takes only what arrived before it, the restore
   checks it again.
   **What of the archive is kept, and what is not.** An intrusion that began before `<since>` without being seen
   held K0 and the master secret all along: it could write party files and an applied set that verify (its own
   issuer root in a party's entry, a key digest of its own, tills of its own), and every archive after that carries
   them. So this restore keeps the archive's operator log and usage counters only as a starting point, and NOT its
   party files nor its applied set:
   ```bash
   # on the new node, right after the restore (still stopped): the archive's WHOLE party folder set aside (its
   # issuer roots, status roots, samples and rp chains too, not only the .json: a root swapped under its usual name
   # would survive a copy over it), a new empty folder, and in it the private repository's files alone
   docker compose -f /srv/pilot/compose.yaml ps -q pilot-verifier     # nothing: the verifier is stopped
   mv /srv/pilot/parties /root/parties.from-archive && install -d -o 10001 -g 10001 -m 750 /srv/pilot/parties
   cp <your copy of the party files and every file they name>/* /srv/pilot/parties/ && chown 10001:10001 /srv/pilot/parties/*
   # each file the repository's, and no other (the list of sums made on your machine from the repository's copy,
   # `sha256sum *`, carried here): every line OK, and as many files as lines
   (cd /srv/pilot/parties && sha256sum -c /root/parties.sha256 && ls | wc -l && wc -l < /root/parties.sha256)
   rm -rf /root/parties.from-archive /root/parties.sha256
   cv apply                     # compare every root fingerprint it prints with the issuer's, (IACA), (status lists)
   ```
   and every till is revoked and enrolled anew (step 3), every key digest is the customer's new key (step 3).
   Which restore is which: **runbook 5** (a node lost, nothing taken over) keeps the archive's party files and
   applied set, which are the node's own; **this node path of runbook 4** (the node's root or its container was
   taken) keeps only the log and the counters, and rebuilds the rest from the private repository and the customers'
   own records; **runbook 4 for your own machine** (below) restores nothing at all: a first install.
3. Replace everything the old node held, on the new node:
   - K0: rotate it (4.5) straight after the restore; the old offline copy stays until the retention of the
     backups made under it ends.
   - The master secret: `cv key rotate master` twice, a backup after each (4.6, "What the previous master secret
     still does": one rotation leaves the compromised secret as `master.prev`, which still authenticates a set).
   - Every party's request-signing key: a new certificate for each party (4.4); each makes a new key.
   - Every till: compare the tills of the applied set with your own records, revoke all, enrol again (4.3).
   - The alert tokens: new ones at both providers, on the node (`secrets/alerts.json` AND root's copy
     `/etc/cunho/login-alerts.json`) and on the second host (the probe's `alerts.json` AND its
     `/etc/cunho/login-alerts.json`). The hosts' own lines (`admin_login`, `unit_failed`) go to the root copies: left
     with the old tokens, they would go to revoked webhooks, be spooled seven days and then dropped. At a restore
     after a compromise, the root copy written at step 1 holds what you had at hand: replace it once the new tokens
     exist, and test it (`python3 -I /usr/local/lib/cunho/alert-line.py /etc/cunho/login-alerts.json "node: test"`).
   - The customers' channels, for the same reason: whoever held `alerts.json` (the node's root or container, or your machine) holds each
     customer's channel address and token, and can post forged lines into a customer's channel (a false
     `service_resumed`, say). Each customer makes a new channel address and revokes the old one; you write the new
     ones into `secrets/alerts.json`; then `cv alerts test <party>` for each, and the customer confirms the line arrived.
   - The timers' SSH key: the restore made a new one; remove the old line on the second host at once (until
     then the old key still appends, though only from the old node's address, `from=`).
4. **The old request-signing keys cannot be revoked.** This is a declared risk of the pilot. A new certificate
   does not end the old one: `tools/pilot_root.py` keeps no list of revoked certificates and publishes no
   status, so whoever took a party's key and its certificate can sign requests in the party's name, towards any
   wallet that trusts the pilot root, until that certificate's own end date (up to 90 days after it was
   issued, and never past the party's `rp.until`). What can be done, the same day:
   - Ask whoever makes wallets trust the pilot root (the registrar or trust list that carries it, and each wallet
     provider named in a contract) to distrust the old certificates by their serial numbers
     (`openssl x509 -in <old chain> -noout -serial -enddate`, from the private repository or `kept-logs`), or to
     stop trusting the pilot root itself. Ask in writing and keep the answers.
   - If that is refused or slow, make a new pilot root offline, move every party to it (4.4 and the
     `deployment_pilot_root` row of the alert table), and ask for the old root to be removed. Only that ends the
     old certificates for every wallet at once.
   - Tell the party, in writing, that requests signed with its old key may be shown to holders until the old
     certificate's end date (give the date), and that a wallet shows the party's name on them.
   Shortening this window needs a shorter certificate life in `tools/pilot_root.py`; it is not configurable today
   (section "Gaps").
5. Keep what you need of the old node's logs, then destroy the node at the provider.
6. What the intruder could have had: the claims of credentials in flight while he was there, and the means to sign
   requests in the party's name (until the end date above). The party is the controller: tell it without delay,
   in writing.

**The second host.** It holds the probe's files, the alert tokens, the log copy and the backups. A backup there
opens nothing without K0, but it is readable (section 2), and an archive placed there is taken only if its seal
verifies. Root on the second host (an intruder there) can:
- read the customer list, the tills and their token hashes, the counters and the operator log;
- delete backups, and keep `backup_missing` quiet with archives of his own;
- **withhold the newer archives** and serve only older real ones, whose seals verify;
- **strip lines from the log copy** (`chattr -a` first): a `till revoke` line taken out of it is a revoked till
  that a restore would not revoke again.

He cannot have an archive of his own restored. Together, the last two would bring back a stolen till revoked after
the archive served. What stands against it: the restore says the archive's age and stops when it is more than 26
hours old or older than the newest set the copy names (runbook 5 step 4); and your own record. Keep, outside both
hosts, the last changes you made (each `cv till revoke` and `till confirm`, with its time), and read the `change`
lines your customers' channels received: compare them with what the restored node holds (`cv till list`), and
revoke again any till that should not be there. New alert tokens at both providers;
new receiving and probe accounts and key line; a new probe folder (`probe init`) with its party re-onboarded (4.2).

**Your own machine.** It holds root's SSH key for the node and the account on the second host that runs `sudo`, every
archive passes through it (`scp -3`), and K0 passed through it (the offline copy at the install, the copy sent at
a restore). So a compromise of it is **root on both hosts and K0**: whoever had it could have left a way back in on
either host (a key, a unit, a changed binary, a planted setting) that no rotation on those hosts removes, and a K0
rotated on a backdoored node is read again. Neither host is repaired: both are built new, from a clean machine. In
this order:
1. A clean machine: a fresh install, nothing copied from the old one. New SSH keys for you. If the release key
   was ever on the old machine: a new release key (and a new release signed with it, its fingerprint in the new
   offline record); else the offline record as it is.
2. Date the suspicion (the earliest moment the old machine may have been taken): `last` and `cv alerts` on both
   hosts help to date it, they clear nothing (the intruder used your own key, and root can edit `wtmp`).
3. Tell the customers now (what is known, that the service will move to new machines, when).
4. A new second host, section 2 whole, from the clean machine, with nothing of the old one.
5. A new node, section 3 whole, a **first install**, not a restore. The intruder held K0: he could seal an
   archive of his own, with any moment, and set its arrival time back on the second host, so neither a seal nor a
   moment nor `--not-after` proves anything here. Nothing of the old archives or the old copy is trusted:
   - the party files are written again from the private repository of the node's configuration (compared with the
     contracts), and applied (`cv apply`);
   - every party gets a new certificate (4.4);
   - every till is enrolled anew (4.3), with the customer, from the customer's own list of its devices;
   - the usage counters are lost from the suspicion on: tell the customers, and bill from their own records, or
     from the old archives' counters only for months that ended before the suspicion, saying so;
   - a new K0 (made there), new alert tokens at both providers and in root's copies, a new timer key;
   - the customers' channels: whoever held `alerts.json` (the node's root or container, or your machine) holds each
     customer's channel address and token, and can post forged lines into a customer's channel (a false
     `service_resumed`, say). Each customer makes a new channel address and revokes the old one; you write the new
     ones into `secrets/alerts.json`; then `cv alerts test <party>` for each, and the customer confirms the line arrived.
   The old archives may still help you compare (what parties and tills there were), never be restored.
6. DNS to the new node; the probe on the new second host; then delete both old machines at the provider.
7. The accounts the old machine could reach: the repository's and the provider's passwords and tokens.

**For your own machine, it is over when** the new node, built anew, passes a probe round from the new second host,
every party and till on it was written again from your records and the customers', both old machines are deleted,
and every key above is new. Tell the customers what happened, what was replaced, and that each till needs one call.

**It is over when** the new node passes a probe round, every key above is replaced, a backup of the new state
is on the second host, and the old K0 is destroyed.

**Tell the customer.** What happened and since when; what could have been read (no credential's data is stored at rest;
a sealed copy of a result lives at most 60 seconds); what was replaced; that each till needs one call to be
enrolled again; and that its old request-signing certificate cannot be revoked and stays usable by whoever took it
until <its end date>, with what was asked of the registrar and the wallet providers to distrust it.

### Runbook 5: restore onto a new node

**How you learn of it.** Runbook 1 passed thirty minutes without a cure, the provider lost the node, or
runbook 4 sent you here.

**Confirm, in two commands.**

```bash
sudo find /srv/cunho/backups -name 'backup-*' -mtime -8 | wc -l   # on the second host: the archives of the last days
sha256sum <the offline copy of k0>             # on the offline medium: the copy reads
```

(The name of an archive is the moment its sender gave it, and says nothing: the restore picks by the seal.)

**Steps.** The objective is two hours. `restore.sh` prints the time of each step and adds it to
`/srv/pilot/restore.record`.

1. Rent the node. Before the first login, read its SSH host key's fingerprint in the provider's console (where the
   console does not show it, from two independent networks: section 3 step 0), write it in
   the offline record, and pin it (section 3 step 0): the offline K0 goes to this machine only over that pinned
   connection (`scp -o StrictHostKeyChecking=yes`). Install Docker with its compose plugin, git, python3, iptables,
   a time-sync client. Open 22, 80, 443 in the provider's firewall, and do the rest of section 3, step 1 (the
   pilot's file system of its own included).
2. The code, verified before any of it runs: section 3 step 1's `install -d -m 700 /etc/cunho`, the release key
   (`gpg --import`, its fingerprint in `/etc/cunho/release-key.fpr`), then section 3 step 3 for the tag that ran,
   with the digest of `bootstrap.sh` your offline record holds for that tag (never one read from the repository's
   pages: you are restoring because something went wrong).
   (`daemon.json` is written from the printf of section 3 step 1, not from the clone.)
3. Fetch **every** archive of the last eight days **with its `.seal` file**, and the log copy, from the second
   host into one new folder of the new node (the archives are readable by the receiving account alone, and the
   node's timer key cannot read). Never choose them by name: a name is the moment its sender chose, and whoever held
   the timer key could have sent junk under the newest names; the restore tries each and takes the newest whose
   seal verifies. The node never logs in to the second host for this (it holds no credential there but the timer
   key, which runs the receiver alone, and no agent is forwarded to it): the file goes through **your own
   machine**, which holds both logins. `cunho-fetch pack` makes one file there and prints its sha256; you copy it
   (never a stream through `ssh -t`: a pty turns every line end of a binary stream into two bytes, and every seal
   then fails); `fetch.sh get --local` on the node checks it against the sha256 you read there, then refuses
   anything in it but regular files under the names a fetch has, and removes the copy:
   ```bash
   cunho-fetch pack <you>                 # on the second host, as root (ssh <you>@<second host>, then sudo -i)
   scp -3 <you>@<second host>:fetch.tar root@<new node>:/root/fetch.tar      # on your own machine
   /srv/pilot/src/deploy/pilot/fetch.sh get --local /root/fetch.tar <the sha256 pack printed> /root/backups
   cunho-fetch clean <you>                # on the second host, as root: its copy, once the node has taken it
   ```
   The first time your machine or a new node meets the second host, compare its key with the offline record
   before you accept it (`ssh-keygen -lf` of what `ssh-keyscan -t ed25519 <second host>` prints).
   The folder holds the archives, their seals, and the log copy (`operator.log`, and in January the
   closed year's `operator-<year>.log` too): `restore.sh` takes all of them. If none verifies and the message says
   the seals may have been planted, fetch older archives too (`cunho-fetch pack <you> --days 31`, into another
   folder), and run it again.
4. Run it, and again after each "YOUR TURN", always with the same arguments:
   ```bash
   /srv/pilot/src/deploy/pilot/restore.sh /root/backups
   ```
   It checks the host (`host-check.sh`) and puts the firewall rules in place; puts `compose.yaml` in place from the
   tag, then stops for:
   - root's own `/etc/cunho/login-alerts.json` (mode 600: your two channels, as section 3 step 4 writes it by hand
     on a restore): the first stop, since every login to the new node is told there;
   - this node's own `Caddyfile` and `pilot.env`, from the private repository of the node's configuration (never
     from the archive);
   - K0: copy the offline copy to `/srv/pilot/secrets/k0` over SSH; `alerts.json` (the same tokens, or new ones
     made at the two providers, then also on the second host); `pilot-root.pem` and `test-roots.pem` from the
     private repository;

   then builds the image at the tag, and checks every archive's seal with the K0 in place, in a container with no
   network: it takes the newest archive whose seal verifies, by the moment the seal names, and says which it
   refused and why. Before it unpacks anything it checks the archive's members (files and folders only, under the
   names a backup has); it unpacks the data only, never the archive's `config` folder. It puts back the applied set
   with every till, the wrapped keys, the operator log and the party files (beside, then renamed into place),
   imports the usage counters from the sealed archive itself (`counters --import-backup`). Before it puts the data
   in place it says how old the archive is, and stops when it is more than 26 hours old, or when the log copy names
   a later generation of the applied set than the archive's: a newer archive should then exist, and the second
   host may be withholding it (runbook 4, "The second host"). Compare with your own record of the last changes, and
   go on (`touch /srv/pilot/restore/archive-age-looked-at`) only when this archive is the one to take. Then it takes
   the log copy fetched with the archives, which holds the tills revoked after the archive. It refuses a copy that
   is empty or lacks the archive's last operator-log line (a fetch that failed), unless you give `--log-copy-as-is`
   because that copy is truly all there is. (If the second host is lost too: `touch
   /srv/pilot/restore/no-log-copy`, and revoke by hand every till you know was revoked.) If the copy names a
   generation far above the archive's (more than 100000), it stops and shows those lines: a planted line is likely.
   Compare them with your own record, and write the generation to go above into `/srv/pilot/restore/above` (never
   edit the copy).

   then revokes again every till the log says was revoked (`till revoke-again`), writes the deploy mark, starts
   the verifier and waits for `/readyz`; then stops for:
   - the timers' new SSH key: replace the old node's line in `/etc/ssh/authorized_keys/cunho-recv` on the second
     host, with the new node's address in `from=`;
   - DNS: point every name at the new node, then `touch /srv/pilot/restore/dns-points-here`;

   then checks the Caddyfile, starts the proxy and waits until every name answers over TLS; then stops for the
   last time. The restored node is still **stopped** (reason `restored`: step 5 below says why), and a probe round
   can pass only once it runs, so, in this order:
   - on the node, step 5's three commands: `cv alerts` (read it), `cv log note "restored from ..."`, `cv resume`;
   - then one probe round on the second host, as root: `sudo -u cunho-probe PYTHONPATH=/srv/cunho-src/src
     PROBE_DIR=/srv/cunho-probe /opt/cunho-probe-venv/bin/python -m cunho_verifier.probe once`, both checks true and
     every party `available` (before the resume it says `"stopped": true`, each check failing on HTTP 503); then
     `touch /srv/pilot/restore/probe-round-passed` and run restore.sh again: it ends with `restore complete`.

   A step cut short by an error (a full disk) ends with `STOPPED ... in step <name>`; run the same command again:
   the steps done are not done again, and that one starts again from its beginning.
5. The restored node comes up **stopped**, with the reason `restored`: restore.sh writes root's mark
   `/srv/pilot/marks/restored` before the first start (`VERIFIER_RESTORED_MARK`), since the automatic stop's state
   (a stop, what waited, the sign of life) is in no backup. Every channel, the customers' too, gets
   `service_stopped restored`, and in each customer's record it is the first line, `#1 0000000000000000
   service_stopped restored <time>`, whatever the restore's own commands said before the first start: a command's
   line for a party (`till revoke-again`'s `till_revoke`, a `change`) is not numbered when the command runs, but waits
   in the store and is numbered by the process at its next send, after that first line (a command run while the
   process is down, for however long, is numbered at its next start, before the lines of that start, and never
   lost). At restore.sh's last stop (step 4, before the probe round), read what holds, write what happened, and
   start it. First put section 1's `cv` and `deploy` shorthands back in root's `~/.bash_aliases` on this new node
   (they went with the old one; then `. ~/.bash_aliases`):
   ```bash
   cv alerts                     # what holds and what waits (your logins to this node are among it), with a code
   cv log note "restored from backup-<moment> on <date>: <why>"
   cv resume                     # starts the service; service_resumed goes to every channel
   ```
   Then the probe round, and restore.sh once more (step 4). After `restore complete`:
   `systemctl start cunho-backup.service`, and `rm -rf /srv/pilot/restore /root/backups` (the unpacked data
   and the fetched archives hold a copy of the wrapped keys and every till; the second host keeps its own).
   `fetch.sh get` removed `/root/fetch.tar` here; on the second host `cunho-fetch clean <you>` (step 3) removed its
   copy: check that `~<you>/fetch.tar` is gone there, and that your own machine kept none (`scp -3` keeps none).
6. If no archive verifies, read the message. "may have been planted": archives with seals were fetched and none
   verifies; fetch every archive of a longer time (step 3) and run again. Only when the real ones are among them
   and still none verifies is the K0 in place not the one they were made under: the wrong offline copy, or backups
   from before a K0 rotation (then the older copy, 4.5). Nothing can be restored without the right K0. Archives with
   no seal at all were made before backups were sealed: section 2, `--unsealed`.

**What a restore loses, and what it does not bring back.** The usage counters since the archive's moment (that day
is not billed). The open sessions. Any till, certificate or party added after the archive (a backup follows each
change of the applied set within ten minutes, so that is rare). A till revoked after the archive does **not** come back: the
restore revokes again every till the second host's log copy says was revoked. The copy of the operator log gets
the restored lines a second time; none is missing, and a batch whose answer was lost may be there twice.

**Starting over with another archive.** If the archive taken does not start (step 9: "does not unwrap under this
wrap key"), its data is in place already, and a run again refuses ("already holds a deployment"). To start over, on
the new node, with the guard written into the command (it removes nothing unless this machine is in the middle of
a restore that has not completed: never on a node that runs):
```bash
[ -f /srv/pilot/restore/began-with ] && [ ! -e /srv/pilot/restore/done/complete ] \
  && rm -rf /srv/pilot/restore /srv/pilot/data /srv/pilot/parties \
  || echo "no restore in progress here: nothing was removed"
```
then name one older archive (or give `--not-after`), and run `restore.sh` again.

**It is over when** the record ends with `restore complete`, `stop node_unreachable` arrives, and the probe
writes `available` again.

**Tell the customer.** "The service runs again since HH:MM, on a new server. The tills return to a code by
themselves. <Till X> was enrolled after the last backup and needs one call. The day is not billed. The lines to your
channel and in your record (`GET /v1/parties/<party>/lines`, pull it again from after=0) are numbered again from #1,
with the chain 0000000000000000, beside the line `service_stopped restored`: that is the restore, not a fault. If you had
suspended your party or blocked a till, set it again (`GET /v1/parties/<party>/state` shows where it stands)."

**The rehearsal** is its own procedure, safe by construction, never this runbook run on a second node: a real
restore authorises its timer key on the second host, points DNS and starts the proxy, and would so run a second
live copy of production (its K0, every key) against the production second host. Do it once before the pilot
starts, and file `restore.record` with the contract papers; no customer's till is confirmed before it.
1. Rent a scratch machine (not the node, never the demo machine), and do steps 1 and 2 on it. Its alert channels
   are **scratch ones**: `/srv/pilot/secrets/alerts.json` and `/etc/cunho/login-alerts.json` there name two channels
   made for the rehearsal, never production's webhooks and never a customer's (`restore.sh --rehearsal` refuses a
   file with a `party` entry, and asks you to say the two are scratch). Its own logins say `rehearsal: admin_login`.
2. Not during an absence. Fetch the production archives as step 3 does (`cunho-fetch pack`, `scp -3` to the
   scratch machine, `fetch.sh get --local`): that only reads the production second host, but **your login there is
   a guarded `admin_login` on the production node**: then, on the production node, `cv alerts` and `cv alerts
   confirm <code>` within four hours. Never add a key line on the second host, never touch `/srv/cunho`.
3. Run `restore.sh --rehearsal /root/backups`, and again after each YOUR TURN. Steps 1 to 9 are a restore's; then it
   SKIPS (and says so in the record) the timers and their key, DNS, the proxy and its certificates, and the probe
   round: nothing is ever sent to the second host, no production name is pointed elsewhere, no certificate is asked
   for. From its first run the stack's networks forward nothing (a drop rule put in place at every run, and at every
   boot while `/etc/cunho/rehearsal` exists, by the egress unit before Docker starts): while that holds, what the
   process would send to a channel does not leave the machine. The host's own login lines are not the stack's: what
   keeps them off production's channels is the scratch channels you named (`channels-are-scratch`). Each name's readiness is asked inside the container, by its Host header, never through public DNS. (TLS is
   not rehearsed: its certificates come by themselves on a real node.)
4. When it says so, copy `restore.record` off the machine, `touch /srv/pilot/restore/record-kept`, and run it once
   more: it stops the stack and removes what the rehearsal put there: K0 and the whole secrets folder, the data, the
   party files, the channels, `pilot.env`, the Caddyfile, the marks, the work folder, the fetch's own files, and the
   journal; it says what is left (the clone, the image, the host's scripts). Then **delete the machine at the provider** (a disk keeps what was removed until it is written
   over, and a snapshot keeps it longer), and write in the record that you did.
5. On the second host, check that nothing changed: `cat /etc/ssh/authorized_keys/cunho-recv` holds the production
   node's line alone, `ls -t /srv/cunho/backups | head` shows the production node's archives only, and `cunho-fetch
   clean <you>` removed the fetch.

## 7. The routine

You run this alone; nobody stands in for you. What the node does by itself when you do not react is the
**Paragem automática** (7.1, and `docs/VERIFIER.md`, "The automatic stop", which is the reference: `guard.py`).

**In opening hours.** Keep the alert phone with you: the 30-minute objective assumes you answer. Take the call
for each new or replaced till (4.3). Set a customer's `rp.until` on the day you learn of an event that ends the
pilot state for it, and `cv apply`.

**Daily, before the first party opens.** The habit, every day you are working:

```bash
ssh root@<node>                               # this login sends node: admin_login to both channels, and is an alert
cv alerts                                     # READ it: stopped or not, the last sign of life, the absence, what waits;
                                              # it ends with a code
cv alerts confirm <the code it printed>       # you have read exactly that (your own admin_login among it)
cv present                                    # your sign of life; it prints every alert start since the last one
curl -sS https://api.<domain>/readyz          # from your machine: {"ready": true}
```

Three commands, typed, in that order, each after reading what the one before printed. `cv present`, `cv alerts`
and `cv absence off` print when the next stop for want of a sign of life would come, in Lisbon time: read it. **48 hours is shorter than a weekend.** On the last
working day before days off, either end with `cv alerts`, `cv alerts confirm <code>` and `cv absence on <the last
day off>` (at most three days ahead; the customers see it, and during it a guarded event, a login to either host
among them, stops the service at once), or do the habit on one day of the weekend. Otherwise the service stops on
Sunday morning, and every customer is told. `cv present` is the sign
of life: without one for **48 hours** (`VERIFIER_LIFE_WITHIN`, outside an absence) the service stops by itself
(7.1). **Scripting them is forbidden by the contract**: a `cv present` or `cv alerts confirm` from a cron job, an
alias that chains them, or a login script says that you are looking when nobody is, and the automatic stop then
guards nothing. A login you did not make is runbook 4.

**What the customers see.** Each customer's channel receives, besides `service_stopped` and `service_resumed` and
the `change` lines of its party: `signal <rule> <time>` when a rule of the signals list starts (`docs/VERIFIER.md`),
and `present <UTC minute>`, `confirm <n> <UTC minute>`, `absence on <UTC minute>` (no date of your return) and
`absence off <UTC minute>`, and each `change settings`, each line numbered and chained (`#<n> <chain> <line>`, 4.1),
and each in the record it pulls (`GET /v1/parties/<party>/lines`), which is what it checks: the push is a notice.
A guarded occurrence is never grouped: each is a line of its own, up to a number an hour for each rule and party;
past it, one line `signal <rule> more <n> <time>` says how many more came (`docs/VERIFIER.md`). The second host's own alerts (`backup_missing`,
`log_copy_missing`, `node_unreachable`, `log_retention_missing`, `second_retention_missing`, `unit_failed`) reach
them too, as signals, each marked as the second host's: `signal <rule> second_host <time>` (the probe passes them
to the node; a start of the last seven days only: tell them yourself of a longer outage). Your daily habit is visible to them by these lines alone: when you gave a sign of life, when you
confirmed (and how many occurrences), when you were away, and a day with no `present`. `cv alerts` sends them
nothing: they cannot tell whether you read before you confirmed; that is yours to do. A login to the node reaches
them as `signal admin_login <time>`, a login to the second host as `signal admin_login second_host <time>`.

**When a customer uses its own switch** (`POST /v1/parties/<party>/suspend`, `.../tills/<till id>/block`): it is the
customer's decision, and nothing needs mending on the node. You see it on your two channels (`change
suspended|resumed <party> <time>`, `change till_blocked|till_unblocked <party> <till id> <time>`) and in the
operator log (`party <party>: <change> [<till id>] (by its own API key <8 hex>)` or `(by its audit key <8 hex>)`:
the log names the key that made each change by the first 8 hex digits of its digest); `cv till list` shows a till blocked by its party, and the party's `/readyz` says not ready while
it is suspended. Call the
customer the same day: ask why (a stolen device, an incident on its side, the end of the contract), write the
answer with `cv log note`, and if a till was lost, revoke it (`cv till revoke <till id>`, 4.3) and enrol the
replacement. Never resume or unblock it yourself: the customer does, with its key, when it says so. The one exception:
a customer whose key was stolen, and whose switch the thief holds (suspending, blocking, as fast as the customer
undoes it): on its written request, `cv log note "<party>: switch reset at its request, key stolen"`, then `cv party
switch-reset <party>`, which clears its switch and names the key that made the changes since the last reset (the
API key, the audit key, or both, each by the first 8 hex digits of its digest: the digest to take out of the party
file); then replace that key at once (the customer makes a new one and gives its digest:
`key_sha256` or `audit_key_sha256` in its party file, `cv apply`, 4.1), and the old one ends. Until it is replaced,
its holder can suspend again.

**When an alert arrives.** Read it, do the alert table's "first thing to do", and if it is one of the four guarded
rules (`restart_unannounced`, `admin_login`, `probe_refuse_failed`, `applied_set_not_taken`), confirm it within four
hours, or the service stops by itself:

```bash
cv alerts                                      # shows what waits, and a code for exactly that set
cv alerts confirm <the code it printed>        # each line it confirms is printed and logged
```

(Your own login of this session: `cv alerts` waits up to 15 seconds for the process to read its mark, then lists
it, 7.1.) `cv alerts confirm <code>` confirms exactly what the command that printed that code showed you (`cv alerts`, `cv
present` or `cv resume`), in that terminal; a line that started since is printed as not confirmed and still waits:
run `cv alerts` again, then confirm with its new code.

Confirming mends nothing: it says that you are looking. Every other rule is an alert only (the table says which):
it never stops the service, because someone other than you, the host or the probe could start it.

**Before an absence** (a holiday, a flight, a day off the phone): tell each customer the dates, and that during the
absence the tills stop ("Indisponível: use a alternativa") if anything guarded happens, since nobody would look; then:

```bash
cv alerts                                      # first: an absence is refused while a guarded line waits
cv alerts confirm <the code it printed>        # confirms only what `cv alerts` just showed you
cv absence on <YYYY-MM-DD>                     # away until the end of that day (Lisbon); at most 3 days ahead
```

During the absence the sign-of-life rule is suspended (it counts again from the absence's end), and any start of a
guarded rule stops the service **at once**, not after four hours: a login to the node is one, and so is a login to
the second host (the probe tells the node), so **do not log in to either host during an absence**. A reboot by the provider or by the security updates is `host_restarted`, an alert only: it does
not stop the service. A restart of the process alone, unannounced, is `restart_unannounced`, and does. Backups, the
log copy, the log retention, the security updates and the login alerts all run without you. The absence ends by
itself at the end of its day (the operator log records it); then the daily habit again, within 48 hours. The
longest absence is three days (`VERIFIER_ABSENCE_MOST`; `absence on` further ahead is refused and says so). A
longer one is a stop of your own, told to the customers in advance (the contract says how):

```bash
cv alerts                                      # read; then confirm with its code, as above
cv log note "away from <date> to <date>: <why>"   # the stop needs a note first
cv stop                                        # reason operator: service_stopped operator goes to every channel
```

The tills show "not available" until you are back and run `cv log note "back"` then `cv resume` (a note written
after the stop's line is needed). To end an absence early: `cv absence off` (your login to do it stops the
service: then 7.1, "After an automatic stop").

**Weekly.** Check whether a registrar concerned now issues certificates, and whether a wallet named in a
contract was certified. If so, set `rp.until` as the contract says and `cv apply`. Read `deploy status`: the
alert lines of the day, the free disk. Run `bash /srv/pilot/src/deploy/pilot/host-check.sh` on the node, and
`bash /srv/cunho-src/deploy/pilot/host-check.sh second-host` on the second host: a package held back, a conffile
prompt or Docker's packages waiting are said there. Your login to the second host is a guarded `admin_login` on the
node: then, on the node, `cv alerts` and `cv alerts confirm <code>` (after that login, within four hours of the node
taking it).

Check one backup, and pin it (weekly, and the first time right after the first backup, section 3 step 6): on the
second host `cunho-fetch pack <you> --newest --no-log` (the ten newest archives, by their arrival), `scp -3` through
your own machine, then on the node `fetch.sh get --local /root/fetch.tar <sha256> /root/check-week` and `deploy
backup-check /root/check-week`. It takes the newest archive there whose seal verifies under the node key, names
every newer one it passed over, and must say `sealed <moment>` with a moment of the last day, and that every key
opens: that is the only check that the archives arriving are the node's own. It ends by printing the pin line; run
it **from your own machine**, through your own login to the second host, never from the node (which holds no
credential for it), **exactly as printed**, its three words never typed from `ls` or `sha256sum` on the second
host (`cunho-backup-pin` refuses a pin without the third word backup-check printed):

```bash
ssh <you>@<second host> sudo /usr/local/sbin/cunho-backup-pin backup-<moment>.tar.gz <sha256> checked-<...>   # backup-check's line
```

If backup-check says `WARNING: <n> newer archive(s) here do NOT verify`, or finds none that verifies at all (`no
archive in ... verifies`): those archives did not come from this node. Do not pin one of them, do not delete
anything by hand: follow "Junk is arriving through the timer key" below. If none of the ten verifies, take a wider
fetch (`cunho-fetch pack <you> --days 8 --no-log`) and run backup-check on that folder: it walks every archive
there, newest first.

The pin (`/etc/cunho/backup-pin`, root's) is what the second host's daily retention goes by: it never deletes the
pinned archive nor anything that arrived after it, and deletes nothing at all without a pin whose archive is there
with that sha256. Nothing the node's timer key sends can write it: a junk archive with a seal and a `backup: sent`
line of its own (both are the timer key's to write) is kept, named, and never makes a real one go. Then
`cunho-fetch clean <you>` there and `rm -rf /root/check-week` here. A pin older than ten days is
`second-host: backup_pin_old` (section 5); a pinned archive gone or changed, `backup_pin_broken`.

**Junk is arriving through the timer key.** backup-check passed over newer archives that do not verify, or
`backup_pile`, or the receiver refuses the node's backups for its quota (`node: unit_failed cunho-backup.service`,
"the most there may be"): something other than the node sends with the node's timer key. That key is on the node
alone, root's: so treat it as runbook 4 for the node ("A suspected compromise"), and, at once:
1. On the second host, as root, take the key's line out of `/etc/ssh/authorized_keys/cunho-recv` (nothing more
   arrives, the real backups included, until step 3).
2. Pin only through backup-check: the newest archive it verifies, with its line. Never pin from `ls` or
   `sha256sum`, never delete a file by hand on the say of `backup_unknown` (the junk's seal and log line are the
   timer key's to write, and the real archives can be the ones it names). The only path to deleting anything is a
   new pin: what arrived before the pinned archive ages out by the retention's own rule, the junk after it stays
   until a later pin is older than it and `BACKUP_DAYS` have passed.
3. Rotate the timer key on the node (`mv /etc/cunho/timer_key /root/timer_key.old; mv /etc/cunho/timer_key.pub
   /root/timer_key.pub.old`, then `bash install.sh` again from the verified clone: step 8 makes a new key and stops
   for its line), put the new line with `from=` the node's address in `/etc/ssh/authorized_keys/cunho-recv`, `bash
   host-check.sh` on both hosts, `systemctl start cunho-backup.service`, and run the weekly check again: its newest
   archive must verify. Then `shred -u /root/timer_key.old`.

**Monthly.** Send the customer the probe's report and the counts, missed months included:

```bash
probe report <YYYY-MM>                        # on the second host: availability in opening hours, as measured
cv counters --export                          # on the node: started, fetched, accepted, refused, try again, ...
```

Each party's report line ends with `<n> suspended by the party itself)`: the minutes in which the customer had
suspended its party with its own switch and the service worked. Those minutes are counted apart, never against the
service and not in the share. A stop of the service, yours or the automatic one, still counts as unavailable,
whether the party had suspended itself or not.

(The backup check and its pin are weekly, above.)

**Docker's own packages** (`docker-ce`, `containerd.io`, and the runc inside it) come from Docker's repository, which
the automatic updates do not take: they are the boundary between code in the container and root on the host, so
they are your monthly step, in an announced window outside opening hours (and at once, announced the same day, for
a container-escape fix):

```bash
deploy docker-update          # what waits (host-check.sh also says so, as a line that does not hold)
deploy docker-update apply    # downloads first (waiting for dpkg's lock), holds the backups, stops the verifier,
                              # upgrades, puts the rules back, writes the deploy mark, starts it; if the upgrade
                              # fails, it starts the verifier again on what is installed and says so
bash /srv/pilot/src/deploy/pilot/host-check.sh   # every line "holds": Docker's chains are checked again
cv log note "docker update <YYYY-MM>: <versions>"
```

The verifier's start after it is announced (the deploy mark): no `restart_unannounced`. With `live-restore` the
proxy goes on through the daemon's restart; a daemon of a new major version may restart it, which tills see as a
few seconds of "not available".

Delete what is past its time (the times are in each customer's contract):
- **Backups on the second host** need nothing from you but the weekly pin (above): they are deleted daily (the
  table below). By hand, as root there: `cunho-backups-expire <days>` lists the archives and seals that arrived
  more than `<days>` days ago AND before the pinned archive, and `cunho-backups-expire <days> --delete` deletes them
  one by one (the immutable attribute taken off each just before). The pinned archive and everything that arrived
  after it are never deleted, whatever their age (past 1000 archives or 16 GiB of them, `backup_pile` is said and
  the run fails: pin a newer verified archive); without a pin nothing is deleted (`backup_pin_missing`); with a
  pinned archive gone or changed nothing is deleted and the run fails (`backup_pin_broken`); and when no archive
  arrived in the last two days nothing is deleted and the run fails: backups that stopped are an alert, never the
  folder emptied `BACKUP_DAYS` later. An archive that arrived after the pinned one without a well-formed seal or
  the node's own `backup: sent <name> sha256 <digest>` line in the log copy (section 2), once six hours old, is
  named `backup_unknown: <names>`, for information only: the run does not fail for it, and **nothing is ever
  deleted by hand on its say** (the timer key writes seals and log lines too, and can push the node's real lines
  out of sight, so the names may be the real archives'): fetch the archives and run `deploy backup-check` on them,
  and pin what it verifies; the only path to deleting anything is a new pin. A file whose name is not an archive's
  (a line end in it, say) is `backup_odd_name: <names>`: the daily run fails for it and never deletes it; look at
  it (`ls -la --time-style=full-iso`, section 5's row). (`BACKUP_KEEP` and `--keep` are no longer used: the pin is
  what is kept.)
- **Counters** of a customer that has left: `cv counters --forget <party>` (not automatic: the table below).
- **The technical logs** need nothing from you. What holds, exactly:
  - What the verifier and the proxy print goes to the node's journal (the journald log driver of `compose.yaml`).
    The journal is the node's only log: `ForwardToSyslog=no`, and no syslog daemon runs (`apt purge rsyslog` at the
    install; `host-check.sh` refuses one that runs). It keeps a container's lines across a release or a restart.
  - Every day at 02:40 UTC, with nobody logged in and during an absence too, `cunho-log-retention.timer` rotates the
    journal (files of one day) and removes every file whose lines are older than `CUNHO_LOG_DAYS` - 2 days, so no
    journal line is older than `CUNHO_LOG_DAYS` (31, in `/etc/cunho/timers.env`; journald's `MaxRetentionSec` says
    the same). It removes the files of the old `/srv/pilot/kept-logs`, and the rotated files a syslog daemon left in
    `/var/log`, at the same age. The login records `wtmp` and `btmp` are rotated daily and kept 30 days
    (`/etc/logrotate.d/wtmp`, `btmp`). Outside this list nothing is promised: a file some other program writes in
    `/var/log` is its own.
  - Each run writes one line to the operator log, `log-retention: technical logs older than 31 days removed ...;
    the oldest line kept is from <date>`, which the log copy brings to the second host; there,
    `cunho-retention-watch.timer` sends `log_retention_missing` when none has come for 48 hours. A failed run is told
    by the node itself (`unit_failed cunho-log-retention.service`).
  - A flood: journald keeps a limited number of lines in 30 seconds of all the containers together (they are all
    Docker's lines), and drops the rest, saying how many. The limit is `RateLimitBurst=1000` scaled up by journald
    with the free disk space (about four to five times on tens of gigabytes free), so at the largest lines a flood
    writes about 2 to 2.5 MB a second, and the 2 GiB of the journal, with sshd's history in it, can be pushed out in
    about a quarter of an hour. During it the proxy's lines are dropped with the verifier's. Write the figure you
    measure (7.2, "A flood") in the installation record; if it is too short, the remedy is a journal of its own for
    the containers (journald namespaces), not done.
  - The login records: `wtmp` and `btmp` rotated daily (logrotate), `wtmp.db` rotated by `wtmpdb rotate` to the same
    age where the distribution uses it (Debian 13, recent Ubuntu), and `lastlog` and `lastlog2.db` (each account's
    last login, with its address, kept for ever otherwise) emptied every day by the same run.
  - `deploy logs pilot-verifier` reads the journal through the filter; a replaced container's lines are read with
    `journalctl CONTAINER_TAG=cunho-pilot-pilot-verifier-1` (and `...-pilot-proxy-1`), which shows a line holding
    control characters as `[blob data]` unless told `--all` (never give it `--all`).
- **The operator log** cannot lose single lines. Two write to it on the node: your commands, and the process itself
  (a stop, the end of an absence, a line a channel dropped), each appending whole lines. On 1 January, outside
  opening hours, close the year with one command, run twice:
  ```bash
  deploy year-close <year>        # on the node: stops at "YOUR TURN" for the second host's side
  cunho-year-close <year>         # on the second host, as root, when the node says so; it says "closed: ..."
  cv alerts                       # on the node: your login to the second host is a guarded admin_login
  cv alerts confirm <the code it printed>
  touch /var/lib/cunho-timers/year-<year>.second && deploy year-close <year>      # on the node again
  ```
  The node's side holds the copy's timer, runs the copy once more (the copy then has every line so far), moves the
  log aside as `operator-<year>.log` (renamed as the verifier's user; the process opens the log for each line, so
  its next line starts the new file), notes again in the new log any line written between that last copy and the
  move, and resets the copy's mark. The second host's side takes the append-only attribute off the copy, moves it
  aside as `operator-<year>.log` and makes that immutable. The second run notes "operator log of <year> closed" and
  starts the copy's timer again. The retention watch counts its 48 hours from the second host's closing. `<year>` is
  the year that just ended (another is refused unless `--year-anyway`). Each step leaves its mark: a run cut short
  anywhere (a full disk, a lost connection) is run again as it is, and goes on from where it stopped. Every
  revocation of the closed year stays one: `till revoke-again` (a put-back, a restore) reads the closed years' files
  too, and the carried-over lines as revocations.

  The copy begins again from the new file's first line. Done in under ten minutes it alerts nobody; longer, and
  `log_copy_missing` starts and stops by itself. A closed year's two files are deleted whole, on both hosts, by the daily
  retention, once the period set for them (`CUNHO_CLOSED_LOG_DAYS` on the node, `CLOSED_LOG_DAYS` on the second host:
  the longest retention among that year's customers) has passed since the end of the year (the table below).

**What is deleted, and when.** This table is what the contract quotes; each row is exactly what the scripts do. A
period in `CUNHO_*` is set in `/etc/cunho/timers.env` on the node, one without the prefix in `/etc/cunho/retention.env`
on the second host; "daily" runs write one line each (the node's into the operator log, which the log copy brings to
the second host; the second host's into its journal), and a run missed for 48 hours is alerted
(`log_retention_missing`, `second_retention_missing`; a failed run: `unit_failed`). Worst-case age is the period plus
the interval between two runs.

| Item | Period | Who deletes | How often | Worst-case age |
|---|---|---|---|---|
| The node's journal (the verifier's and the proxy's lines, the host's own) | `CUNHO_LOG_DAYS`, 31 days | `cunho-log-retention` (journal files of one day, removed when their newest line is 29 days old) and journald's `MaxRetentionSec` | daily, 02:40 UTC | 31 days |
| `kept-logs` (container lines of releases before the journal) | `CUNHO_LOG_DAYS` | `cunho-log-retention` | daily | 31 days |
| Login records `wtmp`, `btmp`, `wtmp.db` | 30 days | logrotate, `wtmpdb rotate` | daily | 31 days |
| `lastlog`, `lastlog2.db` (each account's last login) | emptied | `cunho-log-retention` | daily | 1 day |
| Kept rollback copies of the applied set (`/srv/pilot/rollback`, every till's token hash) | `CUNHO_ROLLBACK_DAYS`, 31 days (and at most three) | `cunho-log-retention` | daily | 32 days |
| Folders `fetch.sh get` made on the node (fetched archives and log copies) | `CUNHO_FETCH_DAYS`, 7 days | `cunho-log-retention` | daily | 8 days; kept while a restore begun from it has not ended |
| A restore's work folder (`/srv/pilot/restore`: the unpacked archive) | `CUNHO_FETCH_DAYS` after the restore completed | `cunho-log-retention` | daily | 8 days after completion; kept while the restore has not ended |
| Closed years' operator logs on the node (`data/operator-<year>.log`) | `CUNHO_CLOSED_LOG_DAYS` after the year's end (the contract's figure) | `cunho-log-retention` | daily | that period plus 1 day; kept while not set |
| Archives and seals on the second host | `BACKUP_DAYS` (the contract's figure) | `cunho-second-retention` (`cunho-backups-expire`) | daily, 03:10 UTC | that period plus 1 day, for what arrived before the pinned archive; kept while not set; the pinned archive and all after it are kept whatever their age; nothing is deleted without a pin that holds, nor while no archive arrived for two days |
| Closed years' log copies on the second host | `CLOSED_LOG_DAYS` after the year's end | `cunho-second-retention` | daily | that period plus 1 day; kept while not set |
| `fetch.tar` left in an account's home on the second host | `FETCH_DAYS`, 1 day | `cunho-second-retention` | daily | 2 days |
| The second host's journal | 31 days | journald (`MaxRetentionSec`, files of one day) | at each rotation | 32 days |
| Lines a channel did not take (`/var/spool/cunho-alerts`, both hosts) | 7 days | `cunho-alert-retry` | every few minutes | 7 days |
| A departed customer's counters | the contract's figure | **you**, `cv counters --forget <party>` (4.7) | **not automatic**: the monthly routine | that period plus 31 days |
| A departed customer's party files in the private repository | the contract's figure | **you** (4.7) | **not automatic**: the monthly routine | that period plus 31 days |
| The old offline copy of K0 after a rotation | until the last archive made under it is deleted | **you** (4.5): destroy its medium | **not automatic** | the archives' period plus the next monthly routine |
| Each customer's record of lines (`GET /v1/parties/<party>/lines`; it holds your activity: the `present`, `confirm` and `absence` lines) | `VERIFIER_LINES_KEPT_DAYS`, 35 days (8 to 400; and at most the last 50 000 lines of a party); a longer period applies from the next start (the lines already kept too, in the background); a shorter one only once you confirm it with `cv log note` then `cv lines shorten` (section 3 step 4) | the process | continuously | that period |
| What the process itself keeps (sessions, results, the store's rows, the probe's files) | `docs/VERIFIER.md` | the process | continuously | `docs/VERIFIER.md` |

Nothing is kept on your own machine: `scp -3` passes the archives through, and keeps no file.

**Security updates of the distribution** install themselves on both hosts (unattended-upgrades, security origin;
`host-check.sh` checks it on each). Not all of them, and not without a word: Docker's own packages on the node are
yours (monthly, above); and a package can be held back, by a new dependency or by a conffile edited here
(`/etc/pam.d/sshd`, which has no drop-in folder, and the end of `sshd_config` on the second host): unattended-upgrades
then skips it for good. `host-check.sh` says each of these as a line that does not hold ("held back", "conffile
prompt", "Docker's packages wait"): run it in the weekly look, and install what it names (`apt-get install <package>`,
reading what dpkg asks: keep the pilot's lines). A kernel update needs a reboot: `cat /var/run/reboot-required 2>/dev/null` in the weekly look,
and a reboot outside opening hours, announced, with `cv log note`. The start after it is `host_restarted` (the boot
mark is new), an alert only: it does not stop the service.

**Monthly: the image.** The image is pinned (base image by digest, every package by version and hash), so building
it again at the same tag gives the same image: the month's fixes come by a new release. Once a month, on your own
machine: look for a newer `python:3.13-slim` digest and for fixed versions of the locked packages; if there are,
update `deploy/pilot/Dockerfile` and `deploy/requirements.txt`, and cut a release (4.8) whose notes say so. If there
are none, `cv log note "image check <YYYY-MM>: nothing newer"`.

**At each release: the dependencies.** Before the tag is made, on your own machine (it needs the network; the
node's build fetches only the pinned base image and the hash-pinned wheels): `pip-audit -r deploy/requirements.txt --require-hashes` (or the same check by another tool). Its
result goes into the release notes, and on the node, after the release:
`cv log note "release <tag>: pip-audit <date>: <n> known vulnerabilities (<ids or none>)"`. A known vulnerability in
a package the verifier runs is a release that waits for its fix, or a written reason why it does not apply.

**Quarterly.** Renew each customer's certificate (4.4), which needs the offline root key: a certificate lives 90
days, and its first alert comes 60 days after it was issued.

**Yearly.** Close the operator log of the year (above). Rotate the node key (4.5)
and the master secret (4.6). Renew the domain and set `VERIFIER_DOMAIN_EXPIRES`. Enrol each till again before its
400 days without being opened are over (4.3). Read the offline copy of K0 and the pilot root's key once, to know they still read.

### 7.1 Paragem automática (the automatic stop)

The service stops taking new sessions by itself (`docs/VERIFIER.md`, "The automatic stop"):

- `unconfirmed_alert`: a start of a **guarded** rule has waited four hours (`VERIFIER_CONFIRM_WITHIN`) without
  `cv alerts confirm`;
- `no_sign_of_life`: no `cv present` for 48 hours (`VERIFIER_LIFE_WITHIN`, in seconds: 172800), outside an
  absence;
- `absence`: during `cv absence on` (at most three days ahead, `VERIFIER_ABSENCE_MOST`), any start of a guarded rule,
  **at once**;
- `restored`: the first start of a restored node (runbook 5, step 5), until `cv resume`;
- `operator`: `cv stop`, which you run yourself after a `cv log note` (an absence longer than three days), until
  `cv resume`.

The guarded rules are four: `restart_unannounced` (the process started with neither a new deploy mark nor a new boot
mark: a crash, or a hand), `admin_login` (an SSH login to the node, or to the second host, which the probe tells the
node and `cv alerts` shows as `admin_login second-host`), `probe_refuse_failed` (the probe's revoked card
was accepted) and `applied_set_not_taken`. Every other rule is an alert only, among them `host_restarted`,
`restart_by_watchdog`, `issuer_certificate_revoked`, `till_cookie_unknown`, `internal_error`, `hint_internal`,
`sessions_flooded`, `issuer_not_listed`, `customer_line_dropped`, `notice_dropped`, `revocation_list_down`,
`revocation_list_unusable` and `revocation_points_full`: anyone else could start those, and a stop on them would
let anyone stop the service.

**A login to the node is an alert.** Every SSH login, yours included, sends `node: admin_login at <time>` to both
channels from the host itself (`cunho-login-alert`; a channel that is down gets it later, from the spool), and
leaves the mark `/srv/pilot/marks/admin-login` (one line `<32 random hex digits> <UTC seconds>`, root's), which the
process reads at `/run/marks/admin-login` (`VERIFIER_ADMIN_LOGIN_MARK`): it starts `admin_login`, a guarded rule,
with no second line to the channels. Your own login is confirmed with `cv alerts confirm <code>` in the same
session. The process reads the mark a few seconds after the login (3 to 12 seen on 2026-11-25); `cv alerts`
waits for it itself: when the mark holds a login the process has not read yet, it waits up to 15 seconds for it,
then prints it with its code. It can, because `cv` runs the command inside the running verifier's container
(`docker compose exec`), which has the marks folder mounted read-only at `/run/marks` (`compose.yaml`); there is
no other container it could run in (with the verifier stopped, `cv` runs nothing at all). If the 15 seconds pass
without it (the process stuck, or the mark unreadable), `cv alerts` prints what it has: run it again, and do not
confirm before it lists `admin_login - since <your login's time>`; a `cv absence on` refuses while the login waits. During `cv absence on`, a login stops the service at once. On the second host a login sends its line and
leaves the same kind of mark, root's `/var/lib/cunho-marks/admin-login` (readable by the probe, writable by root
alone), which the probe reads in its marks folder (`PROBE_MARKS_DIR`); the receiving account's sessions write none.
That mark keeps the newest login alone, so each login also leaves a file of its own,
`/var/lib/cunho-marks/logins/<UTC seconds>-<value>` (root's, 644, the mark's one line; `PROBE_LOGINS_DIR` in the
probe, `<PROBE_MARKS_DIR>/logins` by default), removed by root's daily retention after a week. The probe passes each
on at its next call to the node, and each is its own guarded occurrence, its own line, none collapsed into
another: the node takes 6 a call and 30 a minute and answers `later` for the rest, which the probe sends at its
next calls, each in a call signed with the probe's statement key (4.2 step 1: a call without that signature states
nothing). The node takes a login up to 8 days old (an outage of the probe or of the node delays it, it does not lose
it), and the four hours to confirm it count from when the node took it, not from the login's own moment: a login
told late still leaves you your four hours.

**A reboot does not stop the service.** At each boot, before Docker starts the stack, `cunho-boot-mark.service`
writes `/srv/pilot/marks/host-boot` with a new value (`VERIFIER_HOST_BOOT_MARK`): the start after it is
`host_restarted`, an alert only, whether the provider or the security updates rebooted the node. A restart of the
process alone, that no deploy mark announced, is `restart_unannounced`, guarded.

**Stopped** means: no new session for any party; a start at the API and at a till is answered 503
`{"detail": "service_stopped"}`, and every till shows "Indisponível: use a alternativa", which sends the person at
the desk to the party's alternative (its `fallback`). Sessions already open finish; nothing else changes (keys, the applied set, `rp.until`, the counters). The
public `/readyz` does not change (the process is healthy); the loopback `/ready` and `cv alerts` say `stopped`. The
line `service_stopped <reason> <time>` goes to both of your channels and to every party's customer channel. The
stop is kept in the store: a restart does not start the service again.

**After an automatic stop:**

1. Read why: the `service_stopped` line, `cv alerts`, `cv present` (it prints every alert start since your last
   sign of life), `deploy status`.
2. Mend what the alert says (section 5, runbooks). A stop for `no_sign_of_life` alone has nothing to mend; a stop
   for `admin_login` you did not cause is runbook 4.
3. Write the cause in the operator log, then start the service again. Each stop has an id: its line in the
   operator log reads `stop#<id>: the service stopped by itself (<reason>)`, and `resume` is refused until a
   `log note` written after that very line is there (a note for an earlier stop does not count):
   ```bash
   cv log note "<what stopped it, and what you did>"
   cv resume       # clears the stop, takes a sign of life, confirms the starts that waited when it stopped
   ```
   `cv resume` confirms only the starts that existed at the stop, each one printed and logged; one that came after
   the stop is printed as STILL WAITING and needs `cv alerts confirm`, or it stops the service again four hours
   later. `service_resumed <reason> <time>` goes to every channel, the customers' too.
4. Check from outside: `curl -sS https://<party>.<domain>/readyz` for each party, and one probe round
   (`probe once` on the second host).
5. Tell each customer from when to when the tills were stopped, and why. The stopped time counts against the
   month's availability as measured.

**What it does not do.** It guards against your absence, not against someone already inside the process: its state
(the stop, what waits, the sign of life, the marks seen) is in the store the process writes. And it is in no backup:
so a restored node starts **stopped**, reason `restored` (the restore's mark), and runbook 5 ends with `cv alerts`,
`cv log note` and `cv resume`.

### 7.2 To try on a rented node before the first customer

A row on a **scratch node** means a machine of its own whose `CUNHO_SECOND` names a scratch second host or none,
never the production second host, and which is deleted at the provider after the row (it held a K0). A restore on
one is always `restore.sh --rehearsal`. The scripts are tested with stand-ins (on a Mac and on Linux as a non-root
user: no Docker, no PAM, no systemd, no journald, no iptables, no chattr); every row below was run for real once, on
2026-11-25, on two fresh Ubuntu 24.04.5 machines (systemd 255, kernel 6.8, OpenSSH 9.6, Docker 29.10), following
this guide literally: the table after the rows gives each one's verdict then, and what changed since. Do each on the
rented node (and the second host) once, and write the result in the installation record.

**No row may alert a real person.** Several rows start a real alert line (`unit_failed`, `admin_login`, a stop,
`restart_unannounced`, `log_retention_missing`), and the probe passes the second host's lines on to every customer.
Run the rows before the first customer, with scratch channels in place of yours (`/srv/pilot/secrets/alerts.json`,
`/etc/cunho/login-alerts.json` on both hosts, the probe's `alerts.json`), and put yours back after (`deploy restart`,
`cv alerts test`); never with a customer's channel in the alerts file.

| What | Command (as root, unless said) | Expected |
|---|---|---|
| The host's checks | `bash /srv/pilot/src/deploy/pilot/host-check.sh` on the node, `bash host-check.sh second-host` there | Every line `holds`; exit 0. |
| Egress, the verifier | `iptables -L DOCKER-USER -v -n -x \| head` (note the drop counters); `docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -c "import urllib.request as u; u.urlopen('http://169.254.169.254/', timeout=3)"`; the counters again | A timeout, and the 169.254.0.0/16 drop counter grew by the attempt's packets (a provider with no metadata service times out anyway: only the counter tells). Failure: a page or a refusal, or no counter change. |
| Egress, the proxy | `docker compose -f /srv/pilot/compose.yaml exec -T pilot-proxy wget -T 3 -O- http://169.254.169.254/` and `... wget -T 3 -O- http://172.31.250.1:22` | Both time out. `iptables -L DOCKER-USER -v -n` shows the 169.254.0.0/16 drop counter grow for the first; the second is dropped in INPUT (`iptables -L INPUT -v -n`: the `br-pilot+ ... ctstate NEW DROP` counter grows). Failure: an answer, or neither counter grows. |
| chattr (second host) | `systemctl start cunho-immutable.service; lsattr /srv/cunho/operator.log /srv/cunho/backups/backup-*` | `a` on the log, `i` on each archive and seal; `rm` of one as root fails until `chattr -i`. |
| setgid (second host) | after the first backup: `stat -c '%G %a' /srv/cunho/backups` | `cunho-probe 750` or `cunho-probe 2750`; the probe's `backup_missing` is not on. |
| The login alert | log in to each host with one channel's URL made wrong in `/etc/cunho/login-alerts.json` | The login is not slower (under a second); the other channel shows `<role>: admin_login at ...`; `/var/spool/cunho-alerts` holds one file; put the URL back: within five minutes the line arrives and the spool is empty. |
| The timers' sessions | on the second host, `journalctl -u ssh -n 20` while the log copy runs | Sessions of `cunho-recv` every minute, and no `admin_login` line for them. |
| A reboot | `systemctl reboot` (outside opening hours) | `host_restarted` on both channels; `cv alerts` shows no stop and nothing guarded waiting. No `clock_unsynchronised`: for about 30 s after the boot the clock is not yet synchronised (the verifier starts before systemd-timesyncd has done it; the deployment is not ready that long), and that is not told within `VERIFIER_BOOT_CLOCK_GRACE` (120 s unless set) of a boot of the host. (The second trial, before that grace, saw it start and end at both reboots.) Failure: `clock_unsynchronised` on the channels. |
| A hand's restart | `docker compose -f /srv/pilot/compose.yaml restart pilot-verifier` | `restart_unannounced`; `cv alerts` shows it waiting; `cv alerts confirm`. |
| The watchdog's mark | `docker run --rm --network none --label com.docker.compose.service=pilot-verifier cunho-verifier-pilot:current python -c 'raise SystemExit(70)'` (a stand-in container that ends as the watchdog ends the verifier) | `/srv/pilot/marks/watchdog` is new (`journalctl -u cunho-watchdog-mark`: "exit 70"). |
| The journal's retention | `systemctl start cunho-log-retention.service; journalctl --header \| grep -i 'head realtime timestamp'; deploy oplog 1` (systemd 255 names it `Head realtime timestamp`) | The head is within 31 days; the `log-retention:` line, and on the second host the same line in the copy. |
| A flood (scratch node) | `journalctl --disk-usage`; in the foreground, `timeout 60 docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -c "import os; f=open('/proc/1/fd/2','w'); [f.write(os.urandom(8000).hex()+'\n') for _ in range(200000)]"` (lines that do not compress: journald stores a repeated byte compressed, and the second trial saw no growth at all from `'x'*16000`; written to PID 1's own stream, which is what the log driver reads; `exec`'s own output never reaches it); then wait 35 s and write one more line (`docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -c "open('/proc/1/fd/2','w').write('after\n')"`: journald says what it suppressed only when its 30-s interval closes and a next line arrives); then `journalctl --disk-usage` again and `journalctl -u docker -n 20 \| grep Suppressed`; afterwards `journalctl --vacuum-time=1s` or a new scratch node | Growth in MB a second, which depends on what the lines hold (2026-11-28, random hex: 16.2M to 48.2M in a 30-s window, about 1 MB/s, 2 GiB in about 65 minutes of flood; 2026-11-25, a repeated byte: about 0.4 MB/s) (write it in the record: it says how soon 2 GiB, sshd's history in it, are pushed out), and journald's "Suppressed ... messages from docker.service" line. Failure: no growth at all (the flood did not reach the driver: check the command), or no Suppressed line after the extra line. |
| Caddy, Host and SNI | `curl -sk -o /dev/null -w '%{http_code}\n' --http1.1 -H 'Host: <party>.<domain>.' https://<party>.<domain>/readyz`; then `-H 'Host: api.<domain>'` on `https://<party>.<domain>/readyz` | `421` both times, with `Strict-Transport-Security` (`-D -`). |
| Caddy, the server's name | `curl -sI https://api.<domain>/readyz` and `curl -sI https://api.<domain>/nowhere` | No `Server` and no `Via` header in either. |
| Caddy, the check | `/srv/pilot/src/deploy/pilot/deploy.sh proxy` | It passes, and the proxy restarts. |
| GNU tar's listing (scratch machine only) | on a fresh scratch machine prepared as runbook 5 steps 1 and 2 only (Docker, the release key, the verified clone at `/srv/pilot/src`; never `install.sh`: `restore.sh --rehearsal` rightly refuses a machine that looks like a node, as the first trial found), with scratch channels in `/etc/cunho/login-alerts.json`: `mkdir -p /tmp/t/backup/data && cd /tmp/t && echo x > backup/data/applied.json && ln backup/data/applied.json backup/data/operator.log && tar czf /tmp/h.tgz backup && /srv/pilot/src/deploy/pilot/restore.sh --rehearsal --unsealed /tmp/h.tgz`, and again after each YOUR TURN up to step 5 (the stops before it ask for the rehearsal's own files: give scratch ones); then `rm -rf /tmp/t /tmp/h.tgz /srv/pilot/restore`, and delete the machine at the provider | Refused at step 5: "the archive holds a hard link" (GNU tar lists it `h...`, which restore.sh names). Failure: anything unpacked. |
| The uid drop | `apt-get install -y strace` (then `apt-get purge -y strace`); `strace -f -e trace=setresuid,openat python3 -I /usr/local/lib/cunho/hostfiles.py size --in /srv/pilot/data applied.json` | `setresuid(10001, ...)` before the `openat` of `applied.json`. Failure: an `openat` of it before the drop. |
| The release key | `git -C /srv/pilot/src -c user.name=t -c user.email=t@t tag -a -m x test-unsigned && /srv/pilot/src/deploy/pilot/deploy.sh release test-unsigned`; then `git -C /srv/pilot/src tag -d test-unsigned` | Refused: "carries no good signature" (or "not by the release key"); nothing built. Failure: a build starts. |
| The sealed restore (the rehearsal) | runbook 5, "The rehearsal", whole: a scratch machine, the production archives fetched (`cunho-fetch pack`, `scp -3`, `fetch.sh get --local`), `restore.sh --rehearsal /root/backups` to its end | `get` accepts the sha256 pack printed; restore.sh says the archive's age, SKIPPED for the timers, DNS, proxy and probe, each name ready inside the container, then destroys K0 and the data; the record holds the times. Failure: a sha256 that differs, any line toward the second host, or anything of K0 left (`ls /srv/pilot/secrets`). |
| An empty log copy | a rehearsal of its own (a run that meets nothing wrong goes from step 4 to step 9 without a stop, so there is no moment to empty the copy between them, the second trial found): before its first run, `cp -p /root/backups/operator.log /root/operator.log.kept && : > /root/backups/operator.log` (the fetched copy, which step 6 takes); run it; then `cp -p /root/operator.log.kept /root/backups/operator.log && rm /root/operator.log.kept /srv/pilot/restore/operator.log.second` and run again | Refused: "is empty, or lacks the archive's last operator-log line"; after the `rm` the copy fetched with the archives is taken ("the log copy: operator.log from /root/backups"). Failure: the step passes on the empty file. |
| The rollback rehearsal | `deploy release <test tag>`; `deploy rollback`; `git -C /srv/pilot/src describe --tags`; `deploy put-back <test tag>`; `deploy restart` | rollback ends saying the clone is now on the older tag; describe prints it; put-back and restart run (no "is not the verified tag"). Failure: any of them refused. |
| The tag's own name (scratch node only) | on a scratch node: `git -C /srv/pilot/src update-ref refs/tags/v-test "$(git -C /srv/pilot/src rev-parse refs/tags/<an older tag>)"`; `bash /root/bootstrap.sh /srv/pilot/src v-test`; `deploy release v-test`; then `git -C /srv/pilot/src update-ref -d refs/tags/v-test`, `git -C /srv/pilot/src checkout --detach refs/tags/<current>`, `deploy verify` | Both refuse: "is the signed tag '<older>': a signed tag under another name is refused". Failure: either accepts (and the scratch clone has moved: rebuild that node). |
| The second host's bootstrap | the block of section 2 from its first line; then `bash /srv/cunho-src/deploy/pilot/host-check.sh second-host` | `sha256sum` prints the digest your offline record holds for that tag; bootstrap.sh prints `verified: <tag>`; every host-check line holds but the two that come later (cunho-probe enabled at 4.2 step 5, the node's key line at section 3 step 4); after them, every one. Failure: another digest (stop: compare with the record, never with a page of the repository), a refusal, or a DOES NOT line. |
| A tunnel-only login | `ssh -N -L 9999:127.0.0.1:22 root@<node>` (Ctrl-C after a few seconds) | `node: admin_login` on both channels (PAM opens a session for it too). Failure: no line. |
| Cleanup after the rows | node: `git -C /srv/pilot/src tag -l 'test-*' 'v-test'` (delete each with `tag -d`); `gpg --list-secret-keys` (delete the second test key: `gpg --delete-secret-and-public-keys <its fingerprint>`); `rm -rf /tmp/t /tmp/h.tgz /root/check-* /root/backups /srv/pilot/restore`; second host: `ls -la ~<you>/ /root/ /tmp/rw /tmp/imm 2>&1`, `cunho-fetch clean <you>`, `umount /tmp/imm; rm -rf /tmp/rw /tmp/imm`; `cat /etc/ssh/authorized_keys/cunho-recv` (the production node's line alone); every scratch machine deleted at the provider; `journalctl --vacuum-time=1s` on a scratch node after the flood; on the production node no row that floods is run | Only the release key in root's keyring; no test tag; no `fetch.tar`, `operator.log.copy` or archive copy in any home or in `/root` on either host; no scratch machine left. Failure: any of them still there. |
| The hook and the guard | log in to the node; then at once `cv alerts` (it waits up to 15 s for the process to read the mark: 3 to 12 s after the login on 2026-11-25); `cat /srv/pilot/marks/admin-login` | `admin_login` waiting in `cv alerts`; the mark's time is your login's. With `cv absence on <tomorrow>`, log in again: `service_stopped absence` on both channels (then 7.1 to resume). |
| The hook through its first line | `env -i /usr/local/sbin/cunho-login-alert --dry-run; echo $?` on each host | `would send: <role>: admin_login at ...`, `channels: two, at different providers`, exit 0. |
| `unit_failed` | node: in `/etc/cunho/timers.env`, change only the host at the end of `CUNHO_SECOND` (the whole ssh command stays) to one that does not exist, `systemctl start cunho-backup.service`, put the line back; second host: `mkdir /tmp/imm && mount -t ramfs ramfs /tmp/imm && touch /tmp/imm/operator.log && mkdir /tmp/imm/backups && systemd-run --unit=run-immtest --wait -p OnFailure=cunho-failed@run-immtest.service /usr/local/bin/cunho-immutable /tmp/imm`; then `umount /tmp/imm && rmdir /tmp/imm` (ramfs has no `a` nor `i`; tmpfs has both since Linux 6.0, and systemd-run expands no `%n`) | `node: unit_failed cunho-backup.service at ...` and `second-host: unit_failed run-immtest at ...` on both channels (and the customers get `signal unit_failed`: with real channels, tell them beforehand, or use scratch channels). Failure: no line. |
| The backup debounce | `cv till confirm` (or an `apply` that writes the set); `systemctl status cunho-backup-soon.service` (activating, sleeping); two writes three minutes apart; then a write while a backup **started by the path** runs (`systemctl status cunho-backup.service` active) | One backup ten minutes after the first write (`journalctl -u cunho-backup`); after the write during the path-started backup, `cunho-backup-soon.service` runs again (and backup.sh says "the applied set changed while this backup ran") and a later backup follows. Failure: no backup after that write until 03:20. |
| The receiver on GNU tools | on the node, two requests really at once, by hand with the timer key (systemd merges two starts of one unit): `a=$(ls -t /root/backups/backup-*.tar.gz \| head -1)` (an archive fetched before), then `for m in 2026-01-01T000001Z 2026-01-01T000002Z; do ssh -i /etc/cunho/timer_key cunho-recv@<second> "backup $m $(sha256sum < $a \| cut -d' ' -f1)" < $a & done; wait`; then `kill -STOP` the node's ssh during a transfer; a log append with a C1 control | Both stored, one after the other (each waits on `flock`; on the second host the two files; delete them there, as root, with `chattr -i` and `rm`); the stalled one is ended (ClientAlive), the next does not wait more than five minutes; the C1 append is refused. |
| The deploy mark's window | `deploy restart`, and `deploy release <a test tag>` | No `restart_unannounced`; `cv alerts` shows nothing waiting from them. |
| The real watchdog race | **Not triable on a real node as the image is**, and said so: the race needs the event loop's thread held while the watchdog's thread runs. A SIGSTOP stops every thread (a stop signal is the whole process's, `tgkill` too); gdb from the host attaches but cannot read the container's libraries' symbols (2026-11-25: `No symbol table is loaded`, also with `set sysroot /proc/<pid>/root`), and the slim image holds no debugger. What is triable is the half after it: "The watchdog's mark" (exit 70 leaves the mark before the new start). The race itself is covered by the tests only (Gaps 12); a later image with a debug hook would make it triable. | (not run) |
| Egress after a Docker restart and a reboot | `systemctl restart docker; bash host-check.sh`; then reboot; `iptables -S FORWARD \| head -3`; `journalctl -b -u cunho-egress -u docker \| head` | The egress lines hold; `-A FORWARD -j DOCKER-USER` first; cunho-egress finished before Docker started. |
| IPv6 and DNS | the proxy renews a certificate over IPv6 (`curl -6 https://api.<domain>/readyz` from outside); `docker compose exec -T pilot-verifier python -c "import socket; print(socket.getaddrinfo('example.org', 443))"` | Both answer: NDP passes the INPUT drop; container DNS works with the provider's resolver (if that resolver is link-local, 169.254.169.253 on AWS, it is dropped: then name another resolver in daemon.json `dns`). |
| The login records | `ls -l /var/log/wtmp* /var/log/wtmp.db /var/log/lastlog /var/lib/lastlog/ 2>&1; dpkg-divert --list '/etc/logrotate.d/*'; logrotate -d /etc/logrotate.d/cunho-wtmp`; after 31 days, `last \| tail -n 3` | wtmp and btmp diverted to `.disabled`; `logrotate -d` reads the file without an error (its `su root utmp` line: /var/log is root:syslog 775 on Ubuntu); the store the distribution uses is named in the installation record (Ubuntu 24.04: sshd writes no wtmp record of these logins, wtmp holds the boots; the logins are in the journal, `journalctl -u ssh`); nothing older than 31 days. Failure: `skipping ... insecure permissions`. |
| The retention watch | on the second host: `mkdir -p /tmp/rw && echo $(( $(date +%s) - 49*3600 )) > /tmp/rw/first-run && /usr/local/sbin/cunho-retention-watch /srv/cunho-empty-test /tmp/rw` (an empty folder) | `second-host: log_retention_missing` once on both channels; a second run within 24 hours sends nothing. |
| Every unit under its sandbox | `systemd-analyze verify /etc/systemd/system/cunho-*.service /etc/systemd/system/cunho-*.timer /etc/systemd/system/cunho-*.path` (with `cunho-failed@x.service` in place of the bare template); then `systemctl start` each oneshot once: backup, log-copy, log-retention, alert-retry, immutable, retention-watch, boot-mark, egress | No error; each ends `status=0/SUCCESS` (`systemctl status`). Failure: a unit that cannot write what it must (a sandbox setting). |
| The PAM stacks as installed | `cat /etc/pam.d/sshd` on both hosts | On the second host the `pam_succeed_if ... success=1` line is directly above the hook's line, with nothing between. |
| The first real backup | after the first party is onboarded: `cunho-fetch pack <you> --newest --no-log` on the second host, `scp -3` through your machine, `fetch.sh get --local` and `deploy backup-check` on the node, `cunho-fetch clean <you>` | `sealed <moment>`, every key opens, the applied set verifies. |
| The release key, against the keyring (scratch node only) | on a scratch node: import a second key into root's keyring, sign a test tag with it, run `bash /root/bootstrap.sh /srv/pilot/src <that tag>` and `deploy release` on it; then `gpg --delete-secret-and-public-keys` that key | Both refuse "not by the release key"; a tree with a changed file refuses "has changes". Failure: either accepts. |
| The 512 MiB limit | `docker stats --no-stream cunho-pilot-pilot-verifier-1` during a probe round and during 50 sessions started at once | Memory well under 512 MiB; no OOM kill (`docker inspect -f '{{.State.OOMKilled}}'`). |
| A slow-body flood from one address (scratch node, or before the first customer) | from one machine of yours, 1200 connections that each send a request's headers with `Content-Length: 4000` and one byte of body, then nothing (`python3 -c` with `ssl` and `socket`, to `https://<party>.<domain>/v1/parties/<party>/requests` with a test party's API key, and as many to a till's `/response/<id>` with no credential); while they are held, from another address: a session started at a second test party (`201`), `probe once` on the second host, and on the node `docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:9100/ready', timeout=3).read())"`; `docker stats --no-stream`; `cv alerts` | The held connections end within about 10 s, every one by Caddy (`read_body`; it answers `499`): behind the proxy none reaches the verifier (`request_buffers`), so no 429 and no `busy:` line come of them (2026-11-30: 1200 held, all ended in 10.4 s, median); the other party's `201`, the probe's `ok`, and `/ready` answer all along; memory well under 512 MiB; nothing undelivered in `/ready`. Failure: any of the three not answering, or a `ReadError`. |
| `area_full` told (scratch node, or before the first customer) | from one machine of yours, many whole, fast calls with no credential at one party's host for 35 s (200 threads of `GET https://<party>.<domain>/request/<a random id>`, each on a kept-alive connection); then `cv alerts`; `deploy logs --since 2m pilot-verifier \| grep 'busy:'` | 503 and 429 to that machine; within about 10 s `area_full (<party>)` in `cv alerts` (full now, its episodes, the last refusal) and `start area_full <party> ...` on both channels; `busy: a call to the area host:<party> was refused at the strangers' part`; the probe and the other parties served all along (2026-11-30: 19054 of 34086 calls 503, area_full 10 s after the start). Failure: no `area_full`, or another party refused. |
| A post announcing one byte more than the limit (scratch node, or before the first customer) | a live session of a test party (its till page, or `POST /v1/parties/<party>/requests` with its key); its id; then from your machine `head -c 262144 /dev/zero \| tr '\0' r > /tmp/b; curl --http1.1 -sS -w '\n%{http_code} %{time_total}\n' -H 'Content-Length: 262145' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @/tmp/b https://<party>.<domain>/response/<id>` (exactly the proxy's 256 KiB sent, one byte more announced, then nothing); then the same with `head -c 261121` and `-H 'Content-Length: 261121'` (the verifier's 255 KiB and one byte, sent whole); meanwhile on the node `deploy logs --since 2m pilot-verifier \| grep -c 'busy: a call'` | The first: refused at once, 413 (Caddy's `max_size`, or the verifier's own refusal before it reads the body, `{"error":"invalid_request"}`), and the verifier never kept a place for it; Caddy, which buffers more than it lets through, may instead hold the call itself up to its `read_body`, 10 s, and then refuse it: write which in the record (the verifier holds nothing either way). The second: 413 at once with `{"error":"invalid_request"}` (the verifier, reached, refuses before reading). No `busy:` line. Failure: `408` after 2 s or more with `{"detail":"the body did not arrive in time"}`: the verifier was called with the body unfinished (found by a later review). |
| docker compose config | `docker compose -f /srv/pilot/compose.yaml config > /dev/null && docker compose version` | No error on the node's Docker version; write the version in the record. |
| An IPv6 visitor | from two IPv6-only clients in different /64 ranges, start sessions on one party's till page until the budget of the first is spent (`429`) | The second client still gets a `201`: each visitor's own address is seen (the verifier writes no address anywhere, so it is shown by the budgets). Failure: both refused together (all IPv6 visitors counted as one bridge address). |
| Docker's packages and held packages (scratch node only) | first make an update wait: `apt-get install -y --allow-downgrades containerd.io=<the version before>`; then `bash host-check.sh`; `deploy docker-update`; `deploy docker-update apply`; `unattended-upgrade --dry-run -d 2>&1 \| grep -i 'conffile prompt'` (unattended-upgrades 2.9 prints `Packages blacklist due to conffile prompts: []` on every run: an empty list is none) | host-check says `DOES NOT updates: Docker's packages wait: containerd.io ...`, and `docker-update` lists it; `apply` downloads, holds the timers, upgrades, starts the verifier: ready, `cv alerts` shows no `restart_unannounced`, host-check holds again, the timers run again (`systemctl list-timers cunho-*`); no conffile prompt. Failure: host-check holds while an update waits. |
| The running sshd on the second host | after section 2's block (`systemctl restart ssh`), from the node: `ssh -i /etc/cunho/timer_key -N -L 9999:127.0.0.1:22 cunho-recv@<second>`; `ssh -i /etc/cunho/timer_key -t cunho-recv@<second>`; a test key put in `~cunho-recv/.ssh/authorized_keys` there, `ssh -i <test key> cunho-recv@<second>`; then a connection held silent by a live client (`time ssh -i /etc/cunho/timer_key cunho-recv@<second> 'log 10' < /dev/tty`, typing nothing) | Forwarding refused; no terminal (the receiver answers instead); the test key does not log in; the silent connection is ended by the receiver after 60 s without a byte (`not all of it arrived ...: nothing was appended`; ClientAlive alone does not end a live client: 2026-11-25, 400 s), and a second request is not held by it. Then remove the test key. Failure: any of them allowed (the running sshd has not read the block: `systemctl restart ssh`). |
| The yearly closing (scratch node, and a scratch folder on the second host) | on the second host `install -d -o cunho-recv -g cunho-probe -m 2750 /srv/cunho-scratch`, a copy of the log there (`install -o cunho-recv -m 600 /srv/cunho/operator.log /srv/cunho-scratch/`) and `chattr +a /srv/cunho-scratch/operator.log` (as the real copy is); on the scratch node `deploy year-close 2001 --year-anyway` up to its YOUR TURN; `cunho-year-close 2001 /srv/cunho-scratch` (never the real `/srv/cunho`: it would close the real copy); `touch /var/lib/cunho-timers/year-2001.second && deploy year-close 2001 --year-anyway`; `cv log note test`. Once more (2002, another scratch folder) on the second host with the immutable script run in a loop beside it, directly, not through its unit (`while :; do /usr/local/bin/cunho-immutable /srv/cunho-scratch2; done`, Ctrl-C after the closing): through `systemctl start` the loop hits systemd's start limit after five starts, races nothing, and its OnFailure sends a real `unit_failed` to your channels and to the customers | `data/operator-2001.log` on the node, `/srv/cunho-scratch/operator-2001.log` (`lsattr`: `i`, no `a`); the node's new log holds `operator log of 2001 closed` and `test`. Then `chattr -i` and remove the scratch folder. Failure: "Operation not permitted" at the move, or a line in neither file. |
| The monthly deletion | on the second host, after the first pin (section 7), two test archives aged: `touch -d '400 days ago' /srv/cunho/backups/backup-2000-01-0{1,2}T000000Z.tar.gz`, `systemctl start cunho-immutable.service`; `cunho-backups-expire 365`; `cunho-backups-expire 365 --delete`; `ls /srv/cunho/backups` | The first lists the two; the second says `deleted` for each and they are gone; the real archives stay, still `i`. Failure: "NOT deleted", or a real archive touched. |
| K0 rotation end to end (scratch node) | 4.5 whole on a scratch node whose `CUNHO_SECOND` names a scratch second host: rotate, swap, restart, backup, fetch (`cunho-fetch pack --newest`, `scp -3`, `fetch.sh get --local`), `deploy backup-check`; then on a second scratch machine `restore.sh --rehearsal` from an archive sealed before the rotation with the new K0 in place | backup-check ends "every key opens"; the rehearsal refuses the old archive (not under this node key) until the old offline copy is put in place; both machines deleted at the provider after. |
| A release that fails before the switch (scratch node) | `chattr +i /etc/systemd/system/cunho-backup.service`; `deploy release <a test tag>`; then `chattr -i` it | It stops in the host files, saying "Nothing was switched: <old> still runs" and the two commands; `cat /srv/pilot/release` and `docker ps` show the old release running; the two commands run. Failure: it says to roll back. |
| Leftovers after a restore | after the rehearsal: on the second host `ls -la ~<you>/ /root/`, `cat /etc/ssh/authorized_keys/cunho-recv`, `ls -t /srv/cunho/backups \| head`; on your own machine, no `fetch.tar`; the scratch machine deleted at the provider | No `fetch.tar` anywhere; the production node's key line alone; the production node's archives alone, none of the scratch machine's. Failure: a second key line, or an archive the production node did not send. |
| journald restarted during a release | during `deploy release <test tag>` (it restarts systemd-journald), `journalctl -f CONTAINER_TAG=cunho-pilot-pilot-verifier-1` in another session | The verifier's lines keep arriving across the restart (`journalctl --since '-5min' CONTAINER_TAG=...` shows lines on both sides). Failure: a gap until the next container start. |
| logrotate run once | `logrotate -f /etc/logrotate.d/cunho-wtmp; ls -l /var/log/wtmp*; last -n 3; last -f /var/log/wtmp.1 -n 3` (the file carries its own `su root utmp`: read alone, it works without `/etc/logrotate.conf`) | `wtmp.1` made, `wtmp` new with `-rw-rw---- root utmp`; both `last` commands read. Failure: an error, or `last` cannot read the new file. |
| Keys-only SSH, live | from your machine, for each host: `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive root@<host>` | `Permission denied (publickey)`. Failure: a password prompt (host-check reads the files; this is the daemon). |
| The provider's firewall and snapshots (what no script sees) | from your machine, for each host: `for p in 21 25 3306 5432 8000 8080 9100 2375; do nc -z -w 3 <host> $p && echo "OPEN $p"; done` (TCP; UDP cannot be told this way: the panel's rules say it); then `nc -z -w 3 <host> 22 && nc -z -w 3 <host> 443`; in the provider's panel: the firewall's rules, and the disk's snapshot and backup settings | No `OPEN` line (no port but 22, 80 and 443 answers); 22 and 443 answer; the panel shows those three rules alone, and no snapshot or provider backup. Write both in the record. Failure: any other port open, or a snapshot schedule. |
| `docker-update` with dpkg's lock held (scratch node only) | hold the lock as apt does (fcntl, not flock): in a second session `python3 -c 'import fcntl,time; f=open("/var/lib/dpkg/lock-frontend","w"); fcntl.lockf(f,fcntl.LOCK_EX); time.sleep(900)'`; then `deploy docker-update apply` (with an update waiting, as above); end the python | It waits (apt says it waits for the lock) up to ten minutes and then says "nothing was stopped or changed": the verifier ran all along (`deploy status`), the timers are as they were. Failure: the verifier stopped. |
| `fetch.sh pack` as root, live | on the second host, as root: `cunho-fetch pack <you> --newest --no-log`; `ls -l ~<you>/fetch.tar`; `cunho-fetch clean <you>` | `-rw------- <you> <you>`; the sha256 printed; nothing in `/tmp`. Failure: a file of root's in the home, or a refusal of `hostfiles.py` (the archives not `cunho-recv`'s). |
| Put-back after a closing (scratch node only) | release `<test tag>`; `cv till revoke <a test till>`; `deploy year-close 2004 --year-anyway` (both sides, a scratch folder on the second host; 2004, since "The yearly closing" closes 2002 and a closed year is not closed again); `deploy rollback`; `deploy put-back <test tag>`; `cv till list` | The till is not in the list (`till revoke-again` reads the closed year's file too); the generation after the put-back is above the one before it. Failure: the till is back. |
| A year-close cut short (scratch node only) | `CUNHO_YEAR_CLOSE_STOP=moved /srv/pilot/src/deploy/pilot/deploy.sh year-close 2003 --year-anyway` (it stops itself right after `moved aside: .../operator-2003.log`, as a cut would: a Ctrl-C at that line comes too late, the second trial found); `systemctl start cunho-log-copy.service` (as the timer after a reboot would): `journalctl -u cunho-log-copy -n 3` says "held by the yearly closing"; then the same `deploy year-close 2003 --year-anyway` | The second run goes on (no "there already"), carries only the lines after the last copy, and ends at the YOUR TURN for the second host. Failure: a whole year carried, or the held copy sent lines. |
| The logrotate diversion across an update | `apt-get install --reinstall logrotate`; `ls /etc/logrotate.d/`; `dpkg-divert --list '/etc/logrotate.d/*'` | No `wtmp` or `btmp` file appears, only `cunho-wtmp`, `cunho-btmp` and the `.disabled` ones; no prompt. |
| The second host's key on a new node | before the timer key's first connection, and before the first `scp -3`: `ssh-keyscan -t ed25519 <second host> \| ssh-keygen -lf -` | The fingerprint in the offline record. Failure: another one: stop, nothing is sent. |
| Host keys from the console | for each machine (node, second host, each scratch machine), before its first login: its ED25519 fingerprint read in the provider's console (the boot log's `-----BEGIN SSH HOST KEY FINGERPRINTS-----` block; where the console does not show it, as on Hetzner, from two independent networks, compared: section 3 step 0) and written in the offline record; on your machine `ssh-keyscan -t ed25519 <host> > /tmp/k && ssh-keygen -lf /tmp/k`, the line kept in `known_hosts` only if it matches; then `ssh -o StrictHostKeyChecking=yes root@<host> true`; then one known_hosts line changed by a character and the same `ssh` again; on the node `python3 -I /usr/local/lib/cunho/ssh-line.py /etc/cunho/second_known_hosts "$(sed -n 's/^CUNHO_SECOND=//p' /etc/cunho/timers.env)"`, `ssh-keygen -lf /etc/cunho/second_known_hosts`, then once each with `-o StrictHostKeyChecking=no` put first in `CUNHO_SECOND`, and with `UserKnownHostsFile` taken out: `bash host-check.sh` and `systemctl start cunho-backup.service` | The fingerprints match the console's; the first `ssh` logs in without a question; the changed line is refused (`Host key verification failed`), never offered for acceptance; ssh-line.py says `pinned: cunho-recv@<second host> under /etc/cunho/second_known_hosts`, and the fingerprint is the record's; with either change host-check fails its `second:` line and the backup sends nothing ("CUNHO_SECOND does not pin the second host's key: ..."). Put the line back. Failure: any prompt to accept a key. |
| After the rehearsal | on the second host: `cat /etc/ssh/authorized_keys/cunho-recv*`; `ls -t /srv/cunho/backups \| head`; at the provider: the scratch machine's state | One line, the production node's; the archives are the production node's alone; the scratch machine is deleted. Failure: anything of the rehearsal there. |
| The bootstrap with an expired release key (a scratch keyring) | `GNUPGHOME=$(mktemp -d)`: a test key, a tag signed with it, `gpg --quick-set-expire <fpr> seconds=1`, two seconds; then, as a user other than root (as root, bootstrap.sh reads `/etc/cunho/release-key.fpr` alone), the fingerprint pinned by its test hook: `echo <fpr> > ~/scratch.fpr && BOOTSTRAP_FPR=~/scratch.fpr GNUPGHOME=$GNUPGHOME bash /root/bootstrap.sh <a scratch clone of that user's> <that tag>` (copy bootstrap.sh where that user can read it) | Refused: "no good signature by a key in force (... EXPKEYSIG)". Failure: "verified". |
| A restored node starts stopped | at the end of the rehearsal's step 9 (before step 14): `cv alerts` | `stopped: restored`, and no line reaches any channel (the rehearsal's egress is closed: `iptables -S DOCKER-USER` shows the drop first); `cv log note` then `cv resume` starts it. Failure: it serves at once, or a channel got the line. |
| The second host's login mark | log in to the second host; `cat /var/lib/cunho-marks/admin-login; stat -c '%U %a' /var/lib/cunho-marks/admin-login`; `sudo -u cunho-probe cat /var/lib/cunho-marks/admin-login`; a node timer session (journalctl) | A new value at each of your logins, `root 644`, readable by the probe; the timers' sessions change nothing. |
| A call with the probe's cookie and no signature states nothing | on the second host, as the probe's user, `mv /srv/cunho-probe/statement.key /srv/cunho-probe/statement.key.aside`; log in to the second host once (a login to state); `probe once`; on the node `cv alerts`; then `mv` the key back and `probe once` again | Without the key: the probe says `probe_statement_unsigned`, the node `probe_statement_refused`, and `cv alerts` shows NO `admin_login second-host` from it (the cookie alone stated nothing). With the key back: the login arrives, its four hours counted from then. Failure: the login taken from the unsigned call. |
| Every second-host login its own event | ten logins to the second host within a few minutes (`for i in $(seq 10); do ssh root@<second host> true; done`); `ls -l /var/lib/cunho-marks/logins/` there; after two probe rounds, on the node `cv alerts` | Ten files `<seconds>-<value>`, `root 644`, no `.tmp` left; on the node ten `admin_login second-host` occurrences, each its own line, none collapsed (and the customers' ten `signal admin_login second_host <time>`, past the hour's number one `more` line). Then `cv alerts confirm`. Failure: fewer than ten on the node. |
| host-check with the operator's locale | from your Mac (`AcceptEnv LANG LC_*`): `ssh root@<host> bash /srv/pilot/src/deploy/pilot/host-check.sh`; then `touch /etc/ssh/sshd_config.d/x.conf` and again; `rm` it, `systemctl restart ssh` | The sshd line holds the first time, fails after the touch ("changed after sshd started"), holds after the restart. |
| The second host's daily retention | on the second host: two aged test archives (`touch -d '400 days ago' /srv/cunho/backups/backup-2000-01-0{1,2}T000000Z.tar.gz`, `systemctl start cunho-immutable.service`), `cp -p /etc/cunho/retention.env /root/retention.env.contract`, `BACKUP_DAYS=365` in `/etc/cunho/retention.env`; `systemctl start cunho-second-retention.service`; `journalctl -u cunho-second-retention -n 3`; then put the contract's figures back, `install -m 644 /root/retention.env.contract /etc/cunho/retention.env && rm /root/retention.env.contract`, and `bash host-check.sh second-host`; then stop the timer for two days on a scratch second host | The two are gone (they arrived, by their time, before the pinned archive, and are older than the first archive the node's log vouches for: aged out like any other, not named `backup_unknown`), the line says `2 removed` and `pinned: <name>`; without a pin, nothing is removed and the line says `backup_pin_missing`; `retention.env` is the contract's again; `/var/lib/cunho-retention-watch/second-retention.last` is new; after 48 hours without a run, `second-host: second_retention_missing` on both channels and `/var/lib/cunho-marks/second_retention_missing` new. |
| An archive the node never sent (`backup_unknown`) | on the second host, after the node's first vouched backup, and with no pin or a pin older than a day (an archive that arrived, by its time, before the pinned one is never named, and on a new installation none can be both after a pin of today and older than six hours: the third trial; on a new second host, `mv /etc/cunho/backup-pin /root/backup-pin.kept` for the row and back after it): `head -c 4096 /dev/urandom > /srv/cunho/backups/backup-2099-01-01T000000Z.tar.gz` and a seal beside it, `echo 'cunho-backup-seal 1 2099-01-01T000000Z 0000000000000000000000000000000000000000000000000000000000000000 0000000000000000000000000000000000000000000000000000000000000000' > /srv/cunho/backups/backup-2099-01-01T000000Z.tar.gz.seal`, both `touch -d '1 day ago'` (younger than six hours, an archive is not judged yet); `systemctl start cunho-second-retention.service; journalctl -u cunho-second-retention -n 5`; then `rm` both (your own test files: they have no `i` yet if the immutable timer has not run, `chattr -i` first if it has) and start it again | The run passes (backup_unknown is for information only), its journal and its line say `backup_unknown: backup-2099-01-01T000000Z.tar.gz (for information only ...)`, and nothing of the real archives is deleted; the pinned archive is never named. Failure: no `backup_unknown`, or a failed run for it. |
| The first pin (first installation) | on a new second host, before any pin: `systemctl start cunho-second-retention.service; journalctl -u cunho-second-retention -n 3`; then the weekly check of section 7 for the first time (`deploy backup-check` on the node, and from your machine its line as printed, `ssh <you>@<second host> sudo /usr/local/sbin/cunho-backup-pin <name> <sha256> checked-<...>`; once also without the third word); `sudo cunho-backup-pin --show`; `stat -c '%U %a' /etc/cunho/backup-pin`; the retention again | Before the pin: `backup_pin_missing` in the line, nothing deleted, the run passes. Without the third word: `nothing was pinned: the third word is not the one deploy backup-check printed`. The pin command says `pinned: <name>`; the file is `root 644` and holds that name and sha256; the next run's line says `pinned: <name>`. Ten days without a pin: `second-host: backup_pin_old` on both channels. Failure: anything deleted without a pin. |
| A forged archive with the timer key (scratch node and scratch second host) | after a pin: from the node, with the timer key through CUNHO_SECOND's own words (a bare `ssh -i /etc/cunho/timer_key cunho-recv@<second>` has no pinned key: root's own known_hosts does not hold the second host, and ssh would ask to accept one, the third trial), `S=$(sed -n 's/^CUNHO_SECOND=//p' /etc/cunho/timers.env); head -c 2000 /dev/urandom > /tmp/j; m=$(date -u +%FT%H%M%SZ); s=$(sha256sum < /tmp/j \| cut -d' ' -f1); $S "backup $m $s $(printf '0%.0s' {1..64})" < /tmp/j`; then the matching `backup: sent` line through `$S "log <n>"`; with test archives aged `touch -d '400 days ago'` older than the pin, `systemctl start cunho-second-retention.service` | The pinned archive and the forged one both stay; only the aged test archives older than the pin go; the line says `pinned: <name>`. Failure: the pinned archive, or any archive after it, deleted. Then remove the forged files by hand (`chattr -i`, `rm`). |
| `/srv/pilot` its own file system | on the node: `findmnt -no SOURCE,FSTYPE,OPTIONS /srv/pilot; df -h /srv/pilot /`; on a scratch node then `docker compose -f /srv/pilot/compose.yaml exec -T pilot-verifier python -c "f=open('/data/fill','wb'); [f.write(b'0'*2**20) for _ in range(20000)]"` (it stops at a full disk), `df -h /`, `rm /srv/pilot/data/fill` | A loop device, ext4, `nodev,nosuid`, about 16G; `bash host-check.sh` holds `disk: /srv/pilot is a file system of its own` and `disk: the file system under /srv/pilot.img has room for the ... MiB it may still take, and 1 GiB more`; the fill stops at No space left at 16G (the journal and Docker keep running). `/` grows by what the image had not held yet (2026-11-30: 2.4G to 18G: mkfs and fstrim leave the image sparse; that room is what host-check checks), never more. Then `fstrim -v /srv/pilot` gives it back. Failure: the fill passes 16G, or host-check holds with less room than that under the image. Expect also `probe_round_unjudged` (an alert only) while the disk is full, and no `probe_refuse_failed` (Gaps 14). |
| The probe's mdocs | with the party `probe` as 4.2 makes it (both tills enrolled): on the second host `sudo -u cunho-probe PYTHONPATH=/srv/cunho-src/src PROBE_DIR=/srv/cunho-probe /opt/cunho-probe-venv/bin/python -m cunho_verifier.probe once`; on the node `cv till list`, and `cv counters --export` twice a few minutes apart | `"accept": true`, `"refuse": true`; `cv till list` shows both of the probe's tills (`probe` and `probe-mdoc`); the counters of the mdoc till grow each minute as the SD-JWT till's do (an accepted and a refused presentation a round). Then, on the second host, take the mdoc till's token aside (`mv /srv/cunho-probe/<its token file> /root/`) and `probe once` again: still true, presenting SD-JWT VCs only; put it back. Failure: `"refuse": false` (a revoked mdoc accepted: `probe_refuse_failed`, guarded), or the mdoc till's counters still. |
| One mdoc through the API | on a scratch node (or before the first customer) a party with an mdoc query (4.1's mDL or PID example) whose issuer is a real test issuer you hold an mdoc of in a wallet (its IACA and its status root in the entry, its sample beside it; in a `test` deployment its roots are among `test-roots.pem`); from your machine `curl -sS -H "Authorization: Bearer <the party's API key>" -d '{"query": "<the mdoc query>"}' https://api.<domain>/v1/parties/<party>/requests`, scan the QR with the wallet, then `curl -sS -H "Authorization: Bearer <key>" -H "Request-Handle: <the handle of the 201>" https://api.<domain>/v1/parties/<party>/requests/<id>` (without the handle: 404, as for an unknown id); then the same with an mdoc of an issuer the entry does not list | The first: `"state": "accepted"`, `claims` nested `{"<namespace>": {"<element>": ...}}`, a byte string as `{"bytes": ...}`; the second: no verdict (a hint ends nothing: the wallet's post is answered 400 and the request stays `{"state": "fetched", "hints": 1, "ours": 0, "unlisted": 1}`), `hint: issuer_not_listed [party <party>]` in the log (with `(root_in_chain)` if that issuer carries its IACA in the chain) and `issuer_not_listed (<party>)` in `cv alerts`. Failure: the second accepted, or the first refused with a code that is not the wallet's doing. |
| A CWT status list from a real host | the same party, its mdoc entry's `status` with `"form": "cwt"` and the issuer's real list URI; `cv apply`; then `curl -sS https://<party>.<domain>/readyz`; `deploy logs --since 10m pilot-verifier \| grep -i 'list of'`; and from your machine `curl -sS -H 'Accept: application/statuslist+cwt' -o /tmp/l.cwt <the URI> && head -c 4 /tmp/l.cwt \| od -An -tx1` | `{"ready": true}` within a minute (a party is ready only with every status list fetched and verified); no `was not refreshed` line; the file begins with a CBOR tag (`d2` for COSE_Sign1, or `d8 3d` for a CWT). Failure: not ready, or `a list of <party>/<entry> was not refreshed: ...` (its form, its signer's name, or its root: compare with the issuer's). |

**What the first real trial found, row by row** (2026-11-25). AS
WRITTEN: the row passed as it stood. CORRECTED: it passed after a correction, now in the row or the scripts. FAILED:
it could not pass as written; the row is now rewritten. NOT RUN: not tried then, and why. A row not listed passed as
written. Run again after each change of a row, with its date.

| Row | 2026-11-25 | Since |
|---|---|---|
| The host's checks | CORRECTED | host-check read unattended-upgrades' empty `conffile prompts: []` list as a prompt; Ubuntu's own `pam_env ... user_readenv=1` (install.sh takes it out); the second host's Caddy offered HTTP/3 (section 2's global option) |
| Egress, the proxy | AS WRITTEN | the expected result names INPUT's counter for the host's port |
| The journal's retention | CORRECTED | grep for `head realtime timestamp` (systemd 255) |
| A flood (scratch node) | CORRECTED | in the foreground, with `timeout`; the rate measured is in the row |
| GNU tar's listing | FAILED | it asked for a machine that ran install.sh, which the rehearsal refuses: now a fresh scratch machine, runbook 5 steps 1-2 |
| The sealed restore, An empty log copy, Leftovers after a restore, After the rehearsal | NOT RUN | a third (scratch) machine was not rented |
| The second host's bootstrap | CORRECTED | the conffile list, pam_env, HTTP/3 (above); the probe's environment (`probe-env.sh`) |
| `unit_failed` | CORRECTED | `systemd-run --unit=... -p OnFailure=cunho-failed@<unit>.service` (no `%n`), on ramfs (tmpfs has `a` and `i` since Linux 6.0) |
| The real watchdog race | FAILED | not triable on a real node as the image is (gdb cannot read the container's symbols): the row says so; the tests cover it |
| IPv6 and DNS | DNS AS WRITTEN; IPv6 NOT RUN | no IPv6 name with a site block |
| An IPv6 visitor | NOT RUN | the same |
| The login records | CORRECTED | `su root utmp` in cunho-wtmp and cunho-btmp; sshd on Ubuntu 24.04 writes no wtmp record of a login |
| logrotate run once | CORRECTED | the same `su` line |
| The first real backup | CORRECTED | `deploy backup-check` gave the image's user a /data it could not write: fixed (`--tmpfs /data:uid=10001,...`) |
| K0 rotation end to end | CORRECTED (node half); rehearsal half NOT RUN | the same backup-check fix; no third machine |
| Docker's packages and held packages | CORRECTED | its conffile grep: the empty list is none |
| The running sshd on the second host | FAILED | a live silent client was not ended by ClientAlive (400 s): the receiver now ends it after 60 s without a byte; to be run again |
| The yearly closing | AS WRITTEN; its loop FAILED | the loop runs the script directly (systemd's start limit, and a real `unit_failed` to every channel) |
| The hook and the guard | AS WRITTEN | `cv alerts` now waits up to 15 s for your own login's mark to be read (it was found missing when run at once) |
| `docker-update` with dpkg's lock held | NOT RUN | time (a ten-minute wait) |
| The second host's daily retention | first half AS WRITTEN; the 48 hours NOT RUN | time |
| A restored node starts stopped | AS WRITTEN on a real restore (not a rehearsal) | runbook 5's last stop resumes before the probe round |
| The probe's mdocs, One mdoc through the API, A CWT status list from a real host | NOT RUN (new rows) | mdoc reading came after the trial |

**Eight more checks, to try on the real servers** (not testable
without real hosts; scratch node and scratch second host unless said). Each was held here only with stand-ins;
write the verdict when it is run.

| What | Command (as root, unless said) | Expected | Verdict |
|---|---|---|---|
| The pin rows for real | 7.2's "The first pin (first installation)" and "A forged archive with the timer key"; then from the node, with the timer key, `ssh -F none -i /etc/cunho/timer_key -o BatchMode=yes -o UserKnownHostsFile=/etc/cunho/second_known_hosts -o GlobalKnownHostsFile=/dev/null cunho-recv@<second> "backup <the pinned moment> $(sha256sum < /tmp/j \| cut -d' ' -f1) $(printf '0%.0s' {1..64})" < /tmp/j` | `a backup of that moment is already here`; the pinned archive's sha256 unchanged (`sudo cunho-backup-pin --show`, `sha256sum`). | 2026-11-30: AS WRITTEN (`a backup of that moment is already here`, the pin unchanged); the forged archive's own row CORRECTED (CUNHO_SECOND's words) |
| backup-check on the first backup, and past junk | `deploy backup-check` on the very first backup of a node with no party yet (section 3 step 6); then on a folder holding one junk archive with a seal (named ten minutes ahead of the real one) and the real one | The first: `sealed <moment>`, every key opens, the pin line. The folder: `WARNING: 1 newer archive(s) here do NOT verify`, the junk named, then the real one verified and its pin line. | 2026-11-30: AS WRITTEN (both halves; a node with no party: `1 keys open ... master`, generation 0) |
| The log tail pushed by the timer key (P1) | 64 requests `log 1048576` of 1 MiB of printable lines with the timer key, then `systemctl start cunho-second-retention.service; journalctl -u cunho-second-retention -n 5` | The run passes; the pinned archive and those before it are never named `backup_unknown`; nothing is deleted for it. | 2026-11-30: AS WRITTEN as far as it could be seen (64 x 1 MiB appended, the copy 67 MB, the run passes, nothing deleted or named); every archive was younger than six hours, so none could be named either way: that half NOT TRIED |
| `CUNHO_SECOND` on Ubuntu 24.04's OpenSSH 9.6 | on the node, `ssh -V`; `python3 -I /usr/local/lib/cunho/ssh-line.py /etc/cunho/second_known_hosts "<line>"` for: timers.env.example's line; the same with a form feed after `-E`; with `-4F <file>`; without `-F none`; with `-F <a file holding Match exec ...>` in place of it; with `-o ControlPath=/tmp/x`, `-S /tmp/x`, `-o GlobalKnownHostsFile=/etc/ssh/ssh_known_hosts`, `-W other:22`; and `ssh -G -F none <the line's other words>` (9.6 takes `-F none`) | The first: `pinned: cunho-recv@<second> under /etc/cunho/second_known_hosts`. Every other: `CUNHO_SECOND does not pin the second host's key: ...`, naming the character, the option or the setting. `ssh -G -F none` prints `globalknownhostsfile /dev/null`. | 2026-11-30: AS WRITTEN (OpenSSH_9.6p1 Ubuntu-3ubuntu13.20: each variant refused with its reason; `ssh -G -F none`: `globalknownhostsfile /dev/null`) |
| The immutable attribute against the receiver's account | on the second host, as `cunho-recv` (`sudo -u cunho-recv`), on a pinned archive before and after `cunho-immutable` ran: `touch -d '2000-01-01' <archive>`, `mv <archive> /srv/cunho/backups/x`, `rm <archive>`; and a `.part.*` hard link left by a receiver killed between its two `ln` | Before the run: what ext4 allows the owner (say what); after it: each refused (`Operation not permitted`); the `.part.*` link stays while the attribute is on (harmless: look). | 2026-11-30: AS WRITTEN (ext4: before the run the owner may touch, rename and remove; after it each `Operation not permitted`); the `.part.*` link NOT TRIED (a kill between two `ln` cannot be placed by hand) |
| A release of the node alone (R1) | on a scratch pair, the node released and the second host left on the release before: `systemctl start cunho-log-retention.service` twice, a day apart (or with `/var/lib/cunho-timers/retained.older` removed in between for the first) | The first run passes, its journal says `the second host's receiver is of an earlier release ... passed over this once`; the second fails (`node: unit_failed cunho-log-retention.service`). After the second host's release, a run passes and the mark is gone. | 2026-11-30: AS WRITTEN (the second host's receiver of the release before stood in by f4d7a34's receive.sh: passed over once, then `unit_failed cunho-log-retention.service`; mark gone after the update) |
| The login spool overflow (S1) | on a scratch second host with the probe stopped (`systemctl stop cunho-probe`): 5001 logins (`for i in $(seq 5001); do ssh <you>@<second> true; done`, from your machine: over an hour, 10002 lines; or, quicker, 5000 files written by hand in `/var/lib/cunho-marks/logins/`, each `<UTC seconds>-<32 hex>` holding `<that hex> <those seconds>`, root 644, older than the real ones, then one real login), then `systemctl start cunho-retention-watch.service`; afterwards remove the files made by hand before the probe starts again (it would pass each to the node) | `/var/lib/cunho-marks/logins-overflow` written; `second-host: logins_overflow at ...` on both channels once, and `/var/lib/cunho-marks/logins_overflow` new; a second run of the watch sends nothing more. (Scratch channels: 5001 login lines.) | 2026-11-30: WORKS, with the quicker set-up now in the row (5000 files by hand, one real login): `logins_overflow` once on both channels, nothing at the second run |
| sshd's own facts | on the second host: `sshd -T -C user=cunho-recv,host=x,addr=<node>` and the same from another address; a key line with `command="/bin/sh"` beside the forced command; `restrict` against `ssh -L`, `-R`, `-A`, a pty | `forcecommand /usr/local/bin/cunho-receive /srv/cunho` for that account; the key's own command never runs (the receiver answers); from another address the key is refused (`from=`); every forwarding and the pty refused. | 2026-11-30: AS WRITTEN (forcecommand for any address; another address refused by `from=`; -L, -R, -A, the pty refused; a key's `command="/bin/sh"` never runs) |

**What the second real trial found** (2026-11-28, two rebuilt Ubuntu 24.04.5 hosts and a scratch machine),
beside the first. AS WRITTEN: 53 rows, every row not
named below. WORKS AFTER CORRECTION: it passed once the correction now in the row or the scripts was made. FAILS:
it could not pass as written; the row or the scripts are now changed, to be run again. NOT TRIED: and why. Rows
added since (host keys from the console, `backup_unknown`, `/srv/pilot` its own file system, a slow-body flood,
every second-host login its own event, a post announcing one byte more than the limit) were in neither trial.

| Row | 2026-11-25 | 2026-11-28 | Since |
|---|---|---|---|
| GNU tar's listing | FAILED | WORKS AFTER CORRECTION | a rehearsal's install did not enable cunho-boot-mark (common.sh: now enabled for `rehearsal` as for `node`) |
| The sealed restore (the rehearsal) | NOT RUN | WORKS AFTER CORRECTION | the same fix |
| K0 rotation end to end, its rehearsal half | NOT RUN | WORKS AFTER CORRECTION | the same fix |
| Put-back after a closing | AS WRITTEN | WORKS AFTER CORRECTION | it closed 2002, as "The yearly closing" had: now 2004 |
| The bootstrap with an expired release key | AS WRITTEN | WORKS AFTER CORRECTION | the fingerprint pinned through `BOOTSTRAP_FPR`, as a user other than root: now in the row |
| A flood (scratch node) | CORRECTED | FAILS | a repeated byte is stored compressed, and Suppressed is said late: random hex, 35 s and one more line, now in the row |
| An empty log copy | NOT RUN | FAILS | no moment between steps 6 and 8: the fetched copy is emptied before the first run, now in the row |
| The yearly closing, its loop half | its loop FAILED | FAILS | the immutable job put `a` back during the closing: cunho-immutable.sh now takes the receiver's lock |
| A year-close cut short | AS WRITTEN | FAILS | a Ctrl-C comes too late: `CUNHO_YEAR_CLOSE_STOP=moved` stops it at the move, now in the row |
| The real watchdog race | FAILED | NOT TRIED | not triable on a real node as the image is (the row says so) |
| IPv6 and DNS, its IPv6 half | IPv6 NOT RUN | NOT TRIED | no AAAA name; the proxy did answer over IPv6 from the second host |
| An IPv6 visitor | NOT RUN | NOT TRIED | two IPv6 clients in different /64 ranges were not at hand |

**What the third real trial found** (2026-11-30, the same two machines rebuilt from clean Ubuntu 24.04.5 images,
Docker 29.10.1, Compose v5.8.1, OpenSSH 9.6p1; the
rehearsal and a real restore on the node wiped in place). A row not named here and not in the
tables above was not run again. Rows marked FAILS or CORRECTED are now changed (the row, the text or the scripts).

| Row | 2026-11-30 | What changed |
|---|---|---|
| Host keys from the console | the console half FAILS on Hetzner (its web console does not show cloud-init's block); the rest AS WRITTEN | the two-network keyscan, in section 3 step 0 and the row |
| The host's checks | CORRECTED | install.sh's own host-check refused `10-cunho.conf` written and sshd restarted in one second (host-check rounds sshd's start up), and stopped for ever once CUNHO_SECOND was named before its key line and pinned key (host-check waits for step 8); the probe's folder: its files 600 (probe.py) |
| The second host's bootstrap | CORRECTED | two lines hold only later (cunho-probe enabled at 4.2 step 5, the node's key line at section 3 step 4): said in section 2 and the row |
| A reboot | AS WRITTEN | no `clock_unsynchronised` (the boot grace) |
| `/srv/pilot` its own file system | FAILS | the image is sparse after mkfs and every fstrim: the fill took 16G of `/`; host-check now checks the room under the image, and the row says it |
| An archive the node never sent (`backup_unknown`) | FAILS; WORKS without a pin | an archive before a pin is never named, and a pin of today leaves none to name: the row runs with no pin, or one older than a day |
| A forged archive with the timer key | CORRECTED | a bare `ssh -i timer_key` has no pinned key: CUNHO_SECOND's own words |
| The first pin (first installation) | AS WRITTEN; ten days without a pin NOT TRIED | |
| One mdoc through the API | CORRECTED | the GET needs `Request-Handle` (VERIFIER.md's API block now shows it); an unlisted issuer leaves a hint, not a verdict |
| A slow-body flood from one address | CORRECTED | Caddy ends every held connection (499); the verifier sees none, so no 429 |
| `area_full` told | AS WRITTEN (new row) | |
| Every second-host login its own event | AS WRITTEN | ten logins, ten lines on the node and to the customer |
| A post announcing one byte more than the limit | AS WRITTEN | Caddy's 413 at once; the verifier's 413 for 255 KiB and one byte |
| A call with the probe's cookie and no signature states nothing | AS WRITTEN | |
| The probe's mdocs | AS WRITTEN | |
| A flood (scratch node) | AS WRITTEN | 54.0M to 86.0M in one window, Suppressed after the extra line |
| An empty log copy | AS WRITTEN | |
| The yearly closing, its loop half | AS WRITTEN | |
| A year-close cut short | AS WRITTEN | |
| GNU tar's listing, The sealed restore (the rehearsal), A restored node starts stopped, After the rehearsal, Leftovers after a restore | AS WRITTEN | the rehearsal on the node wiped in place (no third machine); a real restore after it |

## 8. What is not covered

- **One operator.** Nobody else can repair the node. One incident that needs you uses more than a month's 0.5%
  for a party open four hours a day on weekdays. The figures are objectives, not guarantees.
- **One node.** There is no second node and no automatic failover. A lost node is a restore: two hours as an
  objective, when you are reachable.
- **No defence against a volumetric attack.** The budgets refuse a flood of requests while it lasts. A flood
  of traffic at the node's address is not defended against.
- **The probe's limits.** Availability is what the probe measures: its own card accepted, its revoked card
  refused, and each party's host saying ready. It does not show whether a real wallet accepts a party's
  request, nor the till device and its network, nor the holder's phone. Nothing is measured while the second
  host is off. If the node and the second host fail together, nobody is alerted.
- **The issuer's hosts.** If a party's status host stops answering, its tills show "not available" within
  minutes until it returns. We cannot mend that.
- **A copy of the operator log that keeps failing** is told by the probe after ten minutes (`log_copy_missing`),
  so only while the second host runs; the reason is in the journal of the node's host
  (`journalctl -u cunho-log-copy.service`).
- **The hosting provider.** A snapshot of the node's disk holds K0 and the data together.
- **`"icc": false` in `daemon.json`** acts on Docker's default bridge only; the pilot's own networks are not
  affected by it. It is there for anything started by hand; nothing relies on it.
- **A party's old request-signing certificate cannot be revoked** (declared risk). After a compromise the stolen
  key signs in the party's name until its certificate's end date, unless the registrar or the wallets distrust
  it, or the pilot root is replaced (runbook 4, step 4).
- **The verifier's own user has everything** (declared risk). Code that runs as uid 10001 in the container reads
  K0 and the alert tokens, writes the data and party folders (and so what the next backup holds, the deploy mark
  and the node's operator log), reaches any host on the internet but the metadata address and the node itself,
  and, with ptrace scope 2, still sees the output of an operator command run in its container. Root's scripts on
  the host follow none of its links (section 2). The way out is a new node (runbook 4).
- **A backup is readable** by whoever holds it (section 2). Only its keys are wrapped.

## Gaps found while writing this

Things the specification asks for that the software or the repository does not have yet. Nothing above relies
on any of them; where a way round exists, it is named. (Closed since this list was first written: the timers'
example now names this stack's service, the release file and one account; `till list`, `backup check`, `alerts`
and `log note` exist; `cert load` prints a new party's words; the log names the URI of an unmapped status list;
`log_copy_missing` tells of a log copy that has stopped; the pilot has an image of its own,
`deploy/pilot/Dockerfile`, with no SoftHSM, no development PKI and no demo service in it.)

1. **No timer writes the clock's state for the container** (`deploy/pilot`). `VERIFIER_CLOCK_FILE` is read by
   the process, but no unit or script writes that file every 30 seconds, and `compose.yaml` has no mount for
   it. It is needed only if the kernel's clock state cannot be asked inside the container on the rented node;
   the log says so at the first start (section 3, step 5). Until then the process would take the clock as
   synchronised.
2. **No one script installs the second host**: section 2 is a block of commands, run as written (and 4.8 the same
   files again at each release). The probe's packages are now the release's lock, in an environment of their own
   (`probe-env.sh`, section 2), never the distribution's; Caddy is Ubuntu's, its file written from section 2's
   block. (`test-roots.pem` is now described in section 3 step 4.)
3. **`key rotate verdict` does not exist** (`cli.py` says the verdict keys come with the party API). It is
   stage B and nothing in stage A needs it.
4. **`counters --import` refuses a file over one mebibyte** (`cli.py`, `_read`, the limit of a party file). A
   pilot's export is far smaller; a long-lived deployment with many tills would meet it at a restore.
5. **A till device that is switched off for 400 days loses its cookie and nothing warns.** The cookie is set
   again at every opening of the till's page, so a till in use does not run out; one left in a drawer for more
   than a year shows "not available" and is enrolled again (4.3).
6. **Not done yet on a rented node** (the first real trial, 2026-11-25, ran the rest of 7.2: its table of
   verdicts): the rehearsed restore with its recorded times (it needs a third, scratch machine), a check that IPv6
   visitors reach the proxy with their own address on its two networks, `docker-update` with dpkg's lock held, the
   48 hours of a stopped second-host retention, and the real watchdog race (not triable as the image is: 7.2).
7. (Closed: the deploy mark is root's, `/srv/pilot/marks/deploy`, read-only in the container, and the process reads
   it there; `data/deploy` is no longer written.)
8. **The operator log is not chained.** A rewrite of the node's log is told on the copy by `log-copy.sh` (the
   digest of what was copied no longer matches); lines are not chained under the master secret, so the copy
   cannot tell which lines were changed, and a line written by a process that was taken over looks like any
   other. Chaining needs `cli.py`'s log writer, the log copy and the receiver to change together.
9. **The proxy runs as root inside its container** (all capabilities dropped but binding 80 and 443). As another
   user it would need a sysctl for the low ports and volumes it owns; not changed before it can be tried. Docker's
   `userns-remap` is not used either: it would move uid 10001, which the scripts give the data to.
10. **A party certificate cannot be revoked** (`tools/pilot_root.py`): it lives 90 days (`PARTY_DAYS`) and never
   past the party's `rp.until`, which bounds the window of runbook 4, step 4, to at most 90 days.
11. **Egress is not an allowlist.** The verifier reaches any host but the metadata address and the node itself.
   Only the issuers' status hosts and the two webhooks are needed; that takes an allowlisting proxy.
12. **The watchdog's note comes from the host.** `cunho-watchdog-mark.service` writes `/srv/pilot/marks/watchdog`
   (one line `<32 hex digits> <UTC seconds>`) when the verifier's container ends with code 70, and the process reads
   it at `/run/marks/watchdog` (`VERIFIER_WATCHDOG_MARK`): a value not seen before, no more than 300 seconds from
   its start. What stays: the mark is only as quick as the unit that writes it; if Docker starts the container again
   before the mark is written, that start is `restart_unannounced` (the stricter of the two), to be confirmed.
   What code inside the container can still do: end the process with code 70 itself, and the start that follows is
   then `restart_by_watchdog`, an alert only, not the guarded `restart_unannounced` (each such restart is still an
   alert line on both channels). It cannot make a start pass for the host's reboot: the process takes a boot mark as
   a boot only if the host's uptime agrees.
13. (Closed: a write of the applied set while a backup runs is followed by a later backup. The path watches again as
   soon as `cunho-backup-soon.service` has queued its backup, and backup.sh compares the set before it packed with
   the set at its end, and starts one more wait when they differ, for a backup merged into one already running.
   On the node: 7.2, "The backup debounce".)
14. **A round whose refusals were not recorded was taken for a wrong yes: mended** (the third trial, 2026-11-30).
   With `/srv/pilot` full the revoked cards' presentations answered 500 and the next signed call noted a guarded
   `probe_refuse_failed` that no revoked card caused. The node now judges a round only when every presentation of
   the probe since its last signed call ended in a verdict; otherwise it raises `probe_round_unjudged` (an alert
   only) and the next whole round judges. A real wrong yes is then seen one round (about a minute) later.
