#!/usr/bin/env bash
# What the first install asks of the node's host before anything of the pilot is on it, checked, not taken on
# trust. Run by install.sh and restore.sh at their first step (and by hand at any time, as root); each line says
# what holds and what does not, and the script ends with 1 if anything does not:
#
#   ssh        sshd takes keys only: `sshd -T` says passwordauthentication no, kbdinteractiveauthentication no
#              (or the older challengeresponseauthentication no), and permitrootlogin is not yes
#   swap       no swap of any kind (`swapon --show` prints nothing)
#   core       kernel.core_pattern is |/bin/false, systemd-coredump.socket is masked or absent, apport is not active
#   ptrace     kernel.yama.ptrace_scope is 2 or more: no process traces another without CAP_SYS_PTRACE, so the
#              verifier's user cannot read the memory of an operator command run in its container
#   ports      nothing listens on TCP but on 22, 80 and 443, apart from this host's loopback; on UDP nothing but a
#              DHCP client and loopback
#   egress     each firewall rule of egress.sh is in place, for both bridges of the stack (the proxy's too): nothing
#              forwarded to the link-local range (169.254.0.0/16; fe80::/10, fd00:ec2::254), no new connection to
#              this host
#   docker     /etc/docker/daemon.json sets no-new-privileges, live-restore, icc false and the journald log driver
#   login      every SSH login is told to the alert channels: sshd uses PAM, /etc/pam.d/sshd runs
#              /usr/local/sbin/cunho-login-alert on session open, that script and alert-line.py are root's and
#              writable by root alone, /etc/cunho/host-role names this host's role, and /etc/cunho/login-alerts.json
#              is root's, mode 600, and holds two channels as the verifier's alerts.json does
#   updates    security updates install themselves: unattended-upgrades is installed, apt's daily upgrade timer is
#              enabled, APT::Periodic::Unattended-Upgrade is 1, and the allowed origins include the security one;
#              no package is held back, none waits on a conffile prompt, and (node) no update of Docker Engine,
#              containerd or runc waits (those are Docker's repository's: deploy.sh docker-update applies them)
#   ssh        (also) the running sshd started after its files last changed
#   journal    (node) the journal is persistent and its retention drop-in is in place (journald.conf)
#
#   host-check.sh [node | second-host]      (node by default; the second host has no egress, Docker or journal
#                                            checks, and the same others)
#
# What no script on the node can see is written in the installation record by hand: the provider's firewall (TCP
# 22, 80, 443 and nothing else), and that the provider takes no snapshot or backup of the disk.
set -uo pipefail

role="${1:-node}"
# (rehearsal: a scratch machine of restore.sh --rehearsal, checked as a node, whose login lines say `rehearsal:`)
[[ "$role" == "node" || "$role" == "second-host" || "$role" == "rehearsal" ]] \
  || { echo "usage: host-check.sh [node | second-host | rehearsal]" >&2; exit 2; }
failed=0
# (What install.sh and restore.sh share: here the one way CUNHO_SECOND is judged and run, second_judged/second_run.)
# shellcheck source=deploy/pilot/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
holds() { printf 'holds      %s\n' "$*"; }
fails() { printf 'DOES NOT   %s\n' "$*"; failed=1; }
# Where the files are: the host's own, unless a test names a copy. Root ignores those settings: no variable of its
# environment alone moves what this checks.
if [[ $EUID -eq 0 ]]; then
  unset HOST_CHECK_ETC HOST_CHECK_SBIN HOST_CHECK_LIB HOST_CHECK_PROC HOST_CHECK_ROOT_UID PILOT_BRIDGES CUNHO_RECV_ACCOUNT
  unset HOST_CHECK_BIN HOST_CHECK_SRV HOST_CHECK_OPT HOST_CHECK_DATA
fi
# A user's run (a test, never the node) reads no file of the real machine: each place is the test's own, or under
# /nonexistent-cunho. (The commands it asks, sshd, sysctl, systemctl, apt, iptables, are the test's stand-ins on its
# PATH; tests/test_deploy_pilot.py gives them a PATH with no real one of those.)
user_root=""
[[ $EUID -eq 0 ]] || user_root=/nonexistent-cunho
ETC="${HOST_CHECK_ETC:-$user_root/etc}"
PROC="${HOST_CHECK_PROC:-$user_root/proc}"
SBIN="${HOST_CHECK_SBIN:-$user_root/usr/local/sbin}"
LIB="${HOST_CHECK_LIB:-$user_root/usr/local/lib/cunho}"
BIN="${HOST_CHECK_BIN:-$user_root/usr/local/bin}"
SRV="${HOST_CHECK_SRV:-$user_root/srv}"
OPT="${HOST_CHECK_OPT:-$user_root/opt}"
ROOT_UID="${HOST_CHECK_ROOT_UID:-0}"
owner_of() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1"; }
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
roots_alone() {  # a file of root's that nobody else may write
  [[ -f "$1" && ! -L "$1" && "$(owner_of "$1")" == "$ROOT_UID" ]] && (( (8#$(mode_of "$1") & 8#022) == 0 ))
}

ssh_said="$(sshd -T 2>/dev/null | tr 'A-Z' 'a-z')"
if [[ -z "$ssh_said" ]]; then
  fails "ssh: sshd -T says nothing (run as root, with sshd installed)"
else
  grep -qx 'passwordauthentication no' <<< "$ssh_said" && holds "ssh: no password" || fails "ssh: PasswordAuthentication is not no"
  if grep -qx 'kbdinteractiveauthentication no' <<< "$ssh_said" || grep -qx 'challengeresponseauthentication no' <<< "$ssh_said"; then
    holds "ssh: no keyboard-interactive login"
  else
    fails "ssh: KbdInteractiveAuthentication is not no"
  fi
  grep -qx 'permitrootlogin yes' <<< "$ssh_said" && fails "ssh: PermitRootLogin yes (prohibit-password at most)" || holds "ssh: root by key only"
fi

[[ -z "$(swapon --show --noheadings 2>/dev/null)" && -z "$(awk 'NR > 1' "$PROC/swaps" 2>/dev/null)" ]] \
  && holds "swap: none" || fails "swap: swap is on (swapoff -a, and take it out of /etc/fstab)"

pattern="$(sysctl -n kernel.core_pattern 2>/dev/null)"
[[ "$pattern" == "|/bin/false" ]] && holds "core: kernel.core_pattern |/bin/false" || fails "core: kernel.core_pattern is '$pattern'"
coredump="$(systemctl is-enabled systemd-coredump.socket 2>/dev/null)"
[[ "$coredump" == "masked" || -z "$coredump" || "$coredump" == "not-found" ]] && holds "core: systemd-coredump is masked or absent" \
  || fails "core: systemd-coredump.socket is $coredump (systemctl mask systemd-coredump.socket)"
systemctl is-active --quiet apport.service 2>/dev/null && fails "core: apport is active" || holds "core: apport is not active"

scope="$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null)"
[[ "$scope" =~ ^[0-9]+$ ]] && (( scope >= 2 )) && holds "ptrace: kernel.yama.ptrace_scope $scope" \
  || fails "ptrace: kernel.yama.ptrace_scope is '${scope:-absent}', not 2 or more"

# The local address of each listening socket, its port last; loopback addresses are left aside.
listening() { ss -Hln "$1" 2>/dev/null | awk '{ print $4 }' | grep -Ev '^(127\.[0-9.]+|\[::1\]|::1)(%[a-z0-9]+)?:' ; }
tcp_other="$(listening -t | sed 's/.*://' | grep -Evx '22|80|443' | sort -u | tr '\n' ' ')"
[[ -z "$tcp_other" ]] && holds "ports: TCP 22, 80, 443 only" || fails "ports: TCP also listens on $tcp_other"
udp_other="$(listening -u | sed 's/.*://' | grep -Evx '68|546' | sort -u | tr '\n' ' ')"
[[ -z "$udp_other" ]] && holds "ports: no UDP but DHCP" || fails "ports: UDP listens on $udp_other"

grep -qx 'usepam yes' <<< "$ssh_said" && holds "login: sshd uses PAM" || fails "login: sshd does not use PAM (UsePAM yes)"
if grep -Eq '^[[:space:]]*session[[:space:]]+(optional|required|requisite)[[:space:]]+pam_exec\.so([[:space:]]+[a-z_=]+)*[[:space:]]+/usr/local/sbin/cunho-login-alert[[:space:]]*$' \
  "$ETC/pam.d/sshd" 2>/dev/null; then
  holds "login: /etc/pam.d/sshd runs cunho-login-alert at each session"
else
  fails "login: /etc/pam.d/sshd has no line 'session optional pam_exec.so quiet /usr/local/sbin/cunho-login-alert'"
fi
if roots_alone "$SBIN/cunho-login-alert" && roots_alone "$LIB/alert-line.py"; then
  holds "login: the hook and its sender are root's alone"
else
  fails "login: $SBIN/cunho-login-alert or $LIB/alert-line.py is missing, or not root's alone"
fi
[[ "$(head -c 32 "$ETC/cunho/host-role" 2>/dev/null | tr -d '\n')" == "$role" ]] && holds "login: host-role is $role" \
  || fails "login: $ETC/cunho/host-role does not say $role"
# The hook itself, run as the kernel runs it for PAM (through its own first line), in its dry run: it must start,
# read its files, find two usable channels (and, on the node, the marks folder), and say the line it would send.
hook_said="$(env -i "$SBIN/cunho-login-alert" --dry-run 2>&1)"
if [[ $? -eq 0 && "$hook_said" == *"would send: $role: admin_login at "* ]]; then
  holds "login: the hook runs, and would send '$role: admin_login at ...'"
else
  fails "login: the hook does not run as PAM would run it: $(printf '%s' "$hook_said" | head -n 3 | LC_ALL=C tr -c '[:print:]' ' ')"
fi
channels="$ETC/cunho/login-alerts.json"
if [[ -f "$channels" && ! -L "$channels" && "$(owner_of "$channels")" == "$ROOT_UID" && "$(mode_of "$channels")" == "600" ]] \
  && python3 -I "$LIB/alert-line.py" --check "$channels" >/dev/null 2>&1; then
  holds "login: $channels is root's, 600, with two channels"
else
  fails "login: $channels is missing, not root's 600, or does not hold two channels at different providers"
fi

if grep -Eq '^[[:space:]]*[^#]*pam_env\.so.*user_readenv=1' "$ETC/pam.d/sshd" "$ETC/pam.d/common-session" 2>/dev/null; then
  fails "login: pam_env reads the user's own environment (user_readenv=1): take that option out"
else
  holds "login: no user-set environment reaches PAM's hooks"
fi
[[ "$(systemctl is-enabled cunho-alert-retry.timer 2>/dev/null)" == "enabled" ]] \
  && holds "login: lines a channel missed are sent again (cunho-alert-retry.timer)" \
  || fails "login: cunho-alert-retry.timer is not enabled"
if [[ "$role" == "second-host" ]]; then
  # The node's timers log in as the receiving account every minute: those sessions are not told.
  quiet_user="${CUNHO_RECV_ACCOUNT:-cunho-recv}"  # (as root: always cunho-recv, the account section 2 makes)
  if grep -qx "$quiet_user" "$ETC/cunho/login-quiet" 2>/dev/null \
    && grep -Eq "^[[:space:]]*session[[:space:]]+\[success=1[[:space:]]+default=ignore\][[:space:]]+pam_succeed_if\.so[[:space:]]+quiet[[:space:]]+user[[:space:]]+=[[:space:]]+$quiet_user[[:space:]]*\$" \
      "$ETC/pam.d/sshd" 2>/dev/null; then
    holds "login: the receiving account's sessions ($quiet_user) are not told"
  else
    fails "login: $quiet_user is not in $ETC/cunho/login-quiet, or /etc/pam.d/sshd lacks the pam_succeed_if line above the hook"
  fi
  # Its sessions are not told, so the account can do nothing but receive: whatever key it is given, by whoever,
  # sshd runs the receiver alone, gives no terminal and no forwarding, takes keys from root's file only, and ends
  # a connection that went silent.
  recv_said="$(sshd -T -C "user=$quiet_user,host=node.invalid,addr=192.0.2.1" 2>/dev/null | tr 'A-Z' 'a-z')"
  missing=""
  for want in "forcecommand /usr/local/bin/cunho-receive /srv/cunho" "permittty no" "allowtcpforwarding no" \
      "x11forwarding no" "authorizedkeysfile /etc/ssh/authorized_keys/%u" "clientaliveinterval 30" \
      "clientalivecountmax 4"; do
    grep -qxF "$want" <<< "$recv_said" || missing="$missing; $want"
  done
  [[ -z "$missing" ]] && holds "login: sshd's Match User $quiet_user block holds" \
    || fails "login: sshd's Match User $quiet_user block lacks${missing#;} (docs/VERIFIER-OPERATIONS.md, section 2)"
fi

if command -v unattended-upgrade >/dev/null 2>&1 \
  && [[ "$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)" == "enabled" ]]; then
  holds "updates: unattended-upgrades is installed and apt's daily upgrade timer is enabled"
else
  fails "updates: unattended-upgrades is not installed, or apt-daily-upgrade.timer is not enabled"
fi
apt_said="$(apt-config dump 2>/dev/null)"
if grep -q '^APT::Periodic::Unattended-Upgrade "1";' <<< "$apt_said" \
  && grep -Ei '^Unattended-Upgrade::(Allowed-Origins|Origins-Pattern)' <<< "$apt_said" | grep -qi 'security'; then
  holds "updates: security updates install themselves"
else
  fails "updates: APT::Periodic::Unattended-Upgrade is not 1, or no security origin is allowed (dpkg-reconfigure unattended-upgrades)"
fi

# What the automatic updates do not do, said rather than taken for done:
# - a package held back: an upgrade that needs a new dependency, or one whose conffile was edited here (a "conffile
#   prompt": unattended-upgrades then skips it, for good, without a word);
# - (node) Docker Engine, containerd and runc come from Docker's repository, which unattended-upgrades does not take
#   (its allowed origins are the distribution's): they are updated by `deploy.sh docker-update`, monthly, in an
#   announced window. A pending one is a line here until then.
upgrade_said="$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null)"
kept="$(awk '/kept back:/ { on = 1; next } on && /^  / { print; next } { on = 0 }' <<< "$upgrade_said" | xargs echo -n)"
[[ -z "$kept" ]] && holds "updates: no package is held back" \
  || fails "updates: held back: $kept (apt-get install those named, in the monthly window, and read what it asks)"
# (unattended-upgrades 2.9 prints `Packages blacklist due to conffile prompts: [...]` on every dry run: the list is
# read, and an empty one, `[]`, means none. A package named in it, or a `... has conffile prompt` line, is one.)
prompts="$(unattended-upgrade --dry-run -d 2>&1 | grep -i 'conffile prompt' \
  | grep -Eiv 'conffile prompts:[[:space:]]*\[[[:space:]]*\][[:space:]]*$' | head -n 5 | LC_ALL=C tr -c '[:print:]\n' '?')"
[[ -z "$prompts" ]] && holds "updates: no package waits on a conffile prompt" \
  || fails "updates: unattended-upgrades skips a package for a conffile prompt: $(tr '\n' ' ' <<< "$prompts")"
if [[ "$role" != "second-host" ]]; then
  docker_pending="$(grep -Eo '^Inst (docker-ce|docker-ce-cli|containerd\.io|docker-compose-plugin|docker-buildx-plugin|docker-ce-rootless-extras) [^ ]+ \([^ ]+' <<< "$upgrade_said" \
    | sed -E 's/^Inst ([^ ]+) [^ ]+ \(/\1 /' | xargs echo -n)"
  [[ -z "$docker_pending" ]] && holds "updates: Docker Engine, containerd and runc are current (apt's lists of today)" \
    || fails "updates: Docker's packages wait: $docker_pending (they do not update themselves: deploy.sh docker-update)"
fi
# The running sshd reads its files when it starts: a file changed since is not in force until it restarts (what
# sshd -T says above is the files'). Its start, against the newest of its files.
# (|| true here and below: each value is checked as a number, and a missing one fails the line.)
ssh_pid="$(systemctl show -p MainPID --value ssh.service 2>/dev/null || true)"
if [[ "$ssh_pid" =~ ^[1-9][0-9]*$ && -d "$PROC/$ssh_pid" ]]; then
  # Its start in seconds since the epoch, from the kernel's own numbers (field 22 of /proc/<pid>/stat, in clock
  # ticks since boot, plus btime of /proc/stat), never a date in words a locale could change; compared with each
  # file's modification time. Anything missing fails: this check never holds by default.
  ticks="$(getconf CLK_TCK 2>/dev/null || true)"
  since_boot="$(sed 's/^.*) //' "$PROC/$ssh_pid/stat" 2>/dev/null | awk '{ print $20 }' || true)"
  btime="$(awk '$1 == "btime" { print $2 }' "$PROC/stat" 2>/dev/null || true)"
  if [[ "$ticks" =~ ^[1-9][0-9]*$ && "$since_boot" =~ ^[0-9]+$ && "$btime" =~ ^[0-9]+$ ]]; then
    # Rounded up: btime is the boot's second, cut down, and the ticks cut down again; a start counted a second
    # early took a file written and read in the same second as changed after it (the third trial: section 3 step
    # 1 writes 10-cunho.conf and restarts sshd in one line).
    started=$(( btime + (since_boot + ticks - 1) / ticks ))
    newest=""
    while IFS= read -r -d '' file; do
      changed="$(stat -c %Y "$file" 2>/dev/null || echo "")"
      # (Strictly after: section 2 writes the files and restarts sshd within one second, and a whole-second time
      # cannot tell which came first; a file changed in that same second is taken as read.)
      if [[ ! "$changed" =~ ^[0-9]+$ ]] || (( changed > started )); then newest="$file"; break; fi
    done < <(find "$ETC/ssh/sshd_config" "$ETC/ssh/sshd_config.d" -type f -print0 2>/dev/null)
    [[ -z "$newest" ]] && holds "ssh: the running sshd has read its files as they are" \
      || fails "ssh: $newest changed after sshd started (or its time does not read): sshd -t && systemctl restart ssh"
  else
    fails "ssh: the running sshd's start time does not read (/proc/$ssh_pid/stat, /proc/stat, getconf CLK_TCK)"
  fi
else
  holds "ssh: sshd is not running yet (socket activation): its first start reads the files as they are"
fi

# A login also leaves the admin-login mark: for the verifier on the node, for the probe on the second host.
marks="$(head -c 200 "$ETC/cunho/login-mark-dir" 2>/dev/null | tr -d '\n')"
if [[ -n "$marks" && -d "$marks" && ! -L "$marks" \
  && "$(owner_of "$marks")" == "$ROOT_UID" ]] && (( (8#$(mode_of "$marks") & 8#022) == 0 )); then
  holds "login: a login also leaves the admin-login mark in $marks (root's)"
else
  fails "login: $ETC/cunho/login-mark-dir does not name root's marks folder (install.sh, or section 2, writes it)"
fi

if [[ "$role" == "second-host" ]]; then
  # Its daily retention (second-retention.sh): the timer on; retention.env root's own (as second-retention.sh takes
  # it); the archives' period a whole number of days of 1 or more; the closed years' period, when set, no shorter.
  settings="$ETC/cunho/retention.env"
  backup_days="$(sed -n 's/^BACKUP_DAYS=//p' "$settings" 2>/dev/null | tail -n 1)"
  closed_days="$(sed -n 's/^CLOSED_LOG_DAYS=//p' "$settings" 2>/dev/null | tail -n 1)"
  fetch_days="$(sed -n 's/^FETCH_DAYS=//p' "$settings" 2>/dev/null | tail -n 1)"
  keep_newest="$(sed -n 's/^BACKUP_KEEP=//p' "$settings" 2>/dev/null | tail -n 1)"
  if [[ "$(systemctl is-enabled cunho-second-retention.timer 2>/dev/null)" != "enabled" ]]; then
    fails "retention: cunho-second-retention.timer is not enabled"
  elif ! roots_alone "$settings"; then
    fails "retention: $settings is missing, or not root's alone (owner root, not writable by others, not a link)"
  elif [[ ! "$backup_days" =~ ^[1-9][0-9]{0,4}$ ]]; then
    fails "retention: BACKUP_DAYS in $settings is not a whole number of days, 1 or more"
  elif [[ -n "$closed_days" && ! "$closed_days" =~ ^[1-9][0-9]{0,4}$ ]]; then
    fails "retention: CLOSED_LOG_DAYS in $settings is not a whole number of days, 1 or more"
  elif [[ -n "$fetch_days" && ! "$fetch_days" =~ ^[1-9][0-9]{0,4}$ ]]; then
    fails "retention: FETCH_DAYS in $settings is not a whole number of days, 1 or more"
  elif [[ -n "$keep_newest" && ! "$keep_newest" =~ ^[1-9][0-9]{0,4}$ ]]; then
    fails "retention: BACKUP_KEEP in $settings is not a whole number of archives, 1 or more"
  elif [[ -n "$closed_days" ]] && (( closed_days < backup_days )); then
    fails "retention: CLOSED_LOG_DAYS ($closed_days) is shorter than BACKUP_DAYS ($backup_days): an archive would \
outlive its year's log copy, which a restore needs"
  else
    holds "retention: the daily retention runs, archives kept $backup_days days${closed_days:+, closed years of the log $closed_days}"
  fi
  # What section 2 makes and the rest of the guide relies on (the final attack, L8: each said, none taken for done).
  off=""
  for unit in cunho-immutable.timer cunho-retention-watch.timer cunho-probe.service; do
    [[ "$(systemctl is-enabled "$unit" 2>/dev/null)" == "enabled" ]] || off="$off $unit"
  done
  [[ -z "$off" ]] && holds "units: the immutable attributes, the retention watch and the probe run" \
    || fails "units: not enabled:$off (systemctl enable --now, section 2): never run means never told"
  loose=""
  for file in "$BIN/cunho-receive" "$BIN/cunho-immutable" "$SBIN/cunho-retention-watch" "$SBIN/cunho-unit-failed" \
      "$SBIN/cunho-fetch" "$SBIN/cunho-backups-expire" "$SBIN/cunho-year-close" "$SBIN/cunho-second-retention" \
      "$SBIN/cunho-backup-pin" "$LIB/hostfiles.py"; do
    roots_alone "$file" || loose="$loose $file"
  done
  [[ -z "$loose" ]] && holds "scripts: the receiver and the host's own scripts are root's alone" \
    || fails "scripts: missing, or not root's alone:$loose (install -m 755 as root, section 2)"
  keys="$ETC/ssh/authorized_keys/$quiet_user"
  if roots_alone "$keys" && (( (8#$(mode_of "$keys") & 8#7133) == 0 )) && [[ -s "$keys" ]] \
    && ! grep -Evq "^from=\"[0-9A-Fa-f.:]+(,[0-9A-Fa-f.:]+)*\",restrict,command=\"/usr/local/bin/cunho-receive /srv/cunho\" (ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/=]+( .*)?$" "$keys"; then
    # (from= the node's own addresses alone, each written out: no pattern, `*`, `?`, `!` or range, which would let
    #  the key in from anywhere it matches: the re-attack's L8.)
    holds "receiver: every key line of $keys is from= the node's own address, restrict, the receiver's command; the file root's 644"
  else
    fails "receiver: $keys is missing, not root's 644, or holds a line without from=\"<the node's address>\" (an address written out: no * ? ! or range),restrict,command=\"/usr/local/bin/cunho-receive /srv/cunho\""
  fi
  probe_dir="$SRV/cunho-probe"
  open_files=""
  if [[ -d "$probe_dir" && ! -L "$probe_dir" ]]; then
    for file in "$probe_dir"/*; do
      [[ -f "$file" && ! -L "$file" ]] || continue
      # (statement.pub is the statement key's PUBLIC half, for the node: it may be read; never written by others)
      if [[ "${file##*/}" == statement.pub ]]; then
        (( (8#$(mode_of "$file") & 8#022) == 0 )) || open_files="$open_files ${file##*/}"
        continue
      fi
      (( (8#$(mode_of "$file") & 8#077) == 0 )) || open_files="$open_files ${file##*/}"
    done
  fi
  # The probe's statement key (probe init-statement-key, once probe.json is written: 4.2 step 1): the node takes a
  # statement of this host only when signed by it. The probe's alone, 600; without it, probe_statement_unsigned.
  if [[ -f "$probe_dir/probe.json" ]]; then
    statement="$probe_dir/statement.key"
    if [[ -f "$statement" && ! -L "$statement" && "$(mode_of "$statement")" == 600 && -f "$probe_dir/statement.pub" ]]; then
      holds "probe: its statement key is there, 600 (statement.key), with its public half (statement.pub)"
    else
      fails "probe: $statement is missing or not 600, or statement.pub is missing (4.2 step 1: probe init-statement-key)"
    fi
  fi
  if [[ -d "$probe_dir" && ! -L "$probe_dir" && "$(mode_of "$probe_dir")" == 711 && -z "$open_files" ]]; then
    holds "probe: $probe_dir is 711, and its own files are its alone"
  else
    fails "probe: $probe_dir is not 711, or a file in it is open to others: ${open_files:-the folder} (section 2)"
  fi
  [[ -x "$OPT/cunho-probe-venv/bin/python" ]] && holds "probe: its Python environment is in place (probe-env.sh)" \
    || fails "probe: $OPT/cunho-probe-venv/bin/python is missing (bash /srv/cunho-src/deploy/pilot/probe-env.sh)"
  # Each login's own mark (login-alert.py), which the probe passes on one by one (PROBE_LOGINS_DIR, by default
  # <marks>/logins): root's, 755, not a link, so that the probe reads it and nobody else writes it.
  logins="$marks/logins"
  if [[ -n "$marks" && -d "$logins" && ! -L "$logins" && "$(owner_of "$logins")" == "$ROOT_UID" \
    && "$(mode_of "$logins")" == 755 ]]; then
    holds "login: each login also leaves a file of its own in $logins (root's, 755), for the probe"
  else
    fails "login: $logins is not root's folder, 755 (section 2: install -d -m 755 /var/lib/cunho-marks/logins)"
  fi
  caddyfile="$ETC/caddy/Caddyfile"
  if grep -Eq '^[[:space:]]*protocols h1 h2[[:space:]]*$' "$caddyfile" 2>/dev/null \
    && grep -Fq 'path_regexp ^/probe/status\.jwt$' "$caddyfile" && grep -Eq '^[[:space:]]*method GET HEAD[[:space:]]*$' "$caddyfile" \
    && grep -Eq '^[[:space:]]*respond 404[[:space:]]*$' "$caddyfile" && ! grep -Eq '^[[:space:]]*(browse|php_fastcgi|reverse_proxy)' "$caddyfile"; then
    holds "caddy: h1 and h2 only, the probe's one path, GET and HEAD, 404 otherwise"
  else
    fails "caddy: $caddyfile is not section 2's (protocols h1 h2, path_regexp ^/probe/status\\.jwt\$, method GET HEAD, respond 404)"
  fi
  if grep -Eq '^MaxRetentionSec=[0-9]+day$' "$ETC/systemd/journald.conf.d/60-cunho.conf" 2>/dev/null \
    && grep -q '^ForwardToSyslog=no$' "$ETC/systemd/journald.conf.d/60-cunho.conf" \
    && ! systemctl is-active --quiet rsyslog.service 2>/dev/null; then
    holds "journal: the journal alone, with the pilot's retention"
  else
    fails "journal: $ETC/systemd/journald.conf.d/60-cunho.conf is not the pilot's, or rsyslog runs (section 2)"
  fi
  exit "$failed"
fi

# The node's periods, as log-retention.sh takes them (timers.env): each a whole number of days of 1 or more,
# CUNHO_LOG_DAYS 3 or more; one not set takes its default (CUNHO_CLOSED_LOG_DAYS: not applied).
timers="$ETC/cunho/timers.env"
odd=""
for name in CUNHO_LOG_DAYS CUNHO_ROLLBACK_DAYS CUNHO_FETCH_DAYS CUNHO_CLOSED_LOG_DAYS; do
  value="$(sed -nE "s/^[[:space:]]*$name[[:space:]]*=[[:space:]]*//p" "$timers" 2>/dev/null | tail -n 1)"
  # As systemd 255 reads an EnvironmentFile: spaces around the name and the = taken, trailing spaces dropped, then
  # one pair of quotes around the value.
  value="${value%"${value##*[![:space:]]}"}"
  if [[ "$value" == \"*\" || "$value" == \'*\' ]] && (( ${#value} >= 2 )); then value="${value:1:${#value}-2}"; fi
  [[ -z "$value" || "$value" =~ ^[1-9][0-9]{0,4}$ ]] || odd="$odd $name=$value"
  if [[ "$name" == CUNHO_LOG_DAYS && "$value" =~ ^[0-9]+$ ]] && (( value < 3 )); then odd="$odd $name=$value"; fi
done
if [[ -z "$odd" ]]; then
  holds "retention: the node's periods in timers.env are whole numbers of days (or not set: the defaults)"
else
  fails "retention: in $timers, not a whole number of days of 1 or more (CUNHO_LOG_DAYS 3):$(printf '%s' "$odd" | LC_ALL=C tr -c '[:print:]' '?')"
fi

# The second host answers the node's timer command (the second trial's finding 5: a CUNHO_SECOND of a bare
# `cunho-recv@<host>` ran nothing, and every backup and log copy failed). Before install.sh's step 8 writes
# timers.env, or while it still names second.example, it is not tried yet, and said.
second="$(sed -n 's/^CUNHO_SECOND=//p' "$timers" 2>/dev/null | tail -n 1)"
if [[ "$role" == rehearsal ]]; then
  holds "second: a rehearsal reaches no second host: not tried"
elif [[ -z "$second" || "$second" == *second.example* ]]; then
  holds "second: CUNHO_SECOND not set yet in $timers (install.sh step 8): the receiver is not tried"
elif ! command -v -- "${second%% *}" >/dev/null 2>&1; then
  fails "second: CUNHO_SECOND in $timers does not start with a command: it is the whole ssh command of timers.env.example, with only the host at its end changed"
elif ! pinned_said="$(second_judged "$second" 2>&1)"; then
  # (Judged before it is run at all, and run by the very words judged: common.sh second_judged and second_run,
  # ssh-line.py; the re-attack's and the third attack's N1.)
  fails "second: $(printf '%s' "$pinned_said" | tail -n 1 | head -c 300 | LC_ALL=C tr -c '[:print:]' '?')"
elif [[ ! -s "$ETC/cunho/second_known_hosts" && "$(systemctl is-enabled cunho-backup.timer 2>/dev/null)" != "enabled" ]]; then
  # Between install.sh's two stops of step 8: CUNHO_SECOND is named, and the next stop (the key line there, the
  # second host's key here) is still to come. Tried, it could only fail, and install.sh's step 1 would then stop
  # before step 8 could ever ask for them (the third trial). Once the timers run, a missing key file fails below.
  holds "second: CUNHO_SECOND is named, the second host's key not pinned yet (install.sh step 8 asks for it): the receiver is not tried"
else
  answer="$(second_run "$second" hello < /dev/null 2>&1 | head -c 2000)"
  if [[ "$answer" == *"appends to the log copy or stores a backup"* ]]; then
    holds "second: the second host's receiver answers this node's timer command"
  else
    fails "second: \`CUNHO_SECOND hello\` did not reach the receiver: $(printf '%s' "$answer" | tail -n 1 | head -c 200 | LC_ALL=C tr -c '[:print:]' '?')"
  fi
fi

[[ "$(systemctl is-enabled cunho-boot-mark.service 2>/dev/null)" == "enabled" ]] \
  && holds "boot: a new boot mark at each boot, before Docker" || fails "boot: cunho-boot-mark.service is not enabled"
# The pilot's folder (the verifier's data and party files in it) on a file system of its own, of a fixed size
# (section 3 step 1): the container can fill that, never the host's root file system (the journal, Docker, the
# system). The whole of /srv/pilot, not data/ alone: a restore renames its staged data into place, which a mount
# point would refuse. Asked of findmnt, as the host sees it.
data_dir="${HOST_CHECK_DATA:-$user_root/srv/pilot}"
if [[ "$(findmnt -rno TARGET -T "$data_dir" 2>/dev/null)" == "$data_dir" ]]; then
  holds "disk: $data_dir is a file system of its own (its size bounds what the container can fill)"
  # A loop file (section 3 step 1's /srv/pilot.img) holds only the blocks written in it: mkfs's own discard, and
  # Ubuntu's weekly fstrim.timer, give the rest back to the disk under it (the third trial: 150M of 16G after a
  # trim). Filled from the container it then takes that room from the host's own file system: there must be room
  # for all of it there, and a GiB more for the journal and Docker.
  backing="$(findmnt -rno SOURCE -T "$data_dir" 2>/dev/null)"
  image="$(losetup -nO BACK-FILE "$backing" 2>/dev/null | head -n 1 || true)"
  image="${image%"${image##*[![:space:]]}"}"
  if [[ "$backing" == /dev/loop* && -f "$image" ]]; then
    size="$(stat -c %s "$image" 2>/dev/null || echo "")"
    blocks="$(stat -c '%b %B' "$image" 2>/dev/null || echo "")"
    avail="$(df -B1 --output=avail "$image" 2>/dev/null | tail -n 1 | tr -d ' ' || echo "")"
    if [[ "$size" =~ ^[0-9]+$ && "$blocks" =~ ^[0-9]+\ [0-9]+$ && "$avail" =~ ^[0-9]+$ ]]; then
      held=$(( ${blocks% *} * ${blocks#* } ))
      owed=$(( size > held ? size - held : 0 ))
      if (( avail >= owed + 1073741824 )); then
        holds "disk: the file system under $image has room for the $(( owed >> 20 )) MiB it may still take, and 1 GiB more"
      else
        fails "disk: $image may still take $(( owed >> 20 )) MiB, and the file system under it has $(( avail >> 20 )) MiB free: the container could fill it (free room there, or a smaller image)"
      fi
    else
      fails "disk: the size of $image, or the room under it, could not be read"
    fi
  fi
else
  fails "disk: $data_dir is not a file system of its own: the container could fill the host's disk (section 3 step 1)"
fi
# The probe's statement key (its public half): set in the stack (compose.yaml), and, once the party probe exists
# (4.2), root's P-256 public key at /srv/pilot/public-keys/probe-statement.pub, and the very key whose sha256 the
# operator wrote from the offline record into /etc/cunho/probe-statement.sha256 (the third attack's K1). Without
# it no statement of the second host is taken (probe_statement_refused). Before install.sh puts compose.yaml there,
# nothing to look at yet.
if [[ -f "$data_dir/compose.yaml" ]]; then
  if grep -Eq '^      VERIFIER_PROBE_STATEMENT_KEY: /run/public-keys/probe-statement\.pub$' "$data_dir/compose.yaml" \
    && grep -Eq '^      - \./public-keys:/run/public-keys:ro$' "$data_dir/compose.yaml"; then
    holds "statements: the stack names the probe's statement key (VERIFIER_PROBE_STATEMENT_KEY, read-only)"
  else
    fails "statements: $data_dir/compose.yaml does not set VERIFIER_PROBE_STATEMENT_KEY and its read-only mount (this release's compose.yaml)"
  fi
  if [[ -f "$data_dir/parties/probe.json" ]]; then
    if said="$(python3 -I -c 'import base64, binascii, hashlib, os, re, stat, sys
path = sys.argv[1]
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except OSError as exc:
    sys.exit("%s is not there, or is a link" % path)
with os.fdopen(fd, "rb") as handle:
    info, text = os.fstat(handle.fileno()), handle.read(4096)
if not stat.S_ISREG(info.st_mode) or info.st_uid != int(sys.argv[2]) or info.st_mode & 0o022:
    sys.exit("%s is not root%ss alone" % (path, chr(39)))
lines = text.decode("ascii", "replace").strip().splitlines()
try:
    if lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise ValueError
    der = base64.b64decode("".join(lines[1:-1]), validate=True)
except (IndexError, ValueError, binascii.Error):
    sys.exit("%s is not a public key in PEM" % path)
if len(der) != 91 or not der.startswith(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")):
    sys.exit("%s is not an EC P-256 public key" % path)
# WHICH key (K1 of the third attack): the digest the operator wrote from the offline record, in a file of root.
digest = hashlib.sha256(text).hexdigest()
try:
    fd = os.open(sys.argv[3], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info, kept = os.fstat(handle.fileno()), handle.read(200)
except OSError:
    sys.exit("%s is not there: write the sha256 of the offline record there (4.2 step 1); the key here is sha256 %s"
             % (sys.argv[3], digest))
found = re.fullmatch(rb"([0-9a-f]{64})\n?", kept)
if not stat.S_ISREG(info.st_mode) or info.st_uid != int(sys.argv[2]) or info.st_mode & 0o022 or found is None:
    sys.exit("%s is not root%ss own one line of 64 hex digits" % (sys.argv[3], chr(39)))
if found[1].decode() != digest:
    sys.exit("the key here is sha256 %s, NOT the offline record%ss %s (%s)" % (digest, chr(39), found[1].decode(), sys.argv[3]))
print(digest)' "$data_dir/public-keys/probe-statement.pub" "$ROOT_UID" "$ETC/cunho/probe-statement.sha256" 2>&1)"; then
      holds "statements: the probe's statement key is root's P-256 public key, the offline record's (public-keys/probe-statement.pub, sha256 $(printf '%s' "$said" | tail -n 1 | head -c 64 | LC_ALL=C tr -c '[:print:]' '?'))"
    else
      fails "statements: $(printf '%s' "$said" | tail -n 1 | head -c 200 | LC_ALL=C tr -c '[:print:]' '?') (4.2 step 1)"
    fi
  else
    holds "statements: no party probe yet: its statement key comes with it (4.2 step 1)"
  fi
fi
# The technical logs are the journal's alone: no syslog daemon keeps copies of its own, and the login records are
# rotated daily and kept no longer than the journal (deploy/pilot/logrotate-wtmp).
if systemctl is-active --quiet rsyslog.service 2>/dev/null || systemctl is-active --quiet syslog-ng.service 2>/dev/null; then
  fails "logs: a syslog daemon runs and keeps its own copies (apt purge rsyslog)"
else
  holds "logs: no syslog daemon keeps copies of the journal"
fi
if grep -q '^ForwardToSyslog=no$' "$ETC/systemd/journald.conf.d/60-cunho.conf" 2>/dev/null \
  && grep -Eq '^[[:space:]]*daily$' "$ETC/logrotate.d/cunho-wtmp" 2>/dev/null \
  && grep -Eq '^[[:space:]]*daily$' "$ETC/logrotate.d/cunho-btmp" 2>/dev/null \
  && [[ ! -e "$ETC/logrotate.d/wtmp" && ! -e "$ETC/logrotate.d/btmp" ]]; then
  holds "logs: the journal forwards nothing, and wtmp and btmp are rotated daily (cunho-wtmp, cunho-btmp)"
else
  fails "logs: ForwardToSyslog=no is not set, or wtmp/btmp are not rotated daily by logrotate.d/cunho-wtmp and \
cunho-btmp with the distribution's wtmp and btmp diverted aside (install.sh puts these in place)"
fi

if grep -Eq '^MaxRetentionSec=[0-9]+day$' "$ETC/systemd/journald.conf.d/60-cunho.conf" 2>/dev/null \
  && grep -q '^Storage=persistent$' "$ETC/systemd/journald.conf.d/60-cunho.conf"; then
  holds "journal: persistent, with the pilot's retention"
else
  fails "journal: $ETC/systemd/journald.conf.d/60-cunho.conf is missing or has no retention (install.sh puts it there)"
fi

# Each rule of egress.sh, by name: what is missing is said.
BRIDGES="${PILOT_BRIDGES:-br-pilot+}"
if [[ $EUID -eq 0 && -f "$ETC/cunho/bridges" && ! -L "$ETC/cunho/bridges" ]] && roots_alone "$ETC/cunho/bridges"; then
  BRIDGES="$(head -n 1 "$ETC/cunho/bridges")"  # (root's own setting, as egress.sh reads it)
fi
while IFS='|' read -r tool chain spec what; do
  # shellcheck disable=SC2086  # the rule is its words
  if "$tool" -C "$chain" -i "$BRIDGES" $spec 2>/dev/null; then
    holds "egress: $what"
  else
    fails "egress: no rule: $what ($tool -C $chain -i $BRIDGES $spec; deploy/pilot/egress.sh)"
  fi
done <<'RULES'
iptables|DOCKER-USER|-d 169.254.0.0/16 -j DROP|the stack's networks, the proxy's included, do not reach 169.254.0.0/16
iptables|INPUT|-m conntrack --ctstate NEW -j DROP|the stack's networks open no connection to this host
ip6tables|DOCKER-USER|-d fe80::/10 -j DROP|the stack's networks do not reach fe80::/10
ip6tables|DOCKER-USER|-d fd00:ec2::254/128 -j DROP|the stack's networks do not reach fd00:ec2::254
ip6tables|DOCKER-USER|-d fd20:ce::254/128 -j DROP|the stack's networks do not reach fd20:ce::254
ip6tables|INPUT|-m conntrack --ctstate NEW -j DROP|the stack's networks open no IPv6 connection to this host
RULES
# And the chain is reached at all, first, and its drops come before anything that lets a packet through.
for tool in iptables ip6tables; do
  if "$tool" -C FORWARD -j DOCKER-USER 2>/dev/null \
    && [[ "$("$tool" -S FORWARD 2>/dev/null | grep -v '^-P' | head -n 1)" == "-A FORWARD -j DOCKER-USER" ]]; then
    holds "egress: $tool's FORWARD jumps to DOCKER-USER first"
  else
    fails "egress: $tool's FORWARD does not jump to DOCKER-USER first (a firewall manager, or Docker not started)"
  fi
  if "$tool" -S DOCKER-USER 2>/dev/null | grep -v '^-N' | awk '/-j (ACCEPT|RETURN)/ { open = 1 } /-j DROP/ && open { late = 1 } END { exit late }'; then
    holds "egress: $tool's DOCKER-USER drops before it lets anything through"
  else
    fails "egress: in $tool's DOCKER-USER a rule lets packets through before the drops"
  fi
done

if python3 -I -c '
import json, sys
said = json.load(open(sys.argv[1]))
sys.exit(0 if said.get("no-new-privileges") is True and said.get("live-restore") is True and said.get("icc") is False
         and said.get("log-driver") == "journald" else 1)
' "$ETC/docker/daemon.json" 2>/dev/null; then
  holds "docker: daemon.json sets no-new-privileges, live-restore, icc false, journald"
else
  fails "docker: /etc/docker/daemon.json does not set no-new-privileges, live-restore, icc false and journald (deploy/pilot/daemon.json)"
fi

exit "$failed"
