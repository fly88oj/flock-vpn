#!/usr/bin/env bash
# winserver_assert.sh — container-side mesh assertions against the **native
# Windows server** (docs/design.md §7-M9; the acceptance items G3/G5 evidence
# in docs/manual/windows-server-test.md).
#
# Prerequisites:
#   - the Windows server installed + running (elevated:
#     deploy/winserver_assert.ps1 -Phase install), OR a foreground
#     non-elevated server for the smoke (MODE=smoke);
#   - docker compose -f deploy/winserver.yml up -d --build        (mesh)
#     docker compose -p flock-winserver-dual -f deploy/winserver.yml --profile dual up -d --build   (dual)
#   - run from the repository root in Git Bash (MSYS_NO_PATHCONV exported
#     internally), like the other assert scripts.
#
# Environment knobs:
#   FLOCK_WIN_ENDPOINT  client-visible endpoint of the Windows server
#                       (default host.docker.internal:9443; the smoke uses
#                       host.docker.internal:19443)
#   FLOCK_WIN_VIP       the Windows server's tun VIP (default 100.64.0.1)
#   FLOCK_WIN_PEER_VIP  container peer VIP in dual (default 100.64.0.2)
#   FLOCK_WIN_EXE       host flock-server.exe path (admin CLI: device-add /
#                       invite / revoke / stats — loopback admin endpoint, so
#                       the script drives it on the host, not in a container)
#   FLOCK_WIN_CFG       host server.toml path
#   WINSERVER_ADMIN     optional override of the whole admin-command prefix
#                       (harness self-test: driving a stand-in server, e.g.
#                       "docker exec -i flock-winserver-standin flock-server
#                       --config /etc/flock/server.toml"). When set, every
#                       admin invocation (device-add/invite/revoke/stats/
#                       web-admin-add/...) runs through this prefix instead of
#                       the host exe, and the host exe/cfg file checks are
#                       skipped. Default (unset) = staged/host exe + FLOCK_WIN_CFG.
#   FLOCK_WIN_WEBUI     host webui port (default 9800; the smoke uses 19800)
#   FLOCK_WIN_WEBUI_LOGIN_IMG
#                       image to copy the examples/webui_login OPAQUE driver
#                       from (default flock/server:webui-mp-a; only the
#                       Dockerfile.webui images carry /usr/local/bin/webui_login)
#   FLOCK_WIN_WEBUI_RELAY
#                       smoke form only: "host:port" of a host-side TCP relay
#                       forwarding into the loopback Web UI (the smoke Web UI
#                       is 127.0.0.1-bound, unreachable from containers); the
#                       MODE=webui chain then rides http://$relay. Unset in
#                       the mesh/service form (the VIP face is used instead).
#   MODE                mesh (default: full G3 set incl. pings/iperf — needs
#                       the elevated service with its tun) | smoke
#                       (control-plane only: login + peers + revoke — the
#                       non-elevated foreground server has no tun adapter) |
#                       webui (Web UI functional pass over the HTTP API:
#                       bootstrap/401 faces via curl + the authenticated
#                       account/device chain via the webui_login driver —
#                       base = server VIP from a container, falling back to
#                       FLOCK_WIN_WEBUI_RELAY in the smoke form)
#   COMPOSE_PROJ        compose project override (the dual profile runs with
#                       `docker compose -p flock-winserver-dual ...` — set
#                       COMPOSE_PROJ=flock-winserver-dual for its assertions)
#
# Assertion set (mesh):
#   W1 onboarding+login   client-1: gen-keys -> host device-add (VIP) -> invite
#                         -> ingest -> login (password on stdin) -> daemon
#                         attaches (tun0 + "connected")
#   W2 ping matrix        c1 -> server VIP, c2 -> server VIP, c1 <-> c2
#                         (client<->client through the Windows server)
#   W3 MTU                tun0 mtu 1280; ping -s 1252 -M do passes
#   W4 iperf3 sanity      c1 -> c2 (iperf3 server in c2, through the mesh)
#   W5 Web UI             http://FLOCK_WIN_VIP:9800 from a container (VPN
#                         segment) + http://127.0.0.1:9800 on the host
#   W6 peers roster       c1 `peers` contains client-2 (hostname) + the server
#   W7 revoke kicks       host `revoke --device <c2>` -> c2 session killed and
#                         not re-admitted; c1 unaffected
#   W8 dual (G5)          when the serverpeer container runs: stats leader/
#                         epoch agree, c2 re-pinned to serverpeer:9443, and
#                         c1 <-> c2 forwarding crosses servers (host FRWD)
#
#   MODE=webui set (WU1..WU6, recorded in the same summary):
#   WU1 session-less HTTP faces (host curl): /api/bootstrap 200 + identity,
#       unauth 401 matrix carries "not_logged_in", unauth POST logout 401
#   WU2 web-admin-add first-admin bootstrap (admin CLI; re-run tolerant)
#   WU3 OPAQUE login -> session cookie + X-Flock-Web; /api/me admin=true;
#       /api/dashboard/summary JSON (sync_mode single|raft)
#   WU4 account create (one-time token) -> pw-set -> users list >= 2
#   WU5 device fixture device-add -> peers lists it -> Web-UI revoke ->
#       audit carries peer.revoke
#   WU6 logout invalidates the session sid
#
# Results: PASS/FAIL lines + summary; any FAIL => exit 1 (a missing dual
# topology is a SKIP, not a FAIL).
if grep -qi microsoft /proc/version 2>/dev/null && [ -d /mnt/c ]; then
    _gb="/mnt/c/Program Files/Git/bin/bash.exe"
    if [ -x "$_gb" ]; then
        _self="${BASH_SOURCE[0]:-$0}"
        case "$_self" in /*) ;; *) _self="$(pwd)/$_self" ;; esac
        exec "$_gb" "$(wslpath -m "$_self")" "$@"
    fi
fi

export MSYS_NO_PATHCONV=1

set -u

# Windows-style path for docker.exe (the e2e_assert.sh convention): a plain
# pwd yields /e/Works/... which docker compose cannot resolve when
# MSYS_NO_PATHCONV suppresses the path rewriting.
_src="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
REPO="$(cd "$_src/.." && pwd -W 2>/dev/null || echo "$(cd "$_src/.." && pwd)")"
RUN_DIR="$REPO/.tmp/winserver-run"
COMPOSE_FILE="$REPO/deploy/winserver.yml"
# The dual-profile assertions run with COMPOSE_PROJ=flock-winserver-dual (see
# the header). Read from the environment — an unconditional "" here silently
# clobbered the knob and pointed the whole dual run at the default project's
# clients (measured: W1 "passed" as an idempotent skip against stale mesh
# state, W2-W7/W8 failed against dead sessions).
COMPOSE_PROJ="${COMPOSE_PROJ:-}"

MODE="${MODE:-mesh}"
FLOCK_WIN_ENDPOINT="${FLOCK_WIN_ENDPOINT:-host.docker.internal:9443}"
FLOCK_WIN_VIP="${FLOCK_WIN_VIP:-100.64.0.1}"
FLOCK_WIN_PEER_VIP="${FLOCK_WIN_PEER_VIP:-100.64.0.2}"
FLOCK_WIN_EXE="${FLOCK_WIN_EXE:-C:/ProgramData/FlockVPN/server/flock-server.exe}"
FLOCK_WIN_CFG="${FLOCK_WIN_CFG:-C:/ProgramData/FlockVPN/server/server.toml}"
FLOCK_WIN_WEBUI="${FLOCK_WIN_WEBUI:-9800}"
FLOCK_WIN_WEBUI_LOGIN_IMG="${FLOCK_WIN_WEBUI_LOGIN_IMG:-flock/server:webui-mp-a}"
FLOCK_WIN_WEBUI_RELAY="${FLOCK_WIN_WEBUI_RELAY:-}"
WINSERVER_ADMIN="${WINSERVER_ADMIN:-}"
# Host-side multi-primary cluster material (init-cluster --voters products):
# the dual phase's client invites are root-signed cluster-invites, which need
# root.seed + a node bundle. WINSERVER_MAT = the path AS SEEN BY the admin
# CLI: the repo path for the staged/host Windows exe; with a WINSERVER_ADMIN
# stand-in, the stand-in's own mount (e.g. /mat).
WINSERVER_MAT="${WINSERVER_MAT:-$REPO/.tmp/winserver-mat}"
WINSERVER_MAT_IN="${WINSERVER_MAT_IN:-$WINSERVER_MAT}"
WINSERVER_MULTI=""   # set to 1 by the entry point when stats reports a leader

PASS_1="win-pass-1"
PASS_2="win-pass-2"
VIP_C1="" ; VIP_C2=""

compose() {
    if [ -n "$COMPOSE_PROJ" ]; then
        docker compose -p "$COMPOSE_PROJ" -f "$COMPOSE_FILE" "$@"
    else
        docker compose -f "$COMPOSE_FILE" "$@"
    fi
}
ec1() { compose exec -T client-1 "$@"; }
ec2() { compose exec -T client-2 "$@"; }

# Host-side admin CLI (loopback admin endpoint ⇒ must run on the host) — or
# the WINSERVER_ADMIN override prefix when a stand-in server is driven (see
# the header; word-splitting on the prefix is intended).
if [ -n "$WINSERVER_ADMIN" ]; then
    # shellcheck disable=SC2086
    win() { $WINSERVER_ADMIN "$@"; }
else
    win() { "$FLOCK_WIN_EXE" --config "$FLOCK_WIN_CFG" "$@"; }
fi

PASS=0 ; FAIL=0 ; SKIP=0
declare -a SUMMARY
record() { # record PASS|FAIL|SKIP <id> <detail>
    case "$1" in
        PASS) PASS=$((PASS+1));;
        FAIL) FAIL=$((FAIL+1));;
        SKIP) SKIP=$((SKIP+1));;
    esac
    SUMMARY+=("$1|$2|$3")
    printf '[%s] %-3s | %s\n' "$1" "$2" "$3"
}
log() { printf '\n== %s ==\n' "$*"; }

# Client invite minting, form-aware: the single-server form uses `invite`;
# the multi-primary (raft) form rejects it ("requires the cluster root key")
# and needs the root-signed `cluster-invite` with the ops-side material.
win_invite() { # win_invite <ttl-secs>  ->  single-line b64 on stdout
    local ttl="$1"
    if [ "$WINSERVER_MULTI" = "1" ]; then
        win cluster-invite --root-seed "$WINSERVER_MAT_IN/root.seed" \
            --bundle "$WINSERVER_MAT_IN/node-0.bundle" --ttl-secs "$ttl" | tail -1
    else
        win invite --ttl-secs "$ttl"
    fi
}

conn_count() { compose logs "$1" 2>/dev/null | grep -c 'flock-client: connected ' || true; }
last_ep() { compose logs "$1" 2>/dev/null | grep 'flock-client: connected ' | tail -1 | grep -o 'connected [^( ]*' | sed 's/connected //'; }
wait_new_conn() { # wait_new_conn <service> <endpoint-or-> <timeout-s> [baseline]
    # Attached = a `connected <endpoint>` log line naming the wanted endpoint
    # exists (newest line wins for endpoint checks). The old count>baseline
    # shape raced the attach itself in the healthy mesh case: the baseline was
    # sampled after `compose restart` + the tun0 wait, by which time a fast
    # daemon attach had already landed its (only) connected line — a stable
    # session logs no further connects, so count could never exceed baseline
    # (measured T2: base=1 at poll start, count stays 1 => guaranteed FAIL).
    # The degraded smoke only passed by luck (FIN cycles log repeated
    # connects). Baseline callers keep the old shape; without a baseline the
    # existence/endpoint check is the contract.
    local svc="$1" want="$2" t=$((SECONDS + $3)) base="${4:-}"
    if [ -n "$base" ]; then
        while [ $SECONDS -lt $t ]; do
            if [ "$(conn_count "$svc")" -gt "$base" ]; then
                [ "$want" = "-" ] && return 0
                [ "$(last_ep "$svc")" = "$want" ] && return 0
            fi
            sleep 1
        done
        return 1
    fi
    while [ $SECONDS -lt $t ]; do
        if [ "$want" = "-" ]; then
            [ "$(conn_count "$svc")" -gt 0 ] && return 0
        else
            [ "$(last_ep "$svc")" = "$want" ] && return 0
        fi
        sleep 1
    done
    return 1
}
ping_ok() { # ping_ok <exec-fn-name> <vip> (3 packets, 0 loss)
    local out
    out="$("$1" ping -c 3 -W 3 "$2" 2>&1)"
    printf '%s\n' "$out" | grep 'packet loss' | sed "s/^/    /"
    if printf '%s\n' "$out" | grep -q ', 0% packet loss'; then
        return 0
    fi
    # Why it failed, verbatim: every line except the echo replies. A summary
    # with "+N errors" means ICMP errors came back for the probes, and the
    # "From ..." lines name them (elevated run 3: ICMP redirects from the
    # Windows stack for traffic forwarded back out of the same adapter).
    printf '%s\n' "$out" | grep -v 'bytes from\|packet loss\|^$' | head -n 6 | sed 's/^/      | /'
    return 1
}

# ----------------------------------------------------------------------------
# client configs (host-written; the compose mounts are :ro — a rewrite here is
# picked up by the next container start/restart)
# ----------------------------------------------------------------------------
write_client_cfg() { # write_client_cfg <n> <endpoints-csv>
    mkdir -p "$RUN_DIR"
    local quoted
    quoted="$(printf '"%s", ' $(printf '%s' "$2" | tr ',' ' '))"
    quoted="${quoted%, }"
    {
        printf 'state_dir = "/var/lib/flock"\ntun_name = "tun0"\nmtu = 1280\n\n'
        printf 'endpoints = [%s]\n\n' "$quoted"
        printf '[auth]\nusername = "winclient%s"\n' "$1"
    } > "$RUN_DIR/client-$1.toml"
    printf '    client-%s endpoints: %s\n' "$1" "$2"
}

# ----------------------------------------------------------------------------
# onboarding (idempotent via the ready marker; the m7/e2e admin path driven
# through the host CLI because the Windows admin endpoint is loopback-only)
# ----------------------------------------------------------------------------
bootstrap_client() { # bootstrap_client <n:1|2> <pass>
    local n="$1" pass="$2"
    local ec
    if [ "$n" = "1" ]; then ec=ec1; else ec=ec2; fi
    if $ec sh -c 'test -f /var/lib/flock/ready' 2>/dev/null; then
        log "bootstrap client-$n: already ready (idempotent skip)"
        local v
        v="$($ec sh -c 'cat /var/lib/flock/vip' 2>/dev/null | tr -d '\r\n')"
        case "$v" in 100.64.*) eval "VIP_C$n=\$v" ;; *) echo "client-$n vip file abnormal: $v"; return 1;; esac
        return 0
    fi

    log "bootstrap client-$n: gen-keys"
    local keys dx de
    # Half-completed previous bootstrap (gen-keys ran, invite never ingested):
    # those keys are already registered server-side and unrecoverable (no VIP
    # lookup before first login) — reset to a fresh identity instead of
    # failing on "device already registered".
    if $ec sh -c 'test -f /var/lib/flock/device.keys && test ! -f /var/lib/flock/credentials' 2>/dev/null; then
        $ec sh -c 'rm -f /var/lib/flock/device.keys /var/lib/flock/pins.bin /var/lib/flock/directory.bin /var/lib/flock/sr-sig.key'
        echo "    client-$n: partial bootstrap state reset (fresh device identity)"
    fi
    keys="$($ec flock-client --config /etc/flock/client.toml gen-keys)" || return 1
    dx="$(printf '%s\n' "$keys" | sed -n 's/^device-x=//p')"
    de="$(printf '%s\n' "$keys" | sed -n 's/^device-ed=//p')"
    [ -n "$dx" ] && [ -n "$de" ] || { echo "client-$n gen-keys output abnormal: $keys"; return 1; }

    log "bootstrap client-$n: host-side device-add (VIP assigned)"
    local out vip
    out="$(win device-add --user "winclient$n" --device-x "$dx" --device-ed "$de" 2>&1)" \
        || { echo "client-$n device-add failed: $out"; return 1; }
    vip="$(printf '%s\n' "$out" | sed -n 's/^vip=//p' | tr -d '\r')"
    case "$vip" in 100.64.*) ;; *) echo "client-$n VIP abnormal: $out"; return 1;; esac
    eval "VIP_C$n=\$vip"

    log "bootstrap client-$n: host-side invite -> container ingest -> vip=$vip"
    win_invite 86400 > "$RUN_DIR/invite-$n.b64" || { echo "invite mint failed"; return 1; }
    # A masked pipeline failure (cluster-invite errors print to stderr but
    # `| tail -1` zeroes the exit code) leaves an empty file; catch it here
    # before the client ingests garbage.
    [ -s "$RUN_DIR/invite-$n.b64" ] || { echo "invite mint failed (empty output)"; return 1; }
    $ec sh -c 'cat > /var/lib/flock/invite.b64' < "$RUN_DIR/invite-$n.b64" || return 1
    $ec flock-client --config /etc/flock/client.toml invite /var/lib/flock/invite.b64 || return 1
    printf '%s' "$vip" | $ec sh -c 'cat > /var/lib/flock/vip' || return 1

    log "bootstrap client-$n: login (password on stdin, hostname registered)"
    local lout
    lout="$(printf '%s\n' "$pass" | $ec flock-client --config /etc/flock/client.toml login 2>&1)"
    printf '%s\n' "$lout" | sed 's/^/    /'
    printf '%s\n' "$lout" | grep -q '^login ok:' || { echo "client-$n login failed"; return 1; }

    log "bootstrap client-$n: ready + restart (daemon takes over)"
    $ec sh -c 'touch /var/lib/flock/ready' || return 1
    compose restart "client-$n" >/dev/null 2>&1 || return 1
    local t=$((SECONDS + 90))
    until $ec sh -c 'ip link show tun0' >/dev/null 2>&1; do
        if [ $SECONDS -ge $t ]; then
            echo "client-$n tun0 not created within 90s"; compose logs --tail 20 "client-$n"; return 1
        fi
        sleep 2
    done
    wait_new_conn "client-$n" "$FLOCK_WIN_ENDPOINT" 60 || { echo "client-$n did not attach to $FLOCK_WIN_ENDPOINT"; return 1; }
    return 0
}

# ----------------------------------------------------------------------------
# assertions
# ----------------------------------------------------------------------------

w1() {
    log "W1 onboarding+login: client-1 bootstrapped and attached to $FLOCK_WIN_ENDPOINT"
    if bootstrap_client 1 "$PASS_1" && bootstrap_client 2 "$PASS_2"; then
        record PASS W1 "client-1/2: gen-keys -> device-add (VIP ${VIP_C1}/${VIP_C2}) -> invite ingest -> login ok -> daemon attached ($FLOCK_WIN_ENDPOINT)"
    else
        record FAIL W1 "bootstrap/login failed (see above)"
        return 1
    fi
}

w2() {
    log "W2 ping matrix: c1->$FLOCK_WIN_VIP, c2->$FLOCK_WIN_VIP, c1<->c2 (through the Windows server)"
    local rc=0
    ping_ok ec1 "$FLOCK_WIN_VIP" || rc=1
    ping_ok ec2 "$FLOCK_WIN_VIP" || rc=1
    ping_ok ec1 "$VIP_C2" || rc=1
    ping_ok ec2 "$VIP_C1" || rc=1
    if [ $rc -eq 0 ]; then
        record PASS W2 "server VIP + client<->client pings all 3/3 0% loss (forwarding through the Windows server)"
    else
        record FAIL W2 "loss or unreachable (see above)"
    fi
}

w3() {
    log "W3 MTU: client-1 tun0 mtu 1280 + DF ping -s 1252"
    local link out
    link="$(ec1 ip link show tun0 2>&1)"
    printf '%s\n' "$link" | head -1 | sed 's/^/    /'
    out="$(ec1 ping -c 2 -W 3 -s 1252 -M do "$FLOCK_WIN_VIP" 2>&1)"; local rc=$?
    printf '%s\n' "$out" | grep 'packet loss' | sed 's/^/    /'
    if printf '%s\n' "$link" | grep -q 'mtu 1280' && [ $rc -eq 0 ]; then
        record PASS W3 "tun0 mtu=1280; -s 1252 -M do passes"
    else
        record FAIL W3 "mtu or DF ping failed"
    fi
}

w4() {
    log "W4 iperf3 sanity: client-1 -> client-2 through the Windows server (5s)"
    ec2 sh -c 'pgrep -x iperf3 >/dev/null 2>&1 || iperf3 -s -D' || true
    sleep 1
    local out mbps
    out="$(ec1 iperf3 -c "$VIP_C2" -t 5 --format m 2>&1)"; local rc=$?
    printf '%s\n' "$out" | grep -E 'sender|receiver' | sed 's/^/    /'
    mbps="$(printf '%s\n' "$out" | awk '/sender/ {for (i = 1; i <= NF; i++) if ($(i+1) == "Mbits/sec") {print $i; exit}}')"
    case "$mbps" in
        ''|*[!0-9.]*) record FAIL W4 "iperf3 failed / rate unparsed (rc=$rc)";;
        *) if awk -v m="$mbps" 'BEGIN{exit !(m>=20)}'; then
               record PASS W4 "iperf3 sender = ${mbps} Mbits/sec (sanity floor 20)"
           else
               record FAIL W4 "iperf3 sender = ${mbps} Mbits/sec (< 20)"
           fi;;
    esac
}

w5() {
    log "W5 Web UI: http://$FLOCK_WIN_VIP:$FLOCK_WIN_WEBUI from a container + http://127.0.0.1:$FLOCK_WIN_WEBUI on the host"
    local h_rc=1 c_rc=1 c_head=""
    if curl -fsS -o "$RUN_DIR/webui-host.html" -w '%{http_code}' "http://127.0.0.1:$FLOCK_WIN_WEBUI/" > "$RUN_DIR/webui-host.code" 2>/dev/null; then
        [ "$(cat "$RUN_DIR/webui-host.code")" = "200" ] && h_rc=0
    fi
    if [ "$MODE" = "mesh" ]; then
        # The VIP face rides the server's tun (the smoke form has no adapter —
        # only the loopback face is up there).
        if ec1 sh -c "curl -fsS -o /tmp/webui.html -w '%{http_code}' http://$FLOCK_WIN_VIP:$FLOCK_WIN_WEBUI/" > /tmp/winwebui_code 2>/dev/null; then
            [ "$(cat /tmp/winwebui_code)" = "200" ] && c_rc=0
            c_head="$(ec1 head -c 120 /tmp/webui.html 2>/dev/null | tr -d '\n')"
        fi
        printf '    container: %s | host: %s | head: %s\n' "$(cat /tmp/winwebui_code 2>/dev/null || echo FAIL)" "$(cat "$RUN_DIR/webui-host.code" 2>/dev/null || echo FAIL)" "$c_head"
        if [ $c_rc -eq 0 ] && [ $h_rc -eq 0 ]; then
            record PASS W5 "Web UI reachable on the VPN segment (container) and on host loopback"
        else
            record FAIL W5 "container_rc=$c_rc host_rc=$h_rc"
        fi
    else
        printf '    host: %s (container/VIP face skipped: the smoke server has no tun)\n' "$(cat "$RUN_DIR/webui-host.code" 2>/dev/null || echo FAIL)"
        if [ $h_rc -eq 0 ]; then
            record PASS W5 "Web UI reachable on host loopback (VIP face needs the service form's tun)"
        else
            record FAIL W5 "host_rc=$h_rc"
        fi
    fi
}

# peers query retry wrapper (the m7 semantics — bounded retries, thresholds
# not relaxed). Rides two transients: the daemon re-login window ("login in
# progress") and — in smoke mode — the documented control-flow-only
# degradation cycle. Measured cadence (T1 re-run, 2026-12-22): a usable roster
# window occurs only ~once per 25-35s (most re-connect cycles are FIN'd within
# milliseconds; every ~5th cycle lives a few seconds and a successful roster
# query itself ends that session), so the old 10x2s sampling failed ~30% of
# runs. Dense sampling (attempt every ~0.6s, 1s breather every 3rd) for a
# bounded ~2min window is the fix; mesh mode still returns on the first try.
flock_retry() { # flock_retry <n:1|2> <args...>
    local n="$1"; shift
    local ec
    if [ "$n" = "1" ]; then ec=ec1; else ec=ec2; fi
    local i out
    for i in $(seq 1 120); do
        out="$($ec flock-client "$@" 2>&1)"
        printf '%s' "$out" | grep -q 'login in progress\|retry shortly\|tunnel not connected' || { printf '%s\n' "$out"; return 0; }
        [ $((i % 3)) -eq 0 ] && sleep 1
    done
    printf '%s\n' "$out"
}

w6() {
    log "W6 peers roster: client-1 peers contains client-2 (hostname) + the server"
    local tbl
    tbl="$(flock_retry 1 --config /etc/flock/client.toml peers)"
    printf '%s\n' "$tbl" | sed 's/^/    /'
    if printf '%s\n' "$tbl" | grep -q 'client-2' && printf '%s\n' "$tbl" | grep -qE 'server|100\.64\.0\.1'; then
        record PASS W6 "roster has client-2 and the server entry"
    else
        record FAIL W6 "roster incomplete"
    fi
}

# Revocation is terminal (IPs are not reused) ⇒ revival channel: wipe the
# client state and re-enroll with a new device identity (the e2e
# re_enroll_client pattern) so later assertions and re-runs keep working.
reenroll_client() { # reenroll_client <n:1|2> <pass>
    local n="$1" pass="$2"; local ec
    if [ "$n" = "1" ]; then ec=ec1; else ec=ec2; fi
    $ec sh -c 'rm -f /var/lib/flock/ready /var/lib/flock/vip /var/lib/flock/device.keys /var/lib/flock/pins.bin /var/lib/flock/directory.bin /var/lib/flock/credentials /var/lib/flock/invite.b64' || return 1
    bootstrap_client "$n" "$pass"
}

w7() {
    log "W7 revoke kicks: host revoke client-2 -> session killed, not re-admitted; client-1 unaffected"
    local dev_id out
    dev_id="$(ec2 flock-client --config /etc/flock/client.toml gen-keys | sed -n 's/^device-id=//p')"
    [ -n "$dev_id" ] || { record FAIL W7 "failed to get client-2 device-id"; return; }
    local base1 base2
    base1="$(conn_count client-1)"; base2="$(conn_count client-2)"
    out="$(win revoke --device "$dev_id" 2>&1)" || {
        record FAIL W7 "revoke submission failed: $out (a terminal revocation from an earlier run? the re-enroll below revives the device)";
        reenroll_client 2 "$PASS_2" >/dev/null 2>&1
        return 1
    }
    printf '    %s\n' "$out" | sed 's/^/    /'

    local killed=0 t=$((SECONDS + 5))
    if [ "$MODE" = "mesh" ]; then
        while [ $SECONDS -lt $t ]; do
            ec2 ping -c 1 -W 2 "$FLOCK_WIN_VIP" >/dev/null 2>&1 || { killed=1; break; }
            sleep 1
        done
    else
        # Smoke mode: the degraded server cycles client sessions anyway, so
        # the stable evidence is the revoke receipt (epoch advance) + client-2
        # observing a session end within the window; "kicked + not
        # re-admitted" as a strict window belongs to mesh mode.
        while [ $SECONDS -lt $t ]; do
            compose logs --tail 10 client-2 2>/dev/null | grep -q 'session ended' && { killed=1; break; }
            sleep 1
        done
    fi
    sleep 8
    local no_reconn=1
    [ "$(conn_count client-2)" -gt "$base2" ] && no_reconn=0
    local c1_ok=1
    [ "$MODE" = "mesh" ] && { ping_ok ec1 "$FLOCK_WIN_VIP" || c1_ok=0; }

    if [ "$killed" = 1 ] && [ "$no_reconn" = 1 ] && [ "$c1_ok" = 1 ]; then
        record PASS W7 "client-2 session killed within 5s, no re-admission in the 10s window; client-1 unaffected"
    else
        record FAIL W7 "killed=$killed no_reconnect=$no_reconn client1_ok=$c1_ok"
    fi
    # Revive client-2 (new device identity; revocation is terminal) so later
    # assertions and re-runs operate on a live device.
    reenroll_client 2 "$PASS_2" >/dev/null 2>&1 || true
}

w8() {
    log "W8 dual (G5): stats leader/epoch agree + cross-server forwarding c1(host) <-> c2(peer)"
    if [ -z "$(compose ps -q serverpeer 2>/dev/null)" ] || ! compose ps --status running serverpeer >/dev/null 2>&1; then
        record SKIP W8 "serverpeer not running (start the dual profile to run the G5 set)"
        return
    fi
    local host_stats peer_stats
    host_stats="$(win stats 2>&1)"
    peer_stats="$(compose exec -T serverpeer flock-server --config /etc/flock/server.toml stats 2>&1)"
    printf '    host: %s\n' "$(printf '%s\n' "$host_stats" | grep -E '^leader=|^epoch=' | tr '\n' ' ')"
    printf '    peer: %s\n' "$(printf '%s\n' "$peer_stats" | grep -E '^leader=|^epoch=' | tr '\n' ' ')"
    local l_h l_p e_h e_p
    l_h="$(printf '%s\n' "$host_stats" | sed -n 's/^leader=//p' | tr -d '\r')"
    l_p="$(printf '%s\n' "$peer_stats" | sed -n 's/^leader=//p' | tr -d '\r')"
    e_h="$(printf '%s\n' "$host_stats" | sed -n 's/^epoch=//p' | tr -d '\r')"
    e_p="$(printf '%s\n' "$peer_stats" | sed -n 's/^epoch=//p' | tr -d '\r')"

    # Re-pin client-2 onto the container peer (any-endpoint equivalence).
    write_client_cfg 2 "serverpeer:9443,$FLOCK_WIN_ENDPOINT"
    compose restart client-2 >/dev/null 2>&1
    local attached=""
    wait_new_conn client-2 "serverpeer:9443" 60 && attached=1
    local rc=0
    [ -n "$attached" ] || rc=1
    [ -n "$l_h" ] && [ "$l_h" = "$l_p" ] || rc=1
    [ -n "$e_h" ] && [ "$e_h" = "$e_p" ] || rc=1
    # cross-server forwarding: c1 (host-attached) <-> c2 (peer-attached)
    ping_ok ec1 "$VIP_C2" || rc=1
    ping_ok ec2 "$FLOCK_WIN_VIP" || rc=1
    if [ $rc -eq 0 ]; then
        record PASS W8 "leader/epoch agree (leader=$l_h epoch=$e_h); c2 attached serverpeer:9443; c1<->c2 forwarding crosses servers"
    else
        record FAIL W8 "attached=$attached leader_h=$l_h leader_p=$l_p epoch_h=$e_h epoch_p=$e_p"
        # restore c2 to the host endpoint for a clean re-run
        write_client_cfg 2 "$FLOCK_WIN_ENDPOINT"
        compose restart client-2 >/dev/null 2>&1
    fi
}

# ----------------------------------------------------------------------------
# MODE=webui — Web UI functional pass over the HTTP API (docs/manual/
# windows-server-test.md; the elevated run repeats it in mesh mode with the
# Web UI on the server VIP). The session-less faces ride plain curl (HTTP
# codes asserted); the authenticated chain rides the examples/webui_login
# OPAQUE driver copied from a Dockerfile.webui image into client-1 — the
# login-begin/login-finish + flock_session cookie + X-Flock-Web request
# shapes cannot be hand-rolled with curl (native OPAQUE). Base URL: the
# server VIP face from a container (mesh/service form), falling back to
# FLOCK_WIN_WEBUI_RELAY (smoke form: the Web UI is 127.0.0.1-bound on the
# host, unreachable from containers without a host-side relay).
# ----------------------------------------------------------------------------
WEBUI_USER="winboss" ; WEBUI_PASS="Win-Boss-Pw"
WEBUI_BOB="winbob" ; WEBUI_BOB_PASS="Win-Bob-Pw"
WBASE=""

wu_driver() { # wu_driver <driver args...> — run webui_login inside client-1
    ec1 webui_login --base "$WBASE" "$@"
}

wu_pick_base() { # VIP face first, then the relay; returns 1 when neither answers
    local code
    code="$(ec1 sh -c "curl -4 -m 5 -s -o /dev/null -w '%{http_code}' http://$FLOCK_WIN_VIP:$FLOCK_WIN_WEBUI/api/bootstrap" 2>/dev/null)"
    if [ "$code" = "200" ]; then WBASE="http://$FLOCK_WIN_VIP:$FLOCK_WIN_WEBUI"; return 0; fi
    if [ -n "$FLOCK_WIN_WEBUI_RELAY" ]; then
        # -4: host.docker.internal carries a slow/timeouting AAAA in Docker
        # Desktop; without -4 the probe burns its whole budget on the v6 leg.
        code="$(ec1 sh -c "curl -4 -m 5 -s -o /dev/null -w '%{http_code}' http://$FLOCK_WIN_WEBUI_RELAY/api/bootstrap" 2>/dev/null)"
        if [ "$code" = "200" ]; then WBASE="http://$FLOCK_WIN_WEBUI_RELAY"; return 0; fi
    fi
    return 1
}

wu_copy_driver() { # webui_login from $FLOCK_WIN_WEBUI_LOGIN_IMG into client-1
    local cid tmp="$RUN_DIR/webui_login.bin"
    cid="$(docker create "$FLOCK_WIN_WEBUI_LOGIN_IMG" 2>/dev/null)" || return 1
    docker cp "$cid:/usr/local/bin/webui_login" "$tmp" >/dev/null 2>&1 || { docker rm "$cid" >/dev/null 2>&1; return 1; }
    docker rm "$cid" >/dev/null 2>&1
    docker cp "$tmp" "$(compose ps -q client-1 | head -1):/usr/local/bin/webui_login" >/dev/null 2>&1 || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
    ec1 chmod +x /usr/local/bin/webui_login
}

wu1() { # session-less HTTP faces (host curl → loopback Web UI)
    log "WU1 session-less faces: bootstrap 200 + unauth 401 matrix (host curl 127.0.0.1:$FLOCK_WIN_WEBUI)"
    local rc=0 code path body
    code="$(curl -m 5 -s -o "$RUN_DIR/webui-bootstrap.json" -w '%{http_code}' "http://127.0.0.1:$FLOCK_WIN_WEBUI/api/bootstrap")"
    printf '    GET /api/bootstrap -> %s | %s\n' "$code" "$(head -c 120 "$RUN_DIR/webui-bootstrap.json" 2>/dev/null)"
    [ "$code" = "200" ] || rc=1
    for path in /api/me /api/peers /api/users /api/audit /api/dashboard/summary /api/config; do
        code="$(curl -m 5 -s -o "$RUN_DIR/webui-unauth.json" -w '%{http_code}' "http://127.0.0.1:$FLOCK_WIN_WEBUI$path")"
        body="$(head -c 120 "$RUN_DIR/webui-unauth.json" 2>/dev/null)"
        printf '    GET %s -> %s | %s\n' "$path" "$code" "$body"
        if [ "$code" = "401" ] && printf '%s' "$body" | grep -q 'not_logged_in'; then continue; fi
        rc=1
    done
    code="$(curl -m 5 -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H 'X-Flock-Web: 1' -d '{}' "http://127.0.0.1:$FLOCK_WIN_WEBUI/api/logout")"
    printf '    POST /api/logout (unauth) -> %s\n' "$code"
    [ "$code" = "401" ] || rc=1
    if [ $rc -eq 0 ]; then
        record PASS WU1 "bootstrap 200 + 6-endpoint unauth 401 matrix (not_logged_in) + unauth logout 401"
    else
        record FAIL WU1 "session-less face mismatch (see above)"
    fi
}

wu2() { # first-admin bootstrap (admin CLI; re-run tolerant)
    log "WU2 web-admin-add $WEBUI_USER (password twice on stdin via the admin CLI)"
    local out
    out="$(printf '%s\n%s\n' "$WEBUI_PASS" "$WEBUI_PASS" | win web-admin-add "$WEBUI_USER" 2>&1)"
    printf '%s\n' "$out" | sed 's/^/    /'
    if printf '%s' "$out" | grep -q 'web admin ready\|already has a password'; then
        record PASS WU2 "web-admin-add $WEBUI_USER ready (or re-run: password already set)"
    else
        record FAIL WU2 "web-admin-add rejected"
    fi
}

wu3() { # OPAQUE login -> cookie; me admin; summary
    log "WU3 login + me + dashboard/summary (webui_login driver, base $WBASE)"
    local rc=0 out
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" bootstrap 2>&1)"; printf '%s\n' "$out" | sed 's/^/    bootstrap: /'
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" login 2>&1)"; printf '%s\n' "$out" | sed 's/^/    /'
    printf '%s' "$out" | grep -q 'login=ok' || rc=1
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" me --expect-admin=1 2>&1)"; printf '%s\n' "$out" | sed 's/^/    /'
    printf '%s' "$out" | grep -q 'admin=true' || rc=1
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" summary 2>&1)"; printf '%s\n' "$out" | sed 's/^/    /'
    printf '%s' "$out" | grep -q 'sync_mode=' || rc=1
    if [ $rc -eq 0 ]; then
        record PASS WU3 "OPAQUE login ok + me admin=true + summary JSON (cookie + X-Flock-Web shapes)"
    else
        record FAIL WU3 "login/me/summary chain failed"
    fi
}

wu4() { # account create (one-time token) -> pw-set -> users list
    log "WU4 account $WEBUI_BOB: create (token) -> pw-set -> users list"
    local rc=0 out token
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" user-create "$WEBUI_BOB" 2>&1)"
    token="$(printf '%s\n' "$out" | sed -n 's/.*token=//p')"
    if [ -n "$token" ]; then
        printf '    user-create %s OK (one-time token minted)\n' "$WEBUI_BOB"
    elif printf '%s' "$out" | grep -q "user-create=$WEBUI_BOB"; then
        # Re-run tolerance: exists already. It may have been created without a
        # password (the device-add TOFU path mints users), so mint a fresh
        # bootstrap token via the admin reset-password op and set the constant
        # password from it (the webui_assert.sh W2 reset-password shape).
        printf '    user-create %s (re-run: already exists) -> reset-password token\n' "$WEBUI_BOB"
        token="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" user-reset-password "$WEBUI_BOB" 2>&1 | sed -n 's/.*token=//p')"
    else
        printf '    user-create failed: %s\n' "$out"; rc=1
    fi
    if [ -n "$token" ]; then
        out="$(wu_driver --user "$WEBUI_BOB" --token "$token" --pass "$WEBUI_BOB_PASS" pw-set 2>&1)"
        printf '%s\n' "$out" | sed 's/^/    /'
        printf '%s' "$out" | grep -q "pw-set=$WEBUI_BOB ok" || rc=1
    else
        printf '    no bootstrap token (create + reset both failed)\n'; rc=1
    fi
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" users 2>&1)"; printf '%s\n' "$out" | sed 's/^/    /'
    printf '%s' "$out" | grep -Eq 'users_count=[2-9]|users_count=[0-9][0-9]' || rc=1
    if [ $rc -eq 0 ]; then
        record PASS WU4 "account create (one-time token) -> pw-set -> users list >= 2"
    else
        record FAIL WU4 "account chain failed"
    fi
}

wu5() { # device fixture: admin device-add -> peers -> Web-UI revoke -> audit
    log "WU5 device fixture: device-add -> peers list -> webui revoke -> audit peer.revoke"
    local rc=0 out dev_id dx de de_file printed attempt
    # Fresh random key material every run: revocation is terminal, so a fixed
    # fixture would be un-revocable from the second run on. Only about half of
    # all random 32-byte strings are valid Ed25519 public keys and device-add
    # rejects the others ("not a valid Ed25519 public key"), so keep drawing
    # until one is accepted (8 draws: < 1% miss). The registry id (what the
    # /api/peers rows and the revoke route expect) is SHA-256 of the key, and
    # device-add prints exactly that id - asserted below.
    printed=""
    for attempt in 1 2 3 4 5 6 7 8; do
        dx="$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 | tr -d '\n')"
        de_file="$RUN_DIR/wu5-ed.bin"
        dd if=/dev/urandom bs=32 count=1 of="$de_file" 2>/dev/null
        de="$(base64 "$de_file" | tr -d '\n')"
        dev_id="$(sha256sum "$de_file" | cut -d' ' -f1)"
        out="$(win device-add --user "$WEBUI_BOB" --device-x "$dx" --device-ed "$de" 2>&1)"
        printed="$(printf '%s\n' "$out" | sed -n 's/device_id=//p' | tr -d '\r')"
        if [ -n "$printed" ]; then
            printf '    device-add fixture OK (id %s, attempt %s)\n' "$printed" "$attempt"
            break
        fi
        printf '    device-add attempt %s not accepted: %s\n' "$attempt" "$(printf '%s' "$out" | head -c 160)"
        sleep 2
    done
    if [ -n "$printed" ] && [ "$printed" != "$dev_id" ]; then
        record FAIL WU5 "device-add printed id $printed but SHA-256 of the Ed25519 key is $dev_id"
        return
    fi
    if [ -z "$printed" ]; then
        # fallback: a pre-existing ACTIVE non-server device from the roster
        dev_id="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" peers 2>/dev/null \
            | grep '^peers ' | grep -v 'peers 100.64.0.1 ' | grep 'status=active' \
            | grep -o 'device_id=[0-9a-f]*' | head -1 | cut -d= -f2)"
        [ -n "$dev_id" ] && printf '    device-add fallback: pre-existing ACTIVE device from peers = %s\n' "$dev_id"
    fi
    [ -n "$dev_id" ] || { record FAIL WU5 "device fixture unavailable"; return; }
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" peers 2>&1)"
    printf '%s\n' "$out" | sed 's/^/    /'
    printf '%s' "$out" | grep -q "device_id=$dev_id" || rc=1
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" peer-op revoke "$dev_id" 2>&1)"
    printf '%s\n' "$out" | sed 's/^/    /'
    printf '%s' "$out" | grep -q 'ok epoch=' || rc=1
    out="$(wu_driver --user "$WEBUI_USER" --pass "$WEBUI_PASS" audit-grep peer.revoke "$dev_id" 2>&1)"
    printf '%s\n' "$out" | sed 's/^/    /'
    printf '%s' "$out" | grep -q 'peer.revoke' || rc=1
    if [ $rc -eq 0 ]; then
        record PASS WU5 "device fixture listed + webui revoke (epoch advance) + audit peer.revoke row"
    else
        record FAIL WU5 "device/revoke/audit chain failed"
    fi
}

wu6() { # logout invalidates the session
    log "WU6 logout invalidates the session sid"
    local out
    out="$(wu_driver --user "$WEBUI_BOB" --pass "$WEBUI_BOB_PASS" logout 2>&1)"
    printf '%s\n' "$out" | sed 's/^/    /'
    if printf '%s' "$out" | grep -q 'sid-invalidated=true'; then
        record PASS WU6 "logout ok, sid invalidated (replay 401 asserted by the driver)"
    else
        record FAIL WU6 "logout/sid invalidation failed"
    fi
}

webui_pass() {
    wu1 && WU1_RC=0 || WU1_RC=1
    if [ "$WU1_RC" = 0 ]; then
        wu2
        if wu_copy_driver && wu_pick_base; then
            printf '    webui_login driver ready; chain base = %s\n' "$WBASE"
            wu3; wu4; wu5; wu6
        else
            record SKIP WU3 "authenticated chain skipped: no container-reachable Web UI face (start the host relay + FLOCK_WIN_WEBUI_RELAY in the smoke form)"
            record SKIP WU4 "account chain skipped (no driver base)"
            record SKIP WU5 "device chain skipped (no driver base)"
            record SKIP WU6 "logout chain skipped (no driver base)"
        fi
    fi
}

# ----------------------------------------------------------------------------
# entry point
# ----------------------------------------------------------------------------

if ! docker info >/dev/null 2>&1; then
    echo "docker unavailable (is Docker Desktop running?)" >&2
    exit 2
fi
if [ -z "$WINSERVER_ADMIN" ]; then
    if [ ! -f "$FLOCK_WIN_EXE" ]; then
        echo "host flock-server.exe not found: $FLOCK_WIN_EXE (stage it or set FLOCK_WIN_EXE / WINSERVER_ADMIN)" >&2
        exit 2
    fi
    if [ ! -f "$FLOCK_WIN_CFG" ]; then
        echo "host server.toml not found: $FLOCK_WIN_CFG (set FLOCK_WIN_CFG / WINSERVER_ADMIN)" >&2
        exit 2
    fi
fi

# Client configs point at the endpoint under test (service 9443 or smoke 19443);
# written before compose up so the :ro mounts carry them.
write_client_cfg 1 "$FLOCK_WIN_ENDPOINT"
write_client_cfg 2 "$FLOCK_WIN_ENDPOINT"
START_TS="$(date '+%F %T')"

if ! docker compose -f "$COMPOSE_FILE" ps -q client-1 2>/dev/null | grep -q .; then
    echo "winserver clients not running: first docker compose -f $COMPOSE_FILE up -d --build" >&2
    exit 2
fi

log "B0 host server reachable (admin stats)"
if win stats >/dev/null 2>&1; then
    printf '    %s\n' "$(win stats 2>/dev/null | head -3)"
    # Multi-primary form detection: `leader=` present ⇒ client invites must be
    # root-signed cluster-invites (win_invite handles the branch).
    printf '%s\n' "$(win stats 2>/dev/null)" | grep -q '^leader=' && WINSERVER_MULTI=1
else
    echo "host admin endpoint unreachable ($FLOCK_WIN_EXE --config $FLOCK_WIN_CFG stats failed)" >&2
    exit 2
fi

if [ "$MODE" = "webui" ]; then
    # Web UI functional pass: session-less faces + authenticated chain (the
    # onboarding W1 is NOT required here — the elevated run can exercise the
    # Web UI before/independently of the client mesh assertions).
    webui_pass
else
    w1 && W1_RC=0 || W1_RC=1
    if [ "$W1_RC" = 0 ]; then
        if [ "$MODE" = "mesh" ]; then w2; w3; w4; w5; w6; w7; w8;
        else w5; w6; w7; fi
    fi
fi

printf '\n== Summary (mode: %s, endpoint: %s, started %s) ==\n' "$MODE" "$FLOCK_WIN_ENDPOINT" "$START_TS"
printf '%s\n' "${SUMMARY[@]}" | tr '|' ' '
printf '\nPASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
