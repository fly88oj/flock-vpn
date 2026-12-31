# Windows server live-test record (G3–G6; docs/design.md §7-M9)

> The measured record of the native-Windows-server live test. Skeleton written by the
> implementation batch (2026-12-22); the **live/elevated** cells are filled by the test agent
> with the harness pair:
> - host side (elevated, few runs): `deploy/winserver_assert.ps1 -Phase install|teardown -Transcript <file>`
> - container side (non-elevated): `deploy/winserver_assert.sh` (mesh) — clients from
>   `deploy/winserver.yml`; the dual profile (`--profile dual`, project
>   `flock-winserver-dual`, set `COMPOSE_PROJ=flock-winserver-dual` in the script env) adds the
>   G5 server-peer.
>
> Already measured without elevation by the implementation batch (filled in below): the
> foreground-server smoke, the state-dir ACL on a real directory, the `service` subcommand's
> non-SCM fallback, and the Windows tun-degradation log line. The test agent's non-elevated
> session record (including the harness self-test and the defects it found) is §7.
>
> The elevated cells (§2–§5) are filled by the one-shot script —
> `powershell -ExecutionPolicy Bypass -File deploy\winserver-elevated.ps1` (§7.5) — which runs
> install → mesh → dual → teardown in a single elevated session and appends its verdict here.
>
> Status 2026-12-23 00:39: **the elevated acceptance set is green.** §2–§5 carry the measured
> evidence of elevated runs 1–4 (§7.7); run 4 was `verdict: ALL GREEN` — install, single-server
> mesh, the dual phase (G5, first time on the real Windows node), teardown and the Windows
> client check. Two product defects were found on the way and are fixed and confirmed (D4
> kernel forwarding, D5 ICMP redirects — §7.4).

## 0. Environment (fill in)

| Item | Value |
|---|---|
| Host | Windows 11, OS build 10.0.26300 x64 (non-elevated shell; elevated runs 1–4 — 2026-12-22 08:12–08:24, 23:57–12-23 00:00 and 12-23 00:34–00:39 — went through the one-shot script, §7.5/§7.7) |
| Binary | staged `flock-server.exe` (`--features multi-primary` build; the multi-primary build also runs the single-server form) + signed `wintun.dll` 0.14.1 amd64 in `C:\ProgramData\FlockVPN\server` |
| Staging dir | `.tmp/winserver-stage/` (exe + wintun.dll + scripts + server.toml template) |
| Binary provenance | the staged/shipped `flock-server.exe` (sha256 `78807234…`) is the binary runs 3–4 executed. A release rebuild from the final tree (`cargo build --release -p flock-server --features multi-primary`) differs in 28 bytes only — the PE link timestamp, the three debug-directory timestamps and the PDB GUID — i.e. code-identical; the shipped one is kept because it is the tested one. `flock-client.exe` rebuilds byte-identical (`a03f2fe8…`) |

## 1. Non-elevated smoke (measured by the implementation batch, 2026-12-22)

Foreground server on non-default ports (9443/9444/9800 on loopback reserved):

- server: `target/release/flock-server.exe --config .tmp/winserver-smoke/server.toml run`
  (bind `0.0.0.0:19443`, admin `127.0.0.1:19444`, webui 19800, advertise
  `host.docker.internal:19443`);
- degradation log line (accurate cause, the §7-M9 Windows hint; the middle segment is the
  OS-localized "access denied" text):
  `flock-server: tun open failed (control-flow-only mode): tun-rs create Flock VPN: <access denied> (os error 5) - creating the wintun adapter requires an administrator (run elevated, or install as a service)`;
- webui loopback up (`flock-server: webui listening on http://127.0.0.1:19800`), VIP face
  retrying (no adapter — expected);
- clients: `docker compose -f deploy/winserver.yml up -d --build` (2 Linux container clients,
  service-daemon form), then
  `MODE=smoke FLOCK_WIN_EXE=… FLOCK_WIN_CFG=… FLOCK_WIN_ENDPOINT=host.docker.internal:19443 FLOCK_WIN_WEBUI=19800 bash deploy/winserver_assert.sh`:

| Assertion | Result |
|---|---|
| W1 onboarding+login (device-add VIP 100.64.0.2/.3 → invite ingest → `login ok` → daemon attached) | PASS |
| W5 Web UI on host loopback :19800 | PASS |
| W6 peers roster (client-2 + server entry) | PASS |
| W7 revoke kicks (revoke receipt + no re-admission in the window) | PASS |

`PASS=4 FAIL=0 SKIP=0`, exit code 0. Also measured: `flock-server … service` outside the SCM
falls back to the foreground run (`non-SCM context, running the server in the foreground
(debug form)`); state-dir DACL hardening applied non-elevated to a user-owned directory —
`icacls` shows `NT AUTHORITY\SYSTEM:(OI)(CI)(F)`, `BUILTIN\Administrators:(OI)(CI)(F)`,
`OWNER RIGHTS:(OI)(CI)(F)` and no Users/Everyone entry.

Re-measured on the final tree (D4 fix; staged exe rebuilt 08:30, `flock/client:winserver`
rebuilt 08:38) at 08:45: `PASS=4 FAIL=0`, exit 0, plus `MODE=webui` WU1–WU6 `PASS=6 FAIL=0`;
server log: 0 panics, the degradation line above. One earlier attempt of the same smoke
(08:40) failed W6 alone: the degraded form's control sessions live for milliseconds (D3) and
the W6 sampling window coincided with a `cargo` build on the same host, so the dense
`flock_retry` sampling found no usable window under that CPU contention. Not repeatable on
an idle host (4/0 twice); the mesh form (real tun) returns the roster on the first try
(run 2, W6 PASS).

## 2. G3 — single Windows server (Direct), ≥2 container clients (test agent; elevated harness + mesh script)

Harness: `deploy/winserver_assert.ps1 -Phase install -Transcript <file>` (installs the service,
leaves it RUNNING), then `MODE=mesh bash deploy/winserver_assert.sh`.

| Acceptance item | Evidence expected | Result |
|---|---|---|
| Service RUNNING + adapter/VIP/route on the host | ps1 install-phase checks (transcript) | **PASS** (runs 2–4) — `sc query` RUNNING; adapter `Flock VPN` created (NDIS link MTU 65535, IP-layer **NlMtu 1280**), VIP 100.64.0.1 on it, route 100.64.0.0/16 metric 5; still RUNNING after the assembly |
| relay prerequisites on the adapter (D4, D5) | ps1 install-phase rows | **PASS** (run 4) — `IPv4 forwarding enabled on 'Flock VPN' (G3 relay) PASS  Forwarding=Enabled NlMtu=1280` (the service enables it itself) and `ICMP redirect suppression rule (G3 relay) PASS  enabled True, Outbound, Block, ICMPv4 type 5` (created by the install) |
| client login + `peers` roster | sh W1/W6 | **PASS** (runs 2–4) — W1: VIP 100.64.0.2 / 100.64.0.3, `login ok`, both daemons attached to host.docker.internal:9443; W6: the roster lists client-2 and the server entry |
| full-mesh ping (server VIP ↔ clients) | sh W2 | **PASS** (run 4) — all four legs `3 packets transmitted, 3 received, 0% packet loss`, no `+N errors`. History: run 2 — c1↔c2 0/3 both ways (D4: forwarding never enabled); run 3 — c1↔c2 `+2 errors` both ways with W4 passing (D5: ICMP redirects) |
| MTU 1280 + DF ping | sh W3 | **PASS** (runs 2–4) — tun0 mtu 1280; `ping -s 1252 -M do` 2/2 |
| iperf3 sanity (c1→c2 through the Windows server) | sh W4 (Mbps: **113**) | **PASS** (runs 3–4) — 107 Mbits/sec (run 3), 113 Mbits/sec sender / 108 receiver (run 4), 111 in the dual run; sanity floor 20 |
| Web UI at 127.0.0.1:9800 and from a container at 100.64.0.1:9800 | sh W5 + host curl | **PASS** (runs 2–4) — container face 200, host loopback face 200 |
| revoke kicks the session | sh W7 (≤5s, no re-admission) | **PASS** (runs 2–4) — client-2 session killed within 5 s (`epoch=1`), no re-admission in the 10 s window; client-1 unaffected (ping 3/3) |

## 3. G4 — service install/stop/restart/uninstall (test agent; ps1 teardown phase)

Harness: `deploy/winserver_assert.ps1 -Phase teardown -Transcript <file>` (after G3).

| Acceptance item | Evidence expected | Result |
|---|---|---|
| `flock-server install` → `sc query` RUNNING | install phase | **PASS** (runs 1–4) — `install` registered the service; `sc query`: STATE 4 RUNNING, WIN32_OWN_PROCESS, START_TYPE 2, SERVICE_START_NAME LocalSystem, `BINARY_PATH_NAME C:\ProgramData\FlockVPN\server\flock-server.exe service --config C:\ProgramData\FlockVPN\server\server.toml` |
| `sc qc` AUTO_START + recovery policy (`sc qfailure`) | install phase (transcript) | **PASS** (runs 1–4) — registry `Start=2` (AUTO_START); `FailureActions` decoded: 3 actions = (RESTART, 5000 ms) ×2 then (NONE, 0), reset period 86400 s; `sc qfailure` prints `RESTART -- Delay = 5000 milliseconds.` twice |
| graceful stop (STOP_PENDING→STOPPED, log + Event Log evidence) | teardown T1 (took: s) | **PASS** (runs 1–4) — STOPPED in **0.9 s**; service log: `SCM Stop -> graceful shutdown` → `shutdown token fired - stopping the accept loop` → `flock-server service stopped`; Event Log stop entries present |
| start again → adapter/route re-applied | teardown T2 | **PASS** (runs 1–4) — RUNNING again; adapter + pool route re-applied |
| clean uninstall (service + adapter + route gone; service log retained) | teardown T4 | **PASS** (runs 1–4) — `flock-server uninstall` exit 0 (`service uninstalled`), `sc query` 1060, adapter gone, pool route gone, service log retained; every firewall rule the install created (access, VPN peers, no ICMP redirect — and the raft rule after a dual run) and the event-log source removed |
| service log file populated (`<state_dir>/flock-server.log`) | install phase check | **PASS** (runs 1–4) — `flock-server service starting (...)`, `dataplane up: tun Flock VPN vip 100.64.0.1 route 100.64.0.0/16`, `webui listening on http://127.0.0.1:9800`, `listening on 0.0.0.0:9443 (mode: direct)`, `webui VIP listener on http://100.64.0.1:9800` |
| Event Log entries on start/stop (source `flock-server`) | install/teardown checks | **PASS** (runs 1–4) — id 1 entries `flock-server service starting (...)`, `SCM Stop -> graceful shutdown`, `flock-server service stopped` per cycle (6 after run 1); the text lives in the insertion strings — the source registers no message DLL, so `.Message` is null (§7.7) |

## 4. G5 — dual server (Windows node 1 + Linux container node 2, 2-voter Raft; test agent)

Bootstrap order (the compose `dual` profile + host side; corrected 2026-12-22 after the stand-in
self-test measured it end to end — both nodes must be enrolled before cluster-bootstrap, and the
peer's fabric must NOT publish on host 9500 because the Windows node owns that port):

1. `docker compose -p flock-winserver-dual -f deploy/winserver.yml --profile dual up -d`
   (the operator container runs `init-cluster --voters 2` into `.tmp/winserver-mat/` — skipped
   when root.seed exists);
2. Windows host: `flock-server enroll --bundle .tmp/winserver-mat/node-0.bundle`, add the
   `[sync]` raft section (`raft_bind 0.0.0.0:9500`, **`raft_peers = ["2=127.0.0.1:9501"]`** — the
   container peer's fabric is published on host port **9501** (`127.0.0.1:9501:9500` in
   winserver.yml) because this node itself binds host 9500; the old `2=127.0.0.1:9500` was a
   guaranteed host port conflict), restart the service;
3. container peer enrolls `node-1.bundle`
   (`docker compose -p flock-winserver-dual -f deploy/winserver.yml --profile dual exec -T
   serverpeer flock-server --config /etc/flock/server.toml enroll --bundle /mat/node-1.bundle`);
4. host: `flock-server --config server.toml cluster-bootstrap --root-seed .tmp/winserver-mat/root.seed`
   (the local admin endpoint — the submission channel must run on the host; a 2-voter quorum
   needs BOTH nodes enrolled + raft-connected first, so the submission retries until the peer
   joins);
5. `COMPOSE_PROJ=flock-winserver-dual MODE=mesh bash deploy/winserver_assert.sh` (W1-W8; W8 =
   leader/epoch agreement, the any-endpoint re-pin of client-2 onto `serverpeer:9443`, and
   cross-server forwarding).

| Acceptance item | Evidence expected | Result |
|---|---|---|
| `stats` agree on leader/epoch (host vs peer) | sh W8 | **PASS** (run 4, dual) — host `epoch=1 leader=2`, peer `epoch=1 leader=2` (the Linux peer led the 2-voter Raft in this run; the Windows node followed) |
| cross-server forwarding client(A)↔client(B) | sh W8 (c1 host-attached ↔ c2 peer-attached) | **PASS** (run 4) — c1 (attached to the Windows host server) ↔ c2 (attached to `serverpeer:9443`): `3 packets transmitted, 3 received, 0% packet loss` in both directions |
| any-endpoint equivalence (client attached to either server endpoint) | sh W8 (c2 re-pinned to `serverpeer:9443`) | **PASS** (run 4) — client-2 re-pinned (`endpoints: serverpeer:9443,host.docker.internal:9443`), attached within the 60 s wait, then pinged across |
| revoke propagation ≤5 s | sh W7 against the raft store (epoch advance on both nodes) | **PASS, with a caveat** (run 4) — the revoke was issued on the host node: receipt `epoch=1` (0 → 1), client-2's session killed within 5 s, no re-admission in the 10 s window; W8 afterwards reads `epoch=1` on the peer as well, so the advance did reach the other node. What the harness times is the kill of the host-attached session, not the epoch advance on the peer — the ≤5 s bound is evidenced on the host side only |

The whole dual set in run 4: `PASS=8 FAIL=0 SKIP=0` (W1 with VIPs 100.64.0.11 / 100.64.0.12 in
this run, W4 iperf3 111 Mbits/sec, W6 roster with both devices online). The bootstrap steps
1–5 above ran exactly in that order inside the one-shot (host enroll, `[sync]` + raft firewall
rule, service restart, peer enroll, `cluster-bootstrap`).

## 5. G6 — state-dir ACL restricted (evidence)

Non-elevated evidence already measured (§1): `icacls` output showing SYSTEM/Administrators/
OWNER RIGHTS only. Elevated evidence (service context, `C:\ProgramData\FlockVPN\server\state`):

| Check | Evidence expected | Result |
|---|---|---|
| `icacls <state_dir>` / `Get-Acl` shows no Users/Everyone grant | ps1 install phase (transcript) | **PASS** (runs 2–4) — `Get-Acl` grants on `C:\ProgramData\FlockVPN\server\state`: `OWNER RIGHTS, NT AUTHORITY\SYSTEM, BUILTIN\Administrators`, nothing else |
| SYSTEM + Administrators present, OI/CI propagation to files | ps1 install phase (transcript) | **PASS** (runs 2–4) — both present |
| fail-closed: a refusing ACL blocks the start (Event Log carries the text) | (optional; hard to force — code path unit-tested) | indirect evidence (08:16, non-elevated): after the elevated run a standard-user shell cannot read `<state_dir>\flock-server.log` (access denied) — the DACL holds against a non-administrative token; the refusing-ACL start refusal itself stays unit-tested |

## 6. Boundaries / notes for the test agent

- Elevated runs are few by design: the install phase leaves the service running (G3 mesh
  assertions run non-elevated against it); the teardown phase does the stop/restart/stop/
  uninstall cycle last.
- The smoke form's degraded server FINs packet channels → client sessions cycle; MEASURED
  cadence (2026-12-22 T1 re-run): most reconnect cycles are FIN'd within milliseconds and a
  usable roster window occurs only ~once per 25–35 s (a successful roster query itself ends
  that session). That is the documented §7-M9 degradation, not a fault; the mesh mode (service
  with its adapter) has stable sessions. `winserver_assert.sh`'s `flock_retry` samples densely
  for a bounded ~2 min window because of this.
- Non-default ports for any non-elevated host run: 19443/19444/19800 — 9443/9444/9800 on
  loopback are reserved (the user's running `flock-m2-direct-server-1` container owns them; the
  one-shot elevated script stops it in phase 0 and restarts it with a data plane in phase 5).
- Windows Firewall (created by windows-server-setup.ps1, idempotent by exact display name):
  - `Flock VPN Server (access)` — inbound TCP 9443 (client access endpoint);
  - `Flock VPN Server (raft)` — inbound TCP 9500, only with `-RaftPeers` (server interconnect;
    containers dial it through the Docker Desktop backend path, LAN peers need the rule);
  - `Flock VPN (VPN peers)` — inbound from RemoteAddress 100.64.0.0/16 (the wintun adapter
    lands in the Public profile; without this rule peer pings to 100.64.0.1 and the Web UI on
    the VIP from the VPN segment are dropped).
  - Provenance: the setup writes `firewall-rules-created.txt` (state dir) listing exactly the
    rules it created; `-Phase teardown` removes only those (never a pre-existing user rule with
    a colliding name) and deregisters the `flock-server` event-log source.
- For the smoke form (19443) no rule is added; measured 2026-12-22: containers reach
  host.docker.internal:<host port> without extra rules (Docker Desktop's backend path), but
  `curl`/`bash /dev/tcp` inside containers must force IPv4 (host.docker.internal carries a
  AAAA that stalls first) — the harness probes use `curl -4`.
- `flock-server uninstall` does not delete the state dir or the service log (audit trail
  survives; delete manually).
### Evidence: one-shot -NoElevate prechecks, non-privileged (deploy/winserver-elevated.ps1, 2026-12-22 04:08:32)

```text
Flock VPN Windows server one-shot run - 2026-12-22 04:08:32 - verdict: ALL GREEN


Phase                             Result Reason                                                                       
-----                             ------ ------                                                                       
parse:winserver-elevated.ps1      PASS   0 parse error(s)                                                             
parse:windows-server-setup.ps1    PASS   0 parse error(s)                                                             
parse:winserver_assert.ps1        PASS   0 parse error(s)                                                             
staged:flock-server.exe           PASS   E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe                       
staged:wintun.dll                 PASS   E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll                             
image:flock/client:winserver      PASS   present                                                                      
image:flock/server:winserver-peer PASS   present                                                                      
image:flock/server:e2e-a          PASS   present                                                                      
image:flock/server:webui-mp-a     PASS   present                                                                      
image:flock/server:m2-direct      PASS   present                                                                      
git-bash                          PASS   C:\Program Files\Git\bin\bash.exe                                            
docker                            PASS   docker info ok                                                               
m2-container                      WARN   not running (phase 0 of the elevated run restarts it)                        
stand-in                          INFO   harness stand-in up (tear it down before the elevated run: it owns host 9443)
phase-0-stop-m2                   SKIP   privileged run only                                                          
phase-1-install                   SKIP   privileged run only                                                          
phase-2-mesh                      SKIP   privileged run only                                                          
phase-3-dual                      SKIP   privileged run only                                                          
phase-4-teardown                  SKIP   privileged run only                                                          
phase-5-client                    SKIP   privileged run only

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
```



## 7. Test-agent session record (2026-12-22, non-elevated)

All runs below were executed by the test agent WITHOUT elevation, against the staged
multi-primary exe in `.tmp/winserver-stage/`. The machine was left in its baseline state
afterwards (m2 container running, no `flock-winserver-*` projects, ports free).

### 7.1 T1 — non-elevated native smoke (reproduced)

Foreground staged exe: `.tmp/winserver-stage/flock-server.exe --config .tmp/winserver-smoke/server.toml run`
(bind `0.0.0.0:19443`, admin `127.0.0.1:19444`, Web UI 19800, advertise
`host.docker.internal:19443`). Startup log (same degradation lines as §1; console output samples
are rendered in their English-locale forms (recorded on a Chinese-locale system)):

```
flock-server: tun open failed (control-flow-only mode): tun-rs create Flock VPN: Access is denied. (os error 5) - creating the wintun adapter requires an administrator (run elevated, or install as a service)
flock-server: webui listening on http://127.0.0.1:19800
flock-server: listening on 0.0.0.0:19443 (mode: direct)
flock-server: webui VIP bind 100.64.0.1:19800 failed (tun not ready? ... (os error 10049)) - retrying every 5s (loopback surface unaffected)
```

`MODE=smoke` result (clients fresh: the stale `flock-winserver_client-*-state` volumes from the
implementation batch were removed first):

```
PASS W1 client-1/2: gen-keys -> device-add (VIP 100.64.0.6/100.64.0.7) -> invite ingest -> login ok -> daemon attached (host.docker.internal:19443)
PASS W5 Web UI reachable on host loopback (VIP face needs the service form's tun)
PASS W6 roster has client-2 and the server entry
PASS W7 client-2 session killed within 5s, no re-admission in the 10s window; client-1 unaffected
PASS=4 FAIL=0 SKIP=0
```

The first reproduction attempt FAILED W6 (10x2s sampling vs the measured one-shot-per-25–35 s
roster window — see §6); `flock_retry` now samples densely (~0.6 s cadence, 1 s breather every
3rd, bounded at 120 attempts ≈ 2 min). Harness fix, threshold semantics unchanged.

### 7.2 T3 — Web UI functional pass against the native Windows server (non-elevated, degraded)

`MODE=webui FLOCK_WIN_EXE=…winserver-stage/flock-server.exe FLOCK_WIN_CFG=…winserver-smoke/server.toml
FLOCK_WIN_ENDPOINT=host.docker.internal:19443 FLOCK_WIN_WEBUI=19800
FLOCK_WIN_WEBUI_RELAY=host.docker.internal:19801 bash deploy/winserver_assert.sh`

The smoke Web UI binds host 127.0.0.1:19800 (unreachable from containers), so the authenticated
chain rode a host-side TCP relay (`.tmp/winserver-run/webui-relay.ps1`, 0.0.0.0:19801 →
127.0.0.1:19800; non-elevated PowerShell, no firewall rule needed) and the `webui_login` OPAQUE
driver copied from `flock/server:webui-mp-a` into client-1. Final result:

```
PASS WU1 bootstrap 200 + 6-endpoint unauth 401 matrix (not_logged_in) + unauth logout 401
PASS WU2 web-admin-add winboss ready (or re-run: password already set)
PASS WU3 OPAQUE login ok + me admin=true + summary JSON (cookie + X-Flock-Web shapes)
PASS WU4 account create (one-time token) -> pw-set -> users list >= 2
PASS WU5 device fixture listed + webui revoke (epoch advance) + audit peer.revoke row
PASS WU6 logout ok, sid invalidated (replay 401 asserted by the driver)
PASS=6 FAIL=0 SKIP=0
```

Key HTTP shapes recorded: `GET /api/bootstrap` → 200 (`{"cluster_id":...,"identity_pub":...,"lang":...}`);
`GET /api/me|/api/peers|/api/users|/api/audit|/api/dashboard/summary|/api/config` unauthenticated →
401 `{"error":{"code":"not_logged_in",...}}`; `POST /api/logout` unauthenticated → 401;
`me="winboss" admin=true origin="loopback"`; `sync_mode="single" servers=1 devices=9 devices_active=5 users=4`;
`peer-op revoke <registry-id> ok epoch=6`; `audit ... action="peer.revoke" ... result="ok"`;
`logout => sid-invalidated=true (401)`.

### 7.3 Harness self-test with a Linux stand-in — VALIDATES THE HARNESS, NOT THE WINDOWS SERVER

> **This section is a harness self-test.** The "server" behind these runs is a Linux container
> (`deploy/winserver-standin.yml`, prebuilt `flock/server:e2e-a` image, `cap_add: NET_ADMIN`,
> real tun data plane) standing in for the native Windows host at the same host ports
> (9443/9500/9800). It proves that the container-side assertions (W1–W8, WU1–WU6) that the
> elevated run will execute do not fail for harness reasons. It says nothing about the Windows
> server itself — that evidence comes only from §2–§5 via the elevated harness pair.

Mechanics: `docker compose -f deploy/m2-direct.yml stop` (frees host 9443);
`docker compose -f deploy/winserver-standin.yml up -d` (single-form init-cluster runs inside the
entrypoint before the server opens the store); admin CLI via
`WINSERVER_ADMIN="docker exec -i flock-winserver-standin flock-server --config /etc/flock/server.toml"`.

Mesh (`MODE=mesh`, default project clients dialing host.docker.internal:9443):

```
PASS W1 client-1/2: gen-keys -> device-add (VIP 100.64.0.6/100.64.0.7) -> invite ingest -> login ok -> daemon attached (host.docker.internal:9443)
PASS W2 server VIP + client<->client pings all 3/3 0% loss (forwarding through the stand-in)
PASS W3 tun0 mtu=1280; -s 1252 -M do passes
PASS W4 iperf3 sender = 49.9 Mbits/sec (sanity floor 20)
PASS W5 Web UI reachable on the VPN segment (container) and on host loopback
PASS W6 roster has client-2 and the server entry
PASS W7 client-2 session killed within 5s, no re-admission in the 10s window; client-1 unaffected
SKIP W8 serverpeer not running (start the dual profile to run the G5 set)
PASS=7 FAIL=0 SKIP=1
```

Dual (`docker compose -p flock-winserver-dual -f deploy/winserver.yml --profile dual up -d` +
operator `init-cluster --voters 2` + stand-in enroll `node-0.bundle` + `[sync]`
(`raft_peers = ["2=host.docker.internal:9501"]`, the stand-in's view of the Windows host
loopback publish) + peer enroll `node-1.bundle` + `cluster-bootstrap`):

```
PASS W1 ... (VIP 100.64.0.14/100.64.0.16) ... daemon attached (host.docker.internal:9443)
PASS W2 server VIP + client<->client pings all 3/3 0% loss
PASS W3 tun0 mtu=1280; -s 1252 -M do passes
PASS W4 iperf3 sender = 62.9 Mbits/sec (sanity floor 20)
PASS W5 Web UI reachable on the VPN segment (container) and on host loopback
PASS W6 roster has client-2 and the server entry
PASS W7 ... epoch=2 (revoke killed within 5s, no re-admission)
PASS W8 leader/epoch agree (leader=2 epoch=2); c2 attached serverpeer:9443; c1<->c2 forwarding crosses servers
PASS=8 FAIL=0 SKIP=0
```

Both `stats` (`epoch=1 leader=2` on host+peer during W8 sampling) agree; W7 ran against the raft
store (epoch advance visible on both nodes); W8's cross-server pings 3/3 0% loss both directions.

Web UI in the elevated shape (`COMPOSE_PROJ=flock-winserver-dual MODE=webui`, base = the server
VIP `http://100.64.0.1:9800` from a container, raft cluster):

```
PASS WU1 ... PASS WU2 ... PASS WU3 (login=ok user="winboss" admin=true; sync_mode="raft" servers=2 devices=7 devices_active=5 users=3)
PASS WU4 (user-create one-time token) PASS WU5 (peer-op revoke ok epoch=... + audit peer.revoke) PASS WU6 (sid-invalidated=true)
PASS=6 FAIL=0 SKIP=0
```

Harness bugs the self-test caught and fixed (all script/compose side; zero product-code changes):

| # | Bug | Fix |
|---|---|---|
| 1 | `winserver_assert.sh` line `COMPOSE_PROJ=""` clobbered the documented env knob → the whole dual run silently executed against the DEFAULT project's clients (W1 "passed" as an idempotent skip over stale mesh state) | read `${COMPOSE_PROJ:-}` |
| 2 | `wait_new_conn` sampled its `connected`-line baseline AFTER `compose restart` + the tun0 wait — a fast stable attach lands its only `connected` line before the baseline, `count > baseline` can never fire (guaranteed FAIL for the healthy mesh the elevated run needs; the degraded smoke only passed by luck) | baseline-less calls now assert `last_ep == wanted endpoint` (existence semantics); baseline callers keep the old shape |
| 3 | winserver.yml dual operator ran `flock-server init-cluster` WITHOUT `--config` → exited "read server.toml: No such file" | `--config /etc/flock/server.toml` (e2e operator convention) |
| 4 | winserver.yml serverpeer published its raft fabric on host 9500 — the Windows node (and the stand-in) binds 9500 itself → guaranteed host port conflict in the elevated G5 | publish `127.0.0.1:9501:9500`; node 1's `raft_peers` = `2=127.0.0.1:9501` (docs §4 updated) |
| 5 | winserver.yml dual clients were on the project default network, serverpeer on `winnet` → `serverpeer:9443` never resolvable → W8's any-endpoint re-pin always FAIL | clients join `winnet` |
| 6 | `bootstrap_client` had no recovery for a half-completed bootstrap (gen-keys done, invite never ingested → next run's device-add fails `already registered`) | reset keys-without-credentials to a fresh identity |
| 7 | multi-primary form rejects the single-form `invite` ("requires the cluster root key") — W1 could never onboard in the dual project | form-aware `win_invite`: `cluster-invite --root-seed …/root.seed --bundle …/node-0.bundle` when `stats` reports a leader (paths via `WINSERVER_MAT`/`WINSERVER_MAT_IN`), plus a non-empty invite-file check |
| 8 | stand-in W5 host face: one-shot `nc`+fifo relay could not survive Docker Desktop's published-port probe churn (stuck accept, full backlog → 000) | concurrent forking perl relay (`.tmp/winserver-standin/relay.pl`) |
| 9 | `curl` to `host.docker.internal:<port>` from containers stalls on the AAAA record before the IPv4 fallback | harness probes use `curl -4` |

### 7.4 Product defects found (repro + evidence; found with Rust code off limits to the test agent, fixed in the follow-up batch)

**D1 — `flock-server device-add` prints the wrong `device_id`** (pre-existing committed code,
`app/flock-server/src/admin.rs`, the `AdminRequest::DeviceAdd` handler: prints
`VerifyingKey::from_bytes(&device.ed25519).as_bytes()` — the RAW ed25519 public key — while the
registry row is keyed by `DeviceId = SHA256(ed25519)` (`netstate.rs::register_device`,
`flock_protocol::session::DeviceId::from_ed25519`), which is what `/api/peers` rows and
`/api/peers/{device_id}/revoke` look up). Minimal repro (all against the staged exe's admin
endpoint, 2026-12-22):

```
$ dd if=/dev/urandom bs=32 count=1 of=ed.bin
$ flock-server device-add --user winbob --device-x <b64(x)> --device-ed <b64(ed.bin)>
device_id=5542b7dcbc560085c969766cfb749837eee8369227d3b70a54f53df5d9d78569   # = hex(ed.bin) verbatim
vip=100.64.0.15
$ sha256sum ed.bin -> ccc6153f374791b45f7cd8765c86b4a317d0cca02d306446e06239dc34328656
$ webui_login peers | grep 100.64.0.15
peers 100.64.0.15 ... device_id=ccc6153f374791b45f7cd8765c86b4a317d0cca02d306446e06239dc34328656 owner=winbob
$ peer-op revoke 5542b7dc…  -> status=404 code=not_found
$ peer-op revoke ccc6153f…  -> ok epoch=5
```

Impact: every scripted consumer of `device-add`'s printed id (the webui/peer-op revoke path,
audit greps) gets a 404; `winserver_assert.sh` WU5 derives `SHA256(ed)` itself as a workaround
(now redundant, kept — it is a correct cross-check of the printed id).

*Fixed (follow-up batch, 2026-12-22):* the registry key has one definition,
`netstate::registry_device_id(ed25519) = SHA256(ed25519)`, used by `register_device`,
`redeem_invite` and the DeviceAdd admin response. Unit tests:
`registry_device_id_is_what_revoke_accepts` (the raw key is rejected by `revoke`, the registry
id is accepted) and `device_ed25519_admission_check`. Measured against a
debug server built from the fixed tree: `device-add` → `device_id=3097e2de…315f`, equal to
`sha256(ed25519)` of the key passed in, and `flock-server revoke --device <that printed id>` →
`epoch=1` (the 404 is gone).

**D2 — `device-add` fails with `flock-server: early eof`** — root-caused and fixed (follow-up
batch). It was NOT a property of the degraded form: the DeviceAdd handler ran
`VerifyingKey::from_bytes(&device.ed25519).expect(..)`, and about half of all 32-byte strings
are not valid Ed25519 public keys (the test agent's random-key fixtures hit that half), so an
invalid key panicked the handler task and the connection closed without a response. The
handler now validates the key first and answers `device-ed is not a valid Ed25519 public key`
(a normal error reply, exit 2, no task panic; `device_add` rejects before anything is
registered). Before/after with random keys (40 `device-add` + 30 `invite` calls each):
pre-fix `device-add ok=15 early_eof=25` / `invite ok=30`; fixed
`device-add ok=17 early_eof=0 rejected_badkey=23` / `invite ok=30`. The same latent panic made
the Web UI regression's device fixture (`'B' × 32`, an invalid point) silently fall back to its
secondary path — the fixture now uses a valid key.

**D3 (observation, unchanged — documented degradation, no code change)** — the degraded-mode FIN cadence is harsher than the doc's "~6 s cycle":
most cycles FIN within milliseconds, usable windows ~1 per 25–35 s (§6). Documented harness
impact only (flock_retry).

**D4 — device↔device traffic is never relayed by the Windows server (kernel IP forwarding is
never enabled)** — found by elevated run 2 (08:18–08:24), fixed, and **confirmed by elevated
run 3** (the install row `IPv4 forwarding enabled on 'Flock VPN' PASS  Forwarding=Enabled
NlMtu=1280`; W4 iperf3 client↔client 107 Mbits/sec). Evidence (`winserver_assert.sh`, service
RUNNING, two container clients logged in): W2 — c1→100.64.0.1 3/3 and c2→100.64.0.1 3/3, but
**c1↔c2 0/3 in both directions (100% loss)**; W4 — iperf3 has no c1→c2 path. Every
server↔client row was green, so the loss was isolated to the client↔client hop.

Root cause (design §2.3): the data plane injects every inbound session packet into the server's
tun (`PeerRouter::serve_stream` → `kernel_tx.send(pkt)`) and the kernel-router task delivers
what the tun emits for a known session destination — a packet from c1 to c2 travels
c1 → server tun → **the host IP stack forwards it** → server tun → c2. That middle hop is
kernel IP forwarding. Windows ships with IPv4 forwarding disabled on every interface and
nothing in `flock-server` enabled it. The same dependency existed on Linux but was invisible:
every Linux test host (Docker, LXD) runs with `net.ipv4.ip_forward=1`.

Fix (follow-up batch, 2026-12-22):

- Windows: `route::enable_forwarding(alias)` (`GetIpInterfaceEntry` + `SetIpInterfaceEntry`,
  `ForwardingEnabled = true`, `SitePrefixLength = 0`), called by the data plane right after
  `dataplane up`; a failure only warns, with the manual equivalent in the text (elevated
  `netsh interface ipv4 set interface name="<tun>" forwarding=enabled`).
- Linux: the server reads `/proc/sys/net/ipv4/ip_forward` and warns when it is 0 (it never
  changes a host-wide sysctl itself); `deploy/systemd/flock-server.service` sets it in
  `ExecStartPre`; the requirement is documented (`README.md`, `service-install.md`,
  `server.example.toml`, design §2.3 / §7-M9).
- Harness: `winserver_assert.ps1 -Phase install` asserts
  `Get-NetIPInterface -InterfaceAlias <tun>`.Forwarding = Enabled (row `IPv4 forwarding
  enabled on '<tun>' (G3 relay)`).

Unit test: `enable_forwarding_unknown_adapter_fails_at_the_lookup` (the lookup failure path;
the privileged path needs a real adapter). Host gates on the fixed tree 324/0; the read half of
the API pair was probed non-elevated against the real adapters of this host (`GetIpInterfaceEntry`
returns NO_ERROR with sane rows), and the write sequence matches the documented contract
(Microsoft, `SetIpInterfaceEntry`: fetch with `GetIpInterfaceEntry`, modify, and for IPv4
"the SitePrefixLength member must be set to 0"). The mock rehearsal cannot exercise the fix (it
mocks no IP-interface API); the real confirmation is run 3 (the forwarding row + W4).

**D5 — the Windows server sends an ICMP redirect for every client↔client flow (hairpin
forwarding), which turns each client↔client `ping` into `+N errors`** — found by elevated run 3
(23:57–00:00), fixed, and **confirmed by elevated run 4** (the install row
`ICMP redirect suppression rule (G3 relay) PASS  enabled True, Outbound, Block, ICMPv4 type 5`;
W2 all four legs `3 transmitted, 3 received, 0% packet loss` with no `+N errors`, in the
single-server set and again in the dual set). Evidence at discovery:
W2 — c1→c2 and c2→c1 both `2 packets transmitted, 1 received, +2 errors, 50% packet loss,
time 1091ms`; W4 in the same run — iperf3 c1→c2 107 Mbits/sec. So the data path is sound and
only ICMP probes misreport: `ping` counts every ICMP error it receives for a probe as an
error and stops once received + errors reaches `-c`.

Root cause: forwarding a packet back out the interface it arrived on is what a router tells
the sender about (ICMP redirect). ~~Linux does not send them here~~ — **that claim, first
written here from "0 `+N errors` in the saved Linux e2e/m7 logs", was wrong** (correction of
2026-12-31 below). Windows sends them, and it offers **no send-side switch**:
`EnableICMPRedirect` / `netsh interface
ipv4 set global icmpredirects` / `Set-NetIPv4Protocol -IcmpRedirects` only decide whether
Windows *honours* received redirects ("whether to update the path cache in response to ICMP
redirect packets" — MSFT_NetIPv4Protocol). A Super User report of the same behaviour ("Windows
sends an ICMP redirect instead of forwarding" when forwarding back out the same interface)
confirms both facts, and its accepted answer is the firewall: outbound ICMPv4 type 5 can be
blocked, since the stack's own ICMP errors pass WFP's `FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4`.

Fix (harness-level, no data-plane change — kernel forwarding stays the relay, design §2.3):

- `deploy/windows-server-setup.ps1` step 5 adds the firewall rule **`Flock VPN (no ICMP
  redirect)`** — outbound, block, ICMPv4 type 5 — and records it in the provenance marker like
  the other rules (so the teardown / a re-run wipe removes it). Host-wide on purpose: the
  adapter does not exist yet when the rule is created (the service creates it at start), and
  an interface condition on the ICMP-error layer is not documented — either could make a
  scoped rule silently not apply. The cost is only that this machine stops sending redirects
  for its other interfaces while the server is installed.
- `winserver_assert.ps1 -Phase install`: the row `ICMP redirect suppression rule (G3 relay)`
  is green only for the exact shape (enabled, Outbound, Block, ICMPv4, type 5), read through
  `Get-NetFirewallPortFilter` inside a try/catch (a row must be able to FAIL, never crash the
  phase — the H1 lesson).
- The re-run wipe (`$flockRuleNames` in `winserver-elevated.ps1`) and the no-marker teardown
  fallback include the new rule name.
- `winserver_assert.sh` `ping_ok`: on a loss it now prints the non-reply lines of the ping
  output (the `From … Redirect …` lines are the direct evidence; run 3's log kept only the
  summary lines).

Not changed: `EnableICMPRedirect` is deliberately left alone (it is the receive side). The
acceptance row for D5 is W2 (c1↔c2 `0% packet loss` without `+N errors`) — green in run 4,
the only change since run 3 being that rule, so the firewall block does cover the stack's own
redirects. A user-space relay in the server for device↔device traffic would remove the
forwarding prerequisite and this rule on every OS; that remains a possible design
simplification, not a needed fix.

**Correction of 2026-12-31 — Linux sends the redirects too.** The "Linux does not" claim
above rested on the absence of `+N errors` in the saved Linux pings, which was evidence about
those pings only: the Linux stack rate-limits its redirects (about one per flow per
interval), and in the e2e/m7 runs the measured pings were never a flow's first packets.
Measured on a Linux server (Frp mode in a container, two Linux container clients, a real
public frp relay in between): every fresh c1→c2 `ping` read
`From 100.64.0.1 icmp_seq=2 Redirect Host(New nexthop: 100.64.0.3)`. Controlled experiment on
that server: `net.ipv4.conf.tun0.send_redirects=0` alone — the redirects did not change;
`net.ipv4.conf.all.send_redirects=0` as well (the new tun inheriting `default=0`) — 3/3,
0% loss, no redirect line, both directions. That is the kernel's rule: `IN_DEV_TX_REDIRECTS`
is `IN_DEV_ORCONF(..., SEND_REDIRECTS)` = `all || device`
(include/linux/inetdevice.h). Fix: the Linux data plane clears `send_redirects` on `all` and
on the tun at data-plane-up (`route::disable_send_redirects`, non-fatal — `/proc/sys` is
read-only in unprivileged containers, where the `sysctls` of every deploy compose file with a
server backstop it). `all` is namespace-wide, so a Linux host running the server stops
sending redirects for its other interfaces too — the same trade-off as the Windows rule.
Verified the same day with the image rebuilt from that tree (table in
docs/manual/multinode-test.md §5): a privileged container without any compose sysctl — `all`
and `tun0` read 0, written by the server, no warning, client↔client 5/5 + 5/5 with no redirect
line; an unprivileged container without the backstop — exactly that warning, and `Redirect
Host` + `+N errors` on every fresh client↔client ping; the compose service with the backstop —
0/0/0 and 6/6 + 6/6.

### 7.5 The one command for the user (elevated one-shot)

```powershell
powershell -ExecutionPolicy Bypass -File deploy\winserver-elevated.ps1
```

One UAC prompt - requested only after the non-privileged prerequisites are green (script
parse, staged exe + wintun.dll, the three images, Git Bash, docker, the phase-5 inputs). Then
phases 0-5 run guarded and phase 6 prints the consolidated `Phase Result Reason` table, which
is written to `.tmp\winserver-elevated-report.txt` and appended to this file on **every**
outcome (the mesh and dual bash outputs land in `.tmp\winserver-elevated-mesh.log` /
`-dual.log`, the install and teardown phases transcript to
`.tmp\winserver-elevated-{install,teardown}-transcript.txt`). The exit code reaches the
launching shell: 0 = every executed phase passed, 1 = a FAIL, 3 = elevation refused. Duration
4 min 39 s measured (run 4 on the reference host, all five phases); under 15 minutes is the
normal expectation, 25 the budget for a slow machine.

- On success the table ends with:

```
phase-1-install                        PASS service installed+started, host-side checks green (transcript: ...)
phase-2-mesh                           PASS W1-W8 mesh set green (exit 0; log: ...)
phase-3-dual                           PASS 2-voter raft: enroll + [sync] + cluster-bootstrap ok; dual W1-W8 green (...)
phase-4-teardown                       PASS service stop/restart/stop/uninstall + firewall/event-log residue cleanup green (...)
phase-4-compose-down                   PASS flock-winserver compose projects down (-v)
phase-5-client                         PASS m2 restarted with a data plane ('dataplane up'); Windows client adapter/VIP/route/pings green (...)
Flock VPN Windows server one-shot run - <stamp> - verdict: ALL GREEN
```

- On failure: the failing phase's `FAIL <reason>` row + `[fail] run aborted: <message>`; the
  teardown and the m2 restart still run (`finally`), the table ends with `verdict: N FAIL`
  (one row per failed phase) and the exit code is 1. A phase-5 failure leaves the user's m2
  server running (the data-plane form when it came up, otherwise the plain form).
- Re-run: the install dir carries a provenance marker once this script created it; a re-run
  wipes it (service, firewall rules and event-log source a failed teardown left included),
  so the second attempt starts from the same clean state as the first. An install dir
  WITHOUT the marker is refused (it may be a real deployment). The run also refuses while
  the harness stand-in container `flock-winserver-standin` is up (it owns host 9443).
- `-NoElevate` (non-privileged): only the prerequisite block plus the m2/stand-in notes and
  the skipped-phase rows; exit 0 = green. Measured 2026-12-22 05:50: ALL GREEN (14 PASS,
  1 INFO, 6 SKIP) - the 05:50 evidence block of this file.
- The scripts' privileged control flow itself is exercised non-elevated by
  `deploy/winserver-rehearsal.ps1` (§7.6); what only this elevated run can show is the real
  service, adapter, firewall, event log and the daemon/adapter checks.

### 7.6 Harness rehearsal (non-elevated, mocked privileged surfaces) - VALIDATES THE SCRIPTS, NOT THE WINDOWS SERVER

> **This section is a control-flow rehearsal of the harness scripts.** The "service", "adapter",
> "firewall rules", "event log", "docker" and "Git Bash" behind it are in-process mocks backed by
> marker files under `.tmp/winserver-rehearsal/` (git-ignored). No Windows service, firewall rule,
> event-log source, network adapter, `C:\ProgramData\FlockVPN` or docker resource was touched
> (the session shadows `powershell`/`sc.exe`/`docker`/service+network cmdlets with functions and
> holds a `Start-Process` guard that would abort on any UAC self-elevation attempt). It proves
> that the privileged code paths of `deploy/winserver-elevated.ps1`,
> `deploy/winserver_assert.ps1` and `deploy/windows-server-setup.ps1` execute correctly on a
> fresh machine shape and on every failure shape - it says NOTHING about the Windows server's
> real behaviour; that evidence only exists via §2-§5 and the real elevated run of §7.5.

How it works: `deploy/winserver-rehearsal.ps1` (one `powershell -NoProfile -ExecutionPolicy
Bypass -File` process) dot-sources `deploy/winserver-rehearsal-mocks.ps1`, generates sandbox
copies of the launcher + setup script with ASSERTED textual substitutions (forced-admin
`-or $true`, sandbox install dir, sandboxed report/record/transcript/log paths, stub bash, sandbox
cluster-material dir - each substitution must match exactly once or the driver refuses to run),
and invokes everything in process. `winserver_assert.ps1` itself is used verbatim (the mock
`powershell` router injects `-NoElevate`, which only skips the UAC prompt). The `flock-server.exe`
in the sandbox install dir is a compiled C# stub emulating the real CLI contract (init-cluster
first-time-only, enroll, idempotent cluster-bootstrap, install/uninstall markers, exit codes read
from `app/flock-server/src/main.rs` + `install.rs`, read only); every call, docker argv and bash
environment variable is recorded and dumped into `.tmp/winserver-rehearsal/rehearsal-report.txt`.

Scenario matrix (2026-12-22, all 12/12 matched expectations; exit codes as designed):

| Scenario | Forced shape | Expected | Actual |
|---|---|---|---|
| S1 happy path | none | ALL GREEN, exit 0, artifacts in the sandbox only, full docker/bash/exe call order | ALL GREEN, exit 0, contract matched |
| S1b re-run of S1 without cleanup | leftovers from S1 | wipe path (uninstall before init-cluster), ALL GREEN again | ALL GREEN, exit 0 |
| S2 mesh bash failure + phase-5 client failure (m2 data-plane form up) | stub bash FAIL W2 in single-project mesh; windows-verify forced rc 1 | phase-2 + phase-5 FAIL, teardown/compose-down PASS, m2-restore PASS "(the data-plane form)", NO plain m2 `up -d` argv, exit 1 | "2 FAIL", exit 1, fallback took the data-plane branch |
| S2b phase-5 restart failure, no container up | data-plane `up -d` forced rc 1 | m2-restore PASS "(plain form)" + plain `compose -f m2-direct.yml up -d` argv, exit 1 | "1 FAIL", exit 1, plain restore ran |
| S3 install failure | stub `install` exit 1 | phase-1 FAIL, teardown skips the cycle ("not installed"), residue cleanup only, exit 1 | "1 FAIL", exit 1 |
| S4 re-run after a failed teardown | install dir + provenance marker + "still installed" service + leftover rules + event source | wipe path: uninstall via the existing exe, rules + source removed, dir wiped, then ALL GREEN | ALL GREEN, exit 0 |
| S5 foreign install dir | install dir WITHOUT the marker | clear refusal in phase 1, nothing installed, m2 restarted, exit 1 | refusal + "1 FAIL", exit 1 (phase 4 records SKIP "never staged an install") |
| S6 harness stand-in container "running" | docker mock `ps` returns an id | phase-0 refusal (stand-in owns 9443), m2 never stopped, exit 1 | refusal + "1 FAIL", exit 1 |
| S7 precheck failure | staged-release dir empty | `pre:*` FAIL rows, nothing touched (no install dir), exit 1 | "2 FAIL", exit 1, install dir never created |
| S8 `-NoElevate` green form | `-NoElevate` | 6 SKIP rows, no privileged phase ran, ALL GREEN, exit 0 | ALL GREEN, exit 0 |
| S8b `-NoElevate` precheck failure | `-NoElevate` + empty stage dir | `noelevate` FAIL row, exit 1 | "3 FAIL", exit 1 |
| S9 direct `winserver_assert.ps1 -Phase teardown -NoElevate`, nothing installed | seeded exe+cfg, no service | stop/restart/uninstall cycle skipped, residue checks green, exit 0 (real Start/Stop-Transcript) | exit 0 |

The S1 call order (from the recorded argv, now the checked interface contract): pre-phase
`images -q` x3 + `info` -> phase 0 stand-in `ps` + dual/single `compose down -v` + m2 `stop` ->
mesh clients `compose up -d` -> `MODE=mesh` bash (cwd = repo root, `COMPOSE_PROJ` unset) ->
dual `compose up -d` (operator materializes root.seed + node bundles) -> host enroll -> raft rule
-> service stop/start -> peer enroll via `compose exec -T serverpeer` -> `cluster-bootstrap` ->
`COMPOSE_PROJ=flock-winserver-dual MODE=mesh` bash -> teardown (stop/restart/stop/uninstall +
residue) -> dual+single `compose down -v` -> m2 `up -d` with the data-plane override ->
`logs --tail 5 server` (dataplane wait) -> windows-verify.

Harness defects the rehearsal caught (both fixed; control-flow only, zero assertion weakened):

| # | Defect | Evidence | Fix |
|---|---|---|---|
| 1 | `winserver_assert.ps1` checked `server.toml` before the install phase's own `windows-server-setup.ps1` step - which is what WRITES the config. The one-shot's normal fresh install dir (exe + wintun staged, no config yet) always died: phase 1 exit 2, "server.toml not found" | S1 before the fix: phase-1 FAIL "winserver_assert.ps1 -Phase install exited 2" | cfg required up front only for `-Phase teardown`; the install phase re-derives `tun_name` from the config right after the setup step |
| 2 | `winserver-elevated.ps1` phase 6 added `+1` to the verdict for every aborted run, but every abort is the rethrow of a phase whose catch already recorded a FAIL row - the same failure was counted twice | S2 (2 failed phases) printed "3 FAIL"; S7 (3 failed rows) printed "4 FAIL" | count the FAIL rows; a defensive `+1` only for an abort that recorded no row |

Not counted as a defect: an abort before anything was staged (S5/S6/S7 shapes) records an explicit
`phase-4-teardown SKIP "nothing to tear down - this run never staged an install"` instead of running
the teardown assert - nothing of the harness exists to remove, and the row says so.

Non-privilege-surface learnings that shaped the mock layer (recorded so the next harness author
does not rediscover them): PowerShell array splatting is POSITIONAL only (`& file @('-Name','x')`
binds '-Name' as the first positional value - named arguments need a hashtable splat, and the
splat must be a plain VARIABLE, not `@(...)`); a bare `return $list` in a helper unrolls the List
into a fixed-size object[] (use `return ,$list`); host-rendered capture of redirected output wraps
at the console width, so log assertions must flatten whitespace first.

### 7.7 Elevated runs record (2026-12-22/23, the user at the screen — one UAC prompt per launch)

Four launches were approved at the UAC prompt (one request in between was not confirmed
and ran nothing); each appended its verdict block to the end of this file. Machine state after
each: no service, 0 firewall rules (the provenance-marked install dir
`C:\ProgramData\FlockVPN\server` stays for the re-run wipe), the user's m2 container back up.

| Run | Window | Verdict | What it proved | What it found |
|---|---|---|---|---|
| 1 | 12-22 08:12:49–08:13:47 | 1 FAIL (phase 1) | nothing yet — the install assert crashed while reading an Event Log entry | harness defect H1 (below); the product itself was healthy: the teardown that always ran in `finally` passed the full stop/restart/stop/uninstall cycle, and phase 5 passed (Windows client adapter/VIP/route/pings against the m2 server) |
| 2 | 08:18–08:24 | 1 FAIL (phase 2) | G4 all green, G6 green, install-phase rows green (service, adapter, VIP, route, ACL, firewall, Event Log); W1/W3/W5/W6/W7 green; teardown + phase 5 green again | **D4** (W2 client↔client 100% loss, W4) — a real product gap the mock rehearsal could not see |
| 3 | 12-22 23:57:53–12-23 00:00:45 | 1 FAIL (phase 2) | **D4 fixed**: `Forwarding=Enabled NlMtu=1280` on the adapter (the service set it), W4 iperf3 client↔client 107 Mbits/sec — hairpin forwarding on a wintun adapter works; W1/W3/W4/W5/W6/W7 green; install rows, teardown, phase 5 green again | **D5** (W2 `+2 errors` both ways = ICMP redirects from the Windows stack); H3 (below): the log kept only ping's summary lines |
| 4 | 12-23 00:34:29–00:39:08 | **ALL GREEN** (exit 0) | **everything in §2–§5 on the real Windows node**: install rows green incl. `Forwarding=Enabled NlMtu=1280` and the ICMP-redirect rule (`enabled True, Outbound, Block, ICMPv4 type 5`); W1–W7 green (W2 all four legs 3/3 0% loss, no `+N errors`; W4 113 Mbits/sec); **the dual phase for the first time** — host enroll, `[sync]` + raft rule, service restart, peer enroll, `cluster-bootstrap`, then W1–W8 green (`PASS=8 FAIL=0`: leader=2 epoch=1 on both nodes, client-2 re-pinned onto the peer, c1↔c2 across servers 3/3 both ways); teardown green (0.9 s stop, four rules + event source removed); phase 5 green (Windows client via m2) | nothing — first run with no defect to record |

Harness defects the real elevated run exposed (all fixed; no assertion weakened):

| # | Defect | Evidence | Fix |
|---|---|---|---|
| H1 | The Event Log check read `$event.Message`, but a source registered without a message DLL yields events whose `.Message` is `$null`; the transcript formatting then threw and the install phase exited 1 with every product check green | run 1 install transcript: the exception after the green rows; a non-elevated XPath query confirmed the 6 real entries carry their text in `Properties[0].Value` | read the insertion strings when `.Message` is empty; unit of the row unchanged |
| H2 | `sc qfailure` prints the localized action name on a zh-CN console (the localized word for "restart"), so the English `RESTART` grep matched nothing; the start type was read from `sc qc` text | reviewer finding before run 1; confirmed by the real `sc` output | decode the registry `FailureActions` blob ((type, delay) pairs at offset 16) and the `Start` value directly |
| H3 | `ping_ok` printed only the `packet loss` summary line, so the one direct evidence of what came back for a failed leg (the `From … Redirect …` lines) was discarded | run 3 mesh log: `2 packets transmitted, 1 received, +2 errors` and nothing else; the diagnosis had to be reconstructed from `ping`'s counting rule + W4 + outside sources | on a loss, print every non-reply line of the ping output |

A launch requested at 08:32 (right after the D4 fix was staged) was not confirmed at the UAC
prompt (exit 3, "operation cancelled by the user") — nothing ran, the machine was not touched.
Run 3 is the re-launch once the user was back. The one-shot is only ever launched when the user
says they are at the screen (no automatic re-prompt).

After run 4 nothing of the elevated acceptance set is open: D4 (kernel forwarding) and D5 (ICMP
redirects) are fixed and each confirmed by the run after its fix, and the dual phase (G5) has
run once on the real Windows node. Run 4 is the reproducible shape — under 5 minutes end to
end on this host (the 15–25 minutes §7.5 quotes is the conservative estimate for a slower
machine) — and is the command to repeat after any change to the server data plane,
the service integration or the install scripts. What this record still does not cover: the
frp listener mode on Windows (unverified by design, §2.1 of service-install.md), a real
second Windows server as the Raft peer (the peer here is a Linux container), and revocation
timing measured on the peer node (the §4 caveat).

### Evidence: one-shot -NoElevate prechecks, non-privileged (deploy/winserver-elevated.ps1, 2026-12-22 05:50:08)

```text
Flock VPN Windows server one-shot run - 2026-12-22 05:50:08 - verdict: ALL GREEN

parse:winserver-elevated.ps1         PASS 0 parse error(s)
parse:winserver_assert.ps1           PASS 0 parse error(s)
parse:windows-server-setup.ps1       PASS 0 parse error(s)
parse:windows-verify.ps1             PASS 0 parse error(s)
pre:staged flock-server.exe          PASS E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe
pre:staged wintun.dll                PASS E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll
pre:image flock/client:winserver     PASS present
pre:image flock/server:winserver-peer PASS present
pre:image flock/server:m2-direct     PASS present
pre:git-bash                         PASS C:\Program Files\Git\bin\bash.exe
pre:m2-data-plane-override           PASS E:\Works\ChmlVPN\.tmp\m2-host-verify.override.yml
pre:host-join-config                 PASS E:\Works\ChmlVPN\.tmp\host-join5\client.toml
pre:docker                           PASS docker info ok
m2-container                         PASS flock-m2-direct-server-1 running
stand-in                             INFO not running (expected)
phase-0-stop-m2                      SKIP privileged run only
phase-1-install                      SKIP privileged run only
phase-2-mesh                         SKIP privileged run only
phase-3-dual                         SKIP privileged run only
phase-4-teardown                     SKIP privileged run only
phase-5-client                       SKIP privileged run only

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
Mesh log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log
Dual log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log
```


### Evidence: one-shot elevated run (deploy/winserver-elevated.ps1, 2026-12-22 08:13:44)

```text
Flock VPN Windows server one-shot run - 2026-12-22 08:13:44 - verdict: 1 FAIL

parse:winserver-elevated.ps1         PASS 0 parse error(s)
parse:winserver_assert.ps1           PASS 0 parse error(s)
parse:windows-server-setup.ps1       PASS 0 parse error(s)
parse:windows-verify.ps1             PASS 0 parse error(s)
pre:staged flock-server.exe          PASS E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe
pre:staged wintun.dll                PASS E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll
pre:image flock/client:winserver     PASS present
pre:image flock/server:winserver-peer PASS present
pre:image flock/server:m2-direct     PASS present
pre:git-bash                         PASS C:\Program Files\Git\bin\bash.exe
pre:m2-data-plane-override           PASS E:\Works\ChmlVPN\.tmp\m2-host-verify.override.yml
pre:host-join-config                 PASS E:\Works\ChmlVPN\.tmp\host-join5\client.toml
pre:docker                           PASS docker info ok
phase-0-stop-m2                      PASS harness compose projects reset; m2-direct stopped (host 9443/9444 freed for the Windows service)
phase-1-install                      FAIL winserver_assert.ps1 -Phase install exited 1 (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt)
phase-4-teardown                     PASS service stop/restart/stop/uninstall + firewall/event-log residue cleanup green (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt)
phase-4-compose-down                 PASS flock-winserver compose projects down (-v)
phase-5-client                       PASS m2 restarted with a data plane ('dataplane up'); Windows client adapter/VIP/route/pings green (daemon auto-stopped)

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
Mesh log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log
Dual log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log
```


### Evidence: one-shot elevated run (deploy/winserver-elevated.ps1, 2026-12-22 08:23:52)

```text
Flock VPN Windows server one-shot run - 2026-12-22 08:23:52 - verdict: 1 FAIL

parse:winserver-elevated.ps1         PASS 0 parse error(s)
parse:winserver_assert.ps1           PASS 0 parse error(s)
parse:windows-server-setup.ps1       PASS 0 parse error(s)
parse:windows-verify.ps1             PASS 0 parse error(s)
pre:staged flock-server.exe          PASS E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe
pre:staged wintun.dll                PASS E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll
pre:image flock/client:winserver     PASS present
pre:image flock/server:winserver-peer PASS present
pre:image flock/server:m2-direct     PASS present
pre:git-bash                         PASS C:\Program Files\Git\bin\bash.exe
pre:m2-data-plane-override           PASS E:\Works\ChmlVPN\.tmp\m2-host-verify.override.yml
pre:host-join-config                 PASS E:\Works\ChmlVPN\.tmp\host-join5\client.toml
pre:docker                           PASS docker info ok
phase-0-stop-m2                      PASS harness compose projects reset; m2-direct stopped (host 9443/9444 freed for the Windows service)
phase-1-install                      PASS service installed+started, host-side checks green (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt)
phase-2-mesh                         FAIL MODE=mesh winserver_assert.sh exited 1 (log: E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log)
phase-4-teardown                     PASS service stop/restart/stop/uninstall + firewall/event-log residue cleanup green (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt)
phase-4-compose-down                 PASS flock-winserver compose projects down (-v)
phase-5-client                       PASS m2 restarted with a data plane ('dataplane up'); Windows client adapter/VIP/route/pings green (daemon auto-stopped)

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
Mesh log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log
Dual log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log
```


### Evidence: one-shot -NoElevate prechecks (non-privileged) (deploy/winserver-elevated.ps1, 2026-12-22 08:48:25)

```text
Flock VPN Windows server one-shot run - 2026-12-22 08:48:25 - verdict: ALL GREEN

parse:winserver-elevated.ps1         PASS 0 parse error(s)
parse:winserver_assert.ps1           PASS 0 parse error(s)
parse:windows-server-setup.ps1       PASS 0 parse error(s)
parse:windows-verify.ps1             PASS 0 parse error(s)
pre:staged flock-server.exe          PASS E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe
pre:staged wintun.dll                PASS E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll
pre:image flock/client:winserver     PASS present
pre:image flock/server:winserver-peer PASS present
pre:image flock/server:m2-direct     PASS present
pre:git-bash                         PASS C:\Program Files\Git\bin\bash.exe
pre:m2-data-plane-override           PASS E:\Works\ChmlVPN\.tmp\m2-host-verify.override.yml
pre:host-join-config                 PASS E:\Works\ChmlVPN\.tmp\host-join5\client.toml
pre:docker                           PASS docker info ok
m2-container                         PASS flock-m2-direct-server-1 running
stand-in                             INFO not running (expected)
phase-0-stop-m2                      SKIP privileged run only
phase-1-install                      SKIP privileged run only
phase-2-mesh                         SKIP privileged run only
phase-3-dual                         SKIP privileged run only
phase-4-teardown                     SKIP privileged run only
phase-5-client                       SKIP privileged run only

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
Mesh log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log
Dual log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log
```


### Evidence: one-shot elevated run (deploy/winserver-elevated.ps1, 2026-12-23 00:00:14)

```text
Flock VPN Windows server one-shot run - 2026-12-23 00:00:14 - verdict: 1 FAIL

parse:winserver-elevated.ps1         PASS 0 parse error(s)
parse:winserver_assert.ps1           PASS 0 parse error(s)
parse:windows-server-setup.ps1       PASS 0 parse error(s)
parse:windows-verify.ps1             PASS 0 parse error(s)
pre:staged flock-server.exe          PASS E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe
pre:staged wintun.dll                PASS E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll
pre:image flock/client:winserver     PASS present
pre:image flock/server:winserver-peer PASS present
pre:image flock/server:m2-direct     PASS present
pre:git-bash                         PASS C:\Program Files\Git\bin\bash.exe
pre:m2-data-plane-override           PASS E:\Works\ChmlVPN\.tmp\m2-host-verify.override.yml
pre:host-join-config                 PASS E:\Works\ChmlVPN\.tmp\host-join5\client.toml
pre:docker                           PASS docker info ok
phase-0-stop-m2                      PASS harness compose projects reset; m2-direct stopped (host 9443/9444 freed for the Windows service)
phase-1-install                      PASS service installed+started, host-side checks green (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt)
phase-2-mesh                         FAIL MODE=mesh winserver_assert.sh exited 1 (log: E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log)
phase-4-teardown                     PASS service stop/restart/stop/uninstall + firewall/event-log residue cleanup green (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt)
phase-4-compose-down                 PASS flock-winserver compose projects down (-v)
phase-5-client                       PASS m2 restarted with a data plane ('dataplane up'); Windows client adapter/VIP/route/pings green (daemon auto-stopped)

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
Mesh log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log
Dual log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log
```


### Evidence: one-shot -NoElevate prechecks (non-privileged) (deploy/winserver-elevated.ps1, 2026-12-23 00:22:12)

```text
Flock VPN Windows server one-shot run - 2026-12-23 00:22:12 - verdict: ALL GREEN

parse:winserver-elevated.ps1         PASS 0 parse error(s)
parse:winserver_assert.ps1           PASS 0 parse error(s)
parse:windows-server-setup.ps1       PASS 0 parse error(s)
parse:windows-verify.ps1             PASS 0 parse error(s)
pre:staged flock-server.exe          PASS E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe
pre:staged wintun.dll                PASS E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll
pre:image flock/client:winserver     PASS present
pre:image flock/server:winserver-peer PASS present
pre:image flock/server:m2-direct     PASS present
pre:git-bash                         PASS C:\Program Files\Git\bin\bash.exe
pre:m2-data-plane-override           PASS E:\Works\ChmlVPN\.tmp\m2-host-verify.override.yml
pre:host-join-config                 PASS E:\Works\ChmlVPN\.tmp\host-join5\client.toml
pre:docker                           PASS docker info ok
m2-container                         PASS flock-m2-direct-server-1 running
stand-in                             INFO not running (expected)
phase-0-stop-m2                      SKIP privileged run only
phase-1-install                      SKIP privileged run only
phase-2-mesh                         SKIP privileged run only
phase-3-dual                         SKIP privileged run only
phase-4-teardown                     SKIP privileged run only
phase-5-client                       SKIP privileged run only

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
Mesh log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log
Dual log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log
```


### Evidence: one-shot elevated run (deploy/winserver-elevated.ps1, 2026-12-23 00:38:37)

```text
Flock VPN Windows server one-shot run - 2026-12-23 00:38:37 - verdict: ALL GREEN

parse:winserver-elevated.ps1         PASS 0 parse error(s)
parse:winserver_assert.ps1           PASS 0 parse error(s)
parse:windows-server-setup.ps1       PASS 0 parse error(s)
parse:windows-verify.ps1             PASS 0 parse error(s)
pre:staged flock-server.exe          PASS E:\Works\ChmlVPN\.tmp\winserver-stage\flock-server.exe
pre:staged wintun.dll                PASS E:\Works\ChmlVPN\.tmp\winserver-stage\wintun.dll
pre:image flock/client:winserver     PASS present
pre:image flock/server:winserver-peer PASS present
pre:image flock/server:m2-direct     PASS present
pre:git-bash                         PASS C:\Program Files\Git\bin\bash.exe
pre:m2-data-plane-override           PASS E:\Works\ChmlVPN\.tmp\m2-host-verify.override.yml
pre:host-join-config                 PASS E:\Works\ChmlVPN\.tmp\host-join5\client.toml
pre:docker                           PASS docker info ok
phase-0-stop-m2                      PASS harness compose projects reset; m2-direct stopped (host 9443/9444 freed for the Windows service)
phase-1-install                      PASS service installed+started, host-side checks green (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt)
phase-2-mesh                         PASS W1-W8 mesh set green (exit 0; log: E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log)
phase-3-dual                         PASS 2-voter raft: enroll + [sync] + cluster-bootstrap ok; dual W1-W8 green (leader/epoch agree, cross-server forwarding; log: E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log)
phase-run                            PASS install/mesh/dual complete
phase-4-teardown                     PASS service stop/restart/stop/uninstall + firewall/event-log residue cleanup green (transcript: E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt)
phase-4-compose-down                 PASS flock-winserver compose projects down (-v)
phase-5-client                       PASS m2 restarted with a data plane ('dataplane up'); Windows client adapter/VIP/route/pings green (daemon auto-stopped)

Transcripts: E:\Works\ChmlVPN\.tmp\winserver-elevated-install-transcript.txt / E:\Works\ChmlVPN\.tmp\winserver-elevated-teardown-transcript.txt
Mesh log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-mesh.log
Dual log:    E:\Works\ChmlVPN\.tmp\winserver-elevated-dual.log
```


