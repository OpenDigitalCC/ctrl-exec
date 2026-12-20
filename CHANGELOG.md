# Changelog

High-level release history for ctrl-exec. This is a summary extract — full
detail lives in the git log; each entry is anchored to the commit ref (or the
release commit) it lands at, not a date. Bullets mark what was **added**,
**changed**, or **removed** at the level of the area touched.

## 0.14.33 — script arguments that are not ASCII reach the script unchanged

Upgrading from 0.14.32: nothing to do if your script arguments are ASCII. If you pass other characters on the `ced run` command line to agents that use the executor, upgrade the dispatcher and those agents together: those arguments arrived correctly before, and arrive changed while only one side is upgraded.

- **Fixed** a script argument with a character outside ASCII (`café.bin`) reached the script changed, or the run failed, when it was sent through the API to an agent that uses the executor, and reached it changed when it was given on the `ced run` command line to an agent that does not. The script now gets the argument's UTF-8 bytes in every case, sync and async. (T-174)
- **Fixed** the auth hook's `ENVEXEC_ARGS_JSON` (and the JSON on its stdin) held such an argument from the `ced run` command line encoded twice; it now decodes to the argument. `ENVEXEC_ARGS` is UTF-8. (T-174)
- **Changed** `ced run` refuses a script argument that is not valid UTF-8 (`script argument N is not valid UTF-8 text`): the request carries JSON strings. (T-174)

## 0.14.32 — a reload during start-up can no longer end the agent; ping reports the certificate it serves

Upgrading from 0.14.31: nothing to do.

- **Fixed** an agent's `/ping` reported the expiry of `/etc/ctrl-exec-agent/agent.crt`, whatever `cert` agent.conf names: an agent whose certificate lives elsewhere reported `unknown`, or another certificate's expiry, and the dispatcher recorded that. It now reports the expiry of the certificate it serves. (T-166)
- **Changed** internal: every default path in the modules and scripts is built from `Exec::Paths`. Every test loads `t/lib/NoHostPaths.pm` first, which makes each default a tripwire: a test (or a program it starts) that uses an installed path fails, on any host, whether the path exists there or not; its log goes to `/dev/null` rather than syslog. The tests it caught use their own config or a temp root; one ran the host's installed `ctrl-exec-agent` and `ctrl-exec-dispatcher` `doctor` (`t/doctor-install-hooks.t`). See DEVELOPER.md, *Test Guard*. (T-166)
- **Fixed** a reload (SIGHUP) that came while the agent was starting could end it: the reload ran inside the signal handler, wherever the signal found the agent, and could free the values of the statement it interrupted (`Bizarre copy of HASH in list assignment at IO/Socket.pm`), so the agent died before it served. A HUP now only marks a reload as due; the agent applies it between connections, within a second of the signal, and a HUP during start-up as one reload once it serves. (T-167)
- **Changed** internal: the agent test rig (`t/lib/AgentRig.pm`) holds its port for its whole life (a bound socket that never listens), so no other connection on the host can take it between two agents the rig starts. `t/agent-early-hup.t` reports an agent that ends with its wait status and log and counts it as not alive (it reaped the agent twice and read a dead one as alive), waits up to 120 seconds on each start-up and reload, and checks a HUP held into start-up is applied after the agent serves. (T-167)

## 0.14.31 — the registry is read through a checked cache; doctor names records it cannot read

Upgrading from 0.14.30: nothing to do.

- **Changed** `list_agents`, every-agent discovery and `/openapi-live.json` read the agent registry through a cache held by the process and checked against the disk on every call: the directory is read each time, and a record is read again when its file's inode, size or times change, or when it was read within 2 seconds of its last change; no record older than its file is returned. The API server fills the cache in its parent, so a request's child reads only the records that changed. With 10,000 agents (`tools/registry-bench.pl`) the registry part of discovery takes about 230-300 ms, from about 410-450 ms; a second `list_agents` in one process about 170 ms, from about 290 ms. (T-025)
- **Added** `doctor` reports agent records that cannot be read as JSON (`registry-unreadable-records`, a note, naming the files): such a record is skipped by every command, as before, and its agent is not reached. (T-025)
- **Changed** internal: the logic of `ctrl-exec-dispatcher` `maintain`, `pairing-mode`, `wait`, `serial-status` and some helpers moved from the script into `Exec::Maintain`, `Exec::Pairing::Listener`, `Exec::RunStore`, `Exec::Rotation`, `Exec::CertInfo` and `Exec::Pairing`; output, exit codes and logs are unchanged. (T-033)

## 0.14.30 — a rotation keeps every certificate an agent still pins; a stopped pairing listener ends the requests waiting on it

Upgrading from 0.14.29: nothing to do on one dispatcher; the `.prev` pair a rotation kept is renamed to `<cert>.<serial>` by the first rotation step 0.14.30 runs. With several instances of one dispatcher (HIGH-AVAILABILITY.md), upgrade them together: a 0.14.29 instance does not find a pair kept under its serial's name.

- **Fixed** a pairing request waiting for approval when the pairing listener stops (`pairing-mode stop`, the timeout, Ctrl-C or `quit`, a TERM to the listener) is denied at once: the waiting agent is told `pairing listener stopped` (`request-pairing` ends with `Pairing failed: pairing listener stopped`), the request is no longer pending, and its handler process exits; the listener sends TERM to its handlers and waits for them (at most about 3 seconds) before it returns. Before, the handler kept running, and the agent kept waiting, until the request's own 10-minute timeout. Logged `ACTION=pair-deny REASON=listener-stopped`. An approval already written when the listener stops is still delivered. (T-163)
- **Fixed** an agent paired (or moved) between two rotations of the dispatcher certificate and offline across the second refused the dispatcher when it came back (`forbidden: serial mismatch`; `doctor`: `agent-missed-rotation`) and had to be paired again: a rotation kept only the pair before it (`.prev`). Every pair a rotation replaces is now kept beside the served one as `<cert>.<serial>` and `<key>.<serial>` (`dispatcher-mldsa.crt.<serial>` for ML-DSA; the served pair's mode and owner) while a registered agent pins its serial (registry `dispatcher_serial`, or `key_change_serial` for a staged key change), and the broadcast reaches each pending agent with the pair of the serial it pins, then sends it the current serial. A kept pair is deleted (`ACTION=kept-pair-delete`) once no registered agent pins it: each has taken the current serial, gone `stale` at the end of the overlap window, or been removed; never while one is `pending`. An agent whose pinned serial is not recorded is reached with the previous pair, as before. RSA and ML-DSA alike. (T-165)
- **Changed** the previous pair is no longer kept to the end of the overlap window when no agent pins it: once every agent has taken the new serial it is deleted. `retire_previous_serial` no longer deletes a `.prev` pair (it removes the old serial from the agents, as before). (T-165)
- **Added** `doctor` lists the kept pairs (`kept-pairs`, a note: count, serials and the agents that pin each) and reports a kept pair past its own notAfter, which can no longer reach the agents that pin it (`kept-pair-expired`, a problem, with the re-pair fix). (T-165)
- **Fixed** `serial-status` listed every agent under the ML-DSA rotation once one was on record, with the ML-DSA serial, also agents back on RSA (seen after a rollback from `ml-dsa` to `rsa`: `unknown` and the ML-DSA serial). Each agent is now listed under the rotation of its own recorded algorithm: RSA agents with the RSA rotation's state (or `No rotation has been performed.`), ML-DSA agents with the ML-DSA one's (or `No ML-DSA rotation has been performed.`). `--json` gains `algorithms`, keyed `rsa` and `ml-dsa`, each `{ state, agents }` (`state`, `mldsa_state` and `agents` stay). Adopting a key change records the serial it delivered as the agent's `dispatcher_serial`, `current` when it is the serial presented, so the agent shows the serial it pins on its new algorithm. (T-165)

## 0.14.29 — a rotation no longer strands an agent between a key change and its adoption

**Do not use 0.14.28 with `cert_algorithm = ml-dsa`.** On 0.14.28 a rotation of the dispatcher certificate between the delivery of a key change and the agent's adoption of it (at once when `cert_days` is at or below `cert_renewal_days`, as on a lab dispatcher) left the agent pinned to a serial the dispatcher no longer presents: every request failed with `forbidden: serial mismatch`. Upgrading from 0.14.28: upgrade the dispatcher before turning `cert_algorithm = ml-dsa` on (or back to `rsa`). An agent already stranded by 0.14.28 is reported by `doctor` (`agent-serial-mismatch`); pair it again (`request-pairing --rekey`, approve) and restart it (`sudo systemctl restart ctrl-exec-agent`), as in TROUBLESHOOTING.md.

- **Fixed** a rotation of the dispatcher certificate of an algorithm no longer starts while an agent has a key change to that algorithm staged and not yet adopted: `maintain` and the check loop defer it (`ACTION=rotate-deferred ALGORITHM= REASON=key-change-staged AGENTS=`, a `... certificate rotation deferred:` line, `deferred` in `--json`, a `rotation-deferred` note in `doctor`) and rotate in the first run after the adoption. The registry records the serial each key change delivered (`key_change_serial`). The RSA certificate waits the same way for a key change back to RSA. (T-164)
- **Fixed** the ML-DSA dispatcher certificate made by a `maintain` run is not rotated in that run. (T-164)
- **Added** `rotate-cert` refuses while such a key change is staged, naming the agents; `rotate-cert --force` rotates and delivers their key change again with the new serial. A staged key change that pins a serial no longer presented (after `--force`, or left by 0.14.28) is delivered again by the next `maintain` or `ced ping` (`ACTION=key-change-redeliver`); the agent replaces its staged set. An agent that adopted it first is reached with the previous certificate, kept until then (the retire of its serial waits: `ACTION=serial-retire-deferred`), and sent the current serial. (T-164)
- **Added** `doctor` reports an agent that refuses this dispatcher's serial outside a rotation (`agent-serial-mismatch`, problem), naming the serial it pins and the recovery: pair it again with `--rekey`, approve, restart the agent. The registry records `serial_mismatch_at`. (T-164)
- **Fixed** a rotation's broadcast is sent with the served certificate to an agent that refused the previous one kept for others still pending (an agent paired after the last rotation), before the new certificate is installed. (T-164)

## 0.14.28 — post-quantum ML-DSA certificates, opt-in

Upgrading from 0.14.27: nothing to do. `cert_algorithm` is `rsa` by default and nothing changes until it is set. A dispatcher's ping now records each agent's ML-DSA capability and version in the registry (additive fields). To move a fleet to ML-DSA see *Turning on post-quantum certificates* in SECURITY.md: upgrade the agents first (OpenSSL 3.5 or later and ctrl-exec-agent 0.14.28), check `maintain --json`'s `mldsa_blockers`, then set `cert_algorithm = ml-dsa`.

- **Added** `cert_algorithm = rsa | ml-dsa` in `ctrl-exec.conf` (default `rsa`; anything else is an error naming the file). With `ml-dsa` the dispatcher issues ML-DSA-65 certificates (FIPS 204) from a second CA, `ca-mldsa.key`/`ca-mldsa.crt`, and authenticates to agents with `dispatcher-mldsa.crt` (beside `cert`), both created by the first `ctrl-exec-dispatcher` command run as root with the setting (`maintain`) and never replaced; `ctrl-exec-api` and the pairing listener refuse to start until they exist. On a host whose OpenSSL has no ML-DSA the setting makes the dispatcher's commands, the API and pairing refuse to run with a message naming the setting and the OpenSSL version. (T-154)
- **Added** per-agent certificate algorithm: the registry records `cert_algorithm` for each agent (absent means `rsa`), and the dispatcher reaches each agent with the certificate of that algorithm and accepts the agent's certificate only from the CA of that algorithm. Once an agent is `ml-dsa`, an RSA certificate for its name is refused even though the dispatcher's RSA CA signed it, and the agent, whose bundle then holds only the ML-DSA CA, refuses the RSA dispatcher certificate. (T-154)
- **Added** migration by key change at renewal: with `ml-dsa`, `maintain` (and `ced ping`) renews an RSA agent that can take ML-DSA at once, as a key change: the agent makes an ML-DSA-65 key and stages the new key, certificate, CA bundle and trusted-map entry together (`/var/lib/ctrl-exec-agent/agent.keychange.staged`, 0600), adopted as one by `promote-cert` at its next start (`cert-staged` reports it, so the hourly renew timer and the OpenWrt cron line restart it). Until then the live set is untouched; a start interrupted part way completes it the next time; an invalid staged set is dropped. The dispatcher marks the agent `ml-dsa` only when the agent first presents its ML-DSA certificate (`ACTION=cert-algorithm ... RESULT=adopted`). Only the dispatcher whose CA issued the agent's certificate may change its key, and not while another dispatcher is trusted by the agent. Setting `rsa` again moves agents back the same way. (T-154)
- **Added** an agent that cannot take ML-DSA is never moved: its renewal is refused and counted as failed (`renewal refused: agent '<name>' cannot take an ML-DSA certificate ...`), and `maintain` lists the agents that block a full ML-DSA fleet with their algorithm, capability and version (`ML-DSA blocker:` lines, `mldsa_blockers` and `cert_algorithm` in `--json`, `MLDSA_BLOCKERS` in the log line), as does `doctor` (`mldsa-blocker` notes). The agent reports `mldsa` and `cert_algorithm` in `/ping` and `/capabilities`; `ced ping --json` results gain `cert_algorithm` and `mldsa`, the text form `cert ML-DSA`; `list-agents` shows `cert=ml-dsa` and a staged key change. `doctor` (both programs) and `ctrl-exec-agent self-check` say whether this host can make ML-DSA certificates (`certs` in `doctor --json`). (T-154)
- **Added** pairing with `ml-dsa`: the listener holds both dispatcher certificates; an agent of 0.14.28 with OpenSSL 3.5 sees the ML-DSA one and makes an ML-DSA-65 key, and an older agent is refused with the reason before anything is queued. The pairing code is bound to the certificate presented on that connection. `ca-fingerprint` and the pairing banner print the ML-DSA CA's fingerprint. `approve` checks the setting again and, refusing, tells the waiting agent why. (T-154)
- **Added** the ML-DSA dispatcher certificate is rotated like the RSA one, each on its own: `maintain` and the pairing listener's check loop renew it `cert_renewal_days` before its end whenever `cert_algorithm = ml-dsa` or an agent is recorded `ml-dsa`, signed by the ML-DSA CA, and send its new serial (`/rotate-serial`, authenticated with the previous ML-DSA certificate, kept until the overlap window closes) to the agents on ML-DSA only; agents on RSA are sent the RSA serial by the RSA rotation, which leaves ML-DSA agents alone. Missed agents stay `pending` and are retried, then `stale`, as on the RSA path; state in `rotation-mldsa.json`; `ALGORITHM=ml-dsa` on its log lines; `maintain --json` `rotate.mldsa`; `serial-status` shows it. `ctrl-exec-dispatcher rotate-cert --algorithm ml-dsa` rotates it at once. `doctor` reports it (`mldsa-dispatcher-cert-expiry`) only when it is within 30 days of its end and not renewed, and its rotation's `rotation-unfinished` / `agent-missed-rotation`. An agent that changes algorithm gets `serial_status` `unknown`, so the next broadcast of its new algorithm reaches it. (T-154)
- **Added** an agent whose key change failed (refused because it is also paired with another dispatcher, or any other refusal) is listed in `mldsa_blockers` and by `doctor` with that refusal as its reason and the fix it names (registry `key_change_error`, `key_change_error_at`; cleared by a renewal that works); `mldsa_blockers` entries and the `maintain` text gain the fix. (T-154)

## 0.14.27 — a setting in the wrong place in agent.conf is an error, not silently off; hardening against a break of RSA or elliptic curves

Upgrading from 0.14.26: check `agent.conf` first. An agent whose `agent.conf` has a key after a `[profile NAME]` header that is not a profile key, or a section other than `[tags]` and `[profile NAME]`, a `[tags]` name that is a top-level setting (`port`, `allowed_ips`, ...), or an `allowed_ips` entry that is not an IPv4 address or a CIDR prefix of 1 to 32 bits (an IPv6 address, `/0`, a typo, or a list with no entry), **refuses to start** after this upgrade (exit 78) and names the file and line or entry; `self-check` and `doctor` print the same message. Before, an invalid `allowed_ips` entry was dropped with a log warning and a list with no valid entry allowed every address. Also: an agent key under 3072 bits can no longer renew (none are made by ctrl-exec, which makes 4096); and an API client must offer X25519 or an ML-KEM hybrid group (P-256 and P-384 on their own are no longer accepted). Before upgrading, on each agent host run `sh tools/check-agent-conf-placement.sh` (a single POSIX sh file from the 0.14.27 sources; copy it to the host, it only reads and runs on OpenWrt busybox; the path of the file is its argument, default `/etc/ctrl-exec-agent/agent.conf`): it prints each such line or entry with its number and exits 1, or prints `agent.conf: no misplaced keys`. Move each line it lists above the first `[section]` of the file, or delete it; correct or delete each `allowed_ips` entry it lists. After upgrading, `ctrl-exec-dispatcher doctor` names any agent whose certificate key is under 3072 bits (what its last ping saw): re-pair it with `request-pairing --rekey`. The dispatcher's `ctrl-exec.conf` has no sections; a line in it that is indented, a `[section]` header or without `=` is refused the same way, so check it too: `grep -nE '^[[:space:]]+[^#[:space:]]|^\[' /etc/ctrl-exec-dispatcher/ctrl-exec.conf` (no output means nothing is refused; a line without `=` is not found by it).

- **Fixed** a top-level key written after a `[profile NAME]` header was read as a profile key and dropped without a word, so a security setting could be off with nothing saying so: `tls_require_pq = yes` appended to an `agent.conf` whose last section was a profile left the agent accepting a classical-only handshake. Every key in a `[profile NAME]` section that is not `run_as`, `caps`, `writable` or `no_new_privileges` is now a configuration error naming the file, line, key and section; for a top-level setting the message says where it goes (`'/etc/ctrl-exec-agent/agent.conf' line 278: 'tls_require_pq' is a top-level setting, not a [profile main] key: move it above the first [section]`). The agent and the executor refuse the same files (`t/exec-conformance.t`). The list of top-level keys that gives the wording is kept in `Exec::Agent::Config` (`AGENT_CONF_KEYS`) and checked against the code and the example file by `t/agent-conf-keys.t`. A top-level key the agent does not know is still accepted above the first section, as before. (T-161)
- **Changed** a section header other than `[tags]` and `[profile NAME]` in `agent.conf` is a configuration error naming the line, and so is a profile key in it (it was ignored). No code or document used another section. (T-161)
- **Fixed** `ctrl-exec.conf` dropped without a word every line the loader did not read: indented lines, `[section]` headers, lines without `=`, keys with a hyphen. Each is now an error naming the file and line; whole-line comments, blank lines and a key with an empty value (unset) load as before. (T-161)
- **Added** `tools/check-agent-conf-placement.sh`, the read-only pre-upgrade check above. It is not part of the packages: it is used before the package that would carry it is installed. (T-161)
- **Changed** the dispatcher refuses to sign a certificate for an RSA key under 3072 bits, at pairing and at renewal, with `agent key is RSA 2048 bits; the minimum is 3072` (the size found; the minimum is `Exec::CA::MIN_RSA_BITS`); it was 2048. A refused renewal is a failed renewal (logged, counted in `maintain`'s `RENEW_FAILED`, `renew_error` in `ping --json`), never a crash. Keys of other types are checked as before. Every key ctrl-exec generates stays 4096 bits. A ping now records the RSA size of the certificate the agent presents (`cert_key_bits` in the registry record and in the ping result, additive) and `ctrl-exec-dispatcher doctor` reports an agent below the minimum (`agent-cert-key-small`) with the re-pair fix. (T-162)
- **Changed** the classical key-exchange fallback is X25519 only; `secp256r1` and `secp384r1` on their own are no longer offered or accepted, on every listener and client (the ML-KEM hybrids stay, including SecP256r1MLKEM768 and SecP384r1MLKEM1024). Every ctrl-exec peer has X25519 (OpenSSL 1.1.1 or later: Debian 12 and 13, OpenWrt 24.10 and 25.12, NixOS). An API client that offers only P-256 or P-384 can no longer connect. (T-162)
- **Fixed** `allowed_ips` failed open: an entry that did not parse (an IPv6 address, a prefix other than /8, /16, /24, a typo) was dropped with a log warning, and when none was left the list was deleted and every source address was allowed. Every entry that does not parse is now a configuration error naming it (the agent exits 78; `self-check` and `doctor` print it). Any IPv4 prefix length 1 to 32 is accepted and matched as an integer mask (it was an octet comparison, 8/16/24 only); `/0` is refused (`0.0.0.0/0 allows every address; remove allowed_ips instead`); an empty list is refused; IPv6 entries are refused with a message saying `allowed_ips` is IPv4 only (use `bind` and a host firewall). The check script lists the entries a 0.14.27 agent refuses. (T-162)
- **Fixed** a `[tags]` name that is a top-level agent.conf key (`AGENT_CONF_KEYS`, any case) was read as a tag and did nothing: it is now refused with the wording of the top-level-setting message (`... 'port' is a top-level setting, not a [tags] name: move it above the first [section]`), by the agent and the executor (`t/exec-conformance.t`). The check script lists it. (T-162)

## 0.14.26 — post-quantum key exchange is explicit, visible and enforceable

Upgrading from 0.14.25: nothing to do. With OpenSSL 3.5 or later on both ends the connection now uses the hybrid group X25519MLKEM768, as it did before by OpenSSL's default; an end with an older OpenSSL stays classical. `tls_require_pq` is off by default.

- **Changed** `Exec::TLS::hardening` sets the key-exchange group list explicitly (X25519MLKEM768 first, then the other ML-KEM hybrids, then X25519, P-256 and P-384) instead of leaving it to OpenSSL's defaults, on every listener and client: the agent server, the dispatcher's client, the pairing listener and client, and the API listener. Support is probed once per process; an OpenSSL without ML-KEM (3.4 and older) gets the classical list and starts as before. (T-153)
- **Added** the negotiated key-exchange group is visible: `ced ping` has a `KEX` column (`X25519MLKEM768 (pq)` or `X25519 (classical)`), the ping and run results gain `kex` and `kex_pq` (additive), the agent and dispatcher `ping` and `run` log lines carry `KEX=`, `ctrl-exec-agent self-check` and `self-ping`, and `ctrl-exec-agent doctor` and `ctrl-exec-dispatcher doctor` say whether this host's OpenSSL has ML-KEM and whether `tls_require_pq` is on (a `tls` object in `doctor --json`; a note when the host has no ML-KEM). (T-153)
- **Added** `tls_require_pq` in `agent.conf` and `ctrl-exec.conf` (default off): that end offers and accepts only post-quantum hybrid groups and TLS 1.3, so a peer below OpenSSL 3.5 or on TLS 1.2 cannot connect. With the flag on and no ML-KEM in this host's OpenSSL the daemon refuses to start with an error naming the setting and the OpenSSL version, and `doctor` reports a problem. A value other than yes or no is a configuration error. Documented in REFERENCE and SECURITY (Post-quantum key exchange): the baseline is OpenSSL 3.5 or later on both ends, and the certificates are still RSA/ECDSA (T-154). (T-153)
- **Fixed** maintenance and `ced ping` decided that an agent's certificate had expired from the expiry stored in the registry, which can be wrong (0.14.22 recorded the expiry of certificates the agent never served), so an expired agent could go unreported. When the connection to an agent fails at the TLS handshake the dispatcher now makes one more connection to read the certificate the agent presents, and uses its notAfter for the expired decision and records it in the registry (`list-agents` follows). The probe has verification off, sends nothing (no request, no client certificate) and is closed after the handshake; the certificate it reads is used to report the expiry and serial, never to trust the agent. If the read fails the stored expiry is used as before. `ced ping` shows the served date marked `(expired)`. The cert-expired log line gains `SERIAL=` and its message says when the date was read from the served certificate. The probe is one more handshake failure in the agent's log per run, which counts toward the agent's `rate_limit_probe` (3 in 10 minutes blocks the dispatcher's address for an hour): maintenance every 4 h stays far below it, repeated manual `ced ping` of an expired agent does not. (T-155)
- **Fixed** the re-pair command in the cert-expired and cert-expiring messages printed a literal `<this-host>`; it now names the dispatcher as set by `dispatcher_id` in `ctrl-exec.conf`, the one configured dispatcher name (the registry does not record the address an agent paired against, and there is no address setting). Without `dispatcher_id` the placeholder stays. (T-155)
- **Fixed** a peer that closed the connection during or right after the TLS handshake ended the agent with SIGPIPE: the handshake runs in the agent's long-lived accept loop, and its next write to the closed socket raised the signal, whose default action ends the process. No client certificate was needed, so any peer that could reach the port could do it (systemd restarts the agent after 5 s, and repeated kills reach its start limit and leave it stopped). The agent's accept loop, the dispatcher's pairing listener and the API server now ignore SIGPIPE, so the write fails and that connection is dropped. Scripts and the API auth hook still start with SIGPIPE at its default (the hook previously inherited an ignored one). Agents older than 0.14.26 are still affected, so the dispatcher's read of a served certificate (T-155) waits a moment for the agent to finish before it closes. (T-157)

## 0.14.25 — a renewed certificate is accepted by an agent whose clock is behind

Upgrading from 0.14.24: nothing to do. Certificates already issued keep their dates; the next issue and renewal start one hour in the past. A dispatcher older than 0.14.25 renewing an agent whose clock is behind still fails, so upgrade the dispatcher.

- **Fixed** an agent whose clock was a second or more behind the dispatcher's refused a renewed certificate (`renewed cert does not verify against the agent CA`: the certificate was not yet valid), and the dispatcher logged `renew-complete` and showed the refused certificate's expiry in `list-agents` as if the renewal had worked. Every certificate the dispatcher issues (agent pairing, agent renewal, its own) now starts one hour before issuance and ends `cert_days` after it, so an agent's clock may lag by up to an hour. The agent's refusal reason now carries openssl's own message (`...: certificate is not yet valid`). The dispatcher reads the agent's refusal: it logs `ACTION=renew` with the agent's reason, counts it in `maintain`'s `RENEW_FAILED`, and records no expiry for the agent. The certificates are signed with `openssl ca -startdate`, which every OpenSSL version has (`x509 -req -not_before` is 3.4 and later). (T-150)
- **Fixed** an agent adopted a renewed certificate only at the daily `ctrl-exec-agent-renew` run, so with a short `cert_days` (the HPS fleet ran 1) the staged certificate could be adopted after the old one had expired (cxa2: staged 05:10, old certificate ended 17:07, adopted 17:15). `ctrl-exec-agent-renew.timer` now runs hourly (systemd unit, Debian package and NixOS module), so a staged certificate is adopted within an hour; the service still restarts the agent only when a certificate is staged, so an hourly run with nothing staged does nothing. No `cert_days` can fall short of it: the shortest, 1 day, renews with 12 hours left, at most 4 hours (the maintenance interval) later, and adopts within 1 hour after that, so the dispatcher gives no warning. The OpenWrt package had no adoption mechanism (the init script promotes a staged certificate only when the agent starts); it now installs one hourly line in `/etc/crontabs/root`, marked `# ctrl-exec-agent-adopt`, that runs `ctrl-exec-agent cert-staged && /etc/init.d/ctrl-exec-agent restart`, so it restarts the agent only when a certificate is staged. The package's setup (install, upgrade and the first-boot run of an image or sysupgrade that includes it) keeps exactly one such line and leaves every other line alone, enables cron and restarts it only when the file changed, and removal (not upgrade) takes out that line only; for both the .ipk and the .apk. An existing install picks up the hourly timer when the package or `install.sh` is upgraded. (T-151)
- **Fixed** `ced maintain` reported nothing while agents served expired certificates (the HPS fleet logged TLS handshake errors and `EXPIRED=0`: that count is agents marked stale by a serial rotation, not certificates). It now names each agent whose served certificate has expired (a ping failed with a TLS error and the expiry last seen is in the past, since the failure alone is not proof) with an `ACTION=cert-expired` ERR line giving the expiry and the recovery, and each one whose certificate ends before the next run with no renewal staged (`ACTION=cert-expiring`, WARNING). Both are counted (`CERT_EXPIRED`, `CERT_EXPIRING`, and `cert_expired` / `cert_expiring` in `maintain --json`); `EXPIRED` keeps its meaning. An agent with an expired certificate cannot be pinged or renewed, because the dispatcher verifies the certificate it serves: restart the agent when a renewal is staged on it, otherwise re-pair it. `list-agents` showed the expiry of the certificate the dispatcher last issued, which an agent may not have adopted; `CERT EXPIRY` is now the expiry the agent serves, as its last successful ping reported it, and `staged=<expiry> (not yet adopted)` shows a renewal that is staged but not adopted (the registry gains the optional field `staged_expiry`; an existing registry loads unchanged and its `expiry` is corrected by the next ping). (T-152)

## 0.14.24 — a repeated profile section is reported

Upgrading from 0.14.23: nothing to do. The agent and the executor start, reload and resolve every profile exactly as before.

- **Added** a `[profile NAME]` section repeated within one file (`agent.conf`, or one `profiles.d` file) was merged key by key, the last value winning, without a word, so a reader of the top of the file saw a value that was not in force. `self-check` now shows a `WARNING` line, `doctor` a note (`profile-repeated`) and the agent log one `ACTION=profile-repeated` line per repeated profile at start and at each reload, each naming the file and both lines and, for every key set to different values, the value that wins. It is a warning, never an error; a name defined in two files is still a configuration error. (T-149)

## 0.14.23 — the Debian agent package enables the executor

Upgrading from 0.14.22: nothing to do on a host where you enabled the executor by hand. A host still running the 0.14.22 packaging with the executor disabled stays disabled (the package cannot tell that from a deliberate disable): run `systemctl enable --now ctrl-exec-executor`.

- **Fixed** a fresh install of the Debian agent package left `ctrl-exec-executor.service` disabled and stopped, although the shipped `agent.conf` sets `executor_socket`, so every run failed with "ctrl-exec-executor is not available" until the operator enabled it by hand. The package now enables the executor and starts it on install (it needs no pairing), and `ctrl-exec-agent.service` is ordered after it (`After=` only: an agent with `executor_socket` unset, or a host with the executor disabled, still starts). An upgrade leaves the executor as the operator left it (an explicit disable is kept, by debhelper's own unit state), and an upgrade from before 0.13 gives the executor the state `ctrl-exec-exec` had. INSTALL step 5 names the executor and how to check it. (T-148)

## 0.14.22 — a script declares its input and output modes in its schema sidecar

Upgrading from 0.14.21: nothing to do. A script whose `scripts.conf` line sets `input=` / `output=` behaves as before; upgrade the agent and the executor together: an executor older than the agent does not read the sidecar, so it delivers input as context, not as files, for a script that relies on its sidecar; a new executor with an older agent refuses such a run ("declares ... input=fields, but the request carried no input").

- **Added** the agent takes a script's `input` and `output` modes from its schema sidecar (`<script>.schema.json`: `{"input": {"mode": "fields"}, "output": {"mode": "confidential"}}`, the layout cert-deploy's sidecar already uses for `input`) when its `scripts.conf` line does not set them; an explicit `input=` or `output=` on the line wins, key by key, and the default applies when neither says. The executor reads the sidecar itself, as root, and never takes the mode from the agent; the sidecar is used only if it is root-owned with every directory above it, not group- or world-writable, a regular file and not a symbolic link, at most 64 KiB and a JSON object (whatever `script_ownership` says), and only the two `mode` strings are read, with exactly the values `input=` and `output=` take. Anything else is ignored with one warning naming the file and the reason (agent log `ACTION=sidecar-ignored`, `self-check`, `doctor` note `script-sidecar`). `self-check` shows each mode taken from a sidecar, `ced audit` marks it with `*`, and `GET /audit` entries carry `input_source`, `output_source` and `sidecar_warnings`. An edit to a sidecar is picked up like one to `scripts.conf`. A cert-deploy install needs no `input=fields` in `scripts.conf` any more. (T-056)

## 0.14.21 — a read-only LuCI page for the OpenWrt agent

Upgrading from 0.14.20: nothing to do.

- **Added** a LuCI page for the OpenWrt agent, as a separate package `luci-app-ctrl-exec` (`.ipk` for 24.10, `.apk` for 25.12; architecture independent, built by the release beside the agent's): Status, ctrl-exec shows the agent's version, services, pairing state, trusted dispatchers, listening port, firewall rule and `doctor` result, and its configuration files (`agent.conf`, `scripts.conf`, `scripts.d`, `profiles.d`) with what each defines, read-only, with the value of any `secret`, `token`, `password`, `passphrase` or `psk` key hidden. It reads the agent through an `rpcd` plugin with a read-only access rule, and changes nothing. (T-140)

## 0.14.20 — dispatcher hosts upgraded through ctrl-exec

Upgrading from 0.14.19: nothing to do.

- **Added** `ctrl-exec-self-upgrade` upgrades a dispatcher host through its own agent: one bundle of `ctrl-exec-common`, `ctrl-exec-agent` and `ctrl-exec-dispatcher` at one version (a bundle without the dispatcher package is refused, and the rollback set is the three packages). The install restarts `ctrl-exec-api`; a maintenance run in progress is waited for (up to 120 seconds, then the run ends `failed` with `refused=maintenance-active` and nothing installed); and the health check adds `ctrl-exec-dispatcher --version`, `ctrl-exec-api` active again, no new `doctor` problem that stops the dispatcher running, and the dispatcher certificate, CA certificate and registry unchanged, rolling all three packages back when one fails. (T-131)

## 0.14.19 — unattended pairing and one configuration file per application

Upgrading from 0.14.18: nothing to do. `ctrl-exec-agent paired` can now exit 2 (certificates present, no dispatcher trusted); a caller that treats any non-zero status as not paired needs no change.

- **Added** the pairing code can be read while `request-pairing` waits, in every mode: the `Pairing code:` line reaches stdout at once even when stdout is a file or a pipe (until now it appeared only when the command ended), the request's code, request id, dispatcher, name and time are written to `/var/lib/ctrl-exec-agent/pairing-request` (root, mode 0640, group `ctrl-exec-agent`; removed when the wait ends, whether approved, denied or timed out), and one `ACTION=pair-code` log line carries the code. The code is a verification code, not a secret; no key material is logged. (T-135)
- **Added** `ced list-requests --json`: every pending request as one JSON document, with every field the listing shows (request id, name, the address it was seen from, the address it reports, reverse DNS, code, when it was received and when it expires, and the rest). (T-135)
- **Added** `ced approve --expect-name`, `--expect-ip` and `--expect-code` (each optional, any combination): the request is approved only if every one given matches; otherwise nothing is approved, each field that differed is printed with the value expected and the value seen, and the exit status is 4. Without a request id, `--expect-name` selects the one pending request with that name; none, or several, is refused with status 4. (T-135)
- **Added** `request-pairing --wait <seconds>`: while the dispatcher refuses because pairing mode is closed, or cannot be reached, it tries again every 5 seconds until the time is up, then fails naming the last reason. Any other refusal fails at once, and each reason is printed and logged once. The default, 0, is the behaviour as before. (T-135)
- **Fixed** the hint after `ced approve` (and in the pairing prompt) offered the address a request came from as the address to register; behind NAT or a router that is the router's address. It now says what the address is, that behind NAT it is not the agent's own, and shows the form to register another: `edit-agent <name> --lookup-by ip --ip <agent-address>`. (T-135)
- **Changed** the profile documentation now says that `run_as = root` with no `caps` runs as root with no capabilities (it cannot, for example, enter another user's 0700 home), and that a profile may list at most 32 caps (more is a configuration error). (T-135)
- **Added** an example for approving a project's machines by name, address and code with no person present (`tenant-approve.example`, with the other examples), built on `list-requests --json` and `approve --expect-*`. (T-135)
- **Added** an agent reads each application's script entries and profiles from a file of its own: `/etc/ctrl-exec-agent/scripts.d/*.conf` (the `scripts.conf` syntax) and `/etc/ctrl-exec-agent/profiles.d/*.conf` (`[profile NAME]` sections only), read after the main files in file-name order. A script or profile name defined twice is a configuration error naming both files: the agent does not start, and a reload is refused with the running configuration kept. A file added to, changed in or removed from either directory is picked up without a reload command. `ced audit` shows the file each script came from, and `doctor` and `self-check` list each file and what it adds. Both directories are optional and created empty by the packages (kept by OpenWrt `sysupgrade`); an agent without them behaves as before. (T-137)
- **Fixed** a dispatcher with a pre-0.14 certificate (no Authority Key Identifier) refused by an agent could see a bare `write failed: Connection reset by peer` without the `rotate-cert` hint when the refusal reached the client during its request write; the hint now follows that error too. (T-138)
- **Fixed** the OpenWrt agent package installed into a firmware image with the ImageBuilder left the image without `agent.conf`, `scripts.conf`, the state directory on flash, the scripts directory and `/etc/ctrl-exec-upgrade`, so the agent would not start; the image now sets these up at first boot, with the same files, modes and owners as an install on a running router (`.ipk` and `.apk`). Installing the package on a running router is unchanged. (T-136)
- **Fixed** an OpenWrt agent paired before its first start, or on an image made without the agent's state directory, lost its pairing at the first restart: the trusted-dispatcher map was written to RAM and the certificate to flash, so the agent then refused every dispatcher. Pairing now makes the state link to flash itself when the agent has not started yet, the init script makes the state directory and the link when the directory is missing (package installs only; a tarball install is unchanged), and `ctrl-exec-agent paired` exits 2 when the certificates exist but no dispatcher is trusted instead of 0; the init script then logs that state by name and does not start the agent, and `doctor` reports it as a problem with the same recovery. (T-139)

## 0.14.18 — upgrading an OpenWrt agent through ctrl-exec

Upgrading from 0.14.17: nothing to do; the OpenWrt upgrade script stays disabled until an operator enables it.

- **Added** upgrading an OpenWrt agent through ctrl-exec, with no SSH: the `.ipk` (opkg, 24.10) and `.apk` (apk, 25.12) now ship `ctrl-exec-self-upgrade`, not enabled, with the same commands, checks, rollback and status as on Debian. The install runs as a procd service that survives the agent's restart; the package arrives as the run's confidential input (a new `receive` command), since routers have no file transfer receiver. Its directory is on flash so the rollback set survives a reboot. Existing routers see only a new, empty `/etc/ctrl-exec-upgrade`; Debian agents see no change. (T-131)
- **Fixed** an OpenWrt self-upgrade rollback after a failed postinst could let opkg remove an auto-installed dependency of the agent (`perl-net-ssleay`), leaving an agent that cannot start; the half-configured package is now flagged installed before the install, and every dependency is checked after the install and the rollback, with the missing ones named in the reason and the recovery. (T-131)
- **Fixed** `doctor`, `self-check` and `self-ping` checked that the agent runs by connecting to its port and closing; each counted as a failed handshake from 127.0.0.1, so a few of them got loopback rate-blocked for an hour and `self-ping` then failed on a healthy agent. The check now reads `/proc/net/tcp` and makes no connection. (T-131)
- **Fixed** the OpenWrt package's JSON module had no `JSON->new`, so `ctrl-exec-agent doctor --json` failed on OpenWrt (and with it self-upgrade's executor check). (T-131)
- **Fixed** a reload (SIGHUP) that reached the agent while it was still starting stopped it, and systemd did not restart it; the agent now holds a HUP from its first statement and applies it as one reload once started, and the unit restarts the agent if a HUP ends it. (T-133)

## 0.14.17 — upgrading an agent through ctrl-exec

Upgrading from 0.14.16: nothing to do; the new upgrade script stays disabled until an operator enables it.

- **Added** upgrading a Debian agent through ctrl-exec, with no SSH: `ctrl-exec-self-upgrade`, shipped in the agent package and enabled only by the operator (one `scripts.conf` line and a root profile), checks the delivered packages against the release's sha256 list and hands the install to a systemd unit that survives the agent's restart, checks the host afterwards and rolls back to the kept previous version when a check fails; `status` reads the result. `--preview` shows the plan. Refused while other runs are in flight, for a downgrade unless asked for, and without a rollback set unless asked for. The release publishes a `.sha256` beside each `.deb`. Existing hosts see only a new, empty `/var/lib/ctrl-exec-upgrade`. (T-131)

## 0.14.16 — async runs under privilege separation

Upgrading from 0.14.15: nothing to do; the package restarts the executor. Until it has restarted, async runs on that host are refused with a reason.

- **Added** async runs on agents that run their scripts through the executor (until now refused there), such as the OpenWrt agent: the script runs under its profile exactly as a sync run does, and `status`, `wait`, `stop`, the run deadline and lost-run detection work as on other agents. A run whose job ends unexpectedly has its script stopped. Sync runs are unchanged. (T-017)

## 0.14.15 — OpenWrt 25.12 packages

Upgrading from 0.14.14: nothing to do.

- **Fixed** an async run whose job ended without a result (agent crash, host reboot, the job killed from outside) is now closed the next time its result or a stop is asked for, instead of staying `running` until it expires: the host is reported done with exit -1, marked `lost`, with any output written, and a script it left running is stopped. Runs started by an older agent are left as they are. (T-128)
- **Added** the agent as an OpenWrt 25.12 package, `ctrl-exec-agent_<version>_x86_64.apk` (apk-tools 3), beside the `.ipk` for 24.10: the same files and static executor from the same build, and the same install (service user, config seeded only where missing, state on flash, the 7443 rule added disabled and only with a wan zone, both services enabled), upgrade and removal. It is unsigned: `apk add --allow-untrusted`. The release builds and checks it as it does the `.ipk`, and INSTALL.md describes moving a router from 24.10 to 25.12 (sysupgrade keeping the settings, then the `.apk`). (T-129)

## 0.14.14 — stop an async run

Upgrading from 0.14.13: nothing to do. Dispatcher auth hooks that list the actions they allow refuse the new `stop` action until it is added.

- **Added** `ced stop <reqid>` and the API's `POST /stop/{reqid}` stop an async run: each agent that still has it running ends the script's process group (SIGTERM, then SIGKILL after the run's grace, 5s unless it had a deadline) and records the host as done with exit -1, `stopped` and the output so far. Only the dispatcher that submitted the run can stop it, as for its result; the API asks the auth hook with the new action `stop`, as it does `status`. An agent older than this reports `unsupported`, per host. Sync runs end at their deadline. A dispatcher-side hook that lists the actions it allows refuses `stop` until it is added. (T-125)

## 0.14.13 — a capability audit, and runs that stop at their deadline

Upgrading from 0.14.12: nothing to do. The run deadline is off unless `run_deadline = on` is set or a caller passes a timeout. Agent hooks that list the actions they allow refuse the new `audit` action until it is added.

- **Added** a capability audit: `ced audit [<host>...] [--json]` and the API's `/audit` say, per agent (default: every registered agent) and per script this dispatcher may run, the user, capabilities, writable paths, no_new_privileges, input and output it runs with, as the executor itself resolves them, or that the executor refuses it and why; with whether the executor is in use and a summary of the entries that run as root or keep capabilities. The agent answers on a new `GET /audit`, gated as discovery and asked of its auth hook as action `audit`; an agent without it is reported, not an error, so the reader learns what it can already do without seeing anything secret. (T-123, R-053)
- **Added** a run deadline that reaches the agent, so a script does not keep running after its caller gave up: with the dispatcher's `run_deadline = on`, or a caller's `ced run --timeout <n>` / API `timeout`, each agent stops the run at its deadline (SIGTERM to the script's process group, SIGKILL after `run_deadline_grace`, default 5s) and returns exit -1 with `timed_out` and the output so far; a caller that disconnects stops the run too, and the API stops its workers when its client leaves. Off by default: an estate that sets nothing behaves as before, and older agents ignore the deadline. Through the executor the agent asks for the stop on its own connection; the frame is unchanged. (T-124, R-046)
- **Fixed** every script now runs in its own process group, on the direct path and under the executor, so a script's `kill 0` reaches only its own processes and no longer signals the agent or the executor. (T-124)

## 0.14.12 — clearer pairing errors, container options, the plugins named, no defunct handlers

Upgrading from 0.14.11: nothing to do. New options (pairing bind address, container socket group and log destination) are off by default.

- **Fixed** `pairing-mode` names the cause when it cannot bind: the system error (such as "Address already in use"), the address and port tried, and how to find what holds the port, instead of a bare TLS configuration error. (T-107)
- **Added** `pairing-mode --bind <address>` and `--port <n>` (config keys `pairing_bind` and `pairing_port`), so a host dispatcher and a container dispatcher can both pair on one host. The default is unchanged: every address, port 7444. (T-107)
- **Added** `docs/PLUGINS.md` describing the companion plugins (API clients such as `ctrl-exec-cli`, file transfer, auth hooks, agent scripts), where to get them and that a plugin or a request is better than working around `ced`, with short pointers to it from the README, `ced` and `ctrl-exec-api` usage text, the man pages, INSTALL, REFERENCE, API.md and the installer and Debian dispatcher package's next-steps output; never in JSON output. (T-108, R-050)
- **Changed** the OpenWrt package section of INSTALL.md states the free space the agent needs (about 25 MB; a stock x86/64 root is 98 MB) and how to grow a VM's root partition, says to copy with `scp -O` (dropbear has no sftp) and to run `opkg update` (or LuCI *Update lists*) first, since without it opkg reports missing dependencies and a misleading architecture error. (T-106)
- **Fixed** the OpenWrt firewall rule for TCP 7443 is added only when the router has a `wan` zone, by the package and by `install.sh --agent`: on a router without one, fw4 printed "option 'src' specifies invalid value 'wan'" at every start. Existing rules are untouched. (T-117)
- **Added** a log destination that needs no syslog daemon: `CTRL_EXEC_LOG=stderr` (what `docker logs` shows) or `CTRL_EXEC_LOG=file:/absolute/path`, read by every ctrl-exec process; unset keeps syslog. (T-118, R-046)
- **Fixed** a registry the dispatcher or the API cannot read (a bind-mounted state directory owned by another user) is reported as that, naming the path, instead of every agent being "not a registered agent": `ced` exits 1 with the message, the API answers 500 `registry unreadable` and logs it at ERR. A readable registry still reports an unknown name as unknown. (T-118, R-046)
- **Added** the dispatcher container takes `API_SOCKET_GROUP` (a host group's number, or a name known in the container): the API socket's group, so a host user in that group can use the bind-mounted socket; the entrypoint writes `api_socket_group` where the config has none and the API joins the group. `api_socket_group` now accepts a number that has no name in the host's group file. (T-118, R-046)
- **Added** the dispatcher container takes `LOG_DEST` (`stderr` or `file:/absolute/path`) for the API's log lines, so the request ids are visible in `docker logs` with no syslog daemon; unset keeps syslog. (T-118, R-046)
- **Fixed** the dispatcher container's entrypoint fixes the owner and mode of the `/var/lib/ctrl-exec` mount root as well as the four directories under it, so a bind mount made on the host no longer leaves the registry unreadable. (T-118, R-046)
- **Changed** `docs/DOCKER.md` says `ced run` and `ced ping` inside the container reach the auth hook as caller `cli`, and its example hook allows it. (T-118, R-046)
- **Fixed** an unreadable registry directory is reported as unreadable by the listing paths too, never as an empty registry: `ced list-agents` prints "cannot read the agent registry <path>" and exits 1, and the API's discovery and OpenAPI listing answer 500 `registry unreadable`; a registry directory that does not exist yet is still empty. (T-118, R-046)
- **Fixed** the agent and the executor left the handler of the last connection as a defunct (zombie) process until the next connection arrived, so `ps` showed one defunct child under each while idle; finished handlers are now reaped as they exit, on every platform. (T-119)

## 0.14.11 — the dispatcher checks which agent it is talking to

Upgrading from 0.14.10: nothing to do. Each registered agent's certificate name is recorded at the first connection to it: with no message when it is the agent's registry name; by trust on first use, logged at WARNING and listed by `doctor`, when it is another (an agent renamed with `edit-agent --rename`, or a keep-certificate agent paired under another name); refused when it is another registered agent's name. Confirm each first-use entry with `ced edit-agent <name> --agent-cn <cn>` (or re-pair): trust on first use is deprecated and removed in 0.15.0, after which an unrecorded entry whose agent presents another name is refused.

- **Added** the dispatcher checks, on every connection to an agent, that the agent certificate's subject CN is the identity of the registry entry it addressed, in the TLS handshake after the CA check, so an agent that fails is sent nothing (no script, arguments, token, input or caller name): run (sync and async), result fetch, ping and `maintain`, discovery, the rotation broadcast and renewal, from `ced` and the API. Before, any agent with a certificate from the same CA answering at another agent's address received that agent's runs. A refusal names the entry and the certificate name (`certificate name 'agent-02' does not match agent 'agent-01'`, with the `edit-agent --agent-cn` fix) and is logged at ERR (`ACTION=agent-identity RESULT=refused`); nothing falls back to sending. (T-109, R-044)
- **Added** the registry records each agent's certificate name, `agent_cn` (and how: `agent_cn_source`), at pairing - the signed certificate's CN, or a keep-certificate agent's own certificate's - kept by `edit-agent --rename` and set by the new `ced edit-agent <name> --agent-cn <cn>`; `list-agents` shows it when it differs from the name or is unrecorded (and both fields in `--json`), and `doctor` notes entries not yet recorded and entries recorded by trust on first use. An entry from before 0.14.11 is recorded in place at its first connection (see *Upgrading*); `$Exec::Engine::IDENTITY_FIRST_USE` gates trust on first use, deprecated and removed in 0.15.0. (T-109)
- **Fixed** an agent renamed with `edit-agent --rename` could not renew its certificate: renewal required the CSR's CN to be the new registry name, while the agent keeps the CN of its certificate; renewal now binds the CSR to the recorded `agent_cn`, else the registry name. (T-109)

## 0.14.10 — the agent as an OpenWrt package

Upgrading from 0.14.9: nothing to do on Debian and tarball hosts. On OpenWrt 24.10 the agent can now be installed with opkg from ctrl-exec-agent_0.14.10_x86_64.ipk (a tarball install is removed first with install.sh --uninstall; see INSTALL.md). The OpenWrt 7443 firewall rule is added disabled for new installs; existing rules are untouched.

- **Added** an OpenWrt package of the agent for OpenWrt 24.10 x86/64, `ctrl-exec-agent_<version>_x86_64.ipk` (+ `.sha256`), built by `make-release.sh` beside the debs, so a router gets the agent with the privileged executor prebuilt (static, musl) and per-script profiles without a compiler on the router: procd init scripts for the agent and the executor, the service user, configs seeded only where absent, the firewall rule for TCP 7443 (disabled) on a fresh install, and sysupgrade keeping the config, state and scripts. `make-release.sh` checks the package's version and that it contains the executor; without docker or the builder image the package is skipped with a warning (`--no-openwrt` skips it on purpose), a failed build stops the cut. `openwrt/test-ipk.sh` installs and exercises it in `openwrt/rootfs:x86-64-24.10.4`. (T-103, R-042)
- **Fixed** on OpenWrt the agent's state (the trusted-dispatcher map) is kept on flash by the package, in `/etc/ctrl-exec-agent/state` with `/var/lib/ctrl-exec-agent` linked to it at install and at every boot: `/var` is in RAM there, so after a reboot the agent refused every dispatcher. A tarball install on OpenWrt is unchanged. (T-103)
- **Fixed** `install.sh` names OpenWrt 24.10 as an opkg release (the text said 23.x and older) and suggests `perlbase-json-pp` for JSON::PP on opkg releases (`perl-json`, which it named, is not in the 24.10 feeds); the procd init script is now a template it renders with its own prefix, as before `/usr/local/bin`. (T-103)
- **Changed** the OpenWrt firewall rule for TCP 7443 (`Allow-ctrl-exec-agent`, from `wan`) is added disabled and with no source address, by the package and by `install.sh --agent` alike (it was added enabled, open to the whole `wan` zone): a dispatcher on the router's LAN side needs no rule, and for one on the WAN side the operator limits it to the management network(s) with `src_ip` and enables it (`docs/INSTALL.md`). A router that already has a rule of that name keeps it untouched, on install, reinstall and upgrade. (T-103)

## 0.14.9 — the script learns its caller; tarball agents build the executor; one cert lifetime

Upgrading from 0.14.8: nothing to do. Restart ctrl-exec-executor after the upgrade so scripts get ENVEXEC_CALLER_NAME (until then runs proceed without it, with a log warning). New pairings and the next dispatcher rotation use cert_days (default 365, was 825); existing certificates keep their lifetime. maintain --json reports ok: 0 when the rotation check returns an error.

- **Fixed** the release tarball now ships `src/` (the executor source), so `install.sh --agent` from the tarball builds the executor; `make-release.sh` fails the cut if the tarball lacks `src/ctrl-exec-executor.c`. (T-098)
- **Fixed** `install.sh` names a missing `src/ctrl-exec-executor.c` as the problem and no longer tells the operator to install gcc and libcap-dev in that case. (T-098)
- **Fixed** the `.sha256` files (release and brand tarballs) name the bare file, so `sha256sum -c` works in the folder the files were downloaded to. (T-098)
- **Fixed** `cert_days` now governs the certificate signed at pairing and the dispatcher's own certificate, as `ctrl-exec.conf.example` always said: pairing ignored it and issued 825 days, and the dispatcher's own certificate defaulted to 825; all three (pairing, renewal, own cert) now share one default of 365, a value that is not a positive whole number is logged and 365 used. Existing certificates keep their lifetime; new pairings and the next dispatcher rotation get `cert_days`. (T-099, R-040)
- **Added** `ced maintain --json` carries the outcome of each step: `renewed` (agent names), `renew_failed` (`{agent, error}`), `rotate` (`{rotated, serial}` or `error`), and the counts `expired`, `retired`, `purged`; the text output gains one counts line and the `ACTION=maintain` log line the same counts. A pass that renewed or rotated used to print the same JSON as a quiet one, and a failed renewal was only in the log. `ced ping --json` results also gain `renewed` or `renew_error` on an agent renewed (or failed) during that ping. The four existing fields keep their meaning. (T-100, R-041)
- **Changed** `maintain --json` reports `ok: 0` when the rotation check returns a non-fatal error (no certificate configured, file missing, expiry unreadable), which printed `ok: 1` before; `failed` still lists only phases that died and the exit code is unchanged. (T-100)
- **Added** the dispatcher's auth hook can name the authenticated caller with one `caller=<name>` line on its stdout on an allow, and the script gets it as `ENVEXEC_CALLER_NAME` (direct, async and through the executor, which takes it in a new frame v3) and the agent's `ACTION=run` line as `CALLER`, so a tool can record who asked; no request field, header, argument or input can set it, and the dispatcher, the agent and the executor each check it (1-64 of `A-Z a-z 0-9 . _ @ -`, else dropped with a WARNING). Hooks that print nothing are unchanged; an executor not yet restarted after the upgrade refuses the new frame before running anything and the agent resends the run without the name, logging a WARNING. (T-101, R-038)

## 0.14.8 — run results say which address the dispatcher connected to

Upgrading from 0.14.7: nothing to do. The new result field is additive.

- **Added** `addr` on every per-host run result (POST /run sync and async, the stored record read by GET /status, `ced run --json`): the address the dispatcher connected to, host part only, so a caller that opens its own connection to an agent paired with `--lookup-by ip` does not have to resolve the registry name. (T-096)

## 0.14.7 — an agent listens on one address; per-agent timeouts; the hook knows its caller

Upgrading from 0.14.6: nothing to do. Every new setting is off by default.

- **Added** agent.conf `bind = <address>`: the agent listens on that one IPv4 or IPv6 address instead of every address (HPS: an admin agent on 127.0.0.1 only); unset, it behaves as before. An invalid value (a host name, a bracketed address) stops the agent starting with the reason printed and logged, and `self-check` shows the address in force; the NixOS module has a `bind` option. (T-092, R-036)
- **Added** the dispatcher's auth hook is told who is asking: `ENVEXEC_CALLER` (`cli` or `api`) and `ENVEXEC_LISTENER` (`unix`, `tcp` or `tls` for an API caller, empty for `ced`), also `caller` and `listener` in the hook's JSON; both are set by the code path, never from the request, so a hook can tell `ced` from an API caller that also appears as 127.0.0.1 without reading `/proc`. Existing hooks ignore them and the agent's hook is unchanged. (T-093)
- **Added** a per-agent read timeout: `edit-agent <name> --read-timeout <n>` (also `approve --read-timeout`) stores `read_timeout` in the agent's registry record, and every call to that agent (run, async submit, status, ping, capabilities, renewal, CLI and API) waits that long instead of the dispatcher's `read_timeout`; `--read-timeout default` removes it, `list-agents` shows it (text suffix, and a new `read_timeout` field in `--json`), and a value that is not a positive whole number is refused by the CLI. A bad value already in a record is logged (`read-timeout-invalid`) and the global value used. Without it nothing changes, and an older dispatcher ignores the field. (T-094)
- **Added** `api_forward_token = no` in the dispatcher config stops the API passing the caller's token on to the agents (it would otherwise reach each script's stdin context under `input=context`); the API's own auth hook still receives it, `ced` is unchanged, and the default (`yes`) behaves exactly as before. (T-095, R-036)

## 0.14.6 — large script input and large results get through

Upgrading from 0.14.5: nothing to do. Upgrade the agents as well as the
dispatcher: input over 16 KiB needs the agent fix.

- **Fixed** the agent, the API and both pairing exchanges read the whole request body: they read it with one `read`, which on a TLS connection returns at most one 16 KiB record, so a run with input over about 16 KB reached the agent cut short and failed with `invalid JSON`; one helper now reads until `Content-Length` bytes have arrived, a body that ends early is answered 400 (or the exchange's own error) and never passed on, and a peer that stops sending mid-body is given up on after 30 seconds. (T-089, R-034)
- **Fixed** a sync run (`ced run`, the API, ping and the other host fan-outs) with a large result could hang forever: each host worker wrote its whole result to a pipe and the dispatcher waited for the worker to exit before reading it, so a result over the 64 KiB pipe buffer blocked both for good; the dispatcher now reads the pipes as results arrive and reaps a worker once its pipe closes, with the same concurrency limit, failure reasons and result order. The agent had the same pattern reading a script's stdout and stderr one after the other, so a script writing over 64 KiB to stderr before closing stdout hung the run; both are now read together. (T-090, R-034)

## 0.14.5 — ced run sends script input; install.sh in containers

Upgrading from 0.14.4: nothing to do.

- **Added** `ced run --input-file <file|-> [--input-field <name>]` and `--input-json <file|->` send confidential script input (`input=raw`, `raw:<name>`, `fields`) from the dispatcher CLI, on the direct path and through the API socket, so an automation with `ced` and the dispatcher key no longer needs `ctrl-exec-api` and the CLI plugin just to pass stdin; the input gets the API's validation before any hook, lock or dispatch and reaches only the agents (never argv, logs, the run store or the hook environment), it is refused with `--async`, and the usage text notes that without `--json` the exit status is 0/1, not the script's. (T-086, R-031)
- **Fixed** `install.sh` takes the systemd path only when systemd is running (`/run/systemd/system`), not when the `systemctl` binary exists; in a container with another PID 1 it warns and exits 0 instead of failing on the unit step. (T-087)

## 0.14.4 — renewal keeps the agent's name; no trailing dots in a default name

Upgrading from 0.14.3: nothing to do. Upgrade agents paired with
`request-pairing --name` before their certificate is due for renewal; on
0.14.3 that renewal is refused.

- **Fixed** a certificate renewal asked the agent for a CSR named by `fqdn()`, which the dispatcher refuses unless it equals the registered name (it binds the CSR CN to it), so an agent registered as `host..` (R-029) or paired with `request-pairing --name foo` (0.14.3) could not renew; the CSR now carries the CN of the agent's current certificate, falling back to `fqdn()` only when that is missing, unreadable or has no CN. (T-084)
- **Fixed** an agent on a node with no DNS domain paired as `host..` (`hostfqdn()` returned a trailing dot) and `ced run host` said unknown agent; the default name now has trailing dots removed and falls back to the short hostname when no domain is left, and the dispatcher refuses a new pairing request whose hostname has an empty label (`host..`, `host.`; `invalid-hostname`); other names, such as ones with `_`, pair as before. Registrations already on disk, such as `host..`, keep loading and renewing. (R-029, T-084)

## 0.14.3 — an agent chooses its name; a re-paired node replaces its old registration

Upgrading from 0.14.2: nothing to do.

- **Added** `ctrl-exec-agent request-pairing --name <name>`: the agent registers under the name the operator chose instead of the FQDN from `hostfqdn()` (which carries a DHCP lease's domain); validated as a hostname before any key is made, used as the request's hostname and the CSR CN, FQDN warning skipped. Default unchanged. (T-081)
- **Added** `ced approve <reqid> --replace` unregisters any other agent whose registered address is the address the request came from, once the new agent is registered (logged `unpair` with `REPLACED_BY`; the old certificate stays valid until expiry, as for `unpair`), for a node that re-pairs under a new name; `list-requests`, the pairing queue and `approve` note such an agent, and without the flag nothing is removed. `unpair` is now in `docs/REFERENCE.md`. (T-082)
- **Changed** `self-check` with `executor_socket` unset now says which user scripts run as and, with the shipped systemd unit, that they have no devices or capabilities and so need the executor and a profile for root, `/dev` or a capability; NIXOS.md and REFERENCE.md say the same, so a missing `/dev/zfs` is no longer read as a udev fault. (T-083)

## 0.14.2 — netboot images carry their scripts; ced through the API socket

Upgrading from 0.14.1: nothing to do. Existing agent registrations are not
changed; a new pairing of an agent whose name does not resolve on the
dispatcher is registered by the address its request came from.

- **Fixed** the NixOS module left a script given as a path literal (`scripts.<name>.source = ./name.sh;`) out of the built system, so a system built for another machine (a netboot or squashfs image) had an empty `/opt/ctrl-exec-scripts` and activation failed with `install: cannot stat`; on a host that evaluates its own configuration the file happened to be there. A new flake check (`script-closure`) builds a system with such a script and fails unless the script is in its closure. (T-077)
- **Fixed** `ctrl-exec-agent request-pairing --background` returned the request id only once the request was approved or timed out when its output was captured (`reqid=$(...)`), because the waiting child kept the caller's stdout; the child now runs in its own session with stdin, stdout and stderr on `/dev/null`, so the command returns as soon as the id is printed and completion is followed with `pairing-status` or the log (`pair-complete`, `pair-denied`, `pair-timeout`, as before). Output, exit codes and the non-background path are unchanged. (T-078)
- **Changed** pairing registers an agent `lookup_by=ip`, by the address its request came from, when it asked for no `lookup_by` and its name does not resolve from the dispatcher, checked once when the request arrives so approve never waits on DNS, instead of a hostname lookup known to fail; `list-requests` and `approve` say so and give the edit-agent line to go back. A name that resolves keeps hostname, as does an explicit `--lookup-by hostname` on the agent or on `approve`; existing registrations are untouched. (T-079)
- **Added** `ced run` and `ced ping` for a user who cannot read `dispatcher.key` (a `ctrl-exec` group member; the key stays 0600) now go through the API's unix socket by themselves when `api_socket` is set and the user may connect to it: the request goes to `POST /run` or `POST /ping` and the result is printed as on the direct path - the same text, `--json` and exit codes, a hook denial `Denied: <reason>` with exit 1 - with `--username`/`--token` (or `$USER`/`ENVEXEC_TOKEN`) in the request body. The API runs the auth hook (which sees the caller's `peer_uid`) and the run lock; `ced` calls neither on this route. `--async` and `--port` are refused with a pointer to sudo, and `ping` through the API does not renew certificates. Without a usable socket the T-076 message gains one line about `api_socket`. A new `Exec::APIClient` (core Perl, no new dependency) speaks to the socket; `docs/API.md` has an example hook that allows one uid a named set of scripts on named hosts. Users who can read the key, and root, are unchanged. (T-080)

## 0.14.1 — the agent on NixOS; ced for operators says what it needs

Upgrading from 0.14.0: nothing to do. `script_path` is unset by default, so
scripts get the same PATH as before.

- **Added** `script_path` in agent.conf: the PATH scripts get, run directly, async or through the executor (both read the same value from the same file and follow a reload), so a host such as NixOS, whose standard directories are almost empty, can name its own (`/run/wrappers/bin:/run/current-system/sw/bin`). Unset, the fixed PATH of earlier releases is used, so existing hosts are unchanged. An invalid value never stops the agent or the executor: both log the reason and use the default; `self-check` shows the PATH in force and `doctor` reports an invalid value, and notes an entry that is missing or whose directory is not root-owned or is writable by others. The PATH never comes from a request or an inherited environment. (T-074)
- **Added** Nix flake with `ctrl-exec-agent` and `ctrl-exec-dispatcher` packages, a NixOS module `services.ctrl-exec-agent` (users, directories, units with the shipped hardening, `agent.conf`/`scripts.conf` as real files, scripts copied out of the Nix store as root-owned files, opt-in executor, `script_path`) and a two-node NixOS VM test (pairing, direct run, run under a profile, staged-cert adoption), so the agent runs on NixOS; docs/NIXOS.md. (T-075)
- **Changed** `ced` run by a user who cannot read `dispatcher.key` (a `ctrl-exec` group member; the key stays 0600 by design, so the group cannot authenticate to agents as the dispatcher) now stops before connecting with a plain message on stderr - the key path, the user, and "use sudo or the API" - and exit 1, instead of LWP's "SSL_key_file ... Permission denied"; `doctor` run by such a user reports a PROBLEM that ced will not work for them (it was a note, or nothing, when the directory could not be searched). Commands that do not connect to agents, and root, are unchanged. `ced ping|run <short name>` for an unknown agent adds "Did you mean <name>.example.com?" when exactly one registered name starts with `<name>.`. The `ced` doc lines now say who can run it. (T-076)

## 0.14.0 — an agent serves several dispatchers; doctor

- **Changed** the agent's `ca.crt` is a bundle of dispatcher CAs: pairing appends the dispatcher's CA (once per SHA-256 fingerprint) instead of replacing it, so pairing a dispatcher that has its own CA no longer cuts off the dispatchers already paired; an existing single-CA `ca.crt` is a bundle of one and is used as it is. A renewed agent certificate must come from the CA that issued the current one. (T-061)
- **Changed** the trusted-dispatcher map is keyed by issuing CA and serial (`<ca-fingerprint> <hex-serial> <dispatcher-id>`), so a certificate from another trusted CA that carries a trusted serial is refused instead of being taken for that dispatcher; rotation records the caller's CA. A pre-0.14 map is upgraded in place on the agent's first start with the fingerprint of its CA (logged `trusted-map-upgrade`), with no operator step. (T-061)
- **Added** `revoked-serials` lines of the form `<ca-fingerprint> <serial>`, which revoke a serial under one CA only; a serial-only line still revokes that serial under every CA. (T-061)
- **Added** verified pairing: `ctrl-exec-agent request-pairing --dispatcher-fingerprint SHA256:<hex>` (the dispatcher's CA fingerprint; colons and either case accepted, a malformed value refused before connecting) makes the agent check, after the TLS handshake and before sending anything, that the pairing listener's certificate chains to that CA. On a mismatch it stops with `Pairing refused:` naming the expected and seen fingerprints, logs `ACTION=pair-verify-failed`, and never sends its CSR, which closes the six-digit code grinding window for an attacker in the path. Works with `--background` (refused before the request ID is printed) and in the agent container (`DISPATCHER_FINGERPRINT`). Without the flag pairing is unchanged. (T-041)
- **Added** the pairing listener sends its CA certificate after its own, and the `pairing-mode` banner (foreground and `start`) prints the CA fingerprint and the agent command with it, ready to paste, to use on any untrusted network; `ctrl-exec-dispatcher ca-fingerprint` prints the fingerprint alone. If `ca.crt` is missing or did not issue the served certificate the banner says verified pairing is unavailable and logs `ACTION=pairing-ca-unavailable`; pairing works as before. (T-041)
- **Fixed** the website said `request-pairing --background` prints the pairing code and waits 600 s by default; it prints only the request ID, and waits 30 s by default (600 max). (T-041)
- **Changed** a dispatcher whose real config is still at the old `/etc/ctrl-exec` (`ctrl-exec.conf` and the CA key `ca.key` there, `/etc/ctrl-exec-dispatcher` absent or only the seeded example with no CA) now upgrades with no manual step instead of refusing to start (T-047): the deb postinst and `install.sh` move it to `/etc/ctrl-exec-dispatcher` with one rename (a seeded directory is kept as `/etc/ctrl-exec-dispatcher.seeded`), leave a symlink at the old name, point the paths in `ctrl-exec.conf` at the new directory (previous file kept as `ctrl-exec.conf.pre-0.13`) and log `ACTION=config-migrated`. Where it cannot be moved - a container volume mounted at `/etc/ctrl-exec`, or a host not yet upgraded by the package - `ced` and `ctrl-exec-api` run on it in place, paths unchanged, and log `ACTION=config-dir RESULT=in-place`; the volume can be mounted at the new path at leisure, and a 0.12-era compose file works unchanged. An old `ctrl-exec.conf` without `ca.key` (a CA kept elsewhere through `ca =`) is moved too when the new directory does not exist, as before. Both directories holding a CA, an old directory with no CA beside an existing new one, and a symlink elsewhere are still refused (exit 78). A fresh or already migrated host sees no change. (T-065)
- **Added** an agent already paired with one dispatcher pairs with another that has its own CA the usual way (`request-pairing --dispatcher <host>`, `approve` there), with no key or CA file copied: it keeps its key and certificate and presents them, with their CA, beside a CSR from the same key; the pairing code covers all three and `list-requests` shows both fingerprints. The dispatcher signs nothing, pins that CA in the agent's registry entry, verifies that agent against it alone and never renews its certificate (the issuing dispatcher does, and the pin survives it). Before, pairing replaced the agent's certificate, so the first dispatcher could no longer verify it. `--rekey` makes a new key and certificate as before; a dispatcher older than 0.14 does not confirm it keeps the certificate and the agent withdraws (`ACTION=pair-keep-unsupported`). With `--dispatcher-fingerprint` the CA delivered at approval must be the verified one. (T-062)
- **Changed** the agent's TLS listener takes a changed CA bundle without a restart: `ca.crt` and the trusted-dispatcher map are watched like `agent.conf`, and a pairing is in effect at the agent's next connection (`ACTION=ca-bundle-reload`). (T-062)
- **Changed** `setup-ca` names a new CA `ctrl-exec CA <dispatcher-id> <random>` instead of `ctrl-exec CA`, and every certificate a CA issues carries Subject and Authority Key Identifiers (and `CA:FALSE`), so an agent holding several dispatcher CAs never confuses same-named ones. Existing CAs are not regenerated. (T-062)
- **Added** `ctrl-exec-agent remove-dispatcher <id>` (root): the agent stops trusting one dispatcher without touching the others. It removes the id's trusted-map entries and each of its CAs from `ca.crt` unless another dispatcher is under that CA, writes both atomically, sends SIGHUP to the running agent (`--pidfile`, the init pid file or systemd's MainPID) and logs `ACTION=remove-dispatcher`. An unknown id changes nothing and names the known ids. The map change and the CA's removal from the TLS listener take effect at the reload; no restart is needed. The last CA, and the CA that issued the agent's own certificate (which `self-ping` and renewal need), are never removed from `ca.crt`; removing the issuing dispatcher warns that it can no longer renew the certificate, and when it expires, and that the agent should be re-paired. Removing the last dispatcher leaves an agent that starts but refuses every caller. (T-064)
- **Added** `ctrl-exec-agent list-dispatchers`, one stable line per dispatcher and CA (`<id> <ca-fingerprint> <serial>[,<serial>...]`, with a trailing `issuer-of-agent-cert` on the line whose CA issued the agent's certificate), and a `Dispatchers:` line in `self-check` that says `NONE trusted` when the agent would refuse every caller. (T-064)
- **Added** `scripts.conf` option `dispatchers=<id>[,<id>...]` (order-independent, like `profile=`) limits a script to the named dispatchers on an agent paired with several, so a script can belong to one of them without an auth hook. The dispatcher is the id the agent resolved from its own trusted map for the connection (issuing CA and serial), never anything the request says. Another dispatcher does not see the script in `/capabilities` and a run of it is refused `script not permitted: dispatcher '<id>' is not in its dispatchers= list`; the executor reads the limit from its own `scripts.conf` and refuses too (`executor: script not permitted for dispatcher '<id>'`), so an agent that has not picked up an edit cannot run it for the wrong dispatcher. An id not in the trusted map is logged once per load (`ACTION=allowlist-unknown-dispatcher`) and the entry kept; a malformed value skips the entry. `cea self-check` shows the limit. No option: every trusted dispatcher, as before. Agent and executor parse it identically (t/exec-conformance.t). (T-063)
- **Added** `dispatcher=` (singular) in `scripts.conf` is read as `dispatchers=` by the agent and the executor alike (with both on a line the last one wins), so the likeliest typo limits the script instead of leaving it open to every dispatcher. Any other unknown `key=value` option is still ignored, but the agent now logs it once per load (`ACTION=allowlist-unknown-option NAME=<script> OPTION=<key>`, WARNING) and `cea self-check` shows `[warning: unknown option '<key>']`; the entry runs as before. (T-063)
- **Added** the dispatcher CA marks every certificate it issues with its role, in a non-critical private extension (OID `2.25.266442206991433179228746487034237142618`, value `dispatcher` or `agent`): `dispatcher` for its own certificate (`setup-ctrl-exec`, rotation), `agent` for every certificate signed from a CSR (pairing approval, renewal), set by the CA and never copied from the CSR. Verified pairing (`--dispatcher-fingerprint`) now refuses a pairing listener presenting a certificate from the pinned CA that is marked `agent` (`Pairing refused:`, `ACTION=pair-verify-failed`, the CSR is not sent), so a host holding a paired agent's certificate and key no longer passes; it accepts one marked `dispatcher`, or unmarked. Nothing is reissued on upgrade: agent certificates gain the mark at their next automatic renewal and the dispatcher's at its next rotation, and until then the T-041 limit stands for unmarked certificates. `Exec::CertInfo::cert_role` reads the mark. TLS handshakes are unchanged (OpenSSL 1.1 and 3). (T-066)
- **Added** `ctrl-exec-agent doctor` and `ctrl-exec-dispatcher doctor`, so an upgrade problem is reported with its cause and fix instead of surfacing as a symptom ("(no scripts)", "Connection refused", a refusal to start): one line per finding (`PROBLEM` or `note`, what, and the command that fixes it), each also logged as `ACTION=doctor-finding`. The agent's checks: agent.conf, every scripts.conf entry (skipped and why, missing or not executable, the ownership rule under `script_ownership = warn` - a note naming the scripts and what `strict` would do, never a refusal - unknown options, `dispatchers=` ids not in the trusted map), profiles without the executor, the executor socket, pairing and the certificate, and the trust state (a map entry whose CA is not in `ca.crt`, a CA no entry uses, pre-0.14 map lines, a certificate whose issuing dispatcher was removed - a problem within 30 days of expiry, a note before - and serial-only revocations with several CAs). The dispatcher's: an old `/etc/ctrl-exec` used in place or refused (doctor runs either way), ctrl-exec.conf, CA and certificate, the auth hook (missing, not executable, or allowing everything as the shipped example does), the API listener settings and socket mode and group, and agents whose pinned-CA certificate expires within 30 days. Runs without root, reporting what it could not read as a note; exit 0 when no problem is found, 1 when one is, 2 on bad usage; `--json` for automation; `--brief` for problems only. (T-055)
- **Added** `doctor --fix` makes only changes that cannot lose data or widen access: on the agent, pre-0.14 trusted-map lines upgraded in place (as the agent does at start) and a CA in `ca.crt` that no trusted dispatcher uses and that did not issue the agent's certificate removed (never the last); on the dispatcher, the API socket's mode and group restored to what `ctrl-exec-api` sets at every start. Permissions of script directories are reported, never changed. A second `--fix` changes nothing. (T-055)
- **Added** the deb postinst of both packages and `install.sh` run `doctor --brief` after an upgrade and print the result (one line when there is nothing to fix); report only, and never a reason for the install to fail. (T-055)
- **Added** `tools/openssl11-check/run.sh`: runs the TLS, certificate, CA-bundle and trusted-map tests of a commit in a Debian 11 (or Ubuntu 20.04) container against OpenSSL 1.1.1 and Net::SSLeay 1.88, removes everything and prints a verdict; run by hand before a release cut, as it pulls the base image. The two-CA trust tests failed on OpenSSL 1.1 only because the test rig's certificates lacked an Authority Key Identifier there (`openssl x509 -req` adds one only on OpenSSL 3); the rig now asks for it as the CA does, and those tests, `pairing-code-binding.t`, `rotation.t` and `pairing-timeout.t` now run and pass on 1.1. (T-067)
- **Changed** an agent that refuses a dispatcher certificate because it predates 0.14 (no Authority Key Identifier) and its CA has the same name as another CA the agent trusts now says so in the `tls-failure` log line, with the fix (upgrade that dispatcher, `ctrl-exec-dispatcher rotate-cert`, pair again); the dispatcher's error for an agent that refuses its handshake says the same when its own certificate has no identifier; what is accepted or refused is unchanged, since OpenSSL's "certificate verify failed" did not say the dispatcher was too old. (T-068)
- **Added** `doctor` notes for that case: `dispatcher-cert-no-aki` on a dispatcher whose certificate has no Authority Key Identifier (fix `rotate-cert`) and `ca-same-name` on an agent whose `ca.crt` holds CAs with one name, so the incompatibility is visible before a dispatcher is refused. (T-068)
- **Fixed** dispatcher certificate rotation (`rotate-cert`, and the automatic rotation before expiry) cut the dispatcher off from every agent: it replaced the served certificate before broadcasting the new serial, so the broadcast presented a serial no agent trusted, every agent refused it (`serial-broadcast-fail ... serial mismatch`, agent `serial-reject`) and then refused the dispatcher. A rotation now stages the new pair as `<cert>.next`/`<key>.next`, broadcasts the serial authenticated with the current certificate, and installs the new pair only after that; the agent's check (a serial is accepted only from a dispatcher certificate it already trusts) is unchanged. The previous pair is kept as `<cert>.prev`/`<key>.prev` until the old serial is retired, so an agent offline during the broadcast is caught up by the next `maintain` run instead of being lost; `rotate-cert` again while agents are still pending keeps the pair they trust. An interrupted rotation is finished by the next `maintain` or `rotate-cert`, never replaced. The broadcast and the retirement now reach each agent at its registered address and port (`lookup_by`, `port`) rather than by name on 7443, and `maintain` now retires the previous serial after the overlap window (it never did, so the old serial stayed trusted). No restart is needed: each connection to an agent loads the certificate files. An agent cut off by a rotation before 0.14 needs pairing again; `doctor` names it (`agent-missed-rotation`) and reports an unfinished rotation (`rotation-unfinished`). (T-069)

## 0.13.2 — scripts.conf edits work without a reload

Upgrading from 0.13.1: nothing to do. An edit to `scripts.conf` or
`agent.conf` now takes effect at the next request; `systemctl reload
ctrl-exec-agent` still works but is no longer needed after an edit.

- **Fixed** after `input=fields` was edited into `scripts.conf`, context scripts were refused by the executor as `takes input=fields but the agent sent no input (it is older than this executor)` until the agent was restarted: the executor reads `scripts.conf` and `agent.conf` for every run, the agent only at start-up and on SIGHUP. The agent now checks both files (inode, size, modification and change time) before handling each connection and, when either changed, reloads them exactly as SIGHUP does (`ACTION=allowlist-reload REASON=changed`, once per change), in the serve loop's parent so every later connection sees it. SIGHUP still reloads (`REASON=signal`). `port`, `cert`, `key` and `ca` still need a restart; a change to the revocation list or trusted-dispatcher map alone still needs SIGHUP. (T-059)
- **Changed** a `scripts.conf` entry naming a profile `agent.conf` does not define is skipped with the reason `profile '<name>' is not defined in agent.conf` (logged as `allowlist-skip`, refused as `script not permitted: <reason>`, listed by self-check as SKIPPED); it used to fail the whole start-up or reload, which on a reload kept the old allowlist while `systemctl reload` reported success. The rest of the file loads. (T-059)
- **Changed** non-breaking spaces pasted into `scripts.conf` or `agent.conf` (U+00A0, U+2000 to U+200A, U+202F, as a terminal or chat UI inserts them) read as ordinary spaces in the agent and the executor alike, so a pasted line works as typed; the agent logs `ACTION=config-nonascii-space FILE=...` once per load of a file that held any. Before, `profile=cert-deploy<NBSP>input=fields` was read as one undefined profile name. Parity fixtures in t/exec-conformance.t. (T-059)
- **Changed** the executor's refusal of a run with no input for a script it reads as `input=raw` or `fields` names the mismatch and the fix: `scripts.conf declares '<name>' input=<mode>, but the request carried no input; if scripts.conf changed, run 'systemctl reload ctrl-exec-agent'`. It no longer says the agent is older, which the request cannot show. (T-059)
- **Added** `tools/upgrade-rig` scenario s5: the reported sequence as root under systemd (a fields script run without and with input, then context scripts), pasted forms of the line, edits with no reload, an undefined profile, SIGHUP. (T-059)

## 0.13.1 — existing script layouts run again

Upgrading from 0.13.0: nothing to do. Scripts that 0.13.0 refused for their
ownership run again; `sudo ctrl-exec-agent self-check` shows a warning with
the reason next to each, and `script_ownership = strict` in `agent.conf`
restores the 0.13.0 behaviour once the layout is fixed.

- **Changed** the script ownership rule (T-045) no longer refuses scripts by default, because on upgrade it removed every script on hosts whose script directory or a parent is group-writable or user-owned (e.g. `/srv/scripts` `2775 root:dev`, a group-writable `/srv`), leaving the agent with no scripts. New `agent.conf` key `script_ownership = warn | strict` (default `warn`; any other value is a configuration error in both the agent and the executor). With `warn` a script that breaks the rule stays allowlisted and runs; the agent logs the reason once per `scripts.conf` load (`ACTION=script-ownership`, WARNING), `self-check` shows it next to the script (`[warning: '/srv/scripts' is group-writable]`) together with the mode, and nothing is added to the run's output. The executor still checks the rule before every run but in `warn` mode runs the script, binding the exec to the file the path names at that moment. `strict` keeps the 0.13.0 refusal in the agent and the executor. The agent and executor parse the key identically (t/exec-conformance.t); docs/SECURITY.md states the trade-off (`warn` lets anyone who can write the script or a directory on its path change what a profile runs) and recommends `strict` once self-check is clean. New t/exec-ownership-warn.t; t/agent-script-ownership.t and t/exec-ownership-root.t cover both modes. (T-054)
- **Added** `tools/upgrade-rig/`: installs the previous release on real-world layouts (scripts in a group-writable `/srv/scripts` owned by a user, the dispatcher's old config directory, a containerised dispatcher with a job parsing the CLI's output), upgrades to a given commit's debs and checks everything still lists and runs with no manual step. A required check before each release (docs/DEVELOPER.md). (T-057)

## 0.13.0 — confidential run input and output; executor hardening; API socket

Headlines: a script can receive secrets as named input fields that never
appear in arguments, environment, logs or stores (`input=`), and declare that
its output is returned but never stored (`output=confidential`); the API can
listen on a unix socket or with TLS; the executor checks script ownership,
hands the action only stdin, stdout and stderr, and runs in the agent
container; a fresh dispatcher install denies API requests until an auth hook
is enabled.

Upgrading from 0.12 - check these before or during the upgrade:

- The dispatcher's configuration lives in `/etc/ctrl-exec-dispatcher/`. The
  packages and `install.sh` move it; a container that mounts its own config
  must change the mount and the paths inside `ctrl-exec.conf`. A real
  `/etc/ctrl-exec` directory makes `ced` and `ctrl-exec-api` refuse to start
  (exit 78). (T-008, T-047)
- Allowlisted scripts must be root-owned and not group- or other-writable,
  down from `/`; a script that is not is refused with the reason. (T-045)
- A fresh install no longer enables the example auth hook (which allows
  everything). An existing `ctrl-exec.conf` is kept: if it names the seeded
  `auth-hook` that ends `exit 0`, the API is still allow-all - check it. (T-046)
- The API TLS settings are `api_tls_cert` / `api_tls_key`; the old
  `api_cert` / `api_key` stop the API from starting, naming the new key, and
  half a TLS pair is refused instead of serving plain HTTP. (T-013)
- The executor is now `ctrl-exec-executor` (was `ctrl-exec-exec`); upgrades
  switch over. An agent container needs `SYS_ADMIN`, `SETPCAP` and
  `apparmor=unconfined` for the executor (see docs/DOCKER.md). (T-008, T-048)
- Confidential input and output need 0.13 on both ends: upgrade agents first,
  then switch callers to `--input-fields` (the cert-deploy plugin: agents with
  `input=fields` and `output=confidential`, then the job). (T-013, T-053)

- **Fixed** docs/SECURITY.md claimed the agent enforces "schema validation (constrained arguments)" and that the surface is "argument-constrained"; core never validates argument values (the schema sidecar is advertised data only). SECURITY.md now says so everywhere and points to the auth hooks (dispatcher hook and the agent's `auth_hook`, both given `ENVEXEC_ARGS_JSON`) as the place to constrain arguments. (T-010)
- **Fixed** docs/TROUBLESHOOTING.md answered "profiles are optional?" with "Yes"; only the per-script `profile=` is optional, `[profile default]` in agent.conf is mandatory (an undefined profile exits 78). The answer is corrected and a troubleshooting entry added for "script(s) reference an undefined profile" with the `[profile default]` fix. (T-015)
- **Fixed** `self-check`, `self-ping`, `pairing-status` and `serve` reported a
  configuration error (or "not paired") when the real cause was a permission
  error on a root-only file because they were not run as root. They now say the
  command needs root, name the file and show the sudo form (`serve` exits 78
  with the permission error named); real configuration errors are unchanged.
  `pairing-status` and `self-check` now read the certificate directory beside
  `--config` rather than a fixed path. (T-006)
- **Fixed** `self-ping` failed obscurely, or with an unrelated "not paired"
  complaint, when the agent was not running. It now probes the configured port
  first (a plain loopback TCP connect, no root needed) and says "ctrl-exec-agent
  is not running" with the start command for the host's init system; `self-check`
  adds an informational running / not-running line. (T-007)
- **Fixed** the executor deadlocking on an action that writes more than a pipe
  buffer of output before reading its stdin, or never reads it: the handler
  wrote the whole stdin payload with a blocking write before draining stdout
  and stderr, so each side waited on its own write. stdin is now written
  non-blocking from the same `select` loop that drains the output, and closed
  once written or on EPIPE. (T-036)
- **Changed** the executor to give a `run_as` action `HOME`, `USER` and
  `LOGNAME` from the run_as user's passwd entry, so its tools (docker, git,
  ssh) find their home; before, the action got `PATH` alone and such tools
  failed or fell back. A numeric `run_as` with no passwd entry and a profile
  without `run_as` are unchanged; `PATH` stays fixed and nothing from the
  request or the executor's own environment is passed. The home is not
  created, and a `writable` profile must list it. (T-004)
- **Fixed** an agent without an executor could be killed by SIGPIPE when a script
  exited without reading its stdin: the Perl runner wrote the request context
  with no SIGPIPE guard (the same race T-034 fixed in the C executor), so the
  per-connection handler died and the run got no response. SIGPIPE is now
  ignored around the stdin write only, EPIPE is treated as "the script did not
  read its input", and the script always starts with SIGPIPE at its default even
  if the agent was started with it ignored. (T-038)
- **Changed (security)** the CA now issues a random serial for every certificate
  (CA, dispatcher, pairing and renewal): 16 bytes from `Exec::Random`, top bit
  clear, 32 lowercase hex digits, already in the canonical form the
  trusted-dispatcher map, revocation list and registry compare on. Serials were
  sequential from `01` and predictable, and the serial is the trust identity.
  Existing CA directories keep working; `ca.serial` is no longer read or
  advanced (it remains as the signing lock file) and certificates already
  issued keep their serials. (T-023)
- **Fixed** `/run` `args` are now type-checked: any element that is a reference or undef is rejected (agent: `exit -1` error before allowlist/auth/exec, the real boundary; dispatcher API: 400), so such values never reach the exec boundary. (T-024)
- **Fixed** lock files (dispatcher `locks/`, agent `.locks/`, registry lock) are opened with `O_NOFOLLOW`, so a symlink planted at a lock path is refused with a clear error instead of being followed and its target created or chmod-ed. (T-024)
- **Fixed** lock files no longer accumulate: idle files are swept opportunistically (`Exec::Lock::acquire`, and the agent's `AsyncRunner` purge). Release still does not unlink (that would let two processes lock different inodes of one lock); the sweep unlinks only while holding the flock, and lockers re-check the path after locking and retry on the fresh file. (T-024)
- **Changed** docs (and `etc/auth-hook.example`) now say `ENVEXEC_SOURCE_IP` is the reverse proxy's address, not the client's, when ctrl-exec sits behind one, so hooks must not use it for client identity there. (T-024)
- **Changed (security)** the pairing confirmation code is now bound to the
  dispatcher certificate the agent saw on the pairing connection: v2 =
  `SHA-256(CSR || SHA-256 fingerprint of that certificate's DER)`, same six
  digits. A man in the middle on port 7444 must show the agent its own
  certificate, so the two codes no longer match even when it relays the CSR
  unchanged (the old `SHA-256(CSR)` code matched). The agent prints the code
  once connected and states `code_version: 2` in its request; the dispatcher
  shows `v2` codes for those and the old code, marked `v1, pre-0.13 agent`, for
  agents that send no version, in the prompt, `list-requests` and `approve`.
  Upgrade dispatchers before agents: an older dispatcher shows a code a 0.13
  agent will not match (the agent warns). Existing pairings are untouched.
  (T-022)
- **Added (security)** the pairing listener refuses a CSR that is not exactly
  as openssl writes it, so text appended to a relayed CSR cannot be varied
  until the codes match. Agents send openssl's own output, so genuine requests
  are unaffected. (T-022)
- **Fixed** the Perl and C config parsers now agree on every case in a broadened conformance corpus (t/exec-conformance.t, which gates them in the normal suite): the executor takes the last valid duplicate script name as the front end does, honours `script_dirs` only at top level, treats `[PROFILE x]` case-insensitively, restricts everything for a `script_dirs` that yields no directory, rejects malformed lines, NUL bytes and the reserved top-level keys `profiles`/`tags`, and rejects over-long or over-numerous values instead of truncating them (the front end enforces the same limits). (T-031)
- **Added** a `status-read` audit log line for every `GET /status/{reqid}` (caller IP, reqid, recorded submitter, served / denied / not-found; never the token or output), so reads of a run's output are attributable. (T-030)
- **Added** `etc/auth-hook-args.example`, an opt-in agent `auth_hook` that validates a run's arguments against the script's schema sidecar (`argv` mapping; type, enum, pattern, bounds, and realpath-resolved `x-path-prefixes`), denying with exit 3 and a syslog line that names the argument and rule but never the value; shipped by `install.sh` and the Debian agent package, off unless `auth_hook` names it. Documented in `docs/SECURITY.md` and `docs/SCHEMA-SIDECAR.md`. (T-011)
- **Fixed** `ced maintain` reported success when a phase failed: it now exits 1
  and `--json` gives `"ok":0` with a `"failed"` array of phase names (the key is
  always present, empty when all passed); text output names the failed phases.
  Every phase still runs, so one failure does not stop the others. A systemd
  timer run now shows the unit as failed instead of hiding a stalled certificate
  renewal. (T-040)
- **Fixed** the agent not reloading `agent.conf` on SIGHUP: an operator who
  tightened `allowed_ips`, a rate limit, `max_children` or `auth_hook` and reloaded
  was not protected. SIGHUP now parses `agent.conf` into a new config
  (`Exec::Agent::Config::reload_plan`) and swaps it in with the allowlist only if it
  parses and every script's profile is still defined; otherwise the old config
  stays in force and `reload-fail` is logged. `port`, `cert`, `key` and `ca` keep
  their running value and log `reload-note` (restart needed). A `scripts.conf` that
  cannot be read no longer empties the allowlist: the previous one is kept. (T-021)
- **Fixed** the handshake-probe limit never blocking anyone: a TLS handshake failure
  was recorded under the peer name `unknown` (the listening socket has no peer), so
  the block applied to no real address. The listener now uses
  `SSL_startHandshake => 0`; the agent accepts the TCP connection, checks
  `allowed_ips` (before any TLS cost), then runs `accept_SSL` on it, so the failure
  is counted under the prober's address and the fourth connection from it gets the
  probe-block `429`. The trusted-dispatcher exemption, volume check, `max_children`
  and `accept_failure_action` retry/fatal handling are unchanged. The handshake runs
  in the accept-loop parent (it needs the peer serial and updates the rate state
  there) with a 5 s limit (`Exec::Agent::Server::HANDSHAKE_TIMEOUT`), SIGHUP held off
  across it; a silent client is dropped at the limit and counted as a failure, where
  the old handshake inside `accept()` could stall the loop indefinitely. A failed TCP
  accept is logged `accept-error` and no longer counted. (T-035)
- **Fixed** the agent's `429` reply being lost to a TCP reset: it answered and closed without
  reading the request, so a client that had already written its request could get a
  reset instead of the reply and report a connection error rather than "rate
  limited". After the reply the agent now sends `close_notify`, half-closes and drains
  what the client sent, then closes, bounded to 64 KiB and 1 s in total
  (`Exec::Agent::Server::drain_refused`), so a slow or silent client cannot hold the
  accept loop longer. (T-043)
- **Changed** the seven systemd units to one canonical set in `etc/systemd/`
  with `@BINDIR@` / `@SBINDIR@` placeholders, rendered by `etc/systemd/render-unit`
  (install.sh with `/usr/local/{bin,sbin}`, `debian/rules` with `/usr/{bin,sbin}`)
  in place of the hand-maintained `etc/` and `debian/` copies that had drifted
  (the stale `yourorg` URL lived in both). The executor unit's `ExecStart` is now
  `@SBINDIR@` (it was hard-coded in each copy). No hardening directive changed;
  `t/units-render.t` checks both renderings. (T-014)
- **Changed** the privileged executor `ctrl-exec-exec` to `ctrl-exec-executor`
  (ctrl-exec is the package, its parts are `ctrl-exec-<part>`): the source
  `src/ctrl-exec-executor.c`, the binary in `/usr/local/sbin` or `/usr/sbin`, the
  unit `ctrl-exec-executor.service`, and every reference to them (the process list
  no longer reads `ctrl-exec-exec`). The `executor_socket` key and the socket path
  `/run/ctrl-exec-agent/exec.sock` are unchanged, so no `agent.conf` edit is
  needed. Existing installs are switched over on upgrade (see the migration note
  below). (T-008)
- **Changed** the dispatcher's config directory from `/etc/ctrl-exec/` to
  `/etc/ctrl-exec-dispatcher/`, to match `/etc/ctrl-exec-agent/`: the defaults in
  `ctrl-exec-dispatcher`, `ctrl-exec-api`, the CA, pairing, rotation and engine
  code, `etc/ctrl-exec.conf.example`, the units and the packaging. (This bullet
  first described a fallback to the old directory and "new wins when both exist";
  both were replaced by a refusal, see T-047 below.) The `ctrl-exec` group and
  user, and `/var/lib/ctrl-exec/`, are unchanged. (T-008)
- **Changed** upgrades of existing installs, with no manual steps (`install.sh`
  and the `.deb` packages alike). Dispatcher: an existing `/etc/ctrl-exec/` is
  moved to `/etc/ctrl-exec-dispatcher/`, the paths inside `ctrl-exec.conf` are
  rewritten to match (the old file is kept as `ctrl-exec.conf.pre-0.13`), and
  `/etc/ctrl-exec` is left as a symlink to the new directory for this one
  release. **The symlink is removed in 0.14.** Agent: the old `ctrl-exec-exec`
  unit is stopped and disabled, and its unit file and `/usr/sbin` or
  `/usr/local/sbin` binary removed; `ctrl-exec-executor.service` is enabled and
  started if the old unit was. A fresh install gets only the new names.
  `install.sh --uninstall` now also stops and removes the executor. (T-008)
- **Changed** a refused run no longer answers a bare `script not permitted`. The
  agent now says why: `script not permitted: '<path>' is not under script_dirs
  (<dirs>)`, or the other skip reasons (relative path, two paths, over-long path
  or profile name, no path), and `script not permitted: not in scripts.conf` for
  a name that was never listed. The response shape (`exit` -1, `error`) is
  unchanged. Each skipped entry is logged once per load (`ACTION=allowlist-skip`),
  the reasons survive a SIGHUP reload, and `self-check` lists skipped entries
  with their reasons. The agent now applies `script_dirs` when it loads
  `scripts.conf` (as the docs always said), so a script outside the approved
  directories is no longer advertised by `/capabilities`. (T-044)
- **Fixed** `install.sh --dispatcher` / `--api` failing on a missing file: the
  0.13 config-directory rename pointed it at `etc/ctrl-exec-dispatcher.conf.example`;
  the example is still `etc/ctrl-exec.conf.example`. `t/install-sources.t` now
  checks that every file install.sh copies from the source tree exists.
- **Changed** (security) allowlisted scripts must now be root-owned, as
  `scripts.conf.example` always said: the script and every directory from `/`
  down to it must be owned by root and not group- or other-writable, and the
  script a regular file, whatever the profile's `run_as`. The root executor
  checks this before every run (walking the path with `O_NOFOLLOW` opens, then
  exec'ing by path only if it still names the file checked) and refuses with
  exit 126 and `executor: script not permitted: '<path>' is group-writable` (or
  world-writable, owned by uid N, not root, ...); the agent applies the same rule
  at load and before each run, so the reason appears as `script not permitted:
  <reason>` and in `self-check`, and direct mode (no executor) is covered too.
  New `ctrl-exec-executor check-path <path>`. Before, a user able to write a
  script or a directory on its path could change what root runs. **Upgrading:**
  a host with scripts that are not root-owned, are group-writable, or sit under
  `/tmp`, `/var/tmp` or a home directory will see them refused after the
  upgrade; run `sudo ctrl-exec-agent self-check` and fix them with `chown root`
  / `chmod go-w` (installed layout `root:ctrl-exec-agent 0750` passes). (T-045)
- **Added** bash completion for `ctrl-exec-dispatcher` (`ced`), `ctrl-exec-agent` (`cea`) and `ctrl-exec-api` (`etc/bash-completion/`): modes and options taken from each bin's dispatch and option tables, `--lookup-by` values, and registered host names (and local allowlist script names for `run`) when those files are readable without root. `install.sh` and both packages install them (with `ced`/`cea` as links) into the system bash-completion directory, and `t/completion-*.t` fails if a mode or option is added to a bin without completion. (T-009)
- **Fixed** a tarball install on a host without gcc or the libcap headers left
  a new `agent.conf` with `executor_socket` enabled and no executor: the agent
  started, then every run failed with a bare `executor unreachable: No such file
  or directory`, and the installer's only word was a mid-install warning. A new
  `agent.conf` now has `executor_socket` commented out (an existing one is never
  edited) and the end of the install states what is missing, the exact
  `apt-get`/`apk` command, that per-script profiles are not applied, and to
  re-run. With `executor_socket` set and the executor absent or refusing, a run
  now fails with `ctrl-exec-executor is not available (<cause>: <socket>)` and
  how to start it, logged as `ACTION=executor-unavailable`, and `self-check`
  reports `Executor: NOT AVAILABLE` and exits non-zero. (T-028)
- **Added** auth hooks receive `input_names` and `input_bytes` (env `ENVEXEC_INPUT_NAMES_JSON`, `ENVEXEC_INPUT_BYTES`) describing a run's confidential input, never its values, so policy can see what is sent without seeing it. (T-013)
- **Added** `POST /run` accepts `input`, an object of named string fields for confidential content, validated before any hook or dispatch (400 on a bad shape, more than 32 fields, or more than `max_input_bytes`, default 1 MiB) and forwarded unchanged to each agent in sync and async runs. The values reach only the agents: the dispatcher's auth hook gets names and total size, and no log line, run record or async record holds them. The API's body limit is now 1 MiB plus `max_input_bytes`. `input` is `writeOnly` in `openapi.json`. (T-013)
- **Added** agent-side confidential run input: a run request's `input` (named string fields) is validated and size-capped (`max_input_bytes`) before any hook or exec, and a script's `scripts.conf` entry chooses delivery with `input=context|raw|raw:<name>|fields` (stdin JSON gains `input`; stdin is one field; or 0600 files in a private 0700 directory at `$CTRL_EXEC_INPUT`, removed after the run, the context moving to `$CTRL_EXEC_CONTEXT` without the caller's token, since the environment reaches every program the script starts). Direct mode (no executor) delivers all three; input never reaches argv, hooks, logs or async records; `/capabilities` reports each script's mode; a bad `input=` value skips the script with a reason. With an executor configured, a run carrying input is refused (`input requires executor support; not yet available`) until the executor carries it. (T-013)
- **Changed** docs/DOCKER.md and the website Docker pages (docs): the container build is now `debian:trixie-slim` plus the release debs (the Alpine tarball build is gone), and keeps the packages' privilege split - root entrypoint, `setpriv` drop to `ctrl-exec`, `cap_drop: [ALL]` with five capabilities back, a fixed `ctrl-exec` UID, and a certificate-maintenance loop in place of the deb timer. New sections on pinning `dispatcher_id`, volume layout and `userns-remap` ownership, host hardening, and upgrading a container to the `/etc/ctrl-exec-dispatcher` config directory (the `/etc/ctrl-exec` fallback and symlink go in 0.14). Corrects `api_auth_default` (it applies only when no `auth_hook` is configured), the agent container (no executor in a container, an `agent-state` volume for the trusted-dispatcher map, serving as the unprivileged user, and no `kill -HUP 1`), and the pairing flow (the agent waits for approval and carries on to serve). (T-012)
- **Fixed** a fresh dispatcher install authorised every API request: the seeded `ctrl-exec.conf` named the seeded example `auth-hook` (which ends `exit 0`) as active, so `api_auth_default = deny` never applied. `etc/ctrl-exec.conf.example` now ships with `auth_hook` commented out (with how to enable it), so a new install denies API requests until the operator writes a hook or sets `api_auth_default` deliberately; the example hook is still seeded as a file to copy, but inactive. Upgrades never overwrite an existing `ctrl-exec.conf` (it is a conffile), so a host whose conf already names the seeded hook is unchanged: check `auth_hook` and replace the hook if you never edited it. `ced` (CLI) is unaffected. New `t/conf-example-auth.t`. docs/INSTALL.md, API.md, DOCKER.md, README and the website are corrected. (T-046)
- **Changed** a real `/etc/ctrl-exec` directory is now refused instead of silently handled. `Exec::DispatcherConfig::conf_dir()` no longer falls back to it when the new directory is missing, and no longer prefers the new directory when both exist (either let the dispatcher run on a seeded or empty config - an allow-all hook, or a second CA - while the real config sat at the old path, as in a container with the volume still mounted there). If `/etc/ctrl-exec` exists and is not the migration symlink to `/etc/ctrl-exec-dispatcher`, `ced` (every mode) and `ctrl-exec-api` print a message naming both paths and how to migrate (move the directory, fix the paths in `ctrl-exec.conf`; in a container change the mount) on stderr, log `ACTION=config-dir RESULT=refused`, and exit 78; `ctrl-exec-api.service` gains `RestartPreventExitStatus=78`. The symlink the installers leave is accepted, and a host with neither directory is a fresh install. The postinst and `install.sh` messages for "both exist" now say the dispatcher will refuse until the old one is merged and removed. The symlink is still removed in 0.14; the "old-path fallback until 0.14" described in the T-008 bullet and in the upgrading, Docker and troubleshooting docs no longer exists, and those docs are corrected. The Docker entrypoint check is kept as an early stop. `t/dispatcher-conf-dir.t` is rewritten. (T-047)
- **Fixed** the executor's `scripts.conf` parser now reads `input=` as the agent does: an invalid value (not `context`, `raw`, `raw:<name>` or `fields`) skips the script in both, where the executor used to run it. The last `profile=` on a line now wins in the executor as in the agent; an earlier over-long `profile=` made the executor skip a line the agent ran. Conformance fixtures cover both, and `ctrl-exec-executor resolve` reports the input mode. (T-013)
- **Added** confidential run input through the executor: all three `input=` modes now work with `executor_socket` set, and the agent's refusal (`input requires executor support; not yet available`) is gone. The agent sends a versioned frame (v2) carrying the input fields and the `CTRL_EXEC_CONTEXT` JSON (without the caller's token); the executor takes the mode from its own `scripts.conf`, bounds the input itself (32 fields, valid names, 4 MiB), feeds a `raw` field to stdin, and for `fields` creates `/run/ctrl-exec-agent/input/<reqid>.<random>` as root before the fork (0700, files 0600 via `openat` `O_EXCL|O_NOFOLLOW`, then `fchown` to `run_as`), readable read-only inside a `writable` profile, removed once the action is reaped however it ended and swept at start-up after a crash, without following links. Values never reach argv, other environment, logs or error replies. An executor older than the agent refuses a v2 frame without running it, reported as `ctrl-exec-executor does not support run input: it is older than this agent ...`; runs without input of `input=context` scripts keep the old frame and work with either. (T-013)
- **Fixed** an action run by the executor inherited the executor's connection to the agent (the socket came from `accept` without close-on-exec), so a script, as its `run_as` user, could write its own result frame to the agent - any exit status and output - or corrupt the real one. The connection is now accepted with `SOCK_CLOEXEC`, the listening socket and the config files are opened close-on-exec, and the action's process closes every fd from 3 up just before `execve` (`close_range`, with a `/proc/self/fd` fallback), so the action holds only stdin, stdout and stderr, in every input mode (`context`, `raw`, `fields`) and under `run_as`; an fd the executor inherited from whatever started it no longer reaches the action either. New `t/exec-fd.t` and `t/exec-fd-root.t`. (T-051)
- **Fixed** the executor ignored a failed drop of the capability bounding set. Without `CAP_SETPCAP` (a container started with `cap_drop: [ALL]`) the bounding set kept the container's capabilities, and a root profile with `no_new_privileges = no` regained them all at exec, `CAP_SYS_ADMIN` included, although it declared none. A capability that is in the bounding set and cannot be dropped now fails the run: `cannot drop CAP_... from the capability bounding set ... (the executor needs CAP_SETPCAP)`. On a host the executor is full root and nothing changes. Failures that already failed closed now say why: a profile `caps` entry the executor does not hold (`profile '<name>' keeps CAP_..., which the executor does not hold`), the per-run mount namespace (naming `CAP_SYS_ADMIN`, or a security profile that refuses `mount`), and `setgroups` before `run_as` (no message before). (T-048)
- **Changed** the agent container runs the executor: the entrypoint in docs/DOCKER.md starts `ctrl-exec-executor` as root and the agent as `ctrl-exec-agent`, leaves `executor_socket` on, and stays as a small supervisor, so per-script profiles are enforced in a container. A `HUP` (`docker compose kill -s HUP agent`, or `kill -HUP 1` inside) now reloads the agent: the entrypoint passes it on as the agent's own user, which needs no `CAP_KILL`, where Docker's init used to exit and restart the container. The agent service adds `SETPCAP`, `SYS_ADMIN` and `apparmor=unconfined`; a new *Executor capabilities* table says what each capability is for and what fails without it. The T-012 advice to run the agent on the host for profiles and to restart the container to reload is gone. The script-adding recipe now makes the script reachable by the default profile's `run_as = nobody`. The Dockerfile and entrypoint are also in `tools/agent-container/`, with `test.sh`, a container test (build from HEAD, pair, run_as, an unenforceable profile, reload, missing capabilities); `t/docker-agent-files.t` keeps the guide and the files identical. (T-048)
- **Added** the API can listen on a unix socket for same-host callers (`api_socket`, created mode 0660 in `api_socket_group`, default the API's own group), alone (`api_port = off`) or beside TCP, so file permissions decide who may call and confidential input need not cross TCP. Socket callers pass the same auth hook, recorded as `source_ip` `unix:<path>` with the caller's kernel-reported uid in `peer_uid` / `ENVEXEC_PEER_UID` (empty for TCP). A stale socket left by a crash is replaced; a live socket or a path that is not a socket (file, directory, symlink) stops start-up untouched; the file is removed on stop. The systemd unit now creates `/run/ctrl-exec-api` (`RuntimeDirectory`) for it; the socket stays off by default. (T-013)
- **Changed** the API refuses to start (exit 78) on a listener configuration it would otherwise guess at: no listener, `api_tls_cert` without `api_tls_key` or the reverse, a TLS file it cannot read or a certificate and key that do not load (previously it silently fell back to plain HTTP), `api_tls_cert`/`api_tls_key` with `api_port = off`, an `api_port` that is not a port number or `off`, or an unknown `api_socket_group`. The TLS handshake now runs in the per-request child, so a slow TLS client no longer stalls the accept loop, and the "listening on" lines are written at once rather than when stdout's buffer fills. Docs say confidential input should travel only over the socket or TLS, and that the API certificate is the operator's (one naming the API host, not `dispatcher.crt` or the ctrl-exec CA). (T-013)
- **Changed** the API TLS settings are renamed `api_tls_cert` / `api_tls_key`; the API refuses to start (exit 78) while the old `api_cert` / `api_key` are set, naming the new key, rather than accepting both. (T-013)
- **Fixed** an executor started with stdin, stdout or stderr closed let its next socket, pipe or directory take fd 0-2, where its error messages would go to that fd; it now fills a closed fd 0-2 with /dev/null before opening anything. (T-051)
- **Added** the unix-socket caller's uid is stored with the run (in its submitter record, only when the run came over the socket) and passed to the auth hook on a later `GET /status/{reqid}` as `owner_peer_uid` / `ENVEXEC_OWNER_PEER_UID` (null / empty for a TCP-started run or one recorded before this), beside the current caller's `peer_uid`, so a hook can allow "same uid as the starter". It is for hooks only: not returned in the status response, so the OpenAPI spec is unchanged. (T-052)
- **Added** the dispatcher's run store never writes the `stdout` or `stderr` of a per-host result marked `output_confidential`: a sync record keeps the exit status and metadata with the marker, and `aggregate` returns a freshly fetched confidential async result to its caller but stores it without the output. This is the dispatcher half of confidential output; agents mark results from the next change. Also, an agent's refusal of an async run (an error with no status) is logged by the dispatcher as `STATUS=error`, not `STATUS=accepted`; the run store and CLI already read it as an error. (T-053)
- **Added** `output=confidential` in the agent's `scripts.conf`: the script's stdout and stderr are returned to the caller in the synchronous response, marked `output_confidential: true`, and stored nowhere - the dispatcher's run store keeps the exit status and metadata only (`GET /status`, `ced status`), no log line carries the output, and an async run of the script is refused (an async result must be stored to be fetched later). `output=stored` is the default; any other value skips the entry (`its output mode '<value>' is not one of stored, confidential`) in both the agent and the executor, which parse it identically (t/exec-conformance.t). `/capabilities` lists each script's `output` mode. First use: cert-deploy's issuing script, whose output is the new private key. (T-053)
- **Changed** version skew for confidential output: the protection rests on the agent's declaration, since the dispatcher cannot tell that output is secret unless the result is marked. A result from an agent older than 0.13.0 carries no mark and is stored whole, as before; upgrade the agent and declare the script before relying on it. (T-053)
- **Fixed** (docs) the agent-script install recipe in INSTALL.md, DEVELOPER.md, the installer's next-steps hint, website/plugins.md and website/quickstart.md gave mode 750 `root:ctrl-exec-agent`, which the default profile's `run_as = nobody` cannot read, so the executor refused the run ("not executable by the profile's run_as user"). The recipe is now `install -o root -g root -m 755`, with the scripts directory opened to 755 (or a profile whose run_as user is in the group), matching DOCKER.md; SECURITY.md and REFERENCE.md say the same. New t/docs-script-install-recipe.t. (T-048)
- **Changed** the agent scripts directory and the demonstrator script are installed 755 `root:root` (install.sh and the deb postinst; was 750 `root:ctrl-exec-agent`), because the shipped default profile runs scripts as `run_as = nobody`, which could not enter the directory or read the script, so the executor refused them ("not executable by the profile's run_as user"). An upgrade (postinst, or re-running install.sh) opens a directory still at the old 750 `root:ctrl-exec-agent` and leaves any other mode alone; operator-added scripts are never touched. The install recipe in INSTALL.md, DEVELOPER.md, the installer hint, website/plugins.md and quickstart.md is now `install -o root -g root -m 755`, matching DOCKER.md. New t/install-scripts-dir.t and t/docs-script-install-recipe.t. (T-048)
- **Fixed** script output that is not valid UTF-8 made a direct-mode run fail while the agent encoded its reply, and output through the executor reached the caller encoded twice (`café` as `cafÃ©`); both paths now decode output as UTF-8 once and turn invalid bytes into U+FFFD.
- **Fixed** `ced pairing-mode` left its Ctrl-C handling in place after pairing stopped, so a second Ctrl-C while the dispatcher stopped its renewal check was ignored; the handling now ends with pairing mode.

## 0.12.4 — trusted dispatchers are no longer rate-limited; agent survives reload

- **Fixed (CRITICAL)** the recurring `exit -1 / "no response from child"` outage.
  The agent's per-IP volume limiter (default 10 connections / 60 s, then a 300 s
  block) counted the paired dispatcher's own connections - and every run, ping,
  result poll and discovery is a fresh mTLS connection - so roughly ten
  operations inside a minute from the one legitimate caller blocked it for five
  minutes, and the block was applied by closing the socket silently after the
  handshake. The accept loop now reads the peer certificate serial before the
  rate check and **exempts serials in the trusted-dispatcher map from the
  volume limit** (they are never counted). The probe limit (handshake failures),
  `max_children`, `allowed_ips` and the trusted-serial gate on every request are
  unchanged, so the limiter still guards against CA-signed-but-unpaired peers.
- **Changed** a volume/probe block to answer `HTTP/1.0 429 Too Many Requests`
  with `{status:"error", error:"rate limited", retry_after:<s>}` before closing,
  instead of a silent drop; the dispatcher maps a 429 to "agent rate-limited
  this dispatcher (HTTP 429) - ... pair it, or raise rate_limit_volume".
  `Exec::RateLimit::blocked_for` reports the remaining block time.
- **Fixed** the agent exiting its serve loop on *any* failed accept. The failure
  branch asked the listening socket for its `peerhost` (always `ENOTCONN`) before
  testing `$!`, so a stranger's bad TLS handshake, or the `EINTR` a SIGHUP reload
  produces (Perl installs handlers without `SA_RESTART`), was logged
  `accept-fatal` and stopped the agent - with no respawn under OpenRC, and
  `rc-service ctrl-exec-agent reload` / `rotate-serial` triggering it. errno is
  now captured first and classified by `Exec::Agent::Server::accept_failure_action`:
  `EINTR`/`EAGAIN`/`ECONNABORTED` retry, only `EBADF`/`EINVAL`/`ENOTSOCK` are fatal,
  everything else is a handshake failure. Twenty consecutive failures add a
  50 ms pause so a broken listener cannot spin.
- **Fixed** a per-connection memory leak in the agent parent: `peer_serial` never
  `X509_free`d the counted reference from `get_peer_certificate` (~230 MB RSS
  after two weeks of dashboard polling). Also stopped recording connection
  timestamps when `rate_limit_disable` is set (nothing pruned that list).
- **Changed** the dispatcher fan-out so a lost worker is self-describing:
  `no response from child` now carries why - `worker killed by signal N`,
  `worker exited N with no output`, `worker died: <message>`, `waitpid: <errno>`.
  The worker ignores SIGPIPE, resets the inherited INT/TERM handlers (which
  exited 0 silently) and runs under `eval`; the parent keeps each child's wait
  status and reports outstanding workers if `waitpid` fails instead of
  dropping them. Agent response bodies are decoded through `_json_hash`, so a
  non-object JSON body is `invalid JSON response` rather than a die in the worker.
- **Fixed** docs: the agent key is `rate_limit_disable` (TESTING.md said
  `disable_rate_limit`, which `Config.pm` never read); REFERENCE.md documents the
  trusted-dispatcher exemption and the 429 reply.
- **Added** tests: `t/agent-accept.t` (accept-failure classification and the
  `peerhost`-sets-errno trap), fan-out failure reasons, `blocked_for`, the 429
  phrase and transport mapping, and a non-object 200 body in `_dispatch_one`.
- **Fixed** `make-release.sh` shipping the previous release's `VERSION` in the
  tarball (`ctrl-exec-0.12.3.tar.gz` carried `VERSION` 0.12.2, so agents installed
  from it reported 0.12.2): the file was staged from the tree before the script
  advanced it. It is now stamped into the staged tree, and the script reads
  `VERSION` and `sbom.json` back out of the finished tarball (and `Version` from
  each `.deb`) before writing the `.sha256`, stopping before any commit, tag or
  push on a mismatch.
- **Fixed** the intermittent `exit -1` / `executor closed before responding` on
  runs through the executor (T-034; about 2-10% of runs, serialised or
  concurrent). The executor's per-connection handler writes the request context
  to the action's stdin after fork; when the action had already exited without
  reading stdin (any short script that ignores its context), that write hit a
  pipe with no reader and the default SIGPIPE killed the handler before it
  wrote a response. Whether the action won the race decided each run. The
  handler now ignores SIGPIPE, so the write fails with `EPIPE` and the run's
  real exit status and output are returned. The action is reset to the default
  SIGPIPE disposition before `execve`, so it starts with `SIG_DFL` whatever the
  executor was started with (under systemd's default `IgnoreSIGPIPE=yes`,
  actions previously inherited `SIG_IGN`). Nothing else at the privilege
  boundary changed: request parsing, re-derivation from root-owned config and
  the privilege-drop order are as before. Test: `t/exec-sigpipe.t`.
- **Changed** the dispatcher so a result with `exit -1` always names its cause
  in `error`. The agent reports its own failures (executor unreachable or
  closed, fork/pipe failure) in `stderr` only, so callers saw `exit -1` with an
  empty `error`. `_dispatch_one` and `_result_one` now copy the `stderr` text
  into `error` when the agent gave none; `stdout` and `stderr` are unchanged,
  and results with a script's own exit code are untouched. Tests in
  `t/engine.t`; API.md describes `exit -1`.

## 0.12.3 — fix agent crash on every connection (0.12.2 regression)

- **Fixed (CRITICAL)** the agent crashing its main process on every accepted
  connection. The 0.12.2 refactor that moved the request handlers into
  `Exec::Agent::Server` left the accept loop's pre-fork serial read calling
  `_peer_serial` unqualified, so it resolved to `main::_peer_serial` (undefined)
  and died with `Undefined subroutine &main::_peer_serial` the instant a
  connection arrived - taking down the listener and looping under systemd
  restart. The sub is now the public `Exec::Agent::Server::peer_serial` and the
  bin calls it through the package qualifier. Any agent on 0.12.2 was unable to
  serve a single request (run/ping/discovery all failed); 0.12.3 restores
  service. No config change required.
- **Added** a static regression guard (`t/agent-serve-symbols.t`) asserting the
  agent bin makes no unqualified call to any `Exec::Agent::Server` sub - the
  exact class of error `use strict` and `perl -c` cannot catch because an
  undefined-subroutine call only fails at runtime, on a live connection.

## 0.12.2 — security & correctness review hardening

- **Changed (BREAKING)** the security-profile model: there is no longer an
  implicit built-in `default` profile. Previously a script with no `profile=`
  annotation ran under a built-in default whose empty `run_as` meant it executed
  as **root** (capless) - the opposite of the "restrictive default" the docs
  described, so enabling the executor escalated unannotated scripts to root.
  Now every profile, including `default` (the name an unannotated script resolves
  to), must be defined in `agent.conf`; an undefined profile is refused
  (fail-closed) rather than run under an implicit context. The shipped
  `agent.conf.example` defines `[profile default]` as `run_as=nobody`, and the
  rule is uniform: nothing runs as root unless a profile sets `run_as=root`.
  UPGRADE: an existing `agent.conf` with unannotated scripts and no
  `[profile default]` will refuse to serve until that block is added (the error
  names exactly what to add) or those scripts are annotated.
- **Fixed** a trust-key divergence in cert-serial canonicalisation: the colon
  and plain-hex branches stripped leading zeros differently, so the same serial
  could canonicalise two ways and a revoked/trusted entry pasted from
  `openssl x509 -text` (colon form) could silently fail to match. One strip now,
  used at every read.
- **Fixed** reqid/nonce generation to route every value through the single
  `/dev/urandom` reader, dropping a non-cryptographic `rand()` fallback.
- **Changed** input hardening: `allowed_ips` octets are validated and
  canonicalised at config load (a zero-padded entry no longer fails open by never
  matching), and the unauthenticated pairing port caps the request body before
  reading it (memory-exhaustion DoS).
- **Changed** rate-limit eviction to an amortised single pass instead of an
  O(n log n) sort on every accept; rotation now batches its registry writes under
  one lock; and `list_hostnames` reads the registry from directory entries
  instead of decoding every record.
- **Added** behaviour tests for the root executor's privilege drop (cap masks,
  run_as, no_new_privileges, out-of-range run_as), the previously-untested shared
  utility modules, and made several masked/always-skipping tests able to fail.
- **Fixed** `make-release.sh` to tag the release commit rather than the prior
  HEAD (every tag had been one commit too early; `v0.12.0`/`v0.12.1` corrected).
- **Changed** documentation: removed references to a removed `Exec::Output`
  module and `request_pairing`, corrected install/source paths, completed the
  module reference, and documented `max_parallel`.

## 0.12.0 — unprivileged API, enforced writable profiles, hands-free certs, hardening

- **Changed** the HTTP API server to run as a dedicated unprivileged `ctrl-exec`
  service user instead of root. The dispatcher private key is now owned by that
  user (still `0600`, so the `ctrl-exec` group / operators still cannot read it -
  they continue to `sudo` for `run`/`ping`); the API reads its own key to dispatch
  and is in the `ctrl-exec` group for the runtime dirs. It never needs the CA key:
  `/ping` no longer triggers cert renewal (renewal would need to sign), so
  renewal is driven solely by `ced maintain` (root timer). An RCE in the
  network-facing JSON server is therefore not root and cannot sign certificates.
  The installer/postinst create the user and migrate the key ownership;
  `setup-ctrl-exec` and `rotate-cert` chown newly generated keys. The shared
  runtime dirs are setgid (`2770`) and lock files `0660` so the root CLI and the
  unprivileged API can share the registry, run records, and locks.
- **Changed** the bundled OpenAPI spec to match the code: added the `/`,
  `/openapi.json`, `/openapi-live.json` routes, `RunResponse.reqid`,
  `HostCapabilities.tags`/`reported_hostname`, 404s on `/run` and `/ping`, the
  `/status` `Authorization` header + owner-gating, and a polymorphic
  `StatusResponse.hosts`; refreshed the stale version examples.
- **Added** a concurrent-handler cap to both servers: the API (`api_max_children`,
  default 64) returns `503` above the cap, and the agent (`max_children`, default
  256) closes the connection above the cap on top of its per-IP rate limit -
  bounding an aggregate connection flood.
- **Changed** the agent renew timer to decide via `ctrl-exec-agent cert-staged`
  (which reads `cert_staging_path` from config) instead of a hard-coded path, so a
  staging-path override is honoured. Added `cert-promote`/`maintain` failure
  patterns to the LOGGING alert reference.
- **Fixed** the out-of-the-box auth default: the shipped dispatcher config
  activates `auth_hook`, but the example hook ended in `exit 1` (deny all), so a
  fresh install **denied** every `run`/`ping` - the quickstart could not work. The
  example now defaults to `exit 0` (allow), so ctrl-exec runs out of the box; the
  exposure is bounded (the API binds 127.0.0.1, agents are mTLS-gated), and the
  commented examples remain for production rules. README note corrected.
- **Added** per-profile read-only filesystem enforcement (the `writable` field is
  now enforced, no longer parsed-but-inert): when a profile sets `writable`, the
  executor makes the action's whole filesystem read-only except those paths (a
  per-script `ProtectSystem=strict`), with a private `/tmp`. Writes elsewhere fail
  with `EROFS` even when the profile runs as root. Opt-in; requires a Linux kernel
  >= 5.12 and fails closed on older kernels. Validated on-host.
- **Changed** the agent's ping response to report `staged` (a renewed cert is
  staged, awaiting restart), and the dispatcher to skip re-renewal while one is
  staged - the live expiry still reads old until restart, so this avoids
  re-signing/re-staging redundantly on every maintenance run.
- **Changed** the OpenWrt/procd init script to gate startup on pairing state (new
  `ctrl-exec-agent paired` check): an unpaired agent logs once and stays down
  instead of respawning forever (procd has no `RestartPreventExitStatus`).
  Documented a `cert-staged` cron snippet for hands-free renewal adoption there.
- **Changed** the three servers (API, agent, pairing) to share one `Exec::Http`
  response writer, removing the drifted hand-rolled status-phrase tables (413 and
  500 were inconsistent across them). No wire change beyond the phrase text.
- **Fixed** a registry lost-update: concurrent read-modify-write of an agent
  record (serial status, expiry, tags, and `edit_agent` - which a maintenance run
  or an operator edit can touch at once) could drop a change. A registry-wide lock
  now serialises all of those updates.
- **Changed** the agent accept loop to reap all finished children per accept
  (not one), so request handlers cannot accumulate as zombies under bursty load -
  matching the API and executor loops.
- **Changed** `GET /status/{reqid}` so it can be owner-gated. The API now records
  who submitted each run and runs a `status` auth-hook check that exposes the
  reqid and the submitter (`ENVEXEC_REQID`, `ENVEXEC_SUBMITTER[_IP]`); the caller
  authenticates with `Authorization: Bearer`, an unauthorised request gets `404`
  (no existence disclosure), and the submitter is stripped from responses. With
  no hook, the unguessable reqid remains the capability. Previously any caller
  holding a reqid could read any run's output and a hook could not gate it.
- **Added** hands-free agent-cert renewal, with the trust boundary drawn at the
  private key. The agent implements `POST /renew` (CSR from its existing key -
  key continuity preserved) and `POST /renew-complete`: it validates the signed
  cert (verifies against its CA and that the public key matches its own key) and
  stages it in its own writable state dir - the cert is public material the agent
  owns, so no privileged writer is involved. A renewed cert is promoted into the
  root-owned live path by a root `ExecStartPre` step at the next agent start, and
  adopted on restart. The dispatcher binds the signed CSR's CN to the agent's
  identity. Previously the dispatcher posted `/renew` but the agent had no
  handler, so renewal silently 404'd and certs never renewed.
- **Added** `ctrl-exec-maintenance.timer` (dispatcher, root) running `ced
  maintain` - pings all agents (triggering due renewals) and rotates the
  dispatcher's own cert - and `ctrl-exec-agent-renew.timer` (agent) that restarts
  the agent to adopt a staged cert. Both enabled on install, so cert lifecycle is
  hands-free with no operator action. `list-agents` now shows a DAYS LEFT column.
- **Changed** the default agent config to set `executor_socket` (run through the
  privileged executor, the recommended posture for per-script profiles); comment
  it out only where `--async` is needed.
- **Changed (behaviour)** the environment an allowlisted script runs in is now
  sanitised. The script no longer inherits the agent's full environment: the
  front-end keeps a small whitelist (`PATH` reset to a safe default, plus
  `HOME`/`LANG`/`TZ`/...), and the privileged executor passes a clean `PATH`
  only. This removes `LD_PRELOAD`/`LD_LIBRARY_PATH`/`BASH_ENV`/`IFS`/`PERL5LIB`
  as passthrough attack surface against shell/script interpreters. Request
  context still reaches scripts on stdin (JSON), never via the environment. A
  script that relied on an inherited variable must now be given it explicitly.
- **Added** request-size limits to the dispatcher HTTP API (`413` body /
  `431` headers), mirroring the agent, so an oversized `Content-Length` or a
  header flood cannot exhaust memory before the auth gate runs.
- **Added** CSR validation in the CA signer: reject keys under 2048-bit and weak
  (MD5/SHA-1) self-signatures, verify the CSR's self-signature, and optionally
  bind the subject CN to an expected identity. Closes the "sign any subject with
  any key" signing-oracle gap.
- **Added** `auth_hook_timeout` (default 10s): a hung auth hook is killed and
  the request fails closed instead of wedging the request handler indefinitely.
- **Changed** `/capabilities` to fail closed when no dispatcher is trusted (the
  trusted-dispatcher map is empty), matching `/run`, `/ping`, `/rotate-serial`
  and `/result`. An unpaired or map-less agent no longer discloses its allowlist.
- **Changed** the executor to reject an out-of-range numeric `run_as` (at config
  load and at apply time) instead of silently truncating it, which could land on
  uid 0 (root).
- **Changed** CA/dispatcher private-key generation to run under a tight umask so
  a key is never momentarily group/world-readable between creation and `chmod`.
- **Added** bounded fan-out concurrency to the dispatcher (`max_parallel`,
  default 64): a large fleet no longer forks one TLS client per host all at once,
  which could exhaust file descriptors before the host cap.
- **Changed** `bin/ctrl-exec-agent` into a modulino (`main() unless caller`) so
  its request handlers can be loaded and unit-tested directly.

- **Changed** agent startup so a configuration error (parse error, invalid
  capability, undefined profile, ...) prints one clear message naming the file
  and the problem, then exits `EX_CONFIG` (78). The unit lists 78 in
  `RestartPreventExitStatus`, so systemd reports a single failure instead of
  respawning into a restart loop that buries the real error ("restart counter is
  at 134"). Previously these died as a generic exception (255) and looped.
- **Changed** the "invalid capability" error to detect the common mistake of an
  inline `# ...` comment on a value line (the format supports whole-line comments
  only) and say so, instead of the bare "invalid capability '#'".
- **Added** `docs/TROUBLESHOOTING.md` - use cases and troubleshooting for a
  running agent: the profile mental model (executor required, one profile per
  script, executor/`--async` exclusivity), the deploy-and-restart use case,
  capability-bounded root (`run_as = root` grants only the listed caps, no
  implicit `CAP_DAC_OVERRIDE`), config-file pitfalls (inline comments, the
  exit-78 behaviour), upgrade/install messages (`libc6` floor, `-dbgsym`,
  automatic restart), diagnosing a failed start, and rotation under the executor.

## 0.11.1 — built-in cert rotation; clearer upgrades and profiles

- **Added** built-in cert rotation. The agent handles dispatcher-serial rotation
  as a first-class control-plane operation (`POST /rotate-serial`) in the
  front-end, replacing the `update-ctrl-exec-serial` script. This makes seamless
  rotation work under privilege separation (the executor keeps the trust map
  read-only for every action, so a script could not write it; the front-end can)
  - so rotation and the executor now coexist with no re-pairing. It is also more
  secure: the dispatcher identity is derived from the caller's authenticated
  serial, never sent in the request, so a dispatcher can only add/retire serials
  under its own identity. Gated by the trusted-dispatcher check + the auth hook
  (action `rotate`). Each new serial is authorised by the currently-trusted one,
  chaining back to the original human-supervised pairing.
- **Removed** the `update-ctrl-exec-serial` script and everything that shipped or
  referenced it (packaging, installer, allowlist example, SBOM, docs). Rotation
  needs no allowlist entry. If you had it in `scripts.conf`, the entry is now
  inert and can be deleted.
- **Changed** profile documentation and added a startup warning: profiles are
  enforced only by the executor; without `executor_socket` a `profile=` is parsed
  but not applied (scripts run as the unprivileged agent user). Documented that a
  script runs under exactly one profile, that `executor_socket` and `--async` are
  mutually exclusive, and pointed at `capabilities(7)`.
- **Fixed** a spurious `Failed to stop ctrl-exec-exec.service: Unit not loaded`
  warning on upgrade from a pre-privsep version (`--no-stop-on-upgrade` on the
  units; our postinst owns the restart). The install always succeeded; only the
  message was alarming.
- **Changed** the postinst upgrade restart to print an informative line per
  service - "restarted <svc> to apply the upgrade" or "<svc> is not running - no
  restart needed" - instead of being silent.

## 0.10.1 — packaging fixes for the compiled executor

- **Fixed** the agent `.deb` requiring `libc6 (>= 2.38)`, which blocked install on
  Debian 12 / Ubuntu 22.04 (glibc 2.36). The executor used `strtol`, which under
  `_GNU_SOURCE` redirects to the C23 `__isoc23_strtol` (a glibc-2.38 symbol);
  replaced it with a manual integer parse. The package's libc floor is now 2.34.
- **Removed** the automatic `-dbgsym` package (`dh_strip --no-automatic-dbgsym`):
  ctrl-exec does not distribute debug symbols. Also dropped the
  `ctrl-exec-agent-dbgsym` that the 0.10.0 release accidentally committed to
  `dist/`. Rebuild with `DEB_BUILD_OPTIONS=nostrip` if you need symbols.
- **Fixed** the upgrade restart not covering the executor: the agent postinst
  now restarts both `ctrl-exec-exec.service` and `ctrl-exec-agent.service` (each
  only if already running). Previously only the Perl front-end was restarted, so
  after an upgrade the **changed C executor** kept running its old code until a
  manual restart - the symptom under privilege separation.

## 0.10.0 — privilege separation and per-script profiles

- **Added** privilege separation. A new root, no-network executor
  (`ctrl-exec-exec`) runs allowlisted scripts; the unprivileged agent front-end
  hands it authorised requests over a peer-cred-checked unix socket. The
  executor re-derives the path and profile from its own root-owned config (it
  trusts nothing in the message) and applies the profile - mount namespace with
  the control/state dirs read-only, capability set, `run_as`, and
  `no_new_privileges` - before exec. Opt-in via `executor_socket` in agent.conf.
- **Added** per-script security profiles: `[profile <name>]` blocks in agent.conf
  (`run_as`, `caps`, `writable`, `no_new_privileges`) referenced from
  `scripts.conf` via `profile=<name>`. Unprofiled scripts use a restrictive
  default; an undefined profile is a fatal config error (fail-closed). A shared
  conformance test proves the C executor and the Perl front-end resolve the
  identical security decision for any config.
- **Removed** the interim filesystem sandbox (`sandbox`/`writable_paths`/
  `apply-config` and the `ProtectSystem=strict`-as-action-blocker default). It
  was a transitional mechanism; per-script profiles enforced by the executor
  replace it. Deployments that set `writable_paths`/`sandbox` should move the
  intent into a profile (those keys are now ignored).

## 0.9.3 — clearer dispatch errors

- **Changed** how the dispatcher reports a host it cannot reach: a raw LWP
  transport string (`500 Can't connect to host:7443 (Connection refused)`) is
  now translated into a status-like message — `host 'web01' did not resolve`,
  `… did not respond on port 7443 - connection refused (agent not running, or
  wrong port?)`, `… is unreachable`, `… connection timed out`, or `TLS handshake
  … failed`. Applies to run, ping, status, and capabilities. A genuine HTTP
  status (e.g. 403) is passed through unchanged, never mislabelled as a network
  fault.

## 0.9.1 — explicit serve mode

- **Changed** `ctrl-exec-agent` (`cea`) invoked with no mode: it now prints the
  usage summary and exits instead of defaulting to `serve`. A bare invocation
  previously launched the foreground server with no terminal output, which read
  as a hang. Start the server with an explicit `ctrl-exec-agent serve`; the
  systemd and procd units already do this, so service-managed agents are
  unaffected.
- **Added** a `--version` flag to `ctrl-exec-agent` (`cea`) and
  `ctrl-exec-dispatcher` (`ced`), printing the installed release version.
- **Fixed** `.deb` upgrades leaving old code running: the agent and dispatcher
  postinsts now restart `ctrl-exec-agent.service` / `ctrl-exec-api.service` on
  upgrade when already active, so the new code takes effect. Fresh installs are
  still left stopped (the agent cannot serve until paired), and a stopped or
  unconfigured service is not started.
- **Changed** the serve pre-flight to exit `78` (EX_CONFIG) instead of `1` when
  the agent is not paired, and added `RestartPreventExitStatus=78` to the unit.
  An enabled-but-unpaired agent now fails once with the "not paired" message
  instead of respawning every `RestartSec`. A genuine crash still restarts.
- **Changed** the agent to register its **fully-qualified** hostname at pairing
  (`Net::Domain::hostfqdn()`, falling back to the short name only when no domain
  is configured), instead of the bare short hostname. The short name does not
  resolve across subdomains, so a dispatcher on another network could not reach
  the agent by its registry name; the FQDN resolves consistently and survives a
  dispatcher move. Pairing now warns if no FQDN could be determined. Re-pair
  existing agents to update their registry key. The agent's self-reported host
  in run/capabilities responses is the FQDN too, for consistency.
- **Added** post-pairing enable/start instructions: a successful interactive
  pairing now prints the init-appropriate `enable`/`start` commands, since the
  agent is paired but not yet running.
- **Added** config-driven sandbox management for the agent. `agent.conf` now
  takes `sandbox = strict|moderate|off` (filesystem-protection level) and
  `writable_paths = …` (colon-separated dirs to open under the sandbox);
  `ctrl-exec-agent apply-config` renders these into a generated systemd drop-in
  (`…/50-ctrl-exec-sandbox.conf`) and reloads systemd, so writable-path policy is
  managed from `agent.conf` instead of hand-edited units (a restart applies it,
  since systemd builds the namespace before the agent starts). `serve` test-writes
  each `writable_paths` entry at startup and warns on any that are read-only,
  flagging an unapplied config. Default stays `strict`, matching the shipped unit.
- **Added** a `hint` field on run/result responses when a script's stderr shows
  "Read-only file system" (EROFS): it names the systemd sandbox as the cause -
  not permissions or a full disk - and points at `writable_paths`/`apply-config`
  and the new "Granting scripts a writable path" docs. The script's own stderr is
  left untouched.
- **Fixed** the dispatcher cert path being hardcoded as `dispatcher.crt` in the
  cert-lifecycle paths instead of honouring `ctrl-exec.conf` `cert`/`key` - the
  one place that names the cert the dispatcher actually presents. On a
  deployment whose cert is named otherwise (e.g. `ctrl-exec.crt`), `approve`
  read the serial from the absent `dispatcher.crt`, so the agent paired but
  trusted no serial and rejected every request as a "serial mismatch". The
  configured `cert`/`key` are now the single source of truth across `approve`
  (reads the serial there, and warns loudly if it cannot), `setup-ctrl-exec`
  (creates them there), and `rotate-cert` (re-keys them in place);
  `generate_dispatcher_cert` requires explicit paths with no hardcoded default.
  No migration code - existing deployments work as-is because every path now
  follows the config.
- **Fixed** a post-re-pair "serial mismatch": a running agent loads its
  trusted-dispatcher map once at startup (refreshed only on SIGHUP), so a
  re-pair that writes a new dispatcher serial to disk does not take effect until
  the agent is reloaded/restarted. The post-pairing message now detects an
  already-running agent and tells the operator to `systemctl restart
  ctrl-exec-agent` so the new certificate and serial are adopted.
- **Fixed** `serial_to_hex` not stripping an insignificant leading `00` byte in
  its plain-hex branch (the colon-separated branch already did). A dispatcher
  serial migrated from a pre-0.9.0 single-serial file as `00aabb...` never
  matched the live `aabb...` the agent reads from the cert, rejecting every
  request as a serial mismatch. All forms now canonicalise to minimal hex.
- **Added** pairing identity diagnostics on the dispatcher. When a request is
  queued the dispatcher now records a forward-confirmed reverse-DNS lookup of the
  agent's source IP (bounded by a short timeout). `list-requests` and the
  interactive approve prompt show the reported name, source IP, and reverse-DNS
  name, plus a recommendation (register the resolvable FQDN via `edit-agent
  --rename`, or fall back to `--lookup-by ip`) for when the reported short name
  will not resolve from the dispatcher - the common DHCP/network-managed-FQDN
  case. After approve, the dispatcher prints exactly what was registered (name,
  lookup_by, address) and the `edit-agent` command to change it without
  re-pairing (dispatch auth is CA-based, so no new certificate is needed).

## 0.9.0 — native multi-dispatcher and seamless rotation

Lands at the `release: 0.9.0` commit.

- **Added** native multi-dispatcher support: an agent serves more than one
  dispatcher. Trust is keyed on a per-dispatcher map (`<serial> <id>` entries)
  at `/var/lib/ctrl-exec-agent/ctrl-exec-dispatchers`; pairing *appends* a
  dispatcher rather than replacing the previous one.
- **Added** a stable dispatcher identity (`dispatcher_id`, defaults to the
  dispatcher hostname), delivered at pairing and rotation; permission and
  attribution key on the identity, never the rotating serial.
- **Added** per-call attribution: a `DISPATCHER` field on agent
  run/ping/result/capabilities logs, and `ENVEXEC_DISPATCHER` /
  `ENVEXEC_DISPATCHER_SERIAL` in the agent auth-hook environment.
- **Added** an owner-partitioned async result store
  (`runs/<dispatcher-id>/<reqid>.json`) with an owner-gated `GET /result/<reqid>`
  — a run's output is returned only to the dispatcher that submitted it.
- **Changed** cert rotation to seamless add-then-remove against the trusted map
  (broadcast the new serial under the stable identity, keep the old through the
  overlap window, then retire it) — no re-pairing for reachable agents.
- **Changed** the trusted store from a single dispatcher serial in `/etc` to the
  agent-writable map in the state dir, so rotation can update trust in place;
  legacy single-serial installs are migrated automatically on upgrade.
- **Removed** the single-trusted-serial model (`ctrl-exec-serial`,
  `dispatcher_serial_path`, `load_dispatcher_serial`).
- **Fixed** packaging: the dispatcher `.deb` now ships
  `ctrl-exec-api.service` (the named systemd unit was previously dropped by
  `dh_installsystemd`).

## 0.8.x — MCP, async jobs, and the dispatcher/agent split

Release commits through `v0.8.14`.

- **Added** MCP integration: self-describing script schema sidecars in core and
  the `ctrl-exec-mcp` bridge plugin.
- **Added** asynchronous / long-running jobs — detached execution with a
  result store polled via `status` / `wait`.
- **Added** `.deb` packaging tracked in-repo with stale-version pruning.
- **Changed** naming throughout to the dispatcher/agent split: the control-host
  binary and package became `ctrl-exec-dispatcher`, cert files
  `dispatcher.{crt,key}`, cert CN `ctrl-exec-dispatcher`.
- **Changed** pairing/dispatch addressing: register the agent's real IP behind
  NAT, resolve every verb through one registry path, and fail loudly on unknown
  agents.
- **Added** pairing-mode session timeout and start/stop subcommands.

## 0.7.x and earlier

Release commits through `v0.7.7` and the `v0.1`–`v0.6` series. Foundational
work, summarised by theme (see the git log for per-tag detail):

- **Added** the core mTLS control plane: dispatcher CA, agent pairing with a
  6-digit confirmation code, and the allowlisted `/run` / `/ping` /
  `/capabilities` agent endpoints.
- **Added** the auth-hook trust model (default-deny), rate limiting, IP
  allowlisting, cert revocation, and the agent-side serial restriction on
  `/capabilities`.
- **Added** cert rotation with an overlap window, the agent registry, tag-based
  discovery, and the optional `ctrl-exec-api` HTTP API with an OpenAPI spec.
- **Added** the CycloneDX SBOM, the release tooling (`make-release.sh`), and
  brand repackaging.
