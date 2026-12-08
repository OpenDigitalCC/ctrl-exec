---
title: ctrl-exec - Manual Verification Checks
subtitle: Checks that cannot be automated and should be run after install or significant changes
brand: odcc
---

# ctrl-exec - Manual Verification Checks

Some behaviours cannot be verified by the automated test suite. These checks
should be performed after initial installation, after upgrades, and after any
change to the systemd unit, agent configuration, or certificate infrastructure.

Each check identifies what to verify, how to verify it, and what a passing
result looks like.


## 1. Agent Syslog Output

Confirms the agent can write to syslog and that entries are reaching the
system log. Silent syslog failures are a known failure mode — `Sys::Syslog`'s
`openlog()` does not raise an error when the socket is unavailable.

Known cause on Debian/systemd: `PrivateDevices=yes` in the unit file prevents
access to `/dev/log`. Fix: `PrivateDevices=no` and add `AF_UNIX` to
`RestrictAddressFamilies`. OpenWrt is not affected (procd does not implement
`PrivateDevices`).

On each agent host, trigger a ping and check the log:

```bash
# From the dispatcher host
sudo ced ping <agent>

# On the agent host (Debian/systemd)
sudo journalctl -u ctrl-exec-agent --since "1 minute ago"

# On the agent host (OpenWrt)
logread | grep ctrl-exec-agent | tail -10
```

Pass
: `ACTION=ping PEER=<dispatcher-ip> REQID=<hex>` appears within a few seconds
  of the ping.

Fail
: No entry appears. Check `PrivateDevices` and `RestrictAddressFamilies` in
  the unit file. Restart after any change: `systemctl restart ctrl-exec-agent`.


## 2. Agent Self-Ping — Live Network Verification

Confirms the agent is listening on port 7443, the TLS stack is functional,
and the agent is actively enforcing serial policy. Requires the agent to be
running and paired. Run this check on the agent host directly — no dispatcher
access is needed.

```bash
sudo ctrl-exec-agent self-ping
```

Pass
: Output shows port listening, mTLS handshake OK, and `403 serial mismatch
  (expected)`. The 403 is the correct result — the agent's own cert is not
  a dispatcher cert, and the agent correctly rejects it.

Fail — port not listening
: The agent service is not running or is bound to a different port. Check
  `systemctl status ctrl-exec-agent` and the `port` setting in `agent.conf`.

Fail — mTLS handshake error
: TLS configuration is broken. Check cert and CA paths in `agent.conf` and
  confirm the cert files are readable by the agent process.

Fail — unexpected response or no response
: The agent accepted the connection but did not respond as expected. Check
  the agent syslog for errors. Also run `self-check` to confirm the
  configuration is valid.

Run this check after initial installation and after any change to the agent
service, port configuration, or cert files.


## 3. Systemd Unit Hardening — AF_UNIX Present

Confirms `RestrictAddressFamilies` includes `AF_UNIX`. Omitting it silently
blocks all syslog output because `Sys::Syslog` uses a Unix domain socket to
reach journald.

```bash
systemctl cat ctrl-exec-agent | grep RestrictAddressFamilies
```

Pass
: Output contains `AF_UNIX AF_INET AF_INET6`.

Fail
: `AF_UNIX` is absent. Add it to the unit file, reload systemd, restart the
  agent. Verify syslog output (check 1) after correcting.


## 4. Auth Hook Invocation

Confirms the auth hook is called for every `run` and `ping` request, and that
its exit code is respected.

For deployments with SSH access to the agent, test 08 (`08-auth-hook.sh`) in
the integration suite covers hook invocation and denial end-to-end.

For deployments without SSH access, test 15 (`15-agent-auth-context.sh`)
provides equivalent coverage using a pre-installed hook and a dedicated
allowlisted script to retrieve results via dispatch. Install it with:

```bash
sudo bash t/integration/setup-agent-scripts.sh --install-auth-test
sudo bash t/integration/15-agent-auth-context.sh
```

For a quick manual check on any deployment, configure a minimal hook that logs
to syslog and permits all requests:

```bash
cat > /etc/ctrl-exec-dispatcher/auth-hook << 'EOF'
#!/bin/sh
logger -t ctrl-exec-auth "hook called: SCRIPT=$ENVEXEC_SCRIPT USER=$ENVEXEC_USERNAME"
exit 0
EOF
chmod 755 /etc/ctrl-exec-dispatcher/auth-hook
```

Run a script, then check the log on the agent host:

```bash
sudo ced run <agent> env-dump
sudo journalctl -t ctrl-exec-auth --since "1 minute ago"
```

Pass
: Log entry appears for the run request. Changing `exit 0` to `exit 1` causes
  all subsequent requests to return a permission error.

Fail
: No log entry. Check `auth_hook` path in `agent.conf` and that the hook is
  executable.


## 5. Allowlist SIGHUP Reload

Confirms the agent reloads `scripts.conf` on SIGHUP without restarting, and
that newly added entries take effect immediately.

```bash
# Add a new entry to scripts.conf on the agent
echo "reload-test = /opt/ctrl-exec-scripts/env-dump.sh" \
    >> /etc/ctrl-exec-agent/scripts.conf

# Reload without restart
systemctl reload ctrl-exec-agent   # or: /etc/init.d/ctrl-exec-agent reload

# Attempt to run the new entry from the dispatcher
sudo ced run <agent> reload-test
```

Pass
: The script runs successfully without restarting the agent.

Fail
: Request is rejected as not permitted. Check that SIGHUP is delivered
  (`ExecReload=/bin/kill -HUP $MAINPID` in the unit file) and that the new
  entry is syntactically correct in `scripts.conf`.


## 6. Rate Limit Block and Recovery

Confirms the volume rate limiter blocks a source IP after exceeding the
threshold and that the block expires correctly. The unit test (`t/rate-limit.t`)
covers the logic; this check verifies end-to-end behaviour on a live agent.

Not suitable for automated suite runs — it requires deliberately triggering and
waiting out a 5-minute block.

```bash
# Fire 11 rapid pings from the dispatcher to one agent
for i in $(seq 1 11); do sudo ced ping <agent>; done

# The 11th should fail or return an error
# Check the agent log for the rate-block entry
sudo journalctl -u ctrl-exec-agent --since "1 minute ago" | grep rate-block
```

Pass
: `ACTION=rate-block PEER=<dispatcher-ip> REASON=volume` appears in the log.
  Subsequent pings fail with `no response from child` for approximately 5
  minutes, then recover automatically.

Fail
: No block occurs. Check `rate_limit_disable` is not set in `agent.conf` on
  a production agent.

Note
: Set `rate_limit_disable = 1` in `agent.conf` before running the integration
  test suite, and remove it when done.


## 7. Pairing Flow — Fresh Agent

Confirms the full pairing sequence works end-to-end: agent submits CSR,
dispatcher displays the pairing code, operator approves, agent stores certs.

Run on a host that has not previously been paired, or after clearing
`/etc/ctrl-exec-agent/agent.{key,crt}`:

```bash
# On the agent host
sudo ctrl-exec-agent request-pairing --dispatcher <dispatcher-host>

# On the dispatcher host (in a separate terminal)
sudo ced list-requests
# Verify the hostname, source IP, and 6-digit pairing code match
# what the agent displayed, and that the code is marked (v2), then approve:
sudo ced approve <agent-hostname>

# Confirm the agent accepted the cert
sudo ced ping <agent-hostname>
```

Pass
: `ACTION=pair-complete` appears in the agent log. `ced ping` returns ok.

Fail
: Pairing code mismatch - reject and investigate: something between agent
  and dispatcher presented a different certificate. Nonce mismatch - check for
  clock skew or concurrent pairing requests. Writability failure - check
  `/etc/ctrl-exec-agent` permissions.


## 8. Cert Rotation Broadcast

Confirms that `ced rotate-cert` reaches all registered agents, that each
agent updates its trusted-dispatcher map automatically, and that every agent
still accepts the dispatcher afterwards.

Rotation is seamless and needs no re-pairing for reachable agents. The
rotation stages the new certificate (`<cert>.next`), broadcasts its serial to
each agent with the current certificate (the one the agents already trust),
and only then installs the new one. Each agent adds the new serial to its
trusted-dispatcher map at `/var/lib/ctrl-exec-agent/ctrl-exec-dispatchers`
under the dispatcher's stable identity; the old serial stays trusted through
the overlap window, after which `maintain` removes it. An agent offline during
the broadcast is retried with the certificate whose serial it pins, kept as
`<cert>.<serial>` (0.14.30), until the overlap window closes; only one still
offline then needs re-pairing.

```bash
sudo ced rotate-cert
sudo ced serial-status
sudo ced ping <agent>
sudo cat /var/lib/ctrl-exec-agent/ctrl-exec-dispatchers   # on an agent
```

Pass
: `rotate-cert` reports every agent `Updated`; `serial-status` shows all
  agents `current`; `ced ping` succeeds for each with the new certificate. On
  each agent the log shows `ACTION=rotate SERIAL_ACTION=add` and no
  `serial-reject`, and its map lists both serials for the dispatcher. No
  `<cert>.next` file is left beside the dispatcher cert. After the overlap
  window (shorten `cert_overlap_days` to test), `ced maintain` logs
  `ACTION=serial-retire` and each agent's map lists only the new serial. No
  `<cert>.<serial>` pair is left once every agent is `current`
  (`ACTION=kept-pair-delete`).

Pass (offline agent)
: Stop one agent before `rotate-cert`: it is reported failed and stays
  `pending`, and `ced ping` to it fails with a serial mismatch once it is
  back. The next `ced maintain` reaches it (`ACTION=serial-confirmed`) and the
  ping succeeds.

Fail
: `serial-broadcast-fail ... serial mismatch` on the dispatcher with
  `serial-reject` on the agent means the broadcast presented a serial the agent
  does not trust (the pre-0.14 fault this check exists for). An agent still
  `pending` after the overlap window is marked `stale` and requires
  re-pairing; `ced doctor` names it (`agent-missed-rotation`).


## 9. Revocation Takes Effect

Confirms that adding a serial to `revoked-serials` on an agent causes
subsequent connections from that cert to be rejected, without restarting the
agent.

```bash
# Obtain the dispatcher cert serial
openssl x509 -noout -serial -in /etc/ctrl-exec-dispatcher/dispatcher.crt \
    | sed 's/serial=//' | tr 'A-F' 'a-f'

# Add to revoked-serials on the agent and reload
echo "<serial>" >> /etc/ctrl-exec-agent/revoked-serials
systemctl reload ctrl-exec-agent

# Attempt a ping - should fail
sudo ced ping <agent>

# Check the agent log
sudo journalctl -u ctrl-exec-agent --since "1 minute ago" | grep revoked
```

Pass
: `ACTION=cert-revoked` or similar appears in the log. Ping fails.

Restore
: Remove the serial from `revoked-serials` and reload before returning to
  normal operation.


## 10. Agent Restart Recovery

Confirms the agent restarts cleanly after a crash and that `Restart=on-failure`
in the unit file is functioning.

```bash
# On the agent host, kill the agent process abruptly
sudo kill -9 $(systemctl show -p MainPID ctrl-exec-agent | cut -d= -f2)

# Wait 5 seconds (RestartSec=5) then check
sleep 6
systemctl is-active ctrl-exec-agent
sudo ced ping <agent>
```

Pass
: Agent returns to `active` within a few seconds. Ping succeeds.

Fail
: Agent remains in `failed` state. Check `journalctl -u ctrl-exec-agent` for
  the failure reason. Common causes: cert file permissions changed, config
  parse error introduced since last start.


## 11. OpenWrt — procd Restart and logread

OpenWrt-specific. Confirms the agent and (with the OpenWrt package) the
executor run under procd, survive a restart and a reboot, run a script through
the executor, and log to the ring buffer readable via `logread`. The package's
container checks (`openwrt/test-ipk.sh` for the `.ipk` on 24.10,
`openwrt/test-apk.sh` for the `.apk` on 25.12) cover everything here except
what needs procd, a paired dispatcher and a reboot.

```bash
# On the OpenWrt agent, when the dispatcher is on the WAN side: the 7443 rule is
# installed disabled - limit it to the dispatcher's network and enable it
# (INSTALL.md, "The 7443 firewall rule on OpenWrt"). A LAN-side dispatcher
# needs nothing.
uci add_list firewall.ctrl_exec_agent.src_ip='192.0.2.0/24'
uci set firewall.ctrl_exec_agent.enabled='1'
uci commit firewall
/etc/init.d/firewall reload

/etc/init.d/ctrl-exec-executor status      # OpenWrt package
/etc/init.d/ctrl-exec-agent restart
sleep 3
/etc/init.d/ctrl-exec-agent status
ctrl-exec-agent self-check                 # "Executor: OK" with the package

# From the dispatcher host
sudo ced ping <openwrt-agent>
sudo ced run <openwrt-agent> <script>      # a script in its scripts.conf

# On the OpenWrt agent: reboot, then from the dispatcher ping again
reboot

# On the OpenWrt agent
logread | grep ctrl-exec | tail -20
```

Pass
: Both services show running. Ping succeeds before and after the reboot (the
  trusted-dispatcher map survived it). The run returns the script's output.
  `ACTION=ping` and the run appear in `logread` output.

Fail
: Agent does not start. Check `/etc/init.d/ctrl-exec-agent` script for correct
  interpreter path. OpenWrt may have Perl in a non-standard location — verify
  with `which perl` and ensure the shebang line in `ctrl-exec-agent` matches.
  Ping times out from a WAN-side dispatcher: check the rule with
  `uci show firewall.ctrl_exec_agent` (enabled, `src_ip` covers the
  dispatcher's address). Ping refused after the reboot: check that `/var/lib/ctrl-exec-agent` links to
  `/etc/ctrl-exec-agent/state` (OpenWrt package). The run fails naming the
  executor: check `/etc/init.d/ctrl-exec-executor status` and `logread`.


## When to Run These Checks

After initial installation
: Checks 1, 2, 3, 7, 10 (and 11 if OpenWrt agents are present).

After a unit file or agent.conf change
: Checks 1, 2, 3, 5, 6 as applicable to what changed.

After a cert rotation or renewal
: Checks 8, 9.

Before a production release
: All checks on at least one Debian agent and one OpenWrt agent.

After any security incident or suspected compromise
: Checks 7, 8, 9 as a minimum. Consider full re-pairing of affected agents.
