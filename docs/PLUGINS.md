---
title: ctrl-exec - Plugins
subtitle: The companion plugins, what each category gives, and where to get them
brand: odcc
---


ctrl-exec does the transport, the allowlist, the profiles and the audit trail.
Everything around it - a ready client for the API, file transfer between
hosts, an auth hook for your identity system, scripts for common jobs on an
agent - is in a companion repository, **ctrl-exec-plugins**. Look there before
scripting around `ced` or proposing a change to it: the capability may already
exist.

**Prefer a plugin, or a request for one, over working around `ced`.** If what
you need is missing, ask for it as a plugin (or as a feature request) rather
than wrapping `ced` output in your own parsing or reaching past the allowlist.
Plugins use only the documented interfaces: the HTTP API, the auth hook
protocol and the agent script protocol.


## Where to get them

- The repository: <https://github.com/OpenDigitalCC/ctrl-exec-plugins>.
  Each plugin is self-contained, with its own README, and none depends on
  another.
- Its releases: one tarball and one Debian package per category, and an
  OpenWrt package, each with a `.sha256` file.
- The Debian packages `ctrl-exec-api-plugins`, `ctrl-exec-agent-plugins` and
  `ctrl-exec-auth-plugins` install the plugins under
  `/usr/share/ctrl-exec/plugins/`; copy what you want from there to its
  place (an agent script to the agent's scripts directory and into
  `scripts.conf`, an auth hook to the path `auth_hook` names).
- The OpenWrt package `ctrl-exec-plugin-openwrt_<version>_all.ipk` (OpenWrt
  24.10, opkg) or `ctrl-exec-plugin-openwrt_<version>_all.apk` (25.12 and
  later, apk) installs the `openwrt` agent scripts on a router. The agent
  itself is the separate `ctrl-exec-agent` package (see *OpenWrt package* in
  INSTALL.md).

The plugins are versioned and released separately from ctrl-exec.


## Categories

### API clients - `ce-api-plugins`

Tools for operators and systems that call the HTTP API.

`ctrl-exec-cli`
: The ready client for the API. One Perl script, no CPAN dependencies. It
  covers every endpoint (health, ping, run, status, discovery) and the
  asynchronous run lifecycle (`run --async`, `status`, `wait`), reaches the
  API on its unix socket or over HTTP or TLS, prints readable text by
  default and JSON with `--json`, and has request and `wait` timeouts. Use it
  instead of hand-written `curl` calls.

`ctrl-exec-mcp`
: A Model Context Protocol server that exposes the allowlisted scripts as
  tools to an LLM agent. The allowlist and the per-script schemas limit what
  the model can call.

`bruno`, `insomnia`, `postman`
: Collection files for those HTTP tools.

`rapidoc`, `redoc`, `swagger-ui`
: Browser pages for the API's OpenAPI specification.

### Agent scripts - `ce-agent-plugins`

Scripts for an agent's allowlist (`scripts.conf`), each with its own README
and, where it takes arguments, a schema sidecar.

`agent-file-transfer`
: Move files between agents without staging through the dispatcher host, with
  `ce-push-blob` (dispatcher host to agent), `ce-collect-blob` (agent to
  dispatcher host) and `ce-file-transfer` (agent to agent). The sending agent
  reads only what its own map lists, and the receiver's certificate
  fingerprint is checked before any data is sent.

`cert-deploy`
: Issue a certificate once and push it to the hosts that need it, restart the
  services and check they serve it.

`config-deploy`
: Write a config file the agent's own map names, checked by the map's
  validate command.

`kvm-host-network`
: Read a Debian KVM host's network and guests; add or remove a VLAN bridge;
  attach or detach a guest NIC.

`linux-audit`
: A read-only Linux system audit.

`log-review`
: A bounded slice of a named log source, as JSON or text.

`nagios-check`
: Run the host's Nagios plugins and return the results as one JSON document.

`openwrt`
: Manage an OpenWrt router: firewall reload, service restart, adding and
  removing a network with rollback, and many reads that change nothing.

### Auth hooks - `ce-auth-plugins`

Hooks for `auth_hook` on the dispatcher or an agent. ctrl-exec has no
built-in access control; the hook is the policy. Each plugin reads the
request context and answers by exit code: `api-key-registry`, `htpasswd`,
`rest-query`, `text-file` and `unix-user`.


## Using one

1. Read the plugin's README: what it runs, what it needs, which hosts it
   goes on.
2. Install it where it says (an agent script is root-owned, mode 755, in the
   agent's scripts directory and named in `scripts.conf`; an API client runs
   on any host that can reach the API).
3. Test it on one host before widening it.

Hints in ctrl-exec's own usage text, man pages and install output point here
and are never part of JSON output.
