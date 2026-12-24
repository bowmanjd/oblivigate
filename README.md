# oblivigate

A small local HTTP proxy that holds API credentials in memory and injects
them into outbound HTTPS requests, keyed by destination host. Clients (e.g.
LLM coding-tool skill scripts) route authenticated requests through the
proxy instead of reading secrets from their own process environment, so no
API key or token is ever present somewhere an inspectable process or a
prompt-injected tool call could read it.

The proxy is generic: it has no knowledge of any specific API. Two plain
data files tell it what to do — see "Configuration" below.

Status: Linux, macOS, and Windows are implemented and tested. See "Platform
status" below for what's covered on each.

## Usage

```
oblivigate run [--config PATH] [--auth PATH] [--socket PATH [--proxy-port PORT] | --port PORT]
oblivigate token [--config PATH] [--grants g1,-g2] [--project DIR] [--profile NAME] [--ttl 7d]
oblivigate rotate-session-key [--config PATH]
oblivigate service install|uninstall|start|stop
```

Defaults: `$XDG_CONFIG_HOME/oblivigate/config.toml` and
`.../auth.toml`; on Linux/macOS, socket at
`$XDG_RUNTIME_DIR/oblivigate/proxy.sock` (`--socket` to override);
on Windows, TCP port 39876 on `127.0.0.1` (`--port` to override).

## Forward proxy for third-party programs (Linux/macOS)

The socket suits clients written for it. A third-party CLI that opens TLS to
a fixed `https://` host itself cannot use it, and its header cannot be
changed without decrypting the connection. For those, `--proxy-port PORT`
also runs an HTTPS forward proxy on `127.0.0.1:PORT`:

- `CONNECT` to a host in `config.toml` (port 443) is decrypted with a
  certificate signed by a local CA, and the request inside goes through the
  same route rules as the socket. `CONNECT` to any other host is a blind
  tunnel, never decrypted.
- The CA is made on first start beside `config.toml` (`ca.key`, `0600`, and
  `ca.pem`) and kept across restarts. Clients must trust `ca.pem`.
- Clients must send a signed session token (minted by `oblivigate token`) as
  the `Proxy-Authorization` password, because any local account can reach a
  TCP port. Socket clients send the same token in `X-Oblivigate-Token`.
- Beside the socket, oblivigate writes `ca.pem` and `proxy.env` (`0600`):
  `OBLIVIGATE_PROXY_PORT`, `NODE_USE_ENV_PROXY=1`, `NO_PROXY`, and a dummy
  value for each host's `placeholder_env`. A launcher reads the port, builds
  `HTTPS_PROXY=http://oblivigate:<token>@127.0.0.1:<port>` from the session
  token, and adds `ca.pem` to the client's trust store. `proxy.env` is
  rewritten on config reload and removed at shutdown.

## Building

```sh
cargo build --release          # target/release/oblivigate
cargo test                     # unit tests, including a request-building
                                # test that asserts header injection without
                                # a network call

nix build .#default            # same binary via rustPlatform.buildRustPackage
nix flake check
```

## Consuming from another flake

```nix
inputs.oblivigate.url = "github:bowmanjd/oblivigate";
```

then apply `inputs.oblivigate.overlays.default` in `nixpkgs.overlays`
to get `pkgs.oblivigate`, or reference
`inputs.oblivigate.packages.<system>.default` directly.

## Configuration

Two files, kept separate on purpose: routing (what to inject, where) versus
resolution (how to obtain the plaintext on this machine).

### `config.toml` — hosts and grants

Host entries declare how to authenticate; named grants declare which hosts,
methods, paths, and optional MCP tools a session may call:

```toml
default_grants = ["github.read"]
anonymous_grants = []

[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"

[grants."github.read"]
rules = [{ host = "api.github.com", methods = ["GET"], paths = ["/repos/"] }]
```

`header_value` templates: `{secret}` (raw), `Bearer {secret}`, or
`Basic {basic_auth:<user>}` (base64 of `user:secret`).

A host whose credential depends on the session sets `secrets` instead of
`secret_name`. The first entry whose `profile` and `grant` both match wins
(leaving one out matches any session), and a session matching none gets 403.
Both come from the signed session token, so a client cannot change them:

```toml
[hosts."github.com"]
header_name = "Authorization"
header_value = "Basic {basic_auth:x-access-token}"
secrets = [
  { profile = "work", grant = "github.workflows", secret_name = "github_work_workflows" },
  { profile = "work", secret_name = "github_work" },
]
```

`placeholder_env` (optional) names a variable a client refuses to run
without, such as `EXAMPLE_API_KEY`; forward-proxy clients get a dummy
value for it in `proxy.env`.

Every rule must list `methods` (use `["*"]` for all methods). `paths` may be
omitted to allow any path on that host. Paths match by literal prefix, and
`path_suffixes` by literal ending; a rule with both needs both to match. Any
request path with a `.` or `..` segment, plain or percent-encoded, is rejected
outright rather than normalized. A rule may also set `mcp_tools` (supporting a trailing `*`
prefix wildcard) to restrict JSON-RPC `tools/call` requests on POST.

A rule with `graphql = "read"` refuses any request whose GraphQL query
contains the word `mutation`, so a read that happens to contain it is refused
too. The body must be one uncompressed JSON object of at most 1 MiB with a
text `query`, and the URL must have no parameters. The decoded body is encoded
again before it is forwarded, so the server gets exactly what was checked. If
a request also matches a rule without `graphql` or `mcp_tools`, that rule wins.

`oblivigate token` mints an HMAC-SHA256 capability token (`ogt1.<payload>.<mac>`)
signed with `session.key` (32 random bytes, mode `0600`, beside `config.toml`).
A reserved host, `oblivigate.internal`, answers `GET /session` with the caller's
active grants and rules. Run `oblivigate rotate-session-key` to revoke all live
tokens and restart the service.

### `auth.toml` — secret resolution

Contains no secret material, only instructions for obtaining it. Safe to
commit in plaintext.

```toml
[secrets]
github = { cmd = ["decrypt-secret", "/path/to/github.enc.txt"] }
test_secret = "env:TEST_SECRET"
other = { file = "/path/to/plaintext" }
helpdesk = { keychain = { service = "oblivigate", account = "helpdesk" } }
```

| Form | Meaning |
|---|---|
| `"env:VARNAME"` | read from the proxy process's own environment |
| `{ file = "/abs/path" }` | read file contents verbatim, trim trailing newline |
| `{ cmd = ["exe", "arg", ...] }` | run (argv array, no shell), capture stdout, trim trailing newline |
| `{ keychain = { service = "...", account = "..." } }` | OS credential store via the `keyring` crate |

A `cmd` for a credential that expires takes `refresh`:

```toml
github_work = { cmd = ["leash", "github-token", "work"], refresh = "5m" }
```

It runs on first use, not at startup, and again on the first request after
`refresh` has passed. One run serves every waiting request, and oblivigate
never kills it. If it fails or prints nothing, the old value is dropped and
requests get 403 with its stderr as the reason, so it must not print secrets
there; it is tried again after 10 seconds. When the server answers 401, the
value is dropped, and a request with no body or an inspected GraphQL or MCP
body is sent once more with a new one.

`file` and `cmd` both expand a leading `~/` in their paths (including
`cmd`'s argv elements) to `$HOME`, so an `auth.toml` referencing
`~/secrets/foo.enc.txt` stays portable across machines with
different home directories — no per-machine path duplication needed.

**A `cmd` resolver's success is judged solely by its exit code.** If the
underlying operation can fail in a way that still exits `0` (e.g. a
decryption helper that produces empty output on failure without itself
failing), oblivigate has no way to detect that and will treat the empty
output as a valid — but wrong — secret, silently sending it to the
upstream host instead of failing closed with `403`. Resolver scripts
must propagate the real exit code of whatever they shell out to.

Seeding a `keychain` entry is a manual, one-time, out-of-band step per
machine (this tool never writes secrets, only reads them):

```sh
# example: seed the Linux Secret Service backend with the `keyring` crate's
# CLI, or via secret-tool:
secret-tool store --label="oblivigate helpdesk" service oblivigate account helpdesk
```

Both files are re-read on change (a filesystem watch triggers an atomic
swap) — no restart needed, including when `config.toml`/`auth.toml` are
symlinks (e.g. Home Manager's `mkOutOfStoreSymlink`): the watcher resolves
to the real underlying file and directory rather than the symlink's own,
otherwise-inert, directory. If a secret's resolver fails, only the hosts
depending on it return `403`; other hosts keep working.

## Security model

- The proxy listens on a Unix domain socket (`0700` directory, `0600`
  socket) — reachability is an OS-permission question, not a network one.
  On Windows this is different: see "Platform status" below.
- The optional forward proxy is a loopback TCP port, reachable by any local
  account, so it requires a per-start token. Its CA key never leaves the
  config directory; a client that trusts `ca.pem` trusts oblivigate to
  impersonate the configured hosts, and only those are ever decrypted.
- Any client-supplied header matching the configured `header_name` is
  stripped before the resolved value is injected, so a caller cannot
  override or spoof the injected credential.
- `X-HTTP-Method-Override` and its variants are removed from every request,
  since grant rules check the real method.
- Secret values are never logged. Resolver failures log the secret *name*
  only.
- This proxy removes secrets from a client's environment; it does not
  sandbox what a client process can otherwise do with the socket (or, on
  Windows, the port) it's handed. Constraining that is out of scope here.

## Platform status

| Platform | Transport | Service install | Status |
|---|---|---|---|
| Linux | Unix domain socket | systemd user unit (`service install`) or externally, e.g. via Home Manager | Implemented, tested |
| macOS | Unix domain socket | `launchd` plist writer (`service install`) | Implemented, tested — green on `macos-latest` CI: a real `launchctl bootstrap`/`enable`/`kickstart`/`bootout` install → stop → start → uninstall cycle, with PID checks proving stop actually stops the process (no `KeepAlive` respawn) and start actually restarts it, plus a live HTTPS request through the running proxy (both before and after the stop/start cycle) confirming header injection and TLS work under launchd control. **Not covered**: the `keychain` secret backend (see "Open questions" below), multi-user/cross-session behavior, and code-signing/Gatekeeper interactions (the CI binary is compiled locally, not downloaded, so it never passes through quarantine). |
| Windows | TCP on loopback (`127.0.0.1`), fixed default port, override with `--port` | Scheduled Task, "at log on" trigger, `InteractiveToken` logon (`service install`) | Implemented, tested — green on `windows-latest` CI (build, lint, full test suite) and manually verified end-to-end on a real Windows machine (see below) |

Windows deliberately does not use a named pipe, despite the closer analogy
to a Unix socket. tokio has no Windows `AF_UNIX` support
(`tokio-rs/tokio#2201`, `tokio-rs/mio#1609`), so a real Unix-domain-socket
transport isn't available on stable Rust either way. A named pipe with a
custom DACL was the other option considered; it was rejected because its
only advantage over loopback TCP — blocking a *different* locally logged-in
OS user from connecting — isn't a property TCP loopback has on *any*
platform (any local user can connect to a listening `127.0.0.1` port), and
this proxy's typical deployment is a single-user machine where that
property doesn't matter. If you run this on a genuinely shared, multi-user
Windows machine, TCP loopback does not give you the same isolation the
Unix-socket transport gives you on Linux/macOS.

CI (`.github/workflows/ci.yml`) now builds, tests, and lints on
`windows-latest` natively (not cross-compiled) alongside `ubuntu-latest` and
`macos-latest`. One thing CI cannot verify: a GitHub Actions runner has no
interactive logon, so the Scheduled Task's `InteractiveToken`-logon
`LogonTrigger` can be created/queried/deleted there but not actually
started under its real logon type. That path — `service install/start/stop`
actually running and stopping the process, listening on the port, and
serving a real request — was verified manually against a real Windows
machine instead.

## Open questions (unresolved, tracked here rather than guessed at)

- ~~Windows transport~~ — resolved: TCP on loopback, not a named pipe. See
  "Platform status" above for why.
- ~~Named-pipe DACL~~ — moot: no named pipe is used, so there's no DACL to
  set.
- ~~Windows session boundary~~ — resolved: a Windows Service running as a
  specific user needs that account's password stored as an LSA secret to
  log it on, and needs admin rights to install — both counter to this
  project's point. A per-user Scheduled Task with `LogonType=InteractiveToken`
  runs with the user's own already-established interactive logon token
  instead: no stored password, no admin rights, identical Credential
  Manager/DPAPI access. See `src/service/windows.rs` for the citations.
- ~~TLS backend on Windows~~ — resolved: `ring` cross-compiles to
  `x86_64-pc-windows-msvc` and works cleanly; confirmed by a real outbound
  HTTPS request through the proxy on a real Windows machine. No `aws-lc-rs`
  swap was needed.
- ~~Node client's `socketPath` on Windows~~ — moot, and simpler than
  expected: since the transport is TCP, not a named pipe, a Node client
  only needs `http.request({ host: "127.0.0.1", port })` — no
  named-pipe-path handling required in the other repo's skill script.
- **`keyring` crate's per-platform backend.** `keyring` 3.x has no default
  features; with none enabled for a given platform it silently falls back
  to an in-memory mock store rather than failing to build. `Cargo.toml` now
  sets `windows-native` for Windows and `apple-native` for macOS
  (alongside the existing `sync-secret-service` + `vendored` for Linux) so
  a `{"keychain": ...}` secret can never silently resolve against the mock.
  The Windows backend was confirmed against a real Credential Manager entry
  (persisted across separate process invocations, and visible via
  `cmdkey /list`); the macOS `apple-native` backend is still unverified —
  the `macos-latest` CI check described in "Platform status" above uses a
  `file`-based secret, not `keychain`, so it doesn't exercise this path.
- **`keyring` crate's Linux backend.** Confirmed here to use the Secret
  Service D-Bus API; whether that's available in every headless context
  (e.g. a systemd user service with no session bus) is untested — the
  `cmd` resolver is the documented fallback for exactly that case.
- ~~macOS launchd plist correctness~~ — resolved: `macos-latest` CI now runs
  a real `launchctl bootstrap`/`enable`/`kickstart`/`bootout` install →
  stop → start → uninstall cycle and confirms the running proxy serves a
  real request under launchd control. See "Platform status" above for
  exactly what that does and doesn't cover.
- **Windows firewall prompt on first bind.** Loopback-only binds are
  expected not to trigger the "Windows Defender Firewall has blocked some
  features" prompt (only inbound connections from other machines/interfaces
  do), and no such prompt appeared during manual testing — but this wasn't
  verified against a clean, never-before-run-this-binary machine, only a
  dev machine that had already run lots of other software.

## License

MIT
