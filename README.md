# api-credential-proxy

A small local HTTP proxy that holds API credentials in memory and injects
them into outbound HTTPS requests, keyed by destination host. Clients (e.g.
LLM coding-tool skill scripts) route authenticated requests through the
proxy instead of reading secrets from their own process environment, so no
API key or token is ever present somewhere an inspectable process or a
prompt-injected tool call could read it.

The proxy is generic: it has no knowledge of any specific API. Two plain
data files tell it what to do — see "Configuration" below.

Status: Linux is implemented and tested. See "Platform status" below.

## Usage

```
api-credential-proxy run [--config PATH] [--auth PATH]
api-credential-proxy service install|uninstall|start|stop
```

Defaults: `$XDG_CONFIG_HOME/api-credential-proxy/config.toml` and
`.../auth.json`; socket at `$XDG_RUNTIME_DIR/api-credential-proxy/proxy.sock`.

## Building

```sh
cargo build --release          # target/release/api-credential-proxy
cargo test                     # unit tests, including a request-building
                                # test that asserts header injection without
                                # a network call

nix build .#default            # same binary via rustPlatform.buildRustPackage
nix flake check
```

## Consuming from another flake

```nix
inputs.api-credential-proxy.url = "github:bowmanjd/api-credential-proxy";
```

then apply `inputs.api-credential-proxy.overlays.default` in `nixpkgs.overlays`
to get `pkgs.api-credential-proxy`, or reference
`inputs.api-credential-proxy.packages.<system>.default` directly.

## Configuration

Two files, kept separate on purpose: routing (what to inject, where) versus
resolution (how to obtain the plaintext on this machine).

### `config.toml` — routing

```toml
[hosts."api.github.com"]
secret_name = "github"
header_name = "Authorization"
header_value = "Bearer {secret}"
allowed_methods = ["GET"]
allowed_paths = ["/repos/"]
```

`header_value` templates: `{secret}` (raw), `Bearer {secret}`, or
`Basic {basic_auth:<user>}` (base64 of `user:secret`).

`allowed_methods` / `allowed_paths` empty or absent means "all". Paths match
by literal prefix; any request path containing `..` or a `%2e` sequence is
rejected outright rather than normalized.

### `auth.json` — secret resolution

Contains no secret material, only instructions for obtaining it. Safe to
commit in plaintext.

```json
{
  "secrets": {
    "github": { "cmd": ["decrypt-secret", "/path/to/github.enc.txt"] },
    "test_secret": "env:TEST_SECRET",
    "other": { "file": "/path/to/plaintext" },
    "helpdesk": { "keychain": { "service": "api-credential-proxy", "account": "helpdesk" } }
  }
}
```

| Form | Meaning |
|---|---|
| `"env:VARNAME"` | read from the proxy process's own environment |
| `{"file": "/abs/path"}` | read file contents verbatim, trim trailing newline |
| `{"cmd": ["exe", "arg", ...]}` | run (argv array, no shell), capture stdout, trim trailing newline |
| `{"keychain": {"service": "...", "account": "..."}}` | OS credential store via the `keyring` crate |

Seeding a `keychain` entry is a manual, one-time, out-of-band step per
machine (this tool never writes secrets, only reads them):

```sh
# example: seed the Linux Secret Service backend with the `keyring` crate's
# CLI, or via secret-tool:
secret-tool store --label="api-credential-proxy helpdesk" service api-credential-proxy account helpdesk
```

Both files are re-read on change (a filesystem watch triggers an atomic
swap) — no restart needed. If a secret's resolver fails, only the hosts
depending on it return `403`; other hosts keep working.

## Security model

- The proxy listens on a Unix domain socket (`0700` directory, `0600`
  socket) — reachability is an OS-permission question, not a network one.
- Any client-supplied header matching the configured `header_name` is
  stripped before the resolved value is injected, so a caller cannot
  override or spoof the injected credential.
- Secret values are never logged. Resolver failures log the secret *name*
  only.
- This proxy removes secrets from a client's environment; it does not
  sandbox what a client process can otherwise do with the socket it's
  handed. Constraining that is out of scope here.

## Platform status

| Platform | Transport | Service install | Status |
|---|---|---|---|
| Linux | Unix domain socket | systemd user unit (`service install`) or externally, e.g. via Home Manager | Implemented, tested |
| macOS | Unix domain socket (expected to work unmodified) | `launchd` plist writer (`service install`) | Written, **not run on real macOS** — no Mac available during development. Treat as unverified. |
| Windows | Named pipe | — | **Not implemented.** Open questions below are unresolved; no Windows code has been written rather than writing code that can't be verified. |

CI (`.github/workflows/ci.yml`) builds, tests, and lints on `ubuntu-latest`
and `macos-latest` only, for the same reason `windows-latest` isn't in the
matrix: the crate uses Unix-only APIs (`tokio::net::UnixListener`,
`std::os::unix::fs::PermissionsExt`) and doesn't compile on Windows yet.

## Open questions (unresolved, tracked here rather than guessed at)

- **Windows transport.** Whether `tokio`/`axum`'s `Listener` trait can be
  implemented over `tokio::net::windows::named_pipe`, or whether the
  `interprocess` crate is a better fit, is unresolved. No Windows transport
  code exists yet.
- **Named-pipe DACL.** A Windows named pipe's default ACL is more permissive
  than a `0600` Unix socket; an explicit DACL restricting the pipe to the
  owning user's SID would need to be set at creation. Not implemented.
- **Windows session boundary.** Whether a session-0 Windows Service can
  reach the interactive user's Credential Manager/DPAPI store is unknown.
  This decides whether Windows install should be a Service or a per-user
  autostart (Task Scheduler "at log on" / Startup-folder shortcut). Must be
  answered before any `service` Windows support is written.
- **TLS backend on Windows.** Whether `ring` (this crate's current rustls
  crypto backend) cross-compiles to `x86_64-pc-windows-msvc` cleanly is
  unverified; `aws-lc-rs` is the fallback if not.
- **Node client's `socketPath` on Windows.** Whether `http.request({
  socketPath })` in Node actually accepts a named-pipe path is unverified —
  this affects client code outside this repo, not the proxy itself.
- **`keyring` crate's Linux backend.** Confirmed here to use the Secret
  Service D-Bus API; whether that's available in every headless context
  (e.g. a systemd user service with no session bus) is untested — the
  `cmd` resolver is the documented fallback for exactly that case.
- **macOS launchd plist correctness.** Written by inference from `launchd`
  documentation, not verified against a real `launchctl bootstrap`.

## License

MIT
