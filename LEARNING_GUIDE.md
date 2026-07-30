# Oblivigate Learning Guide

A guided walkthrough of a Rust HTTP credential proxy.

## What This Codebase Does

Oblivigate is a local HTTP proxy that intercepts outbound requests, looks up the destination host in its config, fetches the appropriate API credential (from env vars, files, commands, or the system keychain), and injects it as an HTTP header before forwarding the request over HTTPS. It runs as a user-level background service and hot-reloads its config without restarting.

## Overview

| Metric | Value |
|--------|-------|
| Lines of Rust | ~1,800 |
| Core Modules | 6 |
| Platform Targets | 3 (Linux, macOS, Windows) |

### Key Dependencies

`tokio`, `axum`, `hyper` / `hyper-rustls`, `serde` / `toml`, `clap`, `arc-swap`, `notify`, `thiserror` / `anyhow`, `keyring`, `tracing`

---

## Chapter 01: Configuration Data Model

**File:** `src/config.rs` — 255 lines

Start here. This module defines the shape of the proxy's configuration: which hosts are allowed, what HTTP methods/paths are permitted per host, and how the authorization header is templated. It's pure data structures and parsing — no networking, no async — making it ideal for seeing Rust's type system and serde patterns in isolation.

The `resolve_header_value` function is worth close study: it does placeholder substitution (`{secret}`, `{basic_auth:user}`) with explicit error handling for malformed templates.

### Rust Concepts to Explore

- `serde` derive macros
- `#[serde(default)]`
- `thiserror` for typed errors
- `HashMap` in structs
- `impl` blocks
- Unit tests

> **Verify current idioms:** Fetch https://docs.rs/serde/latest/serde/ and https://docs.rs/thiserror/latest/thiserror/ to confirm derive macro syntax hasn't changed.

### Questions to Ask

- Why separate `ConfigError` from `TemplateError`?
- Is `strip_port`'s use of `split(':').next().unwrap_or()` idiomatic?
- Why does `path_is_safe` check for `%2e` in addition to `..`?
- How does `#[derive(Default)]` interact with `HashMap` fields?

---

## Chapter 02: Secret Resolution

**File:** `src/auth.rs` — 326 lines

Secrets can come from four sources: environment variables, files, shell commands, or the OS keychain. This module defines a polymorphic `SecretSpec` enum that serde deserializes from TOML, then provides `resolve_all()` which fetches every secret — letting individual failures not crash the whole proxy.

The `#[serde(untagged)]` attribute on `SecretSpec` is particularly interesting — it allows the TOML to use different shapes (`"env:VAR"` vs `{ file = "..." }`) without an explicit type discriminator. Pay attention to how the variants are ordered and why.

### Rust Concepts to Explore

- `#[serde(untagged)]`
- Enum variants with data
- `std::process::Command`
- `keyring` crate
- `Result` in `HashMap` values
- Tilde expansion
- TOML vs JSON for config files

> **Verify current idioms:** The `#[serde(untagged)]` behavior and variant ordering rules are documented at https://serde.rs/enum-representations.html — fetch this to confirm current behavior.

### Questions to Ask

- Why does `resolve_all` return `HashMap<String, Result<...>>` instead of filtering failures?
- What happens if serde tries multiple `untagged` variants — does order matter? (Verify at https://serde.rs/enum-representations.html)
- Why `trim_trailing_newline` as a separate function instead of inline `.trim()`?
- Is spawning a subprocess for secrets a security concern? How is it mitigated?

---

## Chapter 03: The Proxy Handler

**File:** `src/proxy.rs` — 374 lines

The core of the proxy: an Axum handler that validates incoming requests, looks up credentials, builds an outbound HTTPS request with the injected header, and forwards it. This is where the security-critical logic lives.

The most instructive part is the **userinfo confusion** security test: a malicious `Host: api.github.com:443@evil.com` header could trick a naive parser into sending your credentials to `evil.com`. The code defends against this by canonicalizing the host *before* both the config lookup and URI construction. The test suite makes this defense explicit.

### Rust Concepts to Explore

- Axum extractors
- `State<T>`
- `hyper` Client
- `Request`/`Response` types
- `into_response()`
- `Arc<ArcSwap<T>>`

> **Verify current idioms:** Axum's API changes between versions. Fetch https://docs.rs/axum/latest/axum/ to check extractor patterns, and https://docs.rs/arc-swap/latest/arc_swap/ for `ArcSwap` usage.

### Questions to Ask

- Why is `build_outbound_request` a separate testable function?
- How does `headers.remove()` handle case-insensitivity for HTTP headers?
- Why `.load()` instead of `.read()` on the `ArcSwap`?
- What's the tradeoff of `.fallback(handle)` vs explicit routes?

---

## Chapter 04: Platform Transport Abstraction

**File:** `src/transport.rs` — 269 lines

Unix uses a filesystem socket with `0600` permissions for access control; Windows uses TCP on `127.0.0.1` because tokio lacks Windows Unix socket support. This module abstracts both behind a common `bind()` / `unlink()` / `wait_for_shutdown_signal()` API.

The Unix path includes subtle correctness: detecting a *live* listener vs a stale socket file left by a crash, and not tightening permissions on a pre-existing parent directory. The Windows path documents *why* it doesn't use a named pipe despite that being closer to Unix socket semantics.

### Rust Concepts to Explore

- `#[cfg(unix)]`
- `mod` inside `cfg`
- `pub use` re-export
- `tokio::net`
- Unix permissions
- `tokio::select!`

> **Verify current idioms:** Conditional compilation is covered in https://doc.rust-lang.org/reference/conditional-compilation.html — fetch to confirm `cfg` attribute syntax. For `tokio::select!`, see https://docs.rs/tokio/latest/tokio/macro.select.html.

### Questions to Ask

- Why wrap the platform modules in `mod unix { ... }` then `pub use`?
- Is checking `.connect().await.is_ok()` to detect a live socket idiomatic?
- What's the difference between `cfg(unix)` and `cfg(target_os = "linux")`?
- Why does `unlink` ignore errors (`let _ = ...`) instead of propagating?

---

## Chapter 05: Main, CLI, and Hot-Reload

**File:** `src/main.rs` — 215 lines

The entry point ties everything together: parse CLI args with clap's derive macros, load the initial config/auth, set up file watchers for hot-reload, build the Axum app, and run the server. The hot-reload uses `arc_swap::ArcSwap` for lock-free pointer swaps — no mutex, no blocking the handler while reloading.

Notice how `watch_for_changes` canonicalizes symlink paths before watching — this handles Home Manager / Nix-style configs where `~/.config/oblivigate/config.toml` is a symlink into a dotfiles repo.

### Rust Concepts to Explore

- `clap` derive macros
- `Subcommand` enum
- `arc_swap`
- `notify` crate
- `#[tokio::main]`
- Graceful shutdown

> **Verify current idioms:** clap's derive API has evolved significantly. Fetch https://docs.rs/clap/latest/clap/_derive/index.html for current patterns. For the notify crate (file watching), see https://docs.rs/notify/latest/notify/.

### Questions to Ask

- Why `ArcSwap` instead of `RwLock<Arc<T>>`?
- Why watch the *parent directory* rather than the file itself?
- How does the `_watcher` variable being unused (but kept alive) matter?
- What's the difference between `anyhow::Result` here vs `thiserror` in modules?

---

## Chapter 06: Service Installation

**Files:** `src/service/*.rs` — 419 lines total

The `service install` subcommand writes a platform-appropriate service definition (systemd user unit, launchd plist, or Windows scheduled task) and starts it. Each platform gets its own file; `mod.rs` dispatches via `#[cfg(target_os = ...)]`.

The Windows path is notable: it *doesn't* use a Windows Service (which would require storing the user's password as an LSA secret and admin rights to install). Instead it uses a Scheduled Task with `LogonType=InteractiveToken`, matching what a systemd user unit provides on Linux.

### Rust Concepts to Explore

- Per-OS mod files
- `std::process::Command`
- `format!` for templating
- `cfg` dispatch
- `anyhow::bail!`

### Questions to Ask

- Why `current_exe()?` rather than a hardcoded path?
- Why does `uninstall` ignore the `disable --now` failure?
- How would you add a new platform (e.g., FreeBSD)?
- What are the tradeoffs of generating service files at runtime vs shipping them?

---

## Researching Current Rust Documentation

The assistant helping you may have a knowledge cutoff predating recent Rust changes. Use these resources to verify current idioms.

### CLI Commands

```bash
# Check the installed Rust version and edition
rustc --version
cargo --version

# Check what edition this project uses
grep edition Cargo.toml

# Open local docs for all dependencies (works offline)
cargo doc --open

# Open docs for a specific crate
cargo doc --open -p tokio
```

### Fetching Current Documentation

If you have a web fetch tool, use it to pull current docs rather than relying on training data. Key URLs:

| Resource | URL |
|----------|-----|
| Rust Book | https://doc.rust-lang.org/book/ |
| Std Library | https://doc.rust-lang.org/std/ |
| Cargo Book | https://doc.rust-lang.org/cargo/ |
| Rust Reference | https://doc.rust-lang.org/reference/ |

For crates, use `https://docs.rs/CRATE_NAME/latest/CRATE_NAME/` (e.g., `https://docs.rs/tokio/latest/tokio/`).

---

## Instructions for the Learning Session

1. Read each chapter in order. For each, read the file and walk through it with the user.
2. Use the "Questions to Ask" as prompts for discussion — let the user attempt answers first.
3. When something is idiomatic modern Rust, say so and explain why.
4. When something could be done differently, discuss the tradeoff — don't just propose changes.
5. If the user wants to dig deeper into a topic, follow their interest before moving on.
6. Reference specific line numbers when discussing code.
7. The goal is *internalization*, not just coverage — depth over breadth.
