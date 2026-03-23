# claustra-core

The cryptographic core of [Claustra](https://claustra.app) — a local-first password manager for Apple platforms.

`claustra-core` is written in Rust and provides the security-critical primitives that power Claustra's zero-knowledge architecture. All encryption, decryption, and key derivation happens locally on the user's device.

## Architecture

```
Master Password
      │
      ▼
 ┌──────────┐
 │ Argon2id │  (64 MiB, 3 iterations, parallelism 1)
 └────┬─────┘
      │
      ▼
 ┌───────────┐
 │ HKDF-SHA256│
 └──┬────┬───┘
    │    │
    ▼    ▼
Auth Key  KEK (Key-Encryption Key)
    │         │
    │         ▼
    │    ┌───────────┐
    │    │AES-256-GCM│ ── per-entry encryption
    │    └───────────┘
    ▼
 Identity verification (constant-time compare)
```

## Cryptographic Primitives

| Purpose | Algorithm | Details |
|---------|-----------|---------|
| Password hashing | **Argon2id** | 64 MiB memory, 3 iterations, parallelism 1 |
| Key separation | **HKDF-SHA256** | Derives independent Auth Key and KEK |
| Data encryption | **AES-256-GCM** | Per-entry unique nonce, entry ID as AAD |
| Random generation | **CSPRNG** | OS-level secure random source |
| Auth comparison | **Constant-time** | Prevents timing side-channel attacks |

## Modules

- **`crypto`** — Key derivation (Argon2id + HKDF), AES-256-GCM encrypt/decrypt, vault key wrapping
- **`database`** — Encrypted SQLite storage layer
- **`models`** — Data models for password entries, folders, tags
- **`password_generator`** — Cryptographically secure password generation
- **`totp`** — TOTP (RFC 6238) one-time password generation
- **`import_export`** — Import from 1Password, Bitwarden, KeePass; encrypted export
- **`security_analysis`** — Password strength analysis and breach detection (HIBP k-anonymity)
- **`remote_auth`** — Cross-device authentication via Noise Protocol (X25519 + ChaChaPoly)
- **`store`** — High-level vault operations combining crypto + database
- **`ffi`** — UniFFI bindings for Swift / Python / Kotlin

## Building

```bash
cargo build
cargo test
```

To regenerate Swift bindings:

```bash
bash build-rust.sh
```

## FFI Bindings

`claustra-core` uses [UniFFI](https://mozilla.github.io/uniffi-rs/) to generate cross-language bindings:

- **Swift** — Used by the Claustra macOS/iOS/watchOS app
- **Python** — Available as `claustra-python` (PyO3 bindings)

## Security Design Principles

- **Zero-knowledge**: The master password never leaves the device. The developer has no ability to access user data.
- **Key separation**: Auth Key and KEK are derived independently; compromising authentication does not expose encryption keys.
- **Anti-replay**: Each entry uses a unique nonce + AAD binding, preventing ciphertext reuse across entries.
- **Integrity verification**: GCM authentication tags are verified on decryption; tampering is detected immediately.
- **Memory safety**: Written in Rust with no `unsafe` in application code.

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
