<div align="center">

# Secure Password Manager

[![Rust](https://img.shields.io/badge/Rust-Desktop-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![egui](https://img.shields.io/badge/UI-egui-7C3AED)](https://github.com/emilk/egui)
[![Encryption](https://img.shields.io/badge/Encryption-XChaCha20Poly1305-0F766E)](https://docs.rs/chacha20poly1305/)

A Rust desktop password manager with a dark egui interface, Argon2 key derivation, encrypted storage, password generation, clipboard copy, and CSV import.

[GitHub repo](https://github.com/Konseptt/Password_manager_rust)

</div>

## Why I built this

I built this to practice real Rust application structure around something practical: encrypted local password storage. The app has a GUI, a password vault file, generated passwords, clipboard support, and a small import flow.

It is a learning project, but I tried to keep the security building blocks serious.

## What it does

- Creates a vault with a master password, and **verifies that master password on every unlock** (a wrong password is rejected immediately, not silently accepted)
- Derives an encryption key with Argon2
- Stores website, username, and password entries in an encrypted JSON file, with each credential serialized as JSON so values containing `:` round-trip correctly
- Uses XChaCha20-Poly1305 for authenticated encryption
- Lists, searches, copies, and deletes saved entries
- Generates random passwords with configurable character sets and shows a strength estimate
- Copies generated or retrieved passwords to the clipboard and **auto-clears the clipboard after 30 seconds**
- Shows/hides retrieved passwords and copies the username or password individually
- Imports credentials from a CSV file (columns matched by header name) and exports the vault back to CSV
- Changes the master password (re-encrypts the whole vault under a fresh salt) and locks the vault
- Writes the vault atomically and, on Unix, with `0600` permissions; wipes key material and master passwords from memory with `zeroize`
- Includes unit tests for verification, storing, retrieving, deleting, generating, importing, exporting, and changing the master password

## App flow

```mermaid
flowchart TD
  A[Open desktop app] --> B[Enter master password]
  B --> C[Argon2 derives encryption key]
  C --> V[Verify master password against stored verifier]
  V --> D[Unlock vault cipher]
  D --> E{Choose action}
  E -->|Store| F[Encrypt username and password]
  F --> G[Save encrypted entry to passwords.enc]
  E -->|Retrieve| H[Find entry by website]
  H --> I[Decrypt and copy password]
  E -->|Generate| J[Create random password]
  J --> K[Copy password to clipboard]
  E -->|Import CSV| L[Read records and store entries]
```

## Code structure

```mermaid
flowchart LR
  A[src/main.rs] --> B[PasswordManagerApp]
  B --> C[src/gui.rs]
  C --> D[Store section]
  C --> E[Retrieve section]
  C --> F[Generate section]
  C --> G[Import section]
  B --> H[src/password_manager.rs]
  H --> I[Encryption and file storage]
```

## Tech stack

| Area | Crates |
|---|---|
| Desktop UI | `eframe`, `egui` |
| Encryption | `chacha20poly1305` |
| Key derivation | `argon2` |
| Data format | `serde`, `serde_json` |
| Randomness | `rand` |
| Clipboard | `copypasta` |
| CSV import/export | `csv` |
| Memory hygiene | `zeroize` |
| Errors | `anyhow` |

## Run locally

```bash
cargo run
```

Run tests:

```bash
cargo test
```

## CSV import format

Import matches columns by header name. It looks for a URL column (`url`, `website`, `site`, `uri`, `login_uri`), a username column (`username`, `user`, `login`, `email`), and a password column (`password`, `pass`, `login_password`). If no matching headers are found it falls back to indexes 1, 2, and 3, which fits exports where column 0 is a name or title. Export writes `name,url,username,password`.

## Security notes

- The master password is verified on unlock via an encrypted verifier token.
- Key material and master passwords are zeroized after use.
- The vault is written atomically (temp file + rename) and set to `0600` on Unix.
- Note that CSV **export and import handle plaintext credentials** — treat those files as sensitive and delete them when done.

This is still a personal learning project. The clipboard auto-clears after 30 seconds, but other applications may still observe a copied secret within that window, and platform clipboard behavior varies. Review these trade-offs before treating it like a production vault.
