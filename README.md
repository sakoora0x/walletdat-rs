# walletdat-rs

Small synchronous Rust library and CLI to inspect Bitcoin Core `wallet.dat`
files: detect the Berkeley DB format, dump and decode the records, and report
stored keys, timestamps and wallet metadata.

## What it does

- Sniffs the Berkeley DB magic at offset 12 (typical BDB 4.8/5.x and BDB 4.4).
- Dumps the database with the system `db5.3_dump -p` or `db_dump -p` (install
  `db5.3-util` on Debian/Ubuntu, `db5-utils` or `db-util` elsewhere).
- Decodes the BDB print format and classifies records:
  `mkey`, `name`, `defaultkey`, `key`/`ckey`, `keymeta`/`ckeymeta`, `tx`,
  `version`, `hdseed`/`activehd`/`hdchain` — including 2011-style records keyed
  directly by the public key.
- Unencrypted private keys are emitted as WIF along with their P2PKH address
  and (when available) creation timestamp.
- Encrypted wallets are flagged with the encrypted key count; **no password
  cracking or decryption is implemented here**.

## CLI

```bash
cargo run -- inspect path/to/wallet.dat
cargo run -- inspect path/to/wallet.dat --json
```

## Library

```rust
use std::path::Path;

fn main() -> Result<(), walletdat::Error> {
    let report = walletdat::extract(Path::new("wallet.dat"))?;
    println!("encrypted: {}", report.encrypted);
    for key in &report.keys_unencrypted {
        println!("{} {} {:?}", key.address, key.wif.as_deref().unwrap_or("-"), key.created_at);
    }
    Ok(())
}
```

The analysis half is pure and testable without a `wallet.dat`:
`parse_dump` + `analyze` (or the `analyze_dump` convenience) take the text
dumped by `db_dump -p`.

## Security note

This tool handles private key material. Run it on a trusted machine, keep the
report private, and prefer reading from a copy you can delete afterwards.

## Build and test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
