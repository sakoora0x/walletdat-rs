//! Bitcoin Core `wallet.dat` (Berkeley DB) format detection and key
//! extraction.
//!
//! A `wallet.dat` is a Berkeley DB btree. This crate sniffs the BDB magic at
//! offset 12, dumps the records with the system `db5.3_dump -p` (or
//! `db_dump -p`), decodes the BDB "print" format (printable ASCII literal,
//! other bytes `\xx`-escaped, one line per item), and classifies records by
//! shape:
//!
//! * `mkey` — encrypted master key block (the wallet is encrypted);
//! * `name` — hash of the default pubkey;
//! * `defaultkey` — the default receiving pubkey;
//! * `key`/`ckey` — keyed by pubkey; 32/33-byte value = plaintext private
//!   key, longer value = encrypted private key;
//! * `keymeta`/`ckeymeta` — keyed by pubkey; creation timestamp inside;
//! * `tx` — stored transaction records;
//! * `hdseed`/`activehd`/`hdchain` — HD wallet marker records.
//!
//! Unencrypted keys are reported as WIF + address. Encrypted wallets are
//! flagged with the key counts; this crate does not attempt to decrypt them.
//!
//! # Example
//!
//! ```no_run
//! use walletdat::{analyze, extract};
//! use std::path::Path;
//!
//! let report = extract(Path::new("wallet.dat"))?;
//! println!("encrypted: {}, keys: {}", report.encrypted, report.keys_unencrypted.len());
//! # Ok::<(), walletdat::Error>(())
//! ```

use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{Address, Network, PrivateKey, PubkeyHash};
use serde::Serialize;
use std::fmt;
use std::path::Path;
use std::process::Command;
use thiserror::Error;

/// Errors returned by this crate.
#[derive(Debug, Error)]
pub enum Error {
    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The file is not a usable `wallet.dat`.
    #[error("invalid wallet.dat: {0}")]
    Invalid(String),
    /// A BDB dump line could not be decoded.
    #[error("dump decoding failed: {0}")]
    Decode(String),
    /// Neither `db5.3_dump` nor `db_dump` is installed.
    #[error("no Berkeley DB dump utility found (install db5.3-util or db-util)")]
    MissingDumpTool,
    /// The dump utility failed.
    #[error("dump utility `{tool}` failed: {message}")]
    DumpFailed {
        /// Name of the utility that failed.
        tool: String,
        /// stderr output (or a status description).
        message: String,
    },
}

/// Convenience result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// One extracted key record.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KeyInfo {
    /// Public key as lowercase hex.
    pub pubkey: String,
    /// P2PKH mainnet address for the public key.
    pub address: String,
    /// WIF private key when the key is unencrypted.
    pub wif: Option<String>,
    /// Key creation timestamp (Unix seconds) when a `keymeta` record exists.
    pub created_at: Option<i64>,
}

/// Summary of a `wallet.dat` file.
#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct WalletReport {
    /// Detected container format description.
    pub format: String,
    /// File size in bytes.
    pub file_size: u64,
    /// True when an `mkey` or `ckey` record is present.
    pub encrypted: bool,
    /// Plaintext keys, with WIF and address.
    pub keys_unencrypted: Vec<KeyInfo>,
    /// Encrypted keys (public key + address only).
    pub keys_encrypted: Vec<KeyInfo>,
    /// Number of `keymeta`/`ckeymeta` records seen.
    pub keymeta_count: usize,
    /// Hex of the `defaultkey` record, if present.
    pub default_key: Option<String>,
    /// Hex of the `name` record, if present.
    pub name_hash: Option<String>,
    /// Wallet version from the `version` record.
    pub version: Option<i64>,
    /// True when an HD seed marker record is present.
    pub hd_seed: bool,
    /// Number of stored `tx` records.
    pub tx_count: usize,
}

impl fmt::Display for WalletReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "format         : {}", self.format)?;
        writeln!(f, "file size      : {} bytes", self.file_size)?;
        writeln!(f, "encrypted      : {}", self.encrypted)?;
        writeln!(
            f,
            "version        : {}",
            self.version
                .map_or_else(|| "-".to_string(), |v| v.to_string())
        )?;
        writeln!(f, "hd seed records: {}", self.hd_seed)?;
        writeln!(f, "stored txs     : {}", self.tx_count)?;
        writeln!(f, "keymeta        : {}", self.keymeta_count)?;
        writeln!(
            f,
            "default key    : {}",
            self.default_key.as_deref().unwrap_or("-")
        )?;
        writeln!(
            f,
            "name hash      : {}",
            self.name_hash.as_deref().unwrap_or("-")
        )?;
        writeln!(f, "unencrypted keys: {}", self.keys_unencrypted.len())?;
        for k in &self.keys_unencrypted {
            writeln!(
                f,
                "  {} {} created={} wif={}",
                &k.pubkey[..16.min(k.pubkey.len())],
                k.address,
                k.created_at
                    .map_or_else(|| "-".to_string(), |t| t.to_string()),
                k.wif.as_deref().unwrap_or("-")
            )?;
        }
        writeln!(f, "encrypted keys : {}", self.keys_encrypted.len())?;
        Ok(())
    }
}

/// Describe a BDB magic value (the little-endian `u32` at offset 12).
#[must_use]
pub fn format_from_magic(magic: u32) -> String {
    match magic {
        0x0005_3162 => "Berkeley DB 4.8/5.x btree (typical wallet.dat)".to_string(),
        0x0004_0988 => "Berkeley DB 4.4 btree".to_string(),
        _ => format!("unrecognized BDB magic 0x{magic:08x} - not a wallet.dat?"),
    }
}

/// Identify the file: BDB magic lives at offset 12 (4 bytes, little-endian).
///
/// # Errors
///
/// Returns [`Error::Io`] for read errors or [`Error::Invalid`] when the file
/// is too small to contain the magic.
pub fn sniff_format(path: &Path) -> Result<(String, u64)> {
    use std::io::Read;
    let size = std::fs::metadata(path)?.len();
    let mut head = [0u8; 64];
    let n = std::fs::File::open(path)?.read(&mut head)?;
    if n < 16 {
        return Err(Error::Invalid(
            "file too small to be a wallet.dat".to_string(),
        ));
    }
    let magic = u32::from_le_bytes(head[12..16].try_into().unwrap_or_default());
    Ok((format_from_magic(magic), size))
}

/// Decode one line of BDB "print" output: printable ASCII is literal, other
/// bytes are `\xx` (lowercase hex), a literal backslash is `\\`.
fn decode_print_line(line: &str) -> Result<Vec<u8>> {
    let s = line.strip_prefix(' ').unwrap_or(line).trim_end();
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            if i + 1 < b.len() && b[i + 1] == b'\\' {
                out.push(b'\\');
                i += 2;
            } else if i + 2 < b.len() {
                let hex = std::str::from_utf8(&b[i + 1..i + 3])
                    .map_err(|e| Error::Decode(format!("invalid escape: {e}")))?;
                let byte = u8::from_str_radix(hex, 16)
                    .map_err(|e| Error::Decode(format!("invalid hex escape: {e}")))?;
                out.push(byte);
                i += 3;
            } else {
                return Err(Error::Decode("truncated escape in dump".to_string()));
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Parse `db5.3_dump -p` output into `(key, value)` byte pairs. Each record is
/// two consecutive lines (key line, then data line) after `HEADER=END`.
///
/// # Errors
///
/// Returns [`Error::Decode`] when an escaped byte sequence is malformed.
pub fn parse_dump(text: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut pairs = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "HEADER=END" {
            i += 1;
            break;
        }
        i += 1;
    }
    while i + 1 < lines.len() {
        if lines[i].starts_with(' ') && lines[i + 1].starts_with(' ') {
            pairs.push((
                decode_print_line(lines[i])?,
                decode_print_line(lines[i + 1])?,
            ));
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(pairs)
}

/// Printable prefix of a record key (up to the first non-printable byte).
fn printable_prefix(bytes: &[u8]) -> &str {
    let end = bytes
        .iter()
        .position(|&b| !(0x20..0x7f).contains(&b))
        .unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

/// Drop a leading version byte (e.g. `\x04mkey...`, `\x07version`).
fn strip_ver(bytes: &[u8]) -> &[u8] {
    if bytes.first().is_some_and(|&b| !(0x20..0x7f).contains(&b)) {
        &bytes[1..]
    } else {
        bytes
    }
}

/// Trailing pubkey inside a record key: last 33 or 65 bytes starting with a
/// valid pubkey prefix byte.
fn trailing_pubkey(key: &[u8]) -> Option<(usize, &[u8])> {
    for len in [33usize, 65] {
        let Some(offset) = key.len().checked_sub(len) else {
            continue;
        };
        let first = key[offset];
        if (len == 33 && (first == 0x02 || first == 0x03)) || (len == 65 && first == 0x04) {
            return Some((offset, &key[offset..]));
        }
    }
    None
}

fn pubkey_address(pubkey: &[u8]) -> Option<String> {
    use bitcoin::hashes::{hash160, Hash};
    let pk = PublicKey::from_slice(pubkey).ok()?;
    let ser = if pubkey.len() == 33 {
        pk.serialize().to_vec()
    } else {
        pk.serialize_uncompressed().to_vec()
    };
    let h160 = hash160::Hash::hash(&ser);
    Some(Address::p2pkh(PubkeyHash::from_raw_hash(h160), Network::Bitcoin).to_string())
}

fn wif_for(privkey: &[u8], compressed: bool) -> Option<String> {
    SecretKey::from_slice(privkey).ok().map(|sk| {
        PrivateKey {
            compressed,
            network: Network::Bitcoin.into(),
            inner: sk,
        }
        .to_wif()
    })
}

fn timestamp_from_keymeta(value: &[u8]) -> Option<i64> {
    (value.len() >= 8)
        .then(|| i64::from(u32::from_le_bytes([value[4], value[5], value[6], value[7]])))
}

fn unencrypted_key(pubkey_hex: &str, address: String, value: &[u8], compressed: bool) -> KeyInfo {
    KeyInfo {
        pubkey: pubkey_hex.to_string(),
        address,
        wif: wif_for(value, compressed),
        created_at: None,
    }
}

/// Classify raw record pairs into a wallet report.
#[must_use]
pub fn analyze(pairs: &[(Vec<u8>, Vec<u8>)], format: String, file_size: u64) -> WalletReport {
    let mut report = WalletReport {
        format,
        file_size,
        ..WalletReport::default()
    };
    let mut keymeta_ts: Vec<(String, i64)> = Vec::new();

    for (k, v) in pairs {
        let prefix = printable_prefix(strip_ver(k));
        match prefix {
            "name" => report.name_hash = Some(hex::encode(v)),
            "defaultkey" => report.default_key = Some(hex::encode(v)),
            "mkey" => report.encrypted = true,
            "version" => {
                if v.len() >= 4 {
                    report.version = Some(i64::from(u32::from_le_bytes([v[0], v[1], v[2], v[3]])));
                }
            }
            "tx" => report.tx_count += 1,
            "hdseed" | "activehd" | "hdchain" => report.hd_seed = true,
            "bestblock" | "minversion" | "ackblock" | "pool" | "wtx" | "orderposnext" => {}
            _ => {
                let Some((tag_end, pubkey)) = trailing_pubkey(k) else {
                    continue;
                };
                let tag = printable_prefix(strip_ver(&k[..tag_end]));
                let pubkey_hex = hex::encode(pubkey);
                let address = pubkey_address(pubkey).unwrap_or_default();
                let compressed = pubkey.len() == 33;
                if tag.starts_with("keymeta") || tag.starts_with("ckeymeta") {
                    report.keymeta_count += 1;
                    if let Some(ts) = timestamp_from_keymeta(v) {
                        keymeta_ts.push((pubkey_hex, ts));
                    }
                } else if tag.starts_with("wkey") || tag.starts_with("watch") {
                    // Watch-only key: nothing to extract.
                } else if tag.starts_with("ckey") {
                    report.encrypted = true;
                    report.keys_encrypted.push(KeyInfo {
                        pubkey: pubkey_hex,
                        address,
                        wif: None,
                        created_at: None,
                    });
                } else if tag.is_empty() {
                    // 2011-style records whose key is the pubkey itself:
                    // disambiguate by value length (8 = keymeta, 32/33 = key).
                    match v.len() {
                        8 => {
                            report.keymeta_count += 1;
                            if let Some(ts) = timestamp_from_keymeta(v) {
                                keymeta_ts.push((pubkey_hex, ts));
                            }
                        }
                        32 => report.keys_unencrypted.push(unencrypted_key(
                            &pubkey_hex,
                            address,
                            v,
                            compressed,
                        )),
                        33 => report.keys_unencrypted.push(unencrypted_key(
                            &pubkey_hex,
                            address,
                            &v[..32],
                            v[32] == 1,
                        )),
                        _ => report.keys_encrypted.push(KeyInfo {
                            pubkey: pubkey_hex,
                            address,
                            wif: None,
                            created_at: None,
                        }),
                    }
                } else if tag.starts_with("key") {
                    // Modern tagged key records.
                    match v.len() {
                        32 => report.keys_unencrypted.push(unencrypted_key(
                            &pubkey_hex,
                            address,
                            v,
                            compressed,
                        )),
                        33 => report.keys_unencrypted.push(unencrypted_key(
                            &pubkey_hex,
                            address,
                            &v[..32],
                            v[32] == 1,
                        )),
                        _ => report.keys_encrypted.push(KeyInfo {
                            pubkey: pubkey_hex,
                            address,
                            wif: None,
                            created_at: None,
                        }),
                    }
                }
            }
        }
    }

    for entry in &mut report.keys_unencrypted {
        if entry.created_at.is_none() {
            if let Some((_, ts)) = keymeta_ts.iter().find(|(p, _)| p == &entry.pubkey) {
                entry.created_at = Some(*ts);
            }
        }
    }
    report
}

/// Parse BDB dump output and analyze it into a report (format/file size are
/// filled with placeholders).
///
/// # Errors
///
/// Returns [`Error::Decode`] when the dump is malformed.
pub fn analyze_dump(dump: &str) -> Result<WalletReport> {
    let pairs = parse_dump(dump)?;
    Ok(analyze(&pairs, "BDB print dump".to_string(), 0))
}

/// Full pipeline: sniff, dump with `db5.3_dump` (or `db_dump`), parse, analyze.
///
/// # Errors
///
/// Returns [`Error::Io`], [`Error::Invalid`], [`Error::Decode`],
/// [`Error::MissingDumpTool`] or [`Error::DumpFailed`].
pub fn extract(path: &Path) -> Result<WalletReport> {
    let (format, size) = sniff_format(path)?;
    let dump = run_db_dump(path)?;
    let pairs = parse_dump(&dump)?;
    Ok(analyze(&pairs, format, size))
}

fn run_db_dump(path: &Path) -> Result<String> {
    let mut last_failure: Option<(String, String)> = None;
    for bin in ["db5.3_dump", "db_dump"] {
        match Command::new(bin).arg("-p").arg(path).output() {
            Ok(out) if out.status.success() => {
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(out) => {
                let message = String::from_utf8_lossy(&out.stderr).trim().to_string();
                last_failure = Some((
                    bin.to_string(),
                    if message.is_empty() {
                        format!("exited with {}", out.status)
                    } else {
                        message
                    },
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    match last_failure {
        Some((tool, message)) => Err(Error::DumpFailed { tool, message }),
        None => Err(Error::MissingDumpTool),
    }
}
