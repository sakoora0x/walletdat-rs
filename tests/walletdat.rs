//! Tests for BDB print decoding and wallet.dat record classification.

use walletdat::{analyze, analyze_dump, format_from_magic, parse_dump, sniff_format};
use walletdat::{KeyInfo, WalletReport};

fn to_bdb_print(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        if (0x20..0x7f).contains(&b) && b != b'\\' {
            s.push(b as char);
        } else {
            s.push_str(&format!("\\{b:02x}"));
        }
    }
    s
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn walletdat_parser_real_format() {
    // privkey = 1, uncompressed pubkey (the canonical secp256k1 pair)
    let privkey = {
        let mut v = [0u8; 32];
        v[31] = 1;
        v
    };
    let pubkey = from_hex(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    );
    let keymeta = {
        let mut v = vec![0u8; 8];
        v[4..8].copy_from_slice(&1322686945u32.to_le_bytes());
        v
    };

    let mut dump = String::from(
        "VERSION=3\nformat=print\ndatabase=main\ntype=btree\ndb_pagesize=8192\nHEADER=END\n",
    );
    let records: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"\x04mkey\x01\x00\x00\x00".to_vec(), vec![0xaa; 67]),
        (b"\x07version".to_vec(), 4u32.to_le_bytes().to_vec()),
        (pubkey.clone(), privkey.to_vec()),
        (pubkey.clone(), keymeta),
    ];
    for (k, v) in &records {
        dump.push_str(&format!(" {}\n {}\n", to_bdb_print(k), to_bdb_print(v)));
    }

    let pairs = parse_dump(&dump).expect("parse real-format dump");
    assert_eq!(pairs.len(), records.len());
    assert_eq!(pairs[2].0, pubkey);

    let report = analyze(&pairs, "test".into(), 0);
    assert!(report.encrypted, "mkey present => encrypted");
    assert_eq!(report.version, Some(4));
    assert_eq!(report.keys_unencrypted.len(), 1);
    let key = &report.keys_unencrypted[0];
    assert_eq!(key.address, "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm");
    assert_eq!(
        key.wif.as_deref(),
        Some("5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf")
    );
    assert_eq!(key.created_at, Some(1322686945));
    assert_eq!(report.keymeta_count, 1);
    assert_eq!(report.keys_encrypted.len(), 0);
}

#[test]
fn analyze_dump_handles_escapes_and_short_keys() {
    // `\\` decodes to a single backslash; short keys must not panic.
    let dump = "HEADER=END\n \\04mkey\\01\n \\aa\n \\04x\n \\\\\n";
    let pairs = parse_dump(dump).expect("dump parses");
    assert_eq!(pairs.len(), 2);
    assert_eq!(pairs[1].1, vec![b'\\']);
    let report = analyze(&pairs, "test".into(), 0);
    assert!(report.encrypted);
    assert_eq!(report.keys_encrypted.len(), 0);
    let _ = analyze_dump(dump).expect("dump parses");
}

#[test]
fn encrypted_ckey_record_is_classified() {
    let pubkey = from_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    let mut key = b"\x04ckey".to_vec();
    key.extend_from_slice(&pubkey);
    let pairs = vec![(key, vec![0x55; 48])];
    let report = analyze(&pairs, "test".into(), 0);
    assert!(report.encrypted);
    assert_eq!(report.keys_unencrypted.len(), 0);
    assert_eq!(report.keys_encrypted.len(), 1);
    assert_eq!(report.keys_encrypted[0].pubkey, hex::encode(&pubkey));
    assert!(report.keys_encrypted[0].address.starts_with('1'));
}

#[test]
fn magic_detection() {
    assert!(format_from_magic(0x0005_3162).contains("Berkeley DB"));
    assert!(format_from_magic(0x0004_0988).contains("4.4"));
    assert!(format_from_magic(0xdead_beef).contains("unrecognized"));
}

#[test]
fn sniff_reads_magic_at_offset_12() {
    let path = std::env::temp_dir().join(format!("walletdat-sniff-{}.dat", std::process::id()));
    let mut bytes = vec![0u8; 64];
    bytes[12..16].copy_from_slice(&0x0005_3162u32.to_le_bytes());
    std::fs::write(&path, &bytes).unwrap();
    let (format, size) = sniff_format(&path).unwrap();
    assert!(format.contains("Berkeley DB"));
    assert_eq!(size, 64);
    std::fs::remove_file(&path).unwrap();

    // too small
    std::fs::write(&path, b"tiny").unwrap();
    assert!(sniff_format(&path).is_err());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn report_display_and_serialize() {
    let report = WalletReport {
        format: "test".into(),
        file_size: 1,
        encrypted: false,
        keys_unencrypted: vec![KeyInfo {
            pubkey: "02ab".into(),
            address: "1abc".into(),
            wif: Some("wif".into()),
            created_at: Some(5),
        }],
        ..WalletReport::default()
    };
    let text = report.to_string();
    assert!(text.contains("format"));
    assert!(text.contains("1abc"));
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"address\":\"1abc\""));
}
