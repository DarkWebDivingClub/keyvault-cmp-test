//! Rust runner of the KeyVault component test (keymaster-wks Mission 54.2).
//!
//! Replays `../core/api-0.6.0-vectors.json` through the Rust API,
//! `keyvault::KeyVault::execute`, and compares every case byte for byte.
//! The format is specified in `core/README.md`; the expected values were
//! checked against the specification and independent oracles by the Java
//! runner before the core was written.

use std::collections::HashMap;
use std::path::PathBuf;

use keyvault::{Alg, KeyVault};
use serde_json::Value;

const FORMAT: &str = "keyvault-cmp-core/1";
const API: &str = "0.6.0";

fn core_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../core/api-0.6.0-vectors.json")
}

fn hex(v: &Value) -> Option<Vec<u8>> {
    let s = v.as_str()?;
    assert!(s.len() % 2 == 0, "odd hex length");
    Some((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect())
}

fn show(b: &Option<Vec<u8>>) -> String {
    match b {
        None => "null".into(),
        Some(v) => v.iter().map(|x| format!("{x:02x}")).collect(),
    }
}

fn open(seed: &Value) -> KeyVault {
    match seed["mnemonic"].as_str() {
        Some(m) => KeyVault::from_mnemonic(m, seed["passphrase"].as_str().unwrap_or(""))
            .unwrap_or_else(|e| panic!("seed {}: {e}", seed["id"])),
        None => KeyVault::from_seed(&hex(&seed["seed"]).expect("seed hex"))
            .unwrap_or_else(|e| panic!("seed {}: {e}", seed["id"])),
    }
}

#[test]
fn every_case_of_the_core() {
    let text = std::fs::read_to_string(core_path()).expect("read the core");
    let core: Value = serde_json::from_str(&text).expect("parse the core");
    assert_eq!(core["format"], FORMAT, "core format");
    assert_eq!(core["api"], API, "core API version");

    let mut vaults: HashMap<String, KeyVault> = HashMap::new();
    for s in core["seeds"].as_array().expect("seeds") {
        vaults.insert(s["id"].as_str().expect("id").to_string(), open(s));
    }

    let cases = core["cases"].as_array().expect("cases");
    let mut failures = Vec::new();
    let mut runs = 0;
    for (i, c) in cases.iter().enumerate() {
        let code = c["alg"].as_u64().expect("alg") as u32;
        // Every alg code in the core exists in the Rust enum; say so if one does not.
        let alg = Alg::from_code(code).unwrap_or_else(|| panic!("case {i}: alg {code} has no Rust value"));
        let function = c["fn"].as_u64().expect("fn") as u32;
        let option = c["option"].as_u64().expect("option") as u32;
        let path: Vec<u32> = c["path"].as_array().expect("path").iter()
            .map(|p| u32::try_from(p.as_u64().expect("index")).expect("u32 index")).collect();
        let payload = hex(&c["payload"]);
        let vault = &vaults[c["seed"].as_str().expect("seed")];

        let r = vault.execute(alg, function, option, payload.as_deref(), &path);

        let want_status = c["status"].as_u64().expect("status") as u32;
        let want_data = hex(&c["data"]);
        let want_cc = hex(&c["chain_code"]);
        if r.status == 0 {
            runs += 1;
        }
        let problem = if r.status != want_status {
            Some(format!("status {}, core says {want_status}", r.status))
        } else if r.data != want_data {
            Some(format!("data {}, core says {}", show(&r.data), show(&want_data)))
        } else if r.chain_code != want_cc {
            Some(format!("chain code {}, core says {}", show(&r.chain_code), show(&want_cc)))
        } else {
            None
        };
        if let Some(p) = problem {
            failures.push(format!("case {i} [{}] {} alg {code} fn {function} opt {option} path {:?}: {p}",
                c["label"].as_str().unwrap_or(""), c["seed"].as_str().unwrap_or(""), path));
        }
    }

    eprintln!("core: {} cases, {} run, {} differ", cases.len(), runs, failures.len());
    assert!(failures.is_empty(), "{} of {} cases differ:\n  {}", failures.len(), cases.len(),
        failures.iter().take(40).cloned().collect::<Vec<_>>().join("\n  "));
}
