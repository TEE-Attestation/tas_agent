// TEE Attestation Service Agent
//
// Copyright 2026 Hewlett Packard Enterprise Development LP.
// SPDX-License-Identifier: MIT
//
// Checks RSA wrapping-size validation, CLI/TOML precedence, and warnings.
// Kept as a standalone Cargo integration test to run the built agent and
// check its exit status, stdout, and stderr. Fresh processes isolate the
// logger and once-per-process warning state between cases.

use std::{io::Write, process::Command};
use tempfile::NamedTempFile;

fn run_fetch(config: &str, args: &[&str]) -> String {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(config.as_bytes()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tas_agent"))
        .arg("--config")
        .arg(file.path())
        .args(args)
        .output()
        .unwrap();
    // No server URI: exercise configuration and logging without contacting TAS.
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn warns_only_when_the_effective_size_is_4096() {
    let warning = " WARN - EXPERIMENTAL: RSA-4096 secret wrapping is enabled";
    for (config, args, expected) in [
        ("", &[][..], 0),
        ("rsa_bits = 4096", &[][..], 1),
        ("rsa_bits = 2048", &["fetch", "--rsa-bits", "4096"][..], 1),
        ("rsa_bits = 4096", &["--rsa-bits", "2048", "fetch"][..], 0),
    ] {
        let stderr = run_fetch(config, args);
        assert!(stderr.contains("server URI is required"), "{stderr}");
        assert_eq!(stderr.matches(warning).count(), expected, "{stderr}");
    }
}

#[test]
fn rejects_unsupported_sizes_from_either_source() {
    for (config, args) in [
        ("rsa_bits = 1024", &[][..]),
        ("", &["--rsa-bits", "8192"][..]),
    ] {
        let stderr = run_fetch(config, args);
        assert!(stderr.contains("2048, 3072 or 4096"), "{stderr}");
        assert!(!stderr.contains(" WARN "), "{stderr}");
    }
}

#[cfg(feature = "certify")]
#[test]
fn wrapping_key_option_does_not_select_a_certificate_key() {
    let stderr = run_fetch("", &["certify", "--rsa-bits", "4096"]);
    assert!(stderr.contains("cannot be used with certify"), "{stderr}");
    assert!(!stderr.contains(" WARN "), "{stderr}");
}
