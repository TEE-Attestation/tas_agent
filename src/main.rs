// TEE Attestation Service Agent
//
// Copyright 2025 -2026 Hewlett Packard Enterprise Development LP.
// SPDX-License-Identifier: MIT
//
// This application interacts via a REST API with the TEE Attestation Service Key Broker Module.
//
// It gathers TEE Evidence from the platform and sends it to the TEE Attestation Service for
// verification. Upon successful verification, it retrieves the TEE Attestation Service's key
// to enable the mounting of a LUKS volume, for example.
//
// The application is designed to be run as a standalone executable.
//

use log::{debug, Level, LevelFilter, Metadata, Record};
use pretty_hex::PrettyHex;
use std::fs::read_to_string;
use std::path::PathBuf;

/// Embeds a test vector from `tests/fixtures/` at compile time, so tests
/// do not depend on the working directory.
#[cfg(test)]
macro_rules! fixture {
    ($path:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/",
            $path
        ))
    };
}

#[cfg(feature = "askpass")]
mod askpass;
mod crypto;
// Any component feature
#[cfg(feature = "certify")]
mod certify;
#[cfg(feature = "gpu-nvidia")]
mod components;
#[cfg(feature = "passfifo")]
mod passfifo;
mod tas_api;
mod tee_evidence;
mod utils;
use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use serde::Deserialize;

use crypto::{
    compute_report_data_binding, decrypt_secret_with_aes_key, generate_wrapping_key,
    unwrap_secret_with_aes_key_wrap,
};
// Any component feature
#[cfg(feature = "gpu-nvidia")]
use crypto::compute_report_data_binding_with_components;
use tas_api::{tas_get_nonce, tas_get_secret_key, tas_get_version, RetryConfig};
use tee_evidence::tee_get_evidence;
use utils::SecretsPayload;
use zeroize::Zeroize;

struct SimpleLogger;

// Format a timestamp as chrono's `DateTime<Utc>::to_rfc3339()` did, so that the log output
// stays the same after the move to jiff. jiff differs from chrono in two ways:
//
// - Fraction: chrono prints 0, 3, 6 or 9 digits. jiff drops zeros at the end (".5", not ".500").
// - Year: chrono pads the year to 4 digits after the sign ("-0024"). jiff pads with the sign
//   included ("-024").
//
// This function formats each field itself to keep the chrono output.
fn format_log_timestamp(timestamp: jiff::Timestamp) -> String {
    let utc = timestamp.to_zoned(jiff::tz::TimeZone::UTC);
    // The civil time of day is always 0..=999_999_999, even before 1970. The cast cannot wrap.
    let nanoseconds = utc.subsec_nanosecond() as u32;
    // Use 3 digits for whole milliseconds, 6 for whole microseconds and 9 for all other values.
    let fraction = if nanoseconds == 0 {
        String::new()
    } else if nanoseconds.is_multiple_of(1_000_000) {
        format!(".{:03}", nanoseconds / 1_000_000)
    } else if nanoseconds.is_multiple_of(1_000) {
        format!(".{:06}", nanoseconds / 1_000)
    } else {
        format!(".{:09}", nanoseconds)
    };
    let year = utc.year();
    let sign = if year < 0 { "-" } else { "" };

    format!(
        "{sign}{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{fraction}+00:00",
        year.unsigned_abs(),
        utc.month(),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

impl log::Log for SimpleLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Debug
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let now = format_log_timestamp(jiff::Timestamp::now());
            eprintln!("{} {} - {}", now, record.level(), record.args());
        }
    }

    fn flush(&self) {}
}

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Display debugging messages
    #[arg(short, long, global = true)]
    debug: bool,

    /// Path to the config file (default: '/etc/tas_agent/config.toml')
    #[arg(short, long, value_name = "FILE", global = true)]
    config: Option<PathBuf>,

    /// The URI of the TAS REST service
    #[arg(long, value_name = "URI", global = true)]
    server_uri: Option<String>,

    /// Path to the API key for the TAS REST service
    #[arg(long, value_name = "FILE", global = true)]
    api_key: Option<PathBuf>,

    /// Policy ID to request from the TAS REST service
    #[arg(long, value_name = "ID", global = true)]
    policy_id: Option<String>,

    /// Domain policy to request from the TAS REST service (certify flow)
    #[cfg(feature = "certify")]
    #[arg(long = "domain-policy", value_name = "DOMAIN", global = true)]
    domain_policy: Option<String>,

    /// Path to the CA root certificate signing the TAS REST service cert
    #[arg(long, value_name = "FILE", global = true)]
    cert_path: Option<PathBuf>,

    /// Maximum number of retry attempts for HTTP requests (default: 3)
    #[arg(long, value_name = "N", global = true)]
    max_retries: Option<u32>,

    /// Minimum backoff time in seconds between retries (default: 1)
    #[arg(long, value_name = "SECS", global = true)]
    retry_min_backoff_secs: Option<u64>,

    /// Maximum backoff time in seconds between retries (default: 30)
    #[arg(long, value_name = "SECS", global = true)]
    retry_max_backoff_secs: Option<u64>,

    /// Disable GPU attestation (enabled by default when built with GPU support)
    // Any GPU feature
    #[cfg(feature = "gpu-nvidia")]
    #[arg(long, global = true)]
    no_gpu: bool,

    /// Enable systemd ask-password watcher mode for automatic LUKS unlock
    #[cfg(feature = "askpass")]
    #[arg(long)]
    askpass: bool,

    /// Enable initramfs-tools passfifo watcher mode for automatic LUKS unlock
    #[cfg(feature = "passfifo")]
    #[arg(long)]
    passfifo: bool,

    /// Subcommand to run; when omitted the agent performs the default key fetch.
    #[command(subcommand)]
    #[allow(dead_code)]
    command: Option<Commands>,
}

/// Top-level subcommands.
#[derive(Subcommand)]
enum Commands {
    /// Fetch and unwrap a secret key (default when no subcommand is given)
    Fetch,

    /// Obtain or renew an attestation-bound certificate (EXPERIMENTAL)
    #[cfg(feature = "certify")]
    Certify(certify::CertifyArgs),
}

#[derive(Deserialize, Default)]
struct Config {
    server_uri: Option<String>,
    api_key: Option<PathBuf>,
    policy_id: Option<String>,
    cert_path: Option<PathBuf>,
    max_retries: Option<u32>,
    retry_min_backoff_secs: Option<u64>,
    retry_max_backoff_secs: Option<u64>,
    /// Set to true to disable GPU attestation
    // Any GPU feature
    #[cfg(feature = "gpu-nvidia")]
    no_gpu: Option<bool>,
    #[cfg(feature = "certify")]
    #[serde(flatten)]
    certify_config: certify::CertifyConfig,
    /// Enable systemd ask-password watcher mode
    #[cfg(feature = "askpass")]
    askpass: Option<bool>,
    /// Enable initramfs-tools passfifo watcher mode
    #[cfg(feature = "passfifo")]
    passfifo: Option<bool>,
}

fn load_config(path: Option<PathBuf>) -> Result<Config> {
    let config_path = path
        .clone()
        .unwrap_or_else(|| PathBuf::from("/etc/tas_agent/config.toml"));
    if !config_path.exists() {
        if path.is_some() {
            return Err(anyhow!("config file {:?} does not exist", config_path));
        }
        return Ok(Config::default());
    }

    let data = std::fs::read_to_string(config_path.clone())
        .with_context(|| format!("unable to read {:?}", config_path))?;

    toml::from_str(&data).with_context(|| format!("unable to load {:?}", config_path))
}

/// Optional CLI overrides for use when calling fetch_key() from askpass mode
/// or other non-CLI contexts.
pub struct CliOverrides {
    pub server_uri: Option<String>,
    pub api_key: Option<PathBuf>,
    pub policy_id: Option<String>,
    pub cert_path: Option<PathBuf>,
    pub max_retries: Option<u32>,
    pub retry_min_backoff_secs: Option<u64>,
    pub retry_max_backoff_secs: Option<u64>,
    #[cfg(feature = "gpu-nvidia")]
    pub no_gpu: bool,
}

/// Core key-fetch logic: loads config, contacts TAS, retrieves and decrypts key.
///
/// Returns the decrypted key as raw bytes. This function is used by both
/// the normal stdout mode and the askpass watcher mode.
pub async fn fetch_key(
    config_path: Option<PathBuf>,
    overrides: Option<CliOverrides>,
) -> Result<Vec<u8>> {
    let cfg = load_config(config_path)?;
    let ovr = overrides.unwrap_or(CliOverrides {
        server_uri: None,
        api_key: None,
        policy_id: None,
        cert_path: None,
        max_retries: None,
        retry_min_backoff_secs: None,
        retry_max_backoff_secs: None,
        #[cfg(feature = "gpu-nvidia")]
        no_gpu: false,
    });

    let server_uri = ovr
        .server_uri
        .or(cfg.server_uri)
        .ok_or_else(|| anyhow!("server URI is required"))?;

    if !server_uri.starts_with("http://") && !server_uri.starts_with("https://") {
        return Err(anyhow!(
            "server URI must start with http:// or https:// (got {:?})",
            server_uri
        ));
    }

    let api_key_path = ovr
        .api_key
        .or(cfg.api_key)
        .unwrap_or_else(|| PathBuf::from("/etc/tas_agent/api-key"));

    let policy_id = ovr
        .policy_id
        .or(cfg.policy_id)
        .ok_or_else(|| anyhow!("server policy ID is required"))?;

    let cert_path = ovr
        .cert_path
        .or(cfg.cert_path)
        .unwrap_or_else(|| PathBuf::from("/etc/tas_agent/root_cert.pem"));

    let retry_config = RetryConfig {
        max_retries: ovr.max_retries.or(cfg.max_retries).unwrap_or(3),
        min_backoff_secs: ovr
            .retry_min_backoff_secs
            .or(cfg.retry_min_backoff_secs)
            .unwrap_or(1),
        max_backoff_secs: ovr
            .retry_max_backoff_secs
            .or(cfg.retry_max_backoff_secs)
            .unwrap_or(30),
    };
    debug!("Retry config: {:?}", retry_config);

    let api_key = read_to_string(api_key_path.clone())
        .with_context(|| format!("unable to read API key from {:?}", api_key_path))?
        .trim()
        .to_string();

    // Generate a wrapping key for the HSM to wrap the secret key with
    debug!("Generating wrapping key...");
    let rsa_wrapping_key =
        generate_wrapping_key().map_err(|e| anyhow!("failed to generate wrapping key: {}", e))?;
    debug!("\nGenerated wrapping key: {}\n", rsa_wrapping_key);

    let wrapping_key = rsa_wrapping_key
        .public_key_to_base64()
        .map_err(|e| anyhow!("failed to convert wrapping key to DER base64: {}", e))?;
    debug!("Base64-encoded public wrapping key: {}\n", wrapping_key);

    // Call the function to get the TAS server version
    match tas_get_version(&server_uri, &api_key, cert_path.clone(), &retry_config).await {
        Ok(version) => debug!("TEE Attestation Server Version: {}", version),
        Err(err) => {
            return Err(anyhow!("TAS Version Error: {}", err));
        }
    }

    // Call the function to get the nonce from the TAS server
    let nonce = tas_get_nonce(&server_uri, &api_key, cert_path.clone(), &retry_config)
        .await
        .map_err(|e| anyhow!("TAS Nonce Error: {}", e))?;
    debug!("Nonce: {}", nonce);

    // Key binding is always enabled
    let key_binding_enabled = true;

    // --- GPU attestation evidence collection ---
    // Any GPU feature
    #[cfg(feature = "gpu-nvidia")]
    let gpu_enabled = !ovr.no_gpu && !cfg.no_gpu.unwrap_or(false);
    #[cfg(not(feature = "gpu-nvidia"))]
    let gpu_enabled = false;

    let (component_evidence, _component_hashes) = if gpu_enabled {
        #[cfg(feature = "gpu-nvidia")]
        {
            let nonce_trimmed = nonce.trim_matches('"');
            match components::gpu_nvidia::collect_and_hash_gpu_evidence(nonce_trimmed) {
                Ok((evidence_json, hashes)) => (Some(evidence_json), hashes),
                Err(e) => {
                    eprintln!("GPU attestation error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(feature = "gpu-nvidia"))]
        {
            debug!("No GPU attestation providers compiled in");
            (None, Vec::<u8>::new())
        }
    } else {
        debug!("GPU attestation not enabled");
        (None, Vec::<u8>::new())
    };

    // --- Compute CPU report_data binding ---
    let report_data: Option<Vec<u8>> = if key_binding_enabled {
        let pubkey_der = rsa_wrapping_key
            .public_key_to_der()
            .map_err(|e| anyhow!("Failed to get public key DER: {}", e))?;

        let nonce_trimmed = nonce.trim_matches('"');
        // Any component feature
        #[cfg(feature = "gpu-nvidia")]
        let binding = if _component_hashes.is_empty() {
            compute_report_data_binding(nonce_trimmed.as_bytes(), &pubkey_der)
        } else {
            compute_report_data_binding_with_components(
                nonce_trimmed.as_bytes(),
                &pubkey_der,
                &_component_hashes,
            )
        };
        #[cfg(not(feature = "gpu-nvidia"))]
        let binding = compute_report_data_binding(nonce_trimmed.as_bytes(), &pubkey_der);
        debug!("Report data binding (hex): {}", hex::encode(&binding));
        Some(binding)
    } else {
        None
    };

    // Generate the TEE evidence with key binding
    let (tee_evidence, tee_type) = tee_get_evidence(&nonce, report_data.as_deref())
        .map_err(|err| anyhow!("TEE evidence Error: {}", err))?;
    debug!("Generated TEE Evidence (Base64-encoded): {}", tee_evidence);
    debug!("TEE Type: {}", tee_type);

    // Call the function to get the secret key
    let secret_string = tas_get_secret_key(
        &server_uri,
        &api_key,
        &nonce,
        &tee_evidence,
        &tee_type,
        &policy_id,
        &wrapping_key,
        cert_path.clone(),
        &retry_config,
        key_binding_enabled,
        component_evidence.as_ref(),
    )
    .await
    .map_err(|e| anyhow!("TAS Secret Error: {}", e))?;
    debug!("Secret Key/Payload: {}", secret_string);

    // Deserialize the base64-encoded secret payload
    let mut secret: SecretsPayload =
        serde_json::from_str(&secret_string).context("JSON Deserialize Error")?;
    debug!("Deserialized secret payload: {:?}", secret);

    // Unwrap the secret key using the wrapping key
    debug!("Unwrapping secret key...");
    let aes_key = rsa_wrapping_key
        .unwrap_key(&secret.wrapped_key)
        .map_err(|err| anyhow!("Crypto Unwrap Error: {}", err))?;
    debug!("Unwrapped secret key: {:?}", aes_key.hex_dump());

    // Decrypt the secret using the algorithm that was used to wrap it
    debug!("Decrypting secret using algorithm: {}", secret.algorithm);
    let decrypted_payload = if secret.algorithm == "AES-KWP" {
        debug!("Using AES Key Wrap to unwrap secret");
        unwrap_secret_with_aes_key_wrap(&aes_key, &secret.blob)
            .map_err(|err| anyhow!("AES Key Wrap Decrypt Error: {}", err))?
    } else {
        debug!("Using AES-GCM to decrypt secret");
        decrypt_secret_with_aes_key(&aes_key, &secret.iv, &mut secret.blob, &secret.tag)
            .map_err(|err| anyhow!("AES-GCM Decrypt Error: {}", err))?
    };

    // Zeroize sensitive material from memory
    let mut aes_key_mut = aes_key;
    aes_key_mut.zeroize();
    secret.wrapped_key.zeroize();
    secret.iv.zeroize();
    secret.blob.zeroize();
    secret.tag.zeroize();

    Ok(decrypted_payload)
}

static LOGGER: SimpleLogger = SimpleLogger;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // Always initialise the logger; -d bumps the level from INFO to DEBUG
    let level = if cli.debug {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    };
    let _ = log::set_logger(&LOGGER).map(|()| log::set_max_level(level));

    // In askpass mode, dispatch to the askpass watcher and exit
    #[cfg(feature = "askpass")]
    {
        let cfg = match load_config(cli.config.clone()) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("{:#}", e);
                std::process::exit(1);
            }
        };
        if cli.askpass || cfg.askpass.unwrap_or(false) {
            if let Err(e) = askpass::run_askpass(cli.config).await {
                eprintln!("askpass error: {:#}", e);
            }
            // Always exit 0 — never block the TTY recovery prompt
            return;
        }
    }

    // In passfifo mode, dispatch to the passfifo watcher and exit
    #[cfg(feature = "passfifo")]
    {
        let cfg = match load_config(cli.config.clone()) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("{:#}", e);
                std::process::exit(1);
            }
        };
        if cli.passfifo || cfg.passfifo.unwrap_or(false) {
            if let Err(e) = passfifo::run_passfifo(cli.config).await {
                eprintln!("passfifo error: {:#}", e);
            }
            // Always exit 0 — never block the TTY recovery prompt
            return;
        }
    }

    #[cfg(feature = "certify")]
    if let Some(Commands::Certify(args)) = &cli.command {
        let cfg = match load_config(cli.config.clone()) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("{:#}", e);
                std::process::exit(1);
            }
        };
        if let Err(e) = certify::run(&cli, args, &cfg).await {
            eprintln!("{:#}", e);
            std::process::exit(1);
        }
        return;
    }
    let overrides = CliOverrides {
        server_uri: cli.server_uri,
        api_key: cli.api_key,
        policy_id: cli.policy_id,
        cert_path: cli.cert_path,
        max_retries: cli.max_retries,
        retry_min_backoff_secs: cli.retry_min_backoff_secs,
        retry_max_backoff_secs: cli.retry_max_backoff_secs,
        #[cfg(feature = "gpu-nvidia")]
        no_gpu: cli.no_gpu,
    };

    match fetch_key(cli.config, Some(overrides)).await {
        Ok(decrypted_payload) => {
            use std::io::Write;
            if let Err(e) = std::io::stdout().write_all(&decrypted_payload) {
                eprintln!("failed to write key to stdout: {:#}", e);
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("{:#}", e);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Take whole seconds since the Unix epoch (negative before 1970) and a non-negative
    // nanosecond offset. This lets tests reach times before 1970 and negative years.
    fn format_at(secs: i64, nanos: u32) -> String {
        let total_nanos = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        let timestamp = jiff::Timestamp::from_nanosecond(total_nanos)
            .expect("test timestamp is within the supported range");
        format_log_timestamp(timestamp)
    }

    #[test]
    fn test_log_timestamp_epoch() {
        assert_eq!(format_at(0, 0), "1970-01-01T00:00:00+00:00");
    }

    #[test]
    fn test_log_timestamp_leap_and_century_dates() {
        // 2000 is a leap year (divisible by 400)
        assert_eq!(format_at(951_782_400, 0), "2000-02-29T00:00:00+00:00");
        // 2100 is not a leap year (divisible by 100 but not 400)
        assert_eq!(format_at(4_107_542_400, 0), "2100-03-01T00:00:00+00:00");
    }

    #[test]
    fn test_log_timestamp_fraction_digits() {
        let secs = 1_798_675_200; // 2026-12-31T00:00:00Z
        assert_eq!(format_at(secs, 0), "2026-12-31T00:00:00+00:00");
        // Whole milliseconds use 3 digits and keep any zeros at the end
        assert_eq!(
            format_at(secs, 500_000_000),
            "2026-12-31T00:00:00.500+00:00"
        );
        // Whole microseconds keep 6 digits
        assert_eq!(
            format_at(secs, 123_456_000),
            "2026-12-31T00:00:00.123456+00:00"
        );
        // Anything finer keeps all 9 digits
        assert_eq!(
            format_at(secs, 186_400_075),
            "2026-12-31T00:00:00.186400075+00:00"
        );
        assert_eq!(
            format_at(secs - 1, 999_999_999),
            "2026-12-30T23:59:59.999999999+00:00"
        );
    }

    #[test]
    fn test_log_timestamp_before_epoch() {
        // The fraction counts forward from the whole second, so this is one nanosecond
        // before the epoch
        assert_eq!(
            format_at(-1, 999_999_999),
            "1969-12-31T23:59:59.999999999+00:00"
        );
    }

    #[test]
    fn test_log_timestamp_negative_years() {
        // chrono writes the sign first and pads the year magnitude to 4 digits
        assert_eq!(format_at(-62_167_219_200, 0), "0000-01-01T00:00:00+00:00");
        assert_eq!(format_at(-62_167_219_201, 0), "-0001-12-31T23:59:59+00:00");
        assert_eq!(format_at(-62_919_458_704, 0), "-0024-02-29T12:34:56+00:00");
        assert_eq!(
            format_at(-93_661_056_001, 500_000_000),
            "-0999-12-31T23:59:59.500+00:00"
        );
        assert_eq!(format_at(-93_724_128_000, 0), "-1000-01-01T00:00:00+00:00");
    }
}
