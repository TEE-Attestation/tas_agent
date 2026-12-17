# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `--health-check` tests TAS connectivity and API authentication without
  attestation or secret retrieval. It needs no policy ID.
- `--health-timeout-secs` or `health_timeout_secs` sets the time limit for
  the entire health check (default: 20 seconds).
- Experimental RSA-4096 secret wrapping (`--rsa-bits 4096` or
  `rsa_bits = 4096`), with a warning on stderr when enabled. RSA-2048 remains
  the default. Live Thales CTM compatibility has not been verified; test
  with your appliance before deployment.
- `RELEASING.md` (release checklist) and `scripts/check_versions.sh`, which CI
  runs to keep `Cargo.toml`, `Cargo.lock`, the Debian changelog, the RPM spec
  and this changelog in agreement.
- [Post-Quantum TLS](docs/POST_QUANTUM_TLS.md): agent requirements and initrd
  setup, linked to server configuration.

### Changed

- The health check skips DNS resolution for IPv4 and IPv6 server addresses.
- The health check honors proxy settings from the environment.
- The health check skips direct DNS and TCP checks if you configure a proxy
  variable for the URI scheme.
- The health check does not claim that TAS sent an HTTP error.
- The health check prints one failure summary.
- It confirms API authentication only after it reads a valid TAS version
  response.
- HTTPS connection failures include the available error details.
- The minimum Rust version is 1.88 (`rust-version` in `Cargo.toml`), and a
  CI job tests it.
- The README gives Rust 1.88 as the minimum, not 1.87. `sha2` 0.11.3 needs
  1.88.
- Package builds (`debian/rules`, the RPM spec, `build.sh`) and CI build with
  `cargo --locked`, so a stale `Cargo.lock` fails the build instead of being
  rewritten and the shipped binary matches the committed lock file.
- `config/config.toml.sample` (installed as `/etc/tas_agent/config.toml`),
  `docs/LUKS.md` and `tas-luks-bind` name `policy_id` as the agent's config
  field; `key_id` belongs to the TAS policy, not the agent config.
- Log timestamps use jiff instead of the unmaintained chrono crate
  (RUSTSEC-2026-0543). The RFC 3339 format does not change.
- HTTP retries use reqwest-retry 0.8, without the unmaintained pin-utils
  (RUSTSEC-2026-0441) and instant (RUSTSEC-2024-0384) crates. The retries do
  not change.
- Remove the unused `rustls-tls` feature of reqwest. HTTPS still uses
  OpenSSL, and the binary no longer contains rustls.

### Security

- Update `serde_json` to 1.0.157 to fix RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659.

## [1.0.0] - 2026-12-01

First tagged release, made together with TAS 1.0.0. Everything below is what
this version ships; earlier 0.1.0 builds were only ever installed from `main`.

### Added
- CPU attestation through the Linux `configfs-tsm` interface for AMD SEV-SNP
  and Intel TDX guests, with the agent's ephemeral RSA public key bound into
  the report data (`--no-key-binding` for legacy servers).
- Secret retrieval from TAS against a named policy (`--policy-id`), with the
  secret unwrapped locally (AES-GCM, and AES Key Wrap for Thales CTM-backed
  servers); HTTP retries with exponential backoff and full jitter, including
  for TAS rate-limit responses.
- LUKS auto-unlock at boot: systemd ask-password watcher (`--askpass`, dracut
  and systemd initrds) and initramfs-tools passfifo watcher (`--passfifo`),
  with the `tas-luks-bind` helper and dracut/initramfs integration shipped in
  the packages.
- Certificate issuance (`certify` subcommand): CSR generation with custom CN
  and SANs, submitted with the attestation report, including domain-policy
  requests.
- Optional NVIDIA GPU attestation (`gpu-nvidia` build feature): per-GPU
  evidence collected through the NVIDIA Attestation SDK, sent as component
  evidence and bound into the CPU report data; `--no-gpu` to disable.
- Configuration through `/etc/tas_agent/config.toml` with command-line
  overrides for every setting; API key read from a file; TLS root
  certificates from a PEM bundle.
- Packaging: `.deb` and `.rpm` builds (`build.sh --deb|--rpm|--tarball`) with
  the initrd and systemd integration artefacts; GitHub Actions for
  pre-commit, build and tests.

### Changed
- The nonce is sent to TAS without surrounding quotes (TAS 1.0.0 accepts both
  forms).
