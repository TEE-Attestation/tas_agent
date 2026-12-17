// TEE Attestation Service Agent
//
// Copyright 2026 Hewlett Packard Enterprise Development LP.
// SPDX-License-Identifier: MIT
//
// TAS connectivity and API authentication checks.

use crate::tas_api::create_health_check_client;
use anyhow::{anyhow, Context, Result};
use reqwest::Url;
use std::error::Error as StdError;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::{lookup_host, TcpStream};
use tokio::time::{timeout_at, Instant};

pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckStatus {
    Pass,
    Fail,
    Skip,
}

#[derive(Debug)]
struct CheckResult {
    name: &'static str,
    status: CheckStatus,
    elapsed_ms: u128,
    detail: String,
}

#[derive(Debug)]
pub(crate) struct HealthReport {
    checks: Vec<CheckResult>,
    version: Option<String>,
}

fn ip_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    // URL host strings keep IPv6 brackets, but IP address parsing does not.
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

fn proxy_environment_configured(scheme: &str) -> bool {
    if std::env::var_os("REQUEST_METHOD").is_some() {
        return false;
    }

    let (specific_upper, specific_lower) = match scheme {
        "http" => ("HTTP_PROXY", "http_proxy"),
        "https" => ("HTTPS_PROXY", "https_proxy"),
        _ => return false,
    };

    let has_proxy = |upper, lower| {
        std::env::var(upper)
            .or_else(|_| std::env::var(lower))
            .is_ok_and(|value| !value.is_empty())
    };
    has_proxy(specific_upper, specific_lower) || has_proxy("ALL_PROXY", "all_proxy")
}

fn request_error_detail(error: &reqwest::Error) -> String {
    let mut causes = Vec::new();
    let mut cause = StdError::source(error);
    while let Some(source) = cause {
        causes.push(source.to_string());
        cause = source.source();
    }
    if causes.is_empty() {
        error.to_string()
    } else {
        causes.join(": ")
    }
}

impl HealthReport {
    fn timed_out(
        mut checks: Vec<CheckResult>,
        stage: &'static str,
        started: Instant,
        limit: Duration,
    ) -> Self {
        checks.push(CheckResult {
            name: stage,
            status: CheckStatus::Fail,
            elapsed_ms: started.elapsed().as_millis(),
            detail: format!("health check timed out after {} s", limit.as_secs()),
        });
        Self {
            checks,
            version: None,
        }
    }

    pub(crate) fn is_healthy(&self) -> bool {
        self.version.is_some()
            && self
                .checks
                .iter()
                .all(|check| check.status != CheckStatus::Fail)
            && self.checks.iter().any(|check| {
                check.name == "API Authentication" && check.status == CheckStatus::Pass
            })
    }

    pub(crate) fn print(&self) {
        for check in &self.checks {
            let status = match check.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Fail => "FAIL",
                CheckStatus::Skip => "SKIP",
            };
            if check.elapsed_ms == 0 {
                println!("[{}] {}: {}", status, check.name, check.detail);
            } else {
                println!(
                    "[{}] {} ({} ms): {}",
                    status, check.name, check.elapsed_ms, check.detail
                );
            }
        }

        if self.is_healthy() {
            println!("All required checks passed");
            if let Some(version) = &self.version {
                println!("TAS server version: {}", version);
            }
        } else {
            println!("Health check failed");
        }
    }
}

pub(crate) async fn check(
    server_uri: &str,
    api_key: &str,
    cert_path: PathBuf,
    limit: Duration,
) -> Result<HealthReport> {
    let deadline = Instant::now()
        .checked_add(limit)
        .context("health timeout is too large")?;
    let url = Url::parse(server_uri).context("invalid TAS server URI")?;
    let tls_enabled = match url.scheme() {
        "http" => false,
        "https" => true,
        scheme => {
            return Err(anyhow!(
                "TAS server URI must use http or https (got {})",
                scheme
            ));
        }
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(anyhow!("TAS server URI must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(anyhow!(
            "TAS server URI must not contain a query or fragment"
        ));
    }

    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("TAS server URI must include a hostname"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("TAS server URI must include a valid port"))?;
    let normalized_uri = url.as_str().trim_end_matches('/');
    let version_url = format!("{}/version", normalized_uri);
    let mut checks = Vec::new();
    let proxy_configured = proxy_environment_configured(url.scheme());

    let addresses = if let Some(address) = ip_socket_addr(host, port) {
        checks.push(CheckResult {
            name: "DNS Resolution",
            status: CheckStatus::Skip,
            elapsed_ms: 0,
            detail: "server URI uses an IP address; DNS lookup is not needed".to_string(),
        });
        vec![address]
    } else if proxy_configured {
        checks.push(CheckResult {
            name: "DNS Resolution",
            status: CheckStatus::Skip,
            elapsed_ms: 0,
            detail: "proxy configured; DNS is checked during the HTTP request".to_string(),
        });
        Vec::new()
    } else {
        let started = Instant::now();
        let addresses: Vec<SocketAddr> = match timeout_at(deadline, lookup_host((host, port))).await
        {
            Ok(Ok(addresses)) => addresses.collect(),
            Ok(Err(error)) => {
                checks.push(CheckResult {
                    name: "DNS Resolution",
                    status: CheckStatus::Fail,
                    elapsed_ms: started.elapsed().as_millis(),
                    detail: format!("failed to resolve {}: {}", host, error),
                });
                return Ok(HealthReport {
                    checks,
                    version: None,
                });
            }
            Err(_) => {
                return Ok(HealthReport::timed_out(
                    checks,
                    "DNS Resolution",
                    started,
                    limit,
                ))
            }
        };
        if addresses.is_empty() {
            checks.push(CheckResult {
                name: "DNS Resolution",
                status: CheckStatus::Fail,
                elapsed_ms: started.elapsed().as_millis(),
                detail: format!("no addresses found for {}", host),
            });
            return Ok(HealthReport {
                checks,
                version: None,
            });
        }
        checks.push(CheckResult {
            name: "DNS Resolution",
            status: CheckStatus::Pass,
            elapsed_ms: started.elapsed().as_millis(),
            detail: format!(
                "resolved to {}",
                addresses
                    .iter()
                    .map(|address| address.ip().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
        addresses
    };

    if proxy_configured {
        checks.push(CheckResult {
            name: "TCP Connection",
            status: CheckStatus::Skip,
            elapsed_ms: 0,
            detail: "proxy configured; the HTTP request checks connectivity".to_string(),
        });
    } else {
        let started = Instant::now();
        match timeout_at(deadline, TcpStream::connect(addresses.as_slice())).await {
            Ok(Ok(_stream)) => checks.push(CheckResult {
                name: "TCP Connection",
                status: CheckStatus::Pass,
                elapsed_ms: started.elapsed().as_millis(),
                detail: format!("connected to {}:{}", host, port),
            }),
            Ok(Err(error)) => {
                checks.push(CheckResult {
                    name: "TCP Connection",
                    status: CheckStatus::Fail,
                    elapsed_ms: started.elapsed().as_millis(),
                    detail: format!("unable to connect to {}:{}: {}", host, port, error),
                });
                return Ok(HealthReport {
                    checks,
                    version: None,
                });
            }
            Err(_) => {
                return Ok(HealthReport::timed_out(
                    checks,
                    "TCP Connection",
                    started,
                    limit,
                ))
            }
        }
    }

    if !tls_enabled {
        checks.push(CheckResult {
            name: "TLS Handshake",
            status: CheckStatus::Skip,
            elapsed_ms: 0,
            detail: "server URI uses HTTP; the API key is sent without TLS".to_string(),
        });
    }

    let stage = if tls_enabled {
        "TLS Configuration"
    } else {
        "HTTP Client"
    };
    let started = Instant::now();
    // The CA file read can block. Keep it off the task that enforces the deadline.
    let build =
        tokio::task::spawn_blocking(move || create_health_check_client(url.as_str(), cert_path));
    let client = match timeout_at(deadline, build).await {
        Err(_) => return Ok(HealthReport::timed_out(checks, stage, started, limit)),
        Ok(result) => result.context("HTTP client setup failed")?,
    };
    let client = match client {
        Ok(client) => client,
        Err(error) => {
            checks.push(CheckResult {
                name: stage,
                status: CheckStatus::Fail,
                elapsed_ms: started.elapsed().as_millis(),
                detail: error,
            });
            return Ok(HealthReport {
                checks,
                version: None,
            });
        }
    };

    let started = Instant::now();
    let request = client.get(&version_url).header("X-API-KEY", api_key);
    let response = match timeout_at(deadline, request.send()).await {
        Err(_) => {
            let stage = if tls_enabled {
                "HTTPS Connection or HTTP Request"
            } else {
                "HTTP Request"
            };
            return Ok(HealthReport::timed_out(checks, stage, started, limit));
        }
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            if tls_enabled && error.is_connect() {
                checks.push(CheckResult {
                    name: "HTTPS Connection",
                    status: CheckStatus::Fail,
                    elapsed_ms: started.elapsed().as_millis(),
                    detail: format!("HTTPS connection failed: {}", request_error_detail(&error)),
                });
            } else {
                if tls_enabled {
                    checks.push(CheckResult {
                        name: "TLS Handshake",
                        status: CheckStatus::Skip,
                        elapsed_ms: 0,
                        detail: "TLS failure could not be distinguished from the HTTP request"
                            .to_string(),
                    });
                }
                checks.push(CheckResult {
                    name: "HTTP Request",
                    status: CheckStatus::Fail,
                    elapsed_ms: started.elapsed().as_millis(),
                    detail: format!(
                        "request to /version failed: {}",
                        request_error_detail(&error)
                    ),
                });
            }
            return Ok(HealthReport {
                checks,
                version: None,
            });
        }
    };

    let elapsed_ms = started.elapsed().as_millis();
    if tls_enabled {
        checks.push(CheckResult {
            name: "TLS Handshake",
            status: CheckStatus::Pass,
            elapsed_ms,
            detail: "server certificate verified".to_string(),
        });
    }

    let status = response.status();
    if status.is_success()
        || status == reqwest::StatusCode::UNAUTHORIZED
        || status == reqwest::StatusCode::FORBIDDEN
    {
        checks.push(CheckResult {
            name: "HTTP Request",
            status: CheckStatus::Pass,
            elapsed_ms,
            detail: format!("received HTTP {}", status),
        });
    } else {
        checks.push(CheckResult {
            name: "HTTP Request",
            status: CheckStatus::Fail,
            elapsed_ms,
            detail: format!("received non-success HTTP {}", status),
        });
    }

    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        checks.push(CheckResult {
            name: "API Authentication",
            status: CheckStatus::Fail,
            elapsed_ms: 0,
            detail: format!("TAS rejected the API key with HTTP {}", status),
        });
        return Ok(HealthReport {
            checks,
            version: None,
        });
    }
    if !status.is_success() {
        checks.push(CheckResult {
            name: "API Authentication",
            status: CheckStatus::Skip,
            elapsed_ms: 0,
            detail: "authentication could not be verified because the request failed".to_string(),
        });
        return Ok(HealthReport {
            checks,
            version: None,
        });
    }

    let started = Instant::now();
    let version = match timeout_at(deadline, response.json::<serde_json::Value>()).await {
        Err(_) => {
            checks.push(CheckResult {
                name: "API Authentication",
                status: CheckStatus::Skip,
                elapsed_ms: 0,
                detail: "could not verify because the version response was incomplete".to_string(),
            });
            return Ok(HealthReport::timed_out(
                checks,
                "TAS API Response",
                started,
                limit,
            ));
        }
        Ok(Ok(body)) => body
            .get("version")
            .and_then(serde_json::Value::as_str)
            .filter(|version| !version.is_empty())
            .map(str::to_string),
        Ok(Err(error)) => {
            checks.push(CheckResult {
                name: "API Authentication",
                status: CheckStatus::Skip,
                elapsed_ms: 0,
                detail: "could not verify because the version response was invalid".to_string(),
            });
            checks.push(CheckResult {
                name: "TAS API Response",
                status: CheckStatus::Fail,
                elapsed_ms: started.elapsed().as_millis(),
                detail: format!("failed to read the version response: {error}"),
            });
            return Ok(HealthReport {
                checks,
                version: None,
            });
        }
    };
    if let Some(version) = version {
        checks.push(CheckResult {
            name: "API Authentication",
            status: CheckStatus::Pass,
            elapsed_ms: 0,
            detail: "API key accepted by TAS".to_string(),
        });
        checks.push(CheckResult {
            name: "TAS API Response",
            status: CheckStatus::Pass,
            elapsed_ms: started.elapsed().as_millis(),
            detail: "valid version response".to_string(),
        });
        Ok(HealthReport {
            checks,
            version: Some(version),
        })
    } else {
        checks.push(CheckResult {
            name: "API Authentication",
            status: CheckStatus::Skip,
            elapsed_ms: 0,
            detail: "could not verify because the version response was invalid".to_string(),
        });
        checks.push(CheckResult {
            name: "TAS API Response",
            status: CheckStatus::Fail,
            elapsed_ms: started.elapsed().as_millis(),
            detail: "response did not contain a non-empty string version".to_string(),
        });
        Ok(HealthReport {
            checks,
            version: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mockito::Server;

    #[test]
    fn ip_socket_addr_recognizes_ipv4_and_bracketed_ipv6() {
        assert_eq!(
            ip_socket_addr("127.0.0.1", 5000),
            Some("127.0.0.1:5000".parse().unwrap())
        );
        assert_eq!(
            ip_socket_addr("[::1]", 5000),
            Some("[::1]:5000".parse().unwrap())
        );
        assert_eq!(ip_socket_addr("tas.example.com", 5000), None);
    }

    fn status(report: &HealthReport, name: &str) -> CheckStatus {
        report
            .checks
            .iter()
            .find(|check| check.name == name)
            .unwrap_or_else(|| panic!("missing {name} check"))
            .status
    }

    #[tokio::test]
    async fn http_health_check_verifies_api_key_without_tls_or_policy_id() {
        let mut server = Server::new_async().await;
        let version = server
            .mock("GET", "/version")
            .match_header("X-API-KEY", "test-api-key")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"version":"1.2.3"}"#)
            .expect(1)
            .create_async()
            .await;

        let report = check(
            &server.url(),
            "test-api-key",
            PathBuf::from("/missing-and-unused-for-http.pem"),
            DEFAULT_TIMEOUT,
        )
        .await
        .unwrap();

        assert!(report.is_healthy());
        assert_eq!(report.version.as_deref(), Some("1.2.3"));
        assert_eq!(status(&report, "DNS Resolution"), CheckStatus::Skip);
        assert_eq!(status(&report, "TLS Handshake"), CheckStatus::Skip);
        assert_eq!(status(&report, "API Authentication"), CheckStatus::Pass);
        version.assert_async().await;
    }

    #[tokio::test]
    async fn health_check_fails_when_api_key_is_rejected() {
        let mut server = Server::new_async().await;
        let unauthorized = server
            .mock("GET", "/version")
            .with_status(401)
            .expect(1)
            .create_async()
            .await;

        let report = check(&server.url(), "wrong-key", PathBuf::new(), DEFAULT_TIMEOUT)
            .await
            .unwrap();

        assert!(!report.is_healthy());
        assert_eq!(status(&report, "API Authentication"), CheckStatus::Fail);
        unauthorized.assert_async().await;
    }

    #[tokio::test]
    async fn health_check_does_not_treat_server_errors_as_authenticated_success() {
        let mut server = Server::new_async().await;
        let unavailable = server
            .mock("GET", "/version")
            .with_status(503)
            .expect(1)
            .create_async()
            .await;

        let report = check(
            &server.url(),
            "test-api-key",
            PathBuf::new(),
            DEFAULT_TIMEOUT,
        )
        .await
        .unwrap();

        assert!(!report.is_healthy());
        assert_eq!(status(&report, "HTTP Request"), CheckStatus::Fail);
        assert_eq!(status(&report, "API Authentication"), CheckStatus::Skip);
        unavailable.assert_async().await;
    }

    #[tokio::test]
    async fn health_check_rejects_malformed_version_response() {
        let mut server = Server::new_async().await;
        let malformed = server
            .mock("GET", "/version")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"version":123}"#)
            .create_async()
            .await;

        let report = check(
            &server.url(),
            "test-api-key",
            PathBuf::new(),
            DEFAULT_TIMEOUT,
        )
        .await
        .unwrap();

        assert!(!report.is_healthy());
        assert_eq!(status(&report, "API Authentication"), CheckStatus::Skip);
        assert_eq!(status(&report, "TAS API Response"), CheckStatus::Fail);
        malformed.assert_async().await;
    }

    #[tokio::test]
    async fn https_health_check_requires_a_valid_ca_bundle() {
        let server = Server::new_async().await;
        let https_uri = server.url().replacen("http://", "https://", 1);

        let report = check(
            &https_uri,
            "test-api-key",
            PathBuf::from("/missing-ca-bundle.pem"),
            DEFAULT_TIMEOUT,
        )
        .await
        .unwrap();

        assert!(!report.is_healthy());
        assert_eq!(status(&report, "TLS Configuration"), CheckStatus::Fail);
    }

    #[tokio::test]
    async fn health_check_rejects_unsupported_uri_schemes() {
        let result = check(
            "ftp://tas.example.com",
            "test-api-key",
            PathBuf::new(),
            DEFAULT_TIMEOUT,
        )
        .await;

        assert!(result
            .unwrap_err()
            .to_string()
            .contains("must use http or https"));
    }
}
