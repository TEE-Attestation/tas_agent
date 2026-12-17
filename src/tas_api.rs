// TEE Attestation Service Agent
//
// Copyright 2025 - 2026 Hewlett Packard Enterprise Development LP.
// SPDX-License-Identifier: MIT
//
// This application interacts via a REST API with the TEE Attestation Service Key Broker Module.
//
// TAS REST API functionality.
//
use reqwest::{Certificate, Client};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{policies::ExponentialBackoff, Jitter, RetryTransientMiddleware};
use serde_json::Value;

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

/// Retry configuration for HTTP requests to the TAS server.
///
/// Uses exponential backoff with full jitter via `reqwest_retry`.
/// Retries HTTP 408, 429 and every 5xx status, and requests where the
/// connection fails, times out or closes before the response.
#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_retries: u32,
    pub min_backoff_secs: u64,
    pub max_backoff_secs: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            min_backoff_secs: 1,
            max_backoff_secs: 30,
        }
    }
}

// An initrd can omit the CA bundle for plain HTTP.
fn client_builder(server_uri: &str, cert_path: PathBuf) -> Result<reqwest::ClientBuilder, String> {
    let mut builder = Client::builder();
    if server_uri.starts_with("https://") {
        let cert_data = fs::read(&cert_path)
            .map_err(|err| format!("Error reading certificate file {:?}: {}", cert_path, err))?;
        let certs = Certificate::from_pem_bundle(&cert_data)
            .map_err(|err| format!("Error parsing certificate bundle: {}", err))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder)
}

pub(crate) fn create_health_check_client(
    server_uri: &str,
    cert_path: PathBuf,
) -> Result<Client, String> {
    // The health check sets one deadline for all stages, not a new one for HTTP.
    client_builder(server_uri, cert_path)?
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|err| format!("Error creating HTTP client: {}", err))
}

/// Build the TAS client with exponential backoff and jitter for retries.
pub(crate) fn create_client(
    server_uri: &str,
    cert_path: PathBuf,
    retry_config: &RetryConfig,
) -> Result<ClientWithMiddleware, String> {
    let client = client_builder(server_uri, cert_path)?
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .build()
        .map_err(|err| format!("Error creating HTTP client: {}", err))?;

    // Configure exponential backoff with full jitter
    let retry_policy = ExponentialBackoff::builder()
        .retry_bounds(
            Duration::from_secs(retry_config.min_backoff_secs),
            Duration::from_secs(retry_config.max_backoff_secs),
        )
        .jitter(Jitter::Full)
        .build_with_max_retries(retry_config.max_retries);

    let client_with_middleware = ClientBuilder::new(client)
        .with(RetryTransientMiddleware::new_with_policy(retry_policy))
        .build();

    Ok(client_with_middleware)
}

/// Function to make the GET request to the version API and return the server version
pub async fn tas_get_version(
    server_uri: &str,
    api_key: &str,
    cert_path: PathBuf,
    retry_config: &RetryConfig,
) -> Result<String, String> {
    let version_url = format!("{}/version", server_uri);
    let client = create_client(server_uri, cert_path, retry_config)?;

    match client
        .get(&version_url)
        .header("X-API-KEY", api_key)
        .send()
        .await
    {
        Ok(response) => {
            if response.status().is_success() {
                match response.json::<Value>().await {
                    Ok(json) => {
                        if let Some(version) = json.get("version") {
                            Ok(version.to_string())
                        } else {
                            Err("Error: 'version' field not found in response".to_string())
                        }
                    }
                    Err(err) => Err(format!("Error parsing JSON response: {}", err)),
                }
            } else {
                Err(format!("Error: Received HTTP {}", response.status()))
            }
        }
        Err(err) => Err(format!("Error making request: {}", err)),
    }
}

/// Function to make the GET request to the get_nonce API and return the nonce
pub async fn tas_get_nonce(
    server_uri: &str,
    api_key: &str,
    cert_path: PathBuf,
    retry_config: &RetryConfig,
) -> Result<String, String> {
    let nonce_url = format!("{}/kb/v0/get_nonce", server_uri);
    let client = create_client(server_uri, cert_path, retry_config)?;

    match client
        .get(&nonce_url)
        .header("X-API-KEY", api_key)
        .send()
        .await
    {
        Ok(response) => {
            if response.status().is_success() {
                match response.json::<Value>().await {
                    // Use the bare string value; Value::to_string() would keep the JSON quotes.
                    Ok(json) => match json.get("nonce") {
                        Some(Value::String(nonce)) => Ok(nonce.clone()),
                        Some(other) => Err(format!(
                            "Error: 'nonce' field is not a string in response: {}",
                            other
                        )),
                        None => Err("Error: 'nonce' field not found in response".to_string()),
                    },
                    Err(err) => Err(format!("Error parsing JSON response: {}", err)),
                }
            } else {
                Err(format!("Error: Received HTTP {}", response.status()))
            }
        }
        Err(err) => Err(format!("Error making request: {}", err)),
    }
}

/// Function to make the POST request to the get_secret API and return the secret key
#[allow(clippy::too_many_arguments)]
pub async fn tas_get_secret_key(
    server_uri: &str,
    api_key: &str,
    nonce: &str,
    tee_evidence: &str,
    tee_type: &str,
    policy_id: &str,
    wrapping_key: &str,
    cert_path: PathBuf,
    retry_config: &RetryConfig,
    report_data_binding: bool,
    component_evidence: Option<&serde_json::Value>,
) -> Result<String, String> {
    let secret_url = format!("{}/kb/v0/get_secret", server_uri);
    let client = create_client(server_uri, cert_path, retry_config)?;

    // Create the JSON body for the POST request
    let mut body = serde_json::json!({
        "tee-type": tee_type,
        "nonce": nonce,
        "tee-evidence": tee_evidence,
        "policy-id": policy_id,
        "wrapping-key": wrapping_key
    });

    // Signal key binding to the server
    if report_data_binding {
        body["report-data-binding"] = serde_json::json!(true);
    }

    // Include component evidence (GPUs, NICs, etc.) when available
    if let Some(components) = component_evidence {
        body["component-evidence"] = components.clone();
    }

    match client
        .post(&secret_url)
        .header("X-API-KEY", api_key)
        .json(&body)
        .send()
        .await
    {
        Ok(response) => {
            if response.status().is_success() {
                match response.json::<Value>().await {
                    Ok(json) => {
                        if let Some(secret_key) = json.get("secret_key") {
                            Ok(secret_key.to_string())
                        } else {
                            Err("Error: 'secret_key' field not found in response".to_string())
                        }
                    }
                    Err(err) => Err(format!("Error parsing JSON response: {}", err)),
                }
            } else {
                Err(format!(
                    "Error: Received HTTP {} with message: {}",
                    response.status(),
                    response
                        .text()
                        .await
                        .unwrap_or_else(|_| "Unable to read response body".to_string())
                ))
            }
        }
        Err(err) => Err(format!("Error making request: {}", err)),
    }
}

// Test module for the tas_get_version, tas_get_nonce, and tas_get_secret_key functions
// This module contains unit tests for the tas_get_version, tas_get_nonce, and tas_get_secret_key functions.
// It uses the `mockito` crate to mock HTTP requests and responses.
// The tests cover various scenarios, including successful responses, missing fields,
// and HTTP errors. Each test simulates a different response from the server
// and verifies that the functions behave as expected.
// The tests are asynchronous and use the `tokio` runtime for handling async operations.
// The tests are marked with the `#[tokio::test]` attribute to indicate that they are asynchronous tests.
#[cfg(test)]
mod tests {
    use super::*;
    use mockito::Server;
    use std::io::Write;
    use tempfile::NamedTempFile;

    /// Helper to create a RetryConfig with no retries for fast deterministic tests
    fn no_retry_config() -> RetryConfig {
        RetryConfig {
            max_retries: 0,
            min_backoff_secs: 0,
            max_backoff_secs: 0,
        }
    }

    /// Helper to create a RetryConfig that allows retries (1s backoff for tests)
    fn test_retry_config(max_retries: u32) -> RetryConfig {
        RetryConfig {
            max_retries,
            min_backoff_secs: 1,
            max_backoff_secs: 1,
        }
    }

    /// Helper to create a RetryConfig without backoff, so retry tests run fast
    fn fast_retry_config(max_retries: u32) -> RetryConfig {
        RetryConfig {
            max_retries,
            min_backoff_secs: 0,
            max_backoff_secs: 0,
        }
    }

    /// Helper function to create a temporary PEM file for testing
    fn create_test_cert() -> NamedTempFile {
        let mut temp_file = NamedTempFile::new().expect("Failed to create temporary file");
        let cert_content = r#"
-----BEGIN CERTIFICATE-----
MIIFATCCAumgAwIBAgIRANd0Vl3DsRLwMPsH2hKdJAwwDQYJKoZIhvcNAQELBQAw
WjELMAkGA1UEBhMCVVMxCzAJBgNVBAgTAlRYMQ8wDQYDVQQHEwZBdXN0aW4xDzAN
BgNVBAoTBlRoYWxlczEcMBoGA1UEAxMTQ2lwaGVyVHJ1c3QgUm9vdCBDQTAeFw0y
NTA1MTIwOTU4MDlaFw0zNTAzMjQxODA2MTBaMGQxCzAJBgNVBAYTAlVTMREwDwYD
VQQIEwhDb2xvcmFkbzEVMBMGA1UEBxMMRm9ydCBDb2xsaW5zMR0wGwYDVQQKExRI
ZXdsZXR0IFBhY2thcmQgTGFiczEMMAoGA1UEAxMDVEFTMIIBIjANBgkqhkiG9w0B
AQEFAAOCAQ8AMIIBCgKCAQEAhaPsSZPmVO8Mpd8OjWxZqWAWjLhBCVWUwR2hVF6C
JJgPQijUsQt3Dyx0MZWfgb1qLwrzWTGWKnq8LvhUj/xmWvDL9YmLTBlqq0s5HcwI
9QVm+UtKLXBQzMi4zhELhydkUFvy3qysM1x6VQVNeG9qhKXfonOwFvDsJYD01FiC
447guAUoqIVecrEZUJA/m8EpU8dMhMdjLqswFLi9bVtg6F65Nb4YyQNnCRVsr0hA
JYeZv42CEd4HINK2n7xXmLcAsW6uoBY8qXcEbE2jqs4274vXZ74trfJrWj/GW8uL
jzuxsc6Nh3t5coTnuBQjebSPeX7DaJbLZ9M15ASnuVfj1QIDAQABo4G3MIG0MA4G
A1UdDwEB/wQEAwIDiDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8EAjAA
MB8GA1UdIwQYMBaAFAtzTvWEmr72yaVeWNW0mjrVZlZmMF4GA1UdHwRXMFUwU6BR
oE+GTWh0dHA6Ly9jaXBoZXJ0cnVzdG1hbmFnZXIubG9jYWwvY3Jscy8xOTcyNTVm
Ny1mNmRjLTQ0YTUtYWNiOC1mNTEyZDMyYWEyNjMuY3JsMA0GCSqGSIb3DQEBCwUA
A4ICAQDEt3PUqsMNP5PI2iB4z2QXbBa9B3ndYEbFl16L0b4quI1mONM4VeKbTUQk
k1aXC1Q8Wbhfi5GrtESp/Gac0CGM3w8oX9yLYWO9e/XJO5MIfxprgS2IgKRNVa81
1gDjdAnxMhzcIy5iV7p6atprITdyKTj07VuU9qmbJKPDNeUjdKfujvbUFYInRUDd
n6FkGOeK0lzzNxxby/z1qdI3WlLFioq1HvAeHQVueH54vePI3QwnTk6qmcl8RHn0
pWeOkiqgnincMCnsnhyrnMDsX/DNSF7mwynIJQxBfOOp7pFBpzubY4gvhRQ3lkmV
Uc2wNeK9M9uiPTBJAwRmialJHogIfQbKgL/iWTWdw2O1JIVta+oXHiTgLJVsJz7P
NQSfBe+CfcAYe6cQzUkUQT5hJVvLoQM+hJrITehQWKrSdokhJwkbpPweNeGAAlEy
d7/kIkP8k/rsQz7Da9GjUjGhS+VMkAz9BBU6FiDXJZyJFmeEJe5fgsbRGX8wvuqn
uBIrBSk/RT5n1J62+FQOhb9NbcwyYKza9rmYahSRlmXe5Ct5LwPz3AZXlSfbsFOn
MRYTnHVgon3F8Lk6ZsKGQ27CXYFMt9iIUAmkg6LmbJDqNR8NLqigo+Nfhq4rPUfP
43Pv68i6IWf8wqoiBgOIsHaauphoZjoOIDRWYmb9OQ9yI0+eUw==
-----END CERTIFICATE-----
"#;
        temp_file
            .write_all(cert_content.as_bytes())
            .expect("Failed to write to temporary file");
        temp_file
    }

    #[tokio::test]
    async fn test_tas_get_version_success() {
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/version")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"version": "1.2.3"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &no_retry_config()).await;

        assert_eq!(result.unwrap(), "\"1.2.3\"");
    }

    #[tokio::test]
    async fn test_tas_get_nonce_success() {
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/kb/v0/get_nonce")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"nonce": "abc123"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_nonce(&server_uri, api_key, cert_path, &no_retry_config()).await;

        assert_eq!(result.unwrap(), "abc123");
    }

    #[tokio::test]
    async fn test_tas_get_nonce_rejects_non_string_nonce() {
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/kb/v0/get_nonce")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"nonce": 12345}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result =
            tas_get_nonce(&server_uri, "test_api_key", cert_path, &no_retry_config()).await;

        assert!(result
            .unwrap_err()
            .contains("'nonce' field is not a string"));
    }

    #[tokio::test]
    async fn test_tas_get_secret_key_success() {
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("POST", "/kb/v0/get_secret")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key": "xyz789"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let nonce = "abc123";
        let tee_evidence = "base64_encoded_report";
        let tee_type = "amd-sev-snp";
        let policy_id = "policy123";
        let wrapping_key = "wrapping_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_secret_key(
            &server_uri,
            api_key,
            nonce,
            tee_evidence,
            tee_type,
            policy_id,
            wrapping_key,
            cert_path,
            &no_retry_config(),
            false,
            None,
        )
        .await;

        assert_eq!(result.unwrap(), "\"xyz789\"");
    }

    #[tokio::test]
    async fn test_tas_get_version_missing_version_field() {
        // Explanation:
        // This test simulates a response from the `/version` endpoint where the "version"
        // field is missing. The mocked response contains a different field ("other_field").
        // The test verifies that the `tas_get_version` function returns an appropriate
        // error message indicating that the "version" field was not found.

        // Mock the /version endpoint with a response missing the "version" field
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/version")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"other_field": "value"}"#)
            .create_async()
            .await;

        // Call the function with the mock server URL
        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &no_retry_config()).await;

        // Assert the result
        assert_eq!(
            result.unwrap_err(),
            "Error: 'version' field not found in response"
        );
    }

    #[tokio::test]
    async fn test_tas_get_version_http_error() {
        // Explanation:
        // This test simulates an HTTP error response from the `/version` endpoint.
        // The mocked response has a status code of 500 (Internal Server Error).
        // The test verifies that the `tas_get_version` function returns an error
        // message indicating the HTTP status code of the failed request.
        // With retry middleware, 500 is retryable — use no_retry_config to avoid retries.

        // Mock the /version endpoint with an HTTP error
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/version")
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error": "Internal Server Error"}"#)
            .create_async()
            .await;

        // Call the function with the mock server URL
        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &no_retry_config()).await;

        // Assert the result
        assert!(result.unwrap_err().contains("Error: Received HTTP 500"));
    }

    #[tokio::test]
    async fn test_tas_get_nonce_missing_nonce_field() {
        // Explanation:
        // This test simulates a response from the `/kb/get_nonce` endpoint where the "nonce"
        // field is missing. The mocked response contains a different field ("other_field").
        // The test verifies that the `tas_get_nonce` function returns an appropriate
        // error message indicating that the "nonce" field was not found.

        // Mock the /kb/get_nonce endpoint with a response missing the "nonce" field
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/kb/v0/get_nonce")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"other_field": "value"}"#)
            .create_async()
            .await;

        // Call the function with the mock server URL
        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_nonce(&server_uri, api_key, cert_path, &no_retry_config()).await;

        // Assert the result
        assert_eq!(
            result.unwrap_err(),
            "Error: 'nonce' field not found in response"
        );
    }

    #[tokio::test]
    async fn test_tas_get_nonce_http_error() {
        // Explanation:
        // This test simulates an HTTP error response from the `/kb/get_nonce` endpoint.
        // The mocked response has a status code of 500 (Internal Server Error).
        // The test verifies that the `tas_get_nonce` function returns an error
        // message indicating the HTTP status code of the failed request.

        // Mock the /kb/get_nonce endpoint with an HTTP error
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/kb/v0/get_nonce")
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error": "Internal Server Error"}"#)
            .create_async()
            .await;

        // Call the function with the mock server URL
        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_nonce(&server_uri, api_key, cert_path, &no_retry_config()).await;

        // Assert the result
        assert!(result.unwrap_err().contains("Error: Received HTTP 500"));
    }

    #[tokio::test]
    async fn test_tas_get_secret_key_missing_secret_key_field() {
        // Mock the /kb/get_secret endpoint with a response missing the "secret_key" field
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("POST", "/kb/v0/get_secret")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"other_field": "value"}"#)
            .create_async()
            .await;

        // Call the function with the mock server URL
        let server_uri = server.url();
        let api_key = "test_api_key";
        let nonce = "abc123";
        let tee_evidence = "base64_encoded_report";
        let tee_type = "amd-sev-snp";
        let policy_id = "policy123";
        let wrapping_key = "wrapping_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_secret_key(
            &server_uri,
            api_key,
            nonce,
            tee_evidence,
            tee_type,
            policy_id,
            wrapping_key,
            cert_path,
            &no_retry_config(),
            false,
            None,
        )
        .await;

        // Assert the result
        assert_eq!(
            result.unwrap_err(),
            "Error: 'secret_key' field not found in response"
        );
    }

    #[tokio::test]
    async fn test_tas_get_secret_key_http_error() {
        // Mock the /kb/get_secret endpoint with an HTTP error
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("POST", "/kb/v0/get_secret")
            .with_status(500)
            .with_header("content-type", "application/json")
            .with_body(r#"{"error": "Internal Server Error"}"#)
            .create_async()
            .await;

        // Call the function with the mock server URL
        let server_uri = server.url();
        let api_key = "test_api_key";
        let nonce = "abc123";
        let tee_evidence = "base64_encoded_report";
        let tee_type = "amd-sev-snp";
        let policy_id = "policy123";
        let wrapping_key = "wrapping_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_secret_key(
            &server_uri,
            api_key,
            nonce,
            tee_evidence,
            tee_type,
            policy_id,
            wrapping_key,
            cert_path,
            &no_retry_config(),
            false,
            None,
        )
        .await;

        // Assert the result
        assert!(result.unwrap_err().contains("Error: Received HTTP 500"));
    }

    // ===== Retry-specific tests =====

    #[tokio::test]
    async fn test_retry_on_503_then_success() {
        // First request returns 503 (retryable), second returns 200
        let mut server = Server::new_async().await;
        let _mock_503 = server
            .mock("GET", "/version")
            .with_status(503)
            .with_body("Service Unavailable")
            .expect(1)
            .create_async()
            .await;
        let _mock_200 = server
            .mock("GET", "/version")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"version": "1.0.0"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &test_retry_config(2)).await;

        assert_eq!(result.unwrap(), "\"1.0.0\"");
    }

    #[tokio::test]
    async fn test_retry_on_429_then_success() {
        // First request returns 429 (rate limit, retryable), second returns 200
        let mut server = Server::new_async().await;
        let _mock_429 = server
            .mock("GET", "/version")
            .with_status(429)
            .with_body("Too Many Requests")
            .expect(1)
            .create_async()
            .await;
        let _mock_200 = server
            .mock("GET", "/version")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"version": "1.0.0"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &test_retry_config(2)).await;

        assert_eq!(result.unwrap(), "\"1.0.0\"");
    }

    #[tokio::test]
    async fn test_retry_exhaustion_returns_error() {
        // All requests return 503 — retries should be exhausted
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/version")
            .with_status(503)
            .with_body("Service Unavailable")
            .expect_at_least(2)
            .expect_at_most(3)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &test_retry_config(2)).await;

        assert!(result.is_err());
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_no_retry_on_400() {
        // 400 is not retryable — should fail immediately with 1 request
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/version")
            .with_status(400)
            .with_body("Bad Request")
            .expect(1)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &test_retry_config(2)).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Error: Received HTTP 400"));
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_no_retry_on_success() {
        // 200 should not trigger any retries — exactly 1 request
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/version")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"version": "2.0.0"}"#)
            .expect(1)
            .create_async()
            .await;

        let server_uri = server.url();
        let api_key = "test_api_key";
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_version(&server_uri, api_key, cert_path, &test_retry_config(2)).await;

        assert_eq!(result.unwrap(), "\"2.0.0\"");
        mock.assert_async().await;
    }

    // These tests pin which failures the agent retries and how many
    // requests it sends, so that CI fails if a reqwest-retry update changes
    // this. Each mock has an exact hit count. mockito gives each call to the
    // first matching mock below its count, and then to the last matching
    // mock. Thus an extra call makes the assert fail.

    #[tokio::test]
    async fn test_retry_on_408_and_every_5xx() {
        // reqwest-retry retries every 5xx status, not only 500, 502, 503
        // and 504. 429 and 503 have their own tests above.
        for status in [408, 500, 501, 502, 504, 505] {
            let mut server = Server::new_async().await;
            let failure = server
                .mock("GET", "/version")
                .with_status(status)
                .expect(1)
                .create_async()
                .await;
            let success = server
                .mock("GET", "/version")
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(r#"{"version": "1.0.0"}"#)
                .expect(1)
                .create_async()
                .await;

            let cert_file = create_test_cert();
            let result = tas_get_version(
                &server.url(),
                "test_api_key",
                cert_file.path().to_path_buf(),
                &fast_retry_config(1),
            )
            .await;

            assert_eq!(result, Ok("\"1.0.0\"".to_string()), "HTTP {status}");
            failure.assert_async().await;
            success.assert_async().await;
        }
    }

    #[tokio::test]
    async fn test_no_retry_on_other_4xx() {
        for status in [401, 403, 404, 409, 422] {
            let mut server = Server::new_async().await;
            let mock = server
                .mock("GET", "/version")
                .with_status(status)
                .expect(1)
                .create_async()
                .await;

            let cert_file = create_test_cert();
            let result = tas_get_version(
                &server.url(),
                "test_api_key",
                cert_file.path().to_path_buf(),
                &fast_retry_config(2),
            )
            .await;

            let err = result.unwrap_err();
            assert!(
                err.contains(&format!("Error: Received HTTP {status}")),
                "{err}"
            );
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn test_retry_exhaustion_sends_max_retries_plus_one_requests() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("GET", "/version")
            .with_status(503)
            .expect(3)
            .create_async()
            .await;

        let cert_file = create_test_cert();
        let result = tas_get_version(
            &server.url(),
            "test_api_key",
            cert_file.path().to_path_buf(),
            &fast_retry_config(2),
        )
        .await;

        assert!(result.unwrap_err().contains("Error: Received HTTP 503"));
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_retry_on_dropped_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::AsyncReadExt;

        // This server reads what the client sends and then closes the
        // connection without a response. hyper reports an incomplete
        // message, which reqwest-retry retries like a network error.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_uri = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                // Read all that the client sends before the loop drops the
                // socket. If the server closes the socket first, the client
                // can get a broken pipe, and reqwest-retry does not retry
                // that.
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
            }
        });

        let cert_file = create_test_cert();
        let result = tas_get_version(
            &server_uri,
            "test_api_key",
            cert_file.path().to_path_buf(),
            &fast_retry_config(2),
        )
        .await;

        let err = result.unwrap_err();
        assert!(err.starts_with("Error making request:"), "{err}");
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_tas_get_secret_key_with_report_data_binding() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/kb/v0/get_secret")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"report-data-binding":true}"#.to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key": "bound_secret"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_secret_key(
            &server_uri,
            "api_key",
            "nonce",
            "evidence",
            "amd-sev-snp",
            "policy1",
            "wrapping",
            cert_path,
            &no_retry_config(),
            true,
            None,
        )
        .await;

        assert_eq!(result.unwrap(), r#""bound_secret""#);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_tas_get_secret_key_with_component_evidence() {
        let component_evidence = serde_json::json!({
            "gpu": [
                {
                    "type": "gpu-nvidia",
                    "device-index": 0,
                    "evidence": "gpu_report_base64"
                }
            ]
        });

        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/kb/v0/get_secret")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"component-evidence":{"gpu":[{"type":"gpu-nvidia","device-index":0,"evidence":"gpu_report_base64"}]}}"#.to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key": "gpu_secret"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_secret_key(
            &server_uri,
            "api_key",
            "nonce",
            "evidence",
            "amd-sev-snp",
            "policy1",
            "wrapping",
            cert_path,
            &no_retry_config(),
            true,
            Some(&component_evidence),
        )
        .await;

        assert_eq!(result.unwrap(), r#""gpu_secret""#);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_tas_get_secret_key_no_binding_no_gpu() {
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/kb/v0/get_secret")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key": "plain_secret"}"#)
            .create_async()
            .await;

        let server_uri = server.url();
        let cert_file = create_test_cert();
        let cert_path = cert_file.path().to_path_buf();
        let result = tas_get_secret_key(
            &server_uri,
            "api_key",
            "nonce",
            "evidence",
            "amd-sev-snp",
            "policy1",
            "wrapping",
            cert_path,
            &no_retry_config(),
            false,
            None,
        )
        .await;

        assert_eq!(result.unwrap(), r#""plain_secret""#);
        mock.assert_async().await;
    }
    // --- JSON request / response structure tests ---
    //
    // These tests validate the shape of the JSON bodies constructed and parsed by
    // the functions in this module.  They live here rather than in crypto.rs because
    // this is where those structures are actually built.

    #[tokio::test]
    async fn test_json_get_secret_request_fields_are_present() {
        // Verify that tas_get_secret_key sends all required fields.
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/kb/v0/get_secret")
            .match_body(mockito::Matcher::AllOf(vec![
                mockito::Matcher::PartialJsonString(r#"{"tee-type":"amd-sev-snp"}"#.to_string()),
                mockito::Matcher::PartialJsonString(r#"{"nonce":"abc123"}"#.to_string()),
                mockito::Matcher::PartialJsonString(r#"{"policy-id":"policy1"}"#.to_string()),
            ]))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key":"ok"}"#)
            .create_async()
            .await;

        let cert_file = create_test_cert();
        let _ = tas_get_secret_key(
            &server.url(),
            "key",
            "abc123",
            "evidence",
            "amd-sev-snp",
            "policy1",
            "wrapping",
            cert_file.path().to_path_buf(),
            &no_retry_config(),
            false,
            None,
        )
        .await;

        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_rsa_4096_fetch_with_ctm_payload() {
        use crate::crypto::{
            compute_report_data_binding, generate_wrapping_key, unwrap_secret_with_aes_key_wrap,
            wrap_secret_with_aes_key_wrap, WrappingKeyBits,
        };
        use crate::utils::SecretsPayload;
        use base64::{engine::general_purpose::STANDARD, Engine};
        use rsa::{pkcs1::DecodeRsaPublicKey, sha2::Sha256, Oaep, PublicKey};

        let key = generate_wrapping_key(WrappingKeyBits::RSA_4096).unwrap();
        let wrapping_key = key.public_key_to_base64().unwrap();
        let der = STANDARD.decode(&wrapping_key).unwrap();
        let nonce = "ab".repeat(32);
        // Use the binding digest in place of hardware evidence for this wire-format test.
        let evidence = STANDARD.encode(compute_report_data_binding(nonce.as_bytes(), &der));
        let aes_key = [0x5a; 32];
        let secret = b"test secret";
        let public = PublicKey::from_pkcs1_der(&der).unwrap();
        let wrapped_key = public
            .encrypt(&mut rand::rng(), Oaep::<Sha256>::new(), &aes_key)
            .unwrap();
        assert_eq!(wrapped_key.len(), 512);

        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/kb/v0/get_secret")
            .match_body(mockito::Matcher::Json(serde_json::json!({
                "tee-type": "amd-sev-snp", "nonce": nonce, "tee-evidence": evidence,
                "policy-id": "policy1", "wrapping-key": wrapping_key, "report-data-binding": true
            })))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(serde_json::json!({"secret_key": {
                "wrapped_key": STANDARD.encode(wrapped_key),
                "blob": STANDARD.encode(wrap_secret_with_aes_key_wrap(&aes_key, secret).unwrap()),
                "algorithm": STANDARD.encode("AES-KWP"), "iv": "", "tag": ""
            }}).to_string())
            .create_async()
            .await;

        let response = tas_get_secret_key(
            &server.url(),
            "key",
            &nonce,
            &evidence,
            "amd-sev-snp",
            "policy1",
            &wrapping_key,
            PathBuf::new(),
            &no_retry_config(),
            true,
            None,
        )
        .await
        .unwrap();
        mock.assert_async().await;
        let payload: SecretsPayload = serde_json::from_str(&response).unwrap();
        assert_eq!(payload.algorithm, "AES-KWP");
        let recovered_key = key.unwrap_key(&payload.wrapped_key).unwrap();
        assert_eq!(
            unwrap_secret_with_aes_key_wrap(&recovered_key, &payload.blob).unwrap(),
            secret
        );
    }

    #[tokio::test]
    async fn test_json_get_secret_request_omits_report_data_binding_when_false() {
        // When report_data_binding is false the field must not appear in the body.
        // JsonString performs exact JSON equality, so any extra field (including
        // "report-data-binding") would cause the mock not to match and assert_async to fail.
        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/kb/v0/get_secret")
            .match_body(mockito::Matcher::JsonString(
                r#"{"tee-type":"amd-sev-snp","nonce":"nonce","tee-evidence":"evidence","policy-id":"policy1","wrapping-key":"wrapping"}"#
                    .to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key":"ok"}"#)
            .create_async()
            .await;

        let cert_file = create_test_cert();
        let result = tas_get_secret_key(
            &server.url(),
            "key",
            "nonce",
            "evidence",
            "amd-sev-snp",
            "policy1",
            "wrapping",
            cert_file.path().to_path_buf(),
            &no_retry_config(),
            false, // report_data_binding must not add the field
            None,
        )
        .await;

        assert!(result.is_ok());
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_json_get_secret_request_includes_component_evidence_when_provided() {
        let component_evidence = serde_json::json!({
            "gpu": [
                {"type": "gpu-nvidia", "device-index": 0, "evidence": "gpu0_report"},
                {"type": "gpu-nvidia", "device-index": 1, "evidence": "gpu1_report"}
            ]
        });

        let mut server = Server::new_async().await;
        let mock = server
            .mock("POST", "/kb/v0/get_secret")
            .match_body(mockito::Matcher::PartialJsonString(
                r#"{"component-evidence":{"gpu":[{"device-index":0},{"device-index":1}]}}"#
                    .to_string(),
            ))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key":"ok"}"#)
            .create_async()
            .await;

        let cert_file = create_test_cert();
        let _ = tas_get_secret_key(
            &server.url(),
            "key",
            "nonce",
            "evidence",
            "amd-sev-snp",
            "policy1",
            "wrapping",
            cert_file.path().to_path_buf(),
            &no_retry_config(),
            false,
            Some(&component_evidence),
        )
        .await;

        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_json_version_response_field_name() {
        // The server returns {"version": "…"} and the client must extract that exact field.
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/version")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"version":"2.0.0"}"#)
            .create_async()
            .await;

        let cert_file = create_test_cert();
        let result = tas_get_version(
            &server.url(),
            "key",
            cert_file.path().to_path_buf(),
            &no_retry_config(),
        )
        .await;
        assert_eq!(result.unwrap(), r#""2.0.0""#);
    }

    #[tokio::test]
    async fn test_json_nonce_response_field_name() {
        // The server returns {"nonce": "…"} and the client must extract that exact field.
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("GET", "/kb/v0/get_nonce")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"nonce":"deadbeef"}"#)
            .create_async()
            .await;

        let cert_file = create_test_cert();
        let result = tas_get_nonce(
            &server.url(),
            "key",
            cert_file.path().to_path_buf(),
            &no_retry_config(),
        )
        .await;
        assert_eq!(result.unwrap(), "deadbeef");
    }

    #[tokio::test]
    async fn test_json_secret_response_field_name() {
        // The server returns {"secret_key": "…"} and the client must extract that exact field.
        let mut server = Server::new_async().await;
        let _mock = server
            .mock("POST", "/kb/v0/get_secret")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"secret_key":"base64encryptedkey"}"#)
            .create_async()
            .await;

        let cert_file = create_test_cert();
        let result = tas_get_secret_key(
            &server.url(),
            "key",
            "nonce",
            "evidence",
            "amd-sev-snp",
            "key1",
            "wrapping",
            cert_file.path().to_path_buf(),
            &no_retry_config(),
            false,
            None,
        )
        .await;
        assert_eq!(result.unwrap(), r#""base64encryptedkey""#);
    }
}
