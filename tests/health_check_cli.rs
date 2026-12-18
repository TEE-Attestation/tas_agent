// TEE Attestation Service Agent
//
// Copyright 2026 Hewlett Packard Enterprise Development LP.
// SPDX-License-Identifier: MIT
//
// Command-line tests for the TAS health check.

use mockito::Server;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::Duration;

fn run_health_check(server_uri: &str, config: &str, args: &[&str]) -> std::process::Output {
    run_health_check_with_env(server_uri, config, args, &[])
}

fn run_health_check_with_env(
    server_uri: &str,
    config: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let api_key_path = dir.path().join("api-key");
    let config_path = dir.path().join("config.toml");
    fs::write(&api_key_path, "test-api-key\n").unwrap();
    fs::write(
        &config_path,
        format!(
            "server_uri = {:?}\napi_key = {:?}\n{config}\n",
            server_uri,
            api_key_path.display().to_string()
        ),
    )
    .unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_tas_agent"));
    command
        .args(["--health-check", "--config", config_path.to_str().unwrap()])
        .args(args)
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("REQUEST_METHOD")
        .env("NO_PROXY", "127.0.0.1,localhost,::1")
        .env("no_proxy", "127.0.0.1,localhost,::1");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn spawn_proxy(response: &'static [u8]) -> (String, Receiver<String>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (request_sender, request_receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let started = std::time::Instant::now();
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::Interrupted =>
                {
                    if started.elapsed() > Duration::from_secs(5) {
                        panic!("timed out waiting for proxy connection");
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("failed to accept proxy connection: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
            line.clear();
        }
        request_sender
            .send(request_line.trim().to_string())
            .unwrap();
        stream.write_all(response).unwrap();
    });
    (format!("http://{address}"), request_receiver, handle)
}

#[test]
fn health_check_succeeds_without_policy_id_or_tee_hardware() {
    let mut server = Server::new();
    let version = server
        .mock("GET", "/version")
        .match_header("X-API-KEY", "test-api-key")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"version":"1.2.3"}"#)
        .expect(1)
        .create();

    let output = run_health_check(&server.url(), "", &[]);

    assert!(
        output.status.success(),
        "health check failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("All required checks passed"));
    assert!(stdout.contains("TAS server version: 1.2.3"));
    assert!(!stdout.contains("test-api-key"));
    version.assert();
}

#[test]
fn health_check_exits_nonzero_when_server_is_unavailable() {
    let mut server = Server::new();
    let unavailable = server
        .mock("GET", "/version")
        .with_status(503)
        .expect(1)
        .create();

    let output = run_health_check(&server.url(), "", &[]);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("received non-success HTTP 503"));
    assert!(!stdout.contains("All required checks passed"));
    assert!(stdout.contains("Health check failed"));
    assert!(output.stderr.is_empty());
    unavailable.assert();
}

#[test]
fn health_check_uses_configured_http_proxy_for_proxy_only_servers() {
    let proxy_response =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 19\r\nConnection: close\r\n\r\n{\"version\":\"1.2.3\"}";
    for proxy_variable in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        let (proxy_uri, request, proxy_thread) = spawn_proxy(proxy_response);
        let env = [
            (proxy_variable, proxy_uri.as_str()),
            ("NO_PROXY", ""),
            ("no_proxy", ""),
        ];
        let output = run_health_check_with_env("http://tas.example.invalid:5000", "", &[], &env);
        let proxy_result = proxy_thread.join();
        assert!(
            proxy_result.is_ok(),
            "proxy did not receive a request for {proxy_variable}; agent output:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        assert!(
            output.status.success(),
            "health check failed for {proxy_variable}:\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(
            request.recv().unwrap(),
            "GET http://tas.example.invalid:5000/version HTTP/1.1"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(
            "[SKIP] DNS Resolution: proxy configured; DNS is checked during the HTTP request"
        ));
        assert!(stdout.contains(
            "[SKIP] TCP Connection: proxy configured; the HTTP request checks connectivity"
        ));
        assert!(stdout.contains("All required checks passed"));
    }
}

#[test]
fn health_check_honors_no_proxy_for_direct_connections() {
    let mut server = Server::new();
    let version = server
        .mock("GET", "/version")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"version":"1.2.3"}"#)
        .expect(1)
        .create();
    let output = run_health_check_with_env(
        &server.url(),
        "",
        &[],
        &[
            ("HTTP_PROXY", "http://127.0.0.1:1"),
            ("http_proxy", "http://127.0.0.1:1"),
            ("ALL_PROXY", ""),
            ("all_proxy", ""),
            ("NO_PROXY", "127.0.0.1"),
            ("no_proxy", "127.0.0.1"),
        ],
    );

    assert!(
        output.status.success(),
        "health check failed:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(String::from_utf8_lossy(&output.stdout)
        .contains("proxy configured; the HTTP request checks connectivity"));
    version.assert();
}

#[test]
fn health_check_does_not_follow_or_misattribute_proxy_redirects() {
    let response = b"HTTP/1.1 302 Found\r\nLocation: http://portal.example/login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (proxy_uri, request, proxy_thread) = spawn_proxy(response);
    let output = run_health_check_with_env(
        "http://tas.example.invalid:5000",
        "",
        &[],
        &[
            ("HTTP_PROXY", &proxy_uri),
            ("http_proxy", &proxy_uri),
            ("ALL_PROXY", ""),
            ("all_proxy", ""),
            ("NO_PROXY", ""),
            ("no_proxy", ""),
        ],
    );
    proxy_thread.join().unwrap();

    assert_eq!(
        request.recv().unwrap(),
        "GET http://tas.example.invalid:5000/version HTTP/1.1"
    );
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("received non-success HTTP 302 Found"));
    assert!(!stdout.contains("TAS returned"));
}

#[test]
fn health_check_timeout_flag_overrides_config() {
    let mut server = Server::new();
    let slow = server
        .mock("GET", "/version")
        .with_body_from_request(|_| {
            std::thread::sleep(Duration::from_millis(1500));
            br#"{"version":"1.2.3"}"#.to_vec()
        })
        .expect(1)
        .create();

    let output = run_health_check(
        &server.url(),
        "health_timeout_secs = 5",
        &["--health-timeout-secs", "1"],
    );

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("[FAIL] HTTP Request"), "{stdout}");
    assert!(
        stdout.contains("health check timed out after 1 s"),
        "{stdout}"
    );
    slow.assert();
}

#[test]
fn health_check_shares_the_configured_deadline_across_headers_and_body() {
    let mut server = Server::new();
    // Each delay fits within one second, but their sum exceeds the limit.
    let slow = server
        .mock("GET", "/version")
        .with_header_from_request("content-type", |_| {
            std::thread::sleep(Duration::from_millis(500));
            "application/json".into()
        })
        .with_chunked_body(|writer| {
            std::thread::sleep(Duration::from_millis(750));
            writer.write_all(br#"{"version":"1.2.3"}"#)
        })
        .expect(1)
        .create();

    let output = run_health_check(&server.url(), "health_timeout_secs = 1", &[]);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("[FAIL] TAS API Response"), "{stdout}");
    assert!(
        stdout.contains("[SKIP] API Authentication: could not verify because the version response was incomplete"),
        "{stdout}"
    );
    assert!(
        stdout.contains("health check timed out after 1 s"),
        "{stdout}"
    );
    slow.assert();
}

#[test]
fn health_check_rejects_zero_timeout_in_cli_and_config() {
    let server = Server::new();
    let cli = run_health_check(&server.url(), "", &["--health-timeout-secs", "0"]);
    assert!(!cli.status.success());
    assert!(String::from_utf8_lossy(&cli.stderr).contains("--health-timeout-secs"));

    let config = run_health_check(&server.url(), "health_timeout_secs = 0", &[]);
    assert_eq!(config.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&config.stderr).contains("health_timeout_secs"));
}
