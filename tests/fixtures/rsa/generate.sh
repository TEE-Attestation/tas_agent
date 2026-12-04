#!/bin/sh
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# Regenerates the RSA known-answer vectors used by the unit tests in
# src/crypto.rs, src/certify/keygen.rs and src/certify/csr.rs.
#
# Committed inputs, kept fixed because every expected value derives from them:
#   wrap2048.pem     2048-bit wrapping key from
#                    `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048`.
#   certify4096.pem  4096-bit certify key that the agent wrote while it used
#                    rsa 0.9, so the tests cover key files already on disk.
#
# Both keys exist only for these tests and protect nothing.
#
# OpenSSL computes every output, which keeps the expected values independent
# of the RustCrypto crates under test. OAEP padding is randomized, so
# aes_key.oaep_sha256.bin changes on each run; the other outputs stay the same.
set -eu
cd "$(dirname "$0")"

# Ignore the host openssl.cnf so that its defaults cannot change the CSRs.
OPENSSL_CONF=/dev/null
export OPENSSL_CONF

tmp=$(mktemp -d)
trap 'rm -f "$tmp/aes_key" "$tmp/nonce" "$tmp/msg" "$tmp/report_data"; rmdir "$tmp"' EXIT

# The tests embed these inputs as byte-string literals.
printf '0123456789abcdef0123456789abcdef' >"$tmp/aes_key"
printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' >"$tmp/nonce"
printf 'tas-agent golden message' >"$tmp/msg"

openssl rsa -in wrap2048.pem -RSAPublicKey_out -outform DER -out wrap2048.pkcs1pub.der
openssl pkeyutl -encrypt -inkey wrap2048.pem \
    -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 \
    -in "$tmp/aes_key" -out aes_key.oaep_sha256.bin
cat "$tmp/nonce" wrap2048.pkcs1pub.der >"$tmp/report_data"
openssl dgst -sha512 -binary "$tmp/report_data" >report_data.sha512.bin

openssl rsa -in certify4096.pem -RSAPublicKey_out -outform DER -out certify4096.pkcs1pub.der
openssl dgst -sha256 -sign certify4096.pem -out msg.pkcs1v15_sha256.sig "$tmp/msg"
openssl req -new -key certify4096.pem -subj /CN=tee.golden.example.com -sha256 -out csr_no_sans.pem
openssl req -new -key certify4096.pem -subj /CN=tee.golden.example.com -sha256 \
    -addext subjectAltName=DNS:web.example.com,IP:10.0.0.1,IP:2001:db8::1,URI:spiffe://td/x,email:a@example.com \
    -out csr_sans.pem
