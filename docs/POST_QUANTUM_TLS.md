# Post-Quantum TLS

Configure the
[TAS server](https://github.com/TEE-Attestation/tas/blob/main/docs/POST_QUANTUM_TLS.md)
first. It must enforce TLS 1.3 and hybrid key exchange. That guide covers
Nginx, Gunicorn, shared OpenSSL settings, and endpoint checks.

## Requirements

- System OpenSSL 3.5 or newer on the agent (`openssl version`).
- An `https://` `server_uri` and the server's trusted CA certificate.

OpenSSL offers `X25519MLKEM768` first without extra agent settings.
Without server restrictions, it can silently fall back to classical key
exchange.

The initrd embeds OpenSSL. Rebuild it after library upgrades:
`update-initramfs -u` or `dracut --force`.

## Configure the Agent (Optional)

Use this to offer `SecP384r1MLKEM1024` or reject servers without
post-quantum key exchange.

1. Save the server guide's
   [OpenSSL configuration](https://github.com/TEE-Attestation/tas/blob/main/docs/POST_QUANTUM_TLS.md#openssl-configuration)
   as `/etc/tas_agent/openssl.cnf`.

   The TLS library overrides `MinProtocol` and `CipherString`. Use
   `Protocol` as shown, and [repeat the checks](#check-the-connection) after
   upgrades. If the file references other configuration files or provider
   modules, copy those into the initrd too.

2. Apply the file.

   Manual run:

   ```bash
   sudo env OPENSSL_CONF=/etc/tas_agent/openssl.cnf \
     tas_agent -c /etc/tas_agent/config.toml
   ```

   For systemd (late boot) or dracut, add this askpass drop-in. The package
   must include the askpass service and, for dracut, the TAS Agent module:

   ```bash
   sudo mkdir -p /etc/systemd/system/tas-agent-askpass.service.d
   printf '[Service]\nEnvironment=OPENSSL_CONF=/etc/tas_agent/openssl.cnf\n' |
     sudo tee /etc/systemd/system/tas-agent-askpass.service.d/openssl.conf
   sudo systemctl daemon-reload

   # dracut only: add both files to the initrd, then rebuild it.
   echo 'install_items+=" /etc/tas_agent/openssl.cnf /etc/systemd/system/tas-agent-askpass.service.d/openssl.conf "' |
     sudo tee /etc/dracut.conf.d/tas-agent-openssl.conf
   sudo dracut --force
   ```

   For initramfs-tools, copy the file into OpenSSL's default directory with
   this hook. The agent does not use systemd here. Check the directory with
   `openssl version -d` (`/usr/lib/ssl` on Debian and Ubuntu). This affects all
   OpenSSL programs in the initrd:

   ```bash
   sudo tee /etc/initramfs-tools/hooks/tas_agent_openssl <<'EOF'
   #!/bin/sh
   # Give the TAS agent its OpenSSL settings in the initrd.
   [ "$1" = prereqs ] && exit 0
   mkdir -p "${DESTDIR}/usr/lib/ssl"
   cp /etc/tas_agent/openssl.cnf "${DESTDIR}/usr/lib/ssl/openssl.cnf"
   EOF
   sudo chmod 755 /etc/initramfs-tools/hooks/tas_agent_openssl
   sudo update-initramfs -u
   ```

## Check the Connection

Run the
[connection checks](https://github.com/TEE-Attestation/tas/blob/main/docs/POST_QUANTUM_TLS.md#check-the-connection)
from the agent host. To test the optional agent configuration, prefix
`openssl s_client` with `OPENSSL_CONF=/etc/tas_agent/openssl.cnf`.
It then offers the agent's groups and TLS versions.

If the agent logs `error sending request for url`, use `s_client` to
expose the TLS error.

## Post-Quantum Certificates (Optional)

**The TAS server must support ML-DSA certificates.** It must present an
ML-DSA certificate chain over TLS 1.3. Its TLS library must support ML-DSA,
for example OpenSSL 3.5 or newer. The agent only checks the chain, so a
classical server still works.

1. Create a test chain. In production, ask your CA for an ML-DSA certificate.

   ```bash
   openssl genpkey -algorithm ML-DSA-87 -out ca.key
   openssl req -x509 -new -key ca.key -subj "/CN=TAS Test CA" \
     -days 365 -out root_cert.pem
   openssl genpkey -algorithm ML-DSA-87 -out server.key
   openssl req -new -key server.key -subj "/CN=tas.example.com" \
     -addext "subjectAltName=DNS:tas.example.com" -out server.csr
   openssl x509 -req -in server.csr -CA root_cert.pem -CAkey ca.key \
     -CAcreateserial -days 90 -copy_extensions copy -out server.pem
   ```

   Configure the server to present `server.pem` with `server.key`.

2. Trust the CA on the agent. The command appends, so the file keeps its
   other root CAs:

   ```bash
   sudo tee -a /etc/tas_agent/root_cert.pem < root_cert.pem >/dev/null
   ```

   The initrd copies this file. Rebuild it afterward: `update-initramfs -u`
   or `dracut --force`.

3. Check the connection from the agent host:

   ```bash
   openssl s_client -connect tas.example.com:5000 \
     -CAfile /etc/tas_agent/root_cert.pem -verify_hostname tas.example.com \
     -verify_return_error -brief </dev/null
   ```

   Expect `Signature type: mldsa87` and `Verification: OK`. A handshake
   failure means the agent's OpenSSL is older than 3.5 or its settings
   exclude ML-DSA.

ML-DSA is the only post-quantum signature that OpenSSL 3.5 offers for TLS.
The server key can be ML-DSA-44, ML-DSA-65, or ML-DSA-87. CNSA 2.0 uses only
ML-DSA-87. A CA can sign with SLH-DSA, but the server key cannot use it.

## Limits

TLS settings and certificates do not replace the agent's RSA key wrap.
Neither the default RSA-2048 nor the experimental RSA-4096 option is
post-quantum.
The agent sends no client certificate. See the
[server guide's limits](https://github.com/TEE-Attestation/tas/blob/main/docs/POST_QUANTUM_TLS.md#limits)
for KMS connections and CNSA 2.0 scope.
