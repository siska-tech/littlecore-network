#!/usr/bin/env bash
# Regenerate littlecore-der test certificates (DER). Keys are throwaway and deleted;
# only certificates are kept. Requires OpenSSL 3.
set -euo pipefail
out="$(cd "$(dirname "$0")/.." && pwd)/crates/littlecore-der/tests/data"
command -v cygpath >/dev/null && out="$(cygpath -m "$out")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export MSYS_NO_PATHCONV=1
openssl version > "$out/openssl-version.txt"

cat > ext.cnf <<'CNF'
[v3]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, digitalSignature, keyCertSign
subjectAltName = DNS:example.com, DNS:*.example.net, IP:192.0.2.7, IP:2001:db8::1, email:a@example.com, URI:https://example.com/
[leaf]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
subjectAltName = DNS:device.local
CNF

openssl ecparam -name prime256v1 -genkey -noout -out p256.key
openssl req -x509 -new -key p256.key -sha256 -days 3650 -subj "/C=JP/O=LittleCore Test/CN=p256 root" \
  -set_serial 0x00f1 -config ext.cnf -extensions v3 -outform DER -out "$out/p256-ca.der"
openssl req -x509 -new -key p256.key -sha256 -days 30 -subj "/CN=device.local" \
  -set_serial 7 -config ext.cnf -extensions leaf -outform DER -out "$out/p256-leaf.der"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key 2>/dev/null
openssl req -x509 -new -key rsa.key -sha256 -days 365 -subj "/CN=rsa test" -outform DER -out "$out/rsa2048.der"

openssl genpkey -algorithm ED25519 -out ed.key
openssl req -x509 -new -key ed.key -days 365 -subj "/CN=ed25519 test" -outform DER -out "$out/ed25519.der"

openssl ecparam -name secp384r1 -genkey -noout -out p384.key
openssl req -x509 -new -key p384.key -sha384 -days 365 -subj "/CN=p384 test" -outform DER -out "$out/p384.der"

# Validity after 2049 (GeneralizedTime required by RFC 5280).
openssl req -x509 -new -key p256.key -sha256 -not_before 20491231000000Z -not_after 20510101000000Z \
  -subj "/CN=gt test" -outform DER -out "$out/p256-gentime.der" 2>/dev/null || \
  echo "openssl lacks -not_before; gentime cert skipped" >&2

( cd "$out" && sha256sum *.der > SHA256SUMS )
ls -l "$out"
