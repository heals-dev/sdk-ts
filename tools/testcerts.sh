#!/usr/bin/env bash
# Regenerates the test-only certificates in tests/testdata/tls: a CA, a
# healer, an impostor (same CA, another SPIFFE id), a revoked healer and a
# probe, once with P-384 keys and once with ML-DSA-87 keys, plus a CRL from
# each CA that revokes the revoked healer. Valid for 100 years. Test use only.
# Needs OpenSSL 3.5 or later (ML-DSA): OPENSSL=/path/to/openssl to choose one.
set -euo pipefail
cd "$(dirname "$0")/.."
OPENSSL=${OPENSSL:-openssl}
out=tests/testdata/tls
rm -rf "$out"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for alg in p384 mldsa87; do
  d="$out/$alg"
  mkdir -p "$d"
  key() {
    if [ "$alg" = p384 ]; then
      "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$1"
    else
      "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$1"
    fi
  }
  digest=()
  [ "$alg" = p384 ] && digest=(-sha384)

  key "$d/ca.key"
  "$OPENSSL" req -x509 -new -key "$d/ca.key" ${digest[@]+"${digest[@]}"} -days 36500 \
    -subj "/CN=heals test CA ($alg)" -out "$d/ca.crt" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

  leaf() { # name, subjectAltName, extendedKeyUsage
    key "$d/$1.key"
    "$OPENSSL" req -new -key "$d/$1.key" -subj "/CN=$1" -out "$work/$1.csr"
    printf 'subjectAltName=%s\nextendedKeyUsage=%s\nbasicConstraints=critical,CA:FALSE\n' "$2" "$3" > "$work/$1.ext"
    "$OPENSSL" x509 -req -in "$work/$1.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" ${digest[@]+"${digest[@]}"} \
      -days 36500 -set_serial "0x$("$OPENSSL" rand -hex 16)" -extfile "$work/$1.ext" -out "$d/$1.crt"
  }
  leaf healer "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/healer" serverAuth
  leaf impostor "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/patient/other" serverAuth
  leaf revoked "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/healer" serverAuth
  leaf probe "URI:spiffe://heals.dev/patient/payments" clientAuth

  # A CRL from the CA that revokes "revoked".
  mkdir -p "$work/ca-$alg"
  : > "$work/ca-$alg/index.txt"
  cat > "$work/ca-$alg/ca.cnf" <<CNF
[ca]
default_ca = test
[test]
database = $work/ca-$alg/index.txt
crlnumber = $work/ca-$alg/crlnumber
default_md = $([ "$alg" = p384 ] && echo sha384 || echo default)
default_crl_days = 36500
CNF
  echo 01 > "$work/ca-$alg/crlnumber"
  "$OPENSSL" ca -config "$work/ca-$alg/ca.cnf" -keyfile "$d/ca.key" -cert "$d/ca.crt" -revoke "$d/revoked.crt" -batch 2>/dev/null
  "$OPENSSL" ca -config "$work/ca-$alg/ca.cnf" -keyfile "$d/ca.key" -cert "$d/ca.crt" -gencrl -out "$d/ca.crl" -batch 2>/dev/null
  rm "$d/ca.key"
done
