#!/usr/bin/env bash
# Regenerates the test-only certificates in tests/testdata/tls: a CA, a
# healer, an impostor (same CA, another SPIFFE id), a revoked healer and a
# probe, once with P-384 keys and once with ML-DSA-87 keys, plus a CRL from
# each CA that revokes the revoked healer (ca.crl, and ca.crl.der in DER).
# Also two intermediate CAs under it, "int" and "badint" (revoked by the CA),
# each with a healer (inthealer.chain, badhealer.chain: the healer's
# certificate then its intermediate's), and chain.crl: the CA's CRL and both
# intermediates' (empty) CRLs in one file. Valid for 100 years. Test use only.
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

  leaf() { # name, subjectAltName, extendedKeyUsage[, issuer]
    local issuer=${4:-ca}
    key "$d/$1.key"
    "$OPENSSL" req -new -key "$d/$1.key" -subj "/CN=$1" -out "$work/$1.csr"
    printf 'subjectAltName=%s\nextendedKeyUsage=%s\nbasicConstraints=critical,CA:FALSE\n' "$2" "$3" > "$work/$1.ext"
    "$OPENSSL" x509 -req -in "$work/$1.csr" -CA "$d/$issuer.crt" -CAkey "$d/$issuer.key" ${digest[@]+"${digest[@]}"} \
      -days 36500 -set_serial "0x$("$OPENSSL" rand -hex 16)" -extfile "$work/$1.ext" -out "$d/$1.crt"
  }
  intermediate() { # name
    key "$d/$1.key"
    "$OPENSSL" req -new -key "$d/$1.key" -subj "/CN=heals test intermediate $1 ($alg)" -out "$work/$1.csr"
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$work/$1.ext"
    "$OPENSSL" x509 -req -in "$work/$1.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" ${digest[@]+"${digest[@]}"} \
      -days 36500 -set_serial "0x$("$OPENSSL" rand -hex 16)" -extfile "$work/$1.ext" -out "$d/$1.crt"
  }
  crl() { # issuer, output, certificates to revoke...
    local issuer=$1 out=$2 db="$work/ca-$alg-$1"
    shift 2
    mkdir -p "$db"
    : > "$db/index.txt"
    echo 01 > "$db/crlnumber"
    cat > "$db/ca.cnf" <<CNF
[ca]
default_ca = test
[test]
database = $db/index.txt
crlnumber = $db/crlnumber
default_md = $([ "$alg" = p384 ] && echo sha384 || echo default)
default_crl_days = 36500
CNF
    for c in "$@"; do
      "$OPENSSL" ca -config "$db/ca.cnf" -keyfile "$d/$issuer.key" -cert "$d/$issuer.crt" -revoke "$c" -batch 2>/dev/null
    done
    "$OPENSSL" ca -config "$db/ca.cnf" -keyfile "$d/$issuer.key" -cert "$d/$issuer.crt" -gencrl -out "$out" -batch 2>/dev/null
  }
  leaf healer "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/healer" serverAuth
  leaf impostor "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/patient/other" serverAuth
  leaf revoked "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/healer" serverAuth
  leaf probe "URI:spiffe://heals.dev/patient/payments" clientAuth

  # Intermediates: "int" in good standing, "badint" revoked by the CA.
  intermediate int
  intermediate badint
  leaf inthealer "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/healer" serverAuth int
  leaf badhealer "DNS:localhost,IP:127.0.0.1,URI:spiffe://heals.dev/healer" serverAuth badint
  cat "$d/inthealer.crt" "$d/int.crt" > "$d/inthealer.chain"
  cat "$d/badhealer.crt" "$d/badint.crt" > "$d/badhealer.chain"
  rm "$d/inthealer.crt" "$d/badhealer.crt"

  # A CRL from the CA that revokes "revoked" and "badint"; the
  # intermediates' CRLs revoke nothing.
  crl ca "$d/ca.crl" "$d/revoked.crt" "$d/badint.crt"
  "$OPENSSL" crl -in "$d/ca.crl" -outform DER -out "$d/ca.crl.der"
  crl int "$work/int.crl"
  crl badint "$work/badint.crl"
  cat "$d/ca.crl" "$work/int.crl" "$work/badint.crl" > "$d/chain.crl"
  rm "$d/int.key" "$d/badint.key"
  rm "$d/ca.key"
done
