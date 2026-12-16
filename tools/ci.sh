#!/usr/bin/env bash
# The checks CI runs: the runtime floor, a frozen install, strict types (no
# separate linter: tsc runs strict with unused locals and parameters as
# errors), the build, the tests, and known vulnerabilities in the runtime
# dependencies.
set -euo pipefail
cd "$(dirname "$0")/.."
# Node 22.20.0 or later: its OpenSSL (3.5+) has the ML-KEM-1024 TLS groups and
# ML-DSA-87. An older Node can't meet the profile; the probe refuses to run.
node -e '
const [maj, min] = process.versions.node.split(".").map(Number);
const [omaj, omin] = process.versions.openssl.split(".").map(Number);
if (maj < 22 || (maj === 22 && min < 20) || omaj < 3 || (omaj === 3 && omin < 5)) {
  console.error(`tools/ci.sh: needs Node 22.20.0+ with OpenSSL 3.5+; this is Node ${process.versions.node}, OpenSSL ${process.versions.openssl} (see .nvmrc)`);
  process.exit(1);
}'
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm run build
pnpm test
pnpm audit --prod
