#!/usr/bin/env bash
# Regenerates src/gen from proto/ (protoc 35.1 or later, and protoc-gen-es from
# the dev dependencies). The generated code is committed.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf src/gen
mkdir -p src/gen
protoc \
  --plugin=protoc-gen-es=node_modules/.bin/protoc-gen-es \
  --es_out=src/gen \
  --es_opt=target=ts,import_extension=js \
  -I proto \
  proto/heals/v1/probe.proto
