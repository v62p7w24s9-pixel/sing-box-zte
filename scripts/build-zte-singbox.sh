#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Reproducible static Linux ARM64 slim build script for ZTE ZX279133/ZX279132
# (locks badlinkname + release/LDFLAGS so Go stdlib & uTLS TLS 1.3 AES-GCM priority stays active).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT_BIN="${1:-$ROOT_DIR/sing-box-linux-arm64-zte}"
SLIM_TAGS="with_quic,with_utls,with_clash_api,with_zxsec_slim,badlinkname,tfogo_checklinkname0"
SHARED_LDFLAGS="$(tr '\n' ' ' < release/LDFLAGS)"

BASE_TAG="$(git describe --tags --abbrev=0 2>/dev/null || echo 'v1.14.8')"
SHORT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo 'local')"
VERSION="${SINGBOX_VERSION:-${BASE_TAG#v}-zxsec-${SHORT_SHA}}"

echo "[build-zte-singbox] building ${VERSION} -> ${OUT_BIN}"
echo "[build-zte-singbox] tags: ${SLIM_TAGS}"

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
	-trimpath \
	-tags "${SLIM_TAGS}" \
	-ldflags "-s -w -buildid= ${SHARED_LDFLAGS} -X 'github.com/sagernet/sing-box/constant.Version=${VERSION}'" \
	-o "${OUT_BIN}" \
	./cmd/sing-box

RAW_BYTES="$(wc -c < "${OUT_BIN}" | tr -d ' ')"
echo "[build-zte-singbox] raw ELF size: ${RAW_BYTES} bytes"

if [[ "${NO_UPX:-0}" != "1" ]] && command -v upx >/dev/null 2>&1; then
	upx --lzma -q "${OUT_BIN}"
	PACKED_BYTES="$(wc -c < "${OUT_BIN}" | tr -d ' ')"
	echo "[build-zte-singbox] UPX packed size: ${PACKED_BYTES} bytes"
fi
