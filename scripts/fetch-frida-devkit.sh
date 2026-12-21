#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-android-arm64}"
VERSION="${2:-17.32.1}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEST_DIR="${REPO_ROOT}/.frida-devkit/${TARGET}"
ARCHIVE_NAME="frida-core-devkit-${VERSION}-${TARGET}.tar.xz"
ARCHIVE_PATH="${DEST_DIR}/${ARCHIVE_NAME}"
URL="https://github.com/frida/frida/releases/download/${VERSION}/${ARCHIVE_NAME}"

expected_sha256=""
case "${VERSION}:${TARGET}" in
  "17.32.1:android-arm64")
    expected_sha256="efc75dc82aa3a70be33ffb7f5fccbd96bad9b6eee8b893817dd94da7244eaae1"
    ;;
  "17.32.1:windows-x86_64")
    expected_sha256="ca40704c18bc1a1993a47dce7564e91d8630a80192773085135060d6ba2d5511"
    ;;
esac

if [[ -f "${DEST_DIR}/frida-core.h" && ( -f "${DEST_DIR}/libfrida-core.a" || -f "${DEST_DIR}/frida-core.lib" ) ]]; then
  echo "frida-core-devkit ${VERSION} (${TARGET}) already present at ${DEST_DIR}"
  exit 0
fi

mkdir -p "${DEST_DIR}"
echo "Downloading ${URL} ..."
curl -fsSL -o "${ARCHIVE_PATH}" "${URL}"

if [[ -n "${expected_sha256}" ]]; then
  actual_sha256="$(sha256sum "${ARCHIVE_PATH}" | awk '{print tolower($1)}')"
  if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
    rm -f "${ARCHIVE_PATH}"
    echo "SHA-256 mismatch for ${ARCHIVE_NAME}: expected ${expected_sha256}, got ${actual_sha256}" >&2
    exit 1
  fi
  echo "Verified SHA-256: ${actual_sha256}"
fi

tar -xf "${ARCHIVE_PATH}" -C "${DEST_DIR}"
rm -f "${ARCHIVE_PATH}"
echo "Extracted frida-core-devkit ${VERSION} (${TARGET}) to ${DEST_DIR}"
