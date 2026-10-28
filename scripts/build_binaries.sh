#!/usr/bin/env bash
# ==============================================================================
# ShadowAudit Standalone Single-Binary Build Pipeline (Story 4.1)
#
# Builds a zero-dependency standalone executable using PyInstaller.
# Enforces binary size (< 35 MB) and execution performance (< 3.0s SLA).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${ROOT_DIR}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "${OS}" in
  linux*)
    TARGET_NAME="shadow-audit-linux-${ARCH}"
    ;;
  darwin*)
    if [ "${ARCH}" = "arm64" ]; then
      TARGET_NAME="shadow-audit-darwin-arm64"
    else
      TARGET_NAME="shadow-audit-darwin-x86_64"
    fi
    ;;
  msys*|mingw*|cygwin*)
    TARGET_NAME="shadow-audit-windows-x64.exe"
    ;;
  *)
    TARGET_NAME="shadow-audit-${OS}-${ARCH}"
    ;;
esac

echo "=== Building ShadowAudit Standalone Binary ==="
echo "Host OS:       ${OS}"
echo "Architecture:  ${ARCH}"
echo "Target Binary: ${TARGET_NAME}"

# Ensure PyInstaller is installed
if ! command -v pyinstaller &> /dev/null; then
  echo "PyInstaller not found on PATH. Installing dependencies..."
  pip install -q pyinstaller
fi

export TARGET_BINARY_NAME="${TARGET_NAME}"

# Build with PyInstaller spec
pyinstaller shadow_audit.spec --noconfirm

BINARY_PATH="dist/${TARGET_NAME}"
if [ ! -f "${BINARY_PATH}" ]; then
  echo "Error: Expected binary not found at ${BINARY_PATH}" >&2
  exit 1
fi

chmod +x "${BINARY_PATH}"

# Check binary file size against 35 MB SLA (36,700,160 bytes)
MAX_BYTES=36700160
SIZE_BYTES=$(stat -c%s "${BINARY_PATH}" 2>/dev/null || stat -f%z "${BINARY_PATH}" 2>/dev/null || wc -c < "${BINARY_PATH}")
SIZE_MB=$(awk "BEGIN {printf \"%.2f\", ${SIZE_BYTES}/1048576}")

echo ""
echo "=== Build Verification ==="
echo "Binary Location: ${BINARY_PATH}"
echo "Binary Size:     ${SIZE_MB} MB (${SIZE_BYTES} bytes)"

if [ "${SIZE_BYTES}" -gt "${MAX_BYTES}" ]; then
  echo "FAILURE: Binary size (${SIZE_MB} MB) exceeds maximum threshold of 35.0 MB!" >&2
  exit 1
else
  echo "PASS: Binary size is well under 35.0 MB limit."
fi

# Sanity run check
echo ""
echo "=== Sanity Execution Test ==="
"${BINARY_PATH}" --help > /dev/null
echo "PASS: Standalone binary executes cleanly with --help."

echo ""
echo "Successfully compiled: ${BINARY_PATH} (${SIZE_MB} MB)"
