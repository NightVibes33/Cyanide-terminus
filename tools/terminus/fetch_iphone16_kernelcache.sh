#!/usr/bin/env bash
# Download and extract the exact iPhone 16 / iOS 27.0.1 kernelcache.
#
# The script deliberately pins the device, build, Apple CDN URL, and IPSW
# digest. It is an input-acquisition step for static inspection; it does not
# enable or invoke Cyanide's kernel/RPC consumers.

set -euo pipefail

EXPECTED_DEVICE="iPhone17,3"
EXPECTED_OS_VERSION="27.0.1"
EXPECTED_BUILD="24A446"
EXPECTED_IPSW_NAME="${EXPECTED_DEVICE}_${EXPECTED_OS_VERSION}_${EXPECTED_BUILD}_Restore.ipsw"
EXPECTED_IPSW_URL="https://updates.cdn-apple.com/2026FallFCS/38dca0ee-bb5d-4132-ad13-62d57bcd6d32/iPhone17%2C3_27.0.1_24A446_Restore.ipsw"
EXPECTED_IPSW_SHA256="fc87bb9da8c03d0154d87531950f4a170195f6663ee5208653fa7a26bafb9469"

DEVICE="${DEVICE:-$EXPECTED_DEVICE}"
OS_VERSION="${OS_VERSION:-$EXPECTED_OS_VERSION}"
BUILD="${BUILD:-$EXPECTED_BUILD}"
IPSW_NAME="${IPSW_NAME:-$EXPECTED_IPSW_NAME}"
IPSW_URL="${IPSW_URL:-$EXPECTED_IPSW_URL}"
IPSW_SHA256="${IPSW_SHA256:-$EXPECTED_IPSW_SHA256}"
IPSW_TOOL="${IPSW_TOOL:-ipsw}"

if [[ "$DEVICE" != "$EXPECTED_DEVICE" || "$OS_VERSION" != "$EXPECTED_OS_VERSION" || "$BUILD" != "$EXPECTED_BUILD" ]]; then
    echo "error: this runner is pinned to $EXPECTED_DEVICE / $EXPECTED_OS_VERSION / $EXPECTED_BUILD" >&2
    exit 2
fi

if [[ "$IPSW_NAME" != "$EXPECTED_IPSW_NAME" || "$IPSW_URL" != "$EXPECTED_IPSW_URL" || "$IPSW_SHA256" != "$EXPECTED_IPSW_SHA256" ]]; then
    echo "error: refusing an unpinned IPSW input" >&2
    exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT/build/iphone17,3-24a446}"
IPSW_DIR="${IPSW_DIR:-$OUT_DIR/input}"
EXTRACT_DIR="${EXTRACT_DIR:-$OUT_DIR/extracted}"
IPSW_PATH="$IPSW_DIR/$IPSW_NAME"

mkdir -p "$IPSW_DIR" "$OUT_DIR"

if [[ -f "$IPSW_PATH" ]]; then
    echo "==> using existing IPSW: $IPSW_PATH"
else
    echo "==> downloading $IPSW_NAME from Apple CDN"
    curl --fail --location --retry 4 --retry-all-errors --continue-at - \
        "$IPSW_URL" --output "$IPSW_PATH"
fi

echo "$IPSW_SHA256  $IPSW_PATH" | sha256sum --check --status || {
    echo "error: IPSW SHA-256 mismatch; refusing to extract it" >&2
    exit 1
}

if ! command -v "$IPSW_TOOL" >/dev/null 2>&1; then
    echo "error: ipsw CLI not found: $IPSW_TOOL" >&2
    exit 1
fi

echo "==> ipsw tool"
"$IPSW_TOOL" version

case "$EXTRACT_DIR" in
    "$OUT_DIR"/*) ;;
    *)
        echo "error: EXTRACT_DIR must remain below OUT_DIR" >&2
        exit 2
        ;;
esac

rm -rf -- "$EXTRACT_DIR"
mkdir -p "$EXTRACT_DIR"

echo "==> extracting kernelcache"
"$IPSW_TOOL" extract --kernel --output "$EXTRACT_DIR" "$IPSW_PATH"

mapfile -t KERNELS < <(find "$EXTRACT_DIR" -type f \( -iname 'kernelcache*' -o -iname '*kernel*.decompressed' \) -print | sort)
mapfile -t RELEASE_KERNELS < <(find "$EXTRACT_DIR" -type f -iname 'kernelcache.release*' -print | sort)
if (( ${#RELEASE_KERNELS[@]} == 1 )); then
    # Some restore images also contain a research kernelcache. The release
    # image is the one that matches a normal iPhone 16 boot target.
    KERNELS=("${RELEASE_KERNELS[0]}")
fi
if (( ${#KERNELS[@]} == 0 )); then
    echo "error: ipsw did not produce a kernelcache under $EXTRACT_DIR" >&2
    exit 1
fi
if (( ${#KERNELS[@]} > 1 )); then
    echo "error: more than one kernelcache was extracted:" >&2
    printf '  %s\n' "${KERNELS[@]}" >&2
    exit 1
fi

KERNELCACHE_PATH="${KERNELS[0]}"
KERNELCACHE_SHA256="$(sha256sum "$KERNELCACHE_PATH" | awk '{print $1}')"

echo "IPSW_PATH=$IPSW_PATH"
echo "KERNELCACHE_PATH=$KERNELCACHE_PATH"
echo "KERNELCACHE_SHA256=$KERNELCACHE_SHA256"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
        echo "ipsw_path=$IPSW_PATH"
        echo "kernelcache_path=$KERNELCACHE_PATH"
        echo "kernelcache_sha256=$KERNELCACHE_SHA256"
    } >> "$GITHUB_OUTPUT"
fi
