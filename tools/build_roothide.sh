#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.cargo/bin:$PATH"
export THEOS="${THEOS:-$HOME/theos}"
export LD_LIBRARY_PATH="$HOME/.local/lib:${LD_LIBRARY_PATH:-}"

echo "[1/5] Verifying DSC offset extractor self-test..."
python3 tools/extract_dsc_offsets.py --selftest

echo "[2/5] Running Rust no_std/host unit tests..."
cargo test --manifest-path crates/shield-core/Cargo.toml

echo "[3/5] Building universal (arm64 + arm64e) Rust no_std staticlib..."
if ! command -v rustup >/dev/null 2>&1; then
  echo "ERROR: 'rustup' not found in PATH."
  exit 1
fi
if ! rustup toolchain list | grep -q '^nightly'; then
  echo "ERROR: Rust nightly toolchain is required for -Z build-std=core on arm64e-apple-ios."
  exit 1
fi

export RUSTFLAGS="--remap-path-prefix=${HOME}=/build --remap-path-prefix=${ROOT_DIR}=/src ${RUSTFLAGS:-}"
cargo +nightly build -Z build-std=core --release --target aarch64-apple-ios \
  --manifest-path crates/shield-core/Cargo.toml
cargo +nightly build -Z build-std=core --release --target arm64e-apple-ios \
  --manifest-path crates/shield-core/Cargo.toml

UNIV_DIR="crates/shield-core/target/universal-ios/release"
mkdir -p "$UNIV_DIR"
LIPO_BIN="${THEOS}/toolchain/linux/iphone/bin/lipo"
if [[ ! -x "$LIPO_BIN" ]]; then
  LIPO_BIN="$(command -v llvm-lipo || command -v lipo)"
fi
"$LIPO_BIN" -create \
  crates/shield-core/target/aarch64-apple-ios/release/libshield_core.a \
  crates/shield-core/target/arm64e-apple-ios/release/libshield_core.a \
  -output "$UNIV_DIR/libshield_core.a"
ls -lh "$UNIV_DIR/libshield_core.a"

echo "[4/5] Packaging RootHide .deb via Theos..."
if [[ ! -d "${THEOS}" ]]; then
  echo "ERROR: THEOS directory does not exist at ${THEOS}."
  exit 1
fi

make clean
make package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=roothide

echo "[5/5] Built packages:"
ls -lh packages/
