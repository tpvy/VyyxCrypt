#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "============================================================"
echo "  VYYXCRYPT GATE 3B — WEB WASM BUILD & ASSET SYNC PIPELINE"
echo "============================================================"

# 1. Ensure wasm32-unknown-unknown target is installed
echo "[1/5] Checking rustup target wasm32-unknown-unknown..."
if ! rustup target list --installed | grep -qx "wasm32-unknown-unknown"; then
    echo "  -> Installing wasm32-unknown-unknown..."
    rustup target add wasm32-unknown-unknown
else
    echo "  -> Target wasm32-unknown-unknown already installed."
fi

# 2. Resolve Cargo.lock and extract exact wasm-bindgen version
echo "[2/5] Resolving exact wasm-bindgen version from Cargo.lock..."
cargo metadata --format-version 1 > /dev/null
WASM_BINDGEN_VER="$(python3 -c '
import json, subprocess
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1"]).decode())
for pkg in meta["packages"]:
    if pkg["name"] == "wasm-bindgen":
        print(pkg["version"])
        break
')"

if [[ -z "$WASM_BINDGEN_VER" ]]; then
    echo "ERROR: Could not resolve wasm-bindgen version from Cargo metadata" >&2
    exit 1
fi
echo "  -> Locked wasm-bindgen crate version: ${WASM_BINDGEN_VER}"

CURRENT_WB_VER=""
if command -v wasm-bindgen >/dev/null 2>&1; then
    CURRENT_WB_VER="$(wasm-bindgen --version | awk '{print $2}')"
fi

if [[ "$CURRENT_WB_VER" != "$WASM_BINDGEN_VER" ]]; then
    echo "  -> Installing wasm-bindgen-cli v${WASM_BINDGEN_VER}..."
    mkdir -p "$HOME/.cargo/bin"
    ARCH="$(uname -m)"
    OS="$(uname -s)"
    INSTALLED_PREBUILT=0
    if [[ "$OS" == "Linux" && "$ARCH" == "x86_64" ]]; then
        TARBALL_URL="https://github.com/rustwasm/wasm-bindgen/releases/download/${WASM_BINDGEN_VER}/wasm-bindgen-${WASM_BINDGEN_VER}-x86_64-unknown-linux-musl.tar.gz"
        TMP_DIR="$(mktemp -d)"
        if curl -fsSL "$TARBALL_URL" -o "$TMP_DIR/wb.tar.gz" 2>/dev/null; then
            tar -xzf "$TMP_DIR/wb.tar.gz" -C "$TMP_DIR"
            cp "$TMP_DIR/wasm-bindgen-${WASM_BINDGEN_VER}-x86_64-unknown-linux-musl/wasm-bindgen" "$HOME/.cargo/bin/wasm-bindgen"
            chmod +x "$HOME/.cargo/bin/wasm-bindgen"
            INSTALLED_PREBUILT=1
        fi
        rm -rf "$TMP_DIR"
    fi
    if [[ "$INSTALLED_PREBUILT" -eq 0 ]]; then
        cargo install -f wasm-bindgen-cli --version "$WASM_BINDGEN_VER"
    fi
fi
echo "  -> Active CLI: $(wasm-bindgen --version)"

# 3. Build vyyxcrypt-wasm for wasm32-unknown-unknown (--release)
echo "[3/5] Building vyyxcrypt-wasm (wasm32-unknown-unknown --release)..."
cargo build --target wasm32-unknown-unknown --release -p vyyxcrypt-wasm

WASM_RAW="target/wasm32-unknown-unknown/release/vyyxcrypt_wasm.wasm"
echo "  -> Raw WASM built: $(ls -lh "$WASM_RAW" | awk '{print $5, $9}')"

# 4. Run wasm-bindgen --target web into apps/web/pkg
echo "[4/5] Running wasm-bindgen --target web -> apps/web/pkg..."
rm -rf apps/web/pkg
mkdir -p apps/web/pkg
wasm-bindgen --target web --out-dir apps/web/pkg "$WASM_RAW"

WASM_BG="apps/web/pkg/vyyxcrypt_wasm_bg.wasm"
echo "  -> Generated Web WASM bundle: $(ls -lh "$WASM_BG" | awk '{print $5, $9}')"

# 5. Sync offline Model Pack (.vxc) and Lazy CyberChef assets into apps/web/
echo "[5/5] Syncing offline assets (packs/*.vxc & web-cyberchef/)..."
mkdir -p apps/web/packs
cp -f packs/lang-vi-en-ngram-v1.vxc apps/web/packs/lang-vi-en-ngram-v1.vxc
if [[ -f packs/vyyx-ai-small-v1.vxc ]]; then
    cp -f packs/vyyx-ai-small-v1.vxc apps/web/packs/vyyx-ai-small-v1.vxc
fi
if [[ -f packs/vic-1.1.1.vxc ]]; then
    cp -f packs/vic-1.1.1.vxc apps/web/packs/vic-1.1.1.vxc
fi

rm -rf apps/web/web-cyberchef
cp -r web-cyberchef apps/web/web-cyberchef

echo "============================================================"
echo "  WEB WASM BUILD COMPLETE"
echo "  - WASM binary : $(ls -lh "$WASM_BG" | awk '{print $5}') ($WASM_BG)"
echo "  - JS bindings : apps/web/pkg/vyyxcrypt_wasm.js"
echo "  - Sample pack : apps/web/packs/lang-vi-en-ngram-v1.vxc"
if [[ -f apps/web/packs/vic-1.1.1.vxc ]]; then
    echo "  - Vic AI pack : $(ls -lh apps/web/packs/vic-1.1.1.vxc | awk '{print $5}') (apps/web/packs/vic-1.1.1.vxc)"
fi
if [[ -f apps/web/packs/vyyx-ai-small-v1.vxc ]]; then
    echo "  - Legacy pack : $(ls -lh apps/web/packs/vyyx-ai-small-v1.vxc | awk '{print $5}') (apps/web/packs/vyyx-ai-small-v1.vxc)"
fi
echo "  - CyberChef   : apps/web/web-cyberchef/{index.html,LICENSE,NOTICE}"
echo "============================================================"
