#!/usr/bin/env bash
# Build clean production Web deployment bundle into dist/deploy/
# Optional flags:
#   --separate-plugins  Export core Web + WASM to dist/deploy/ and models/plugins to dist/plugins-server/
#   --rebuild-wasm      Force rebuilding WASM & syncing assets via ./scripts/build_web.sh first
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SEPARATE_PLUGINS=0
REBUILD_WASM=0

for arg in "$@"; do
  case "$arg" in
    --separate-plugins)
      SEPARATE_PLUGINS=1
      ;;
    --rebuild-wasm)
      REBUILD_WASM=1
      ;;
    -h|--help)
      echo "Usage: ./scripts/build_deploy.sh [--separate-plugins] [--rebuild-wasm]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $arg" >&2
      echo "Usage: ./scripts/build_deploy.sh [--separate-plugins] [--rebuild-wasm]" >&2
      exit 1
      ;;
  esac
done

SRC_WEB="apps/web"
DEPLOY_DIR="dist/deploy"
PLUGINS_SERVER_DIR="dist/plugins-server"

if [[ "$REBUILD_WASM" -eq 1 ]] || \
   [[ ! -f "$SRC_WEB/pkg/vyyxcrypt_wasm_bg.wasm" ]] || \
   [[ ! -f "$SRC_WEB/pkg/vyyxcrypt_wasm.js" ]] || \
   [[ ! -f "$SRC_WEB/packs/vic-1.1.1.vxc" ]] || \
   [[ ! -f "$SRC_WEB/web-cyberchef/LICENSE" ]]; then
  echo "=== [0/4] Preparing Web WASM assets via ./scripts/build_web.sh ==="
  ./scripts/build_web.sh
fi

echo "============================================================"
if [[ "$SEPARATE_PLUGINS" -eq 1 ]]; then
  echo "  VYYXCRYPT CLEAN DEPLOY BUILD (SPLIT: dist/deploy + dist/plugins-server)"
else
  echo "  VYYXCRYPT CLEAN DEPLOY BUILD (UNIFIED: dist/deploy)"
fi
echo "============================================================"

# 1. Clean wipe output directories
echo "[1/4] Cleaning output directories..."
rm -rf "$DEPLOY_DIR" "$PLUGINS_SERVER_DIR"
mkdir -p "$DEPLOY_DIR/pkg"

# 2. Copy & sanitize core Web + WASM production files
echo "[2/4] Packaging clean Web Core + WASM into ${DEPLOY_DIR}/..."

python3 - "$SRC_WEB" "$DEPLOY_DIR" <<'PY'
import pathlib
import re
import shutil
import sys

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])


def strip_html_comments(html_text: str) -> str:
    # Remove standalone comment lines first to avoid leaving blank gaps, preserving <!DOCTYPE html>
    cleaned = re.sub(r"^[ \t]*<!--[\s\S]*?-->[ \t]*\r?\n?", "", html_text, flags=re.MULTILINE)
    cleaned = re.sub(r"<!--[\s\S]*?-->", "", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned


def strip_leading_dev_comments(code_text: str) -> str:
    # Strip only leading // or /* ... */ comment blocks at byte offset 0 before first code token
    return re.sub(r"^(?:\s*(?://[^\n]*\n|/\*[\s\S]*?\*/\s*\n?))+", "", code_text, count=1)


# Core HTML (strip all <!-- ... --> comments, keep <!DOCTYPE html>)
index_src = (src / "index.html").read_text(encoding="utf-8")
index_out = strip_html_comments(index_src)
if "<!--" in index_out:
    raise SystemExit("ERROR: HTML comment remained in dist/deploy/index.html")
(dst / "index.html").write_text(index_out, encoding="utf-8")

# Core CSS & JS (strip leading file-header dev comments only; preserve exact code semantics)
for rel_name in ("styles.css", "app.js", "worker.js"):
    raw = (src / rel_name).read_text(encoding="utf-8")
    (dst / rel_name).write_text(strip_leading_dev_comments(raw), encoding="utf-8")

# WASM runtime (strictly vyyxcrypt_wasm.js + vyyxcrypt_wasm_bg.wasm only)
wasm_js_raw = (src / "pkg" / "vyyxcrypt_wasm.js").read_text(encoding="utf-8")
(dst / "pkg" / "vyyxcrypt_wasm.js").write_text(
    strip_leading_dev_comments(wasm_js_raw), encoding="utf-8"
)
shutil.copy2(src / "pkg" / "vyyxcrypt_wasm_bg.wasm", dst / "pkg" / "vyyxcrypt_wasm_bg.wasm")

# Optional icons / branding / PWA manifest if present
for optional_file in (
    "favicon.jpg",
    "favicon.svg",
    "favicon.ico",
    "paypal-qr.svg",
    "manifest.webmanifest",
    "site.webmanifest",
):
    cand = src / optional_file
    if cand.is_file():
        shutil.copy2(cand, dst / optional_file)

if (src / "assets" / "donate-qr.png").is_file():
    (dst / "assets").mkdir(parents=True, exist_ok=True)
    shutil.copy2(src / "assets" / "donate-qr.png", dst / "assets" / "donate-qr.png")

# Lazy CyberChef Offline shell + mandatory Apache-2.0 LICENSE & NOTICE
cc_src = src / "web-cyberchef"
if cc_src.is_dir():
    cc_dst = dst / "web-cyberchef"
    cc_dst.mkdir(parents=True, exist_ok=True)
    cc_html = strip_html_comments((cc_src / "index.html").read_text(encoding="utf-8"))
    (cc_dst / "index.html").write_text(cc_html, encoding="utf-8")
    for legal_name in ("LICENSE", "NOTICE"):
        shutil.copy2(cc_src / legal_name, cc_dst / legal_name)
PY

# 3. Package verified Vic-1.1.1 model pack & server plugins (unified or split)
if [[ "$SEPARATE_PLUGINS" -eq 1 ]]; then
  echo "[3/4] Exporting Vic-1.1.1 & plugins to ${PLUGINS_SERVER_DIR}/ (--separate-plugins)..."
  mkdir -p "$PLUGINS_SERVER_DIR/packs" "$PLUGINS_SERVER_DIR/plugins"
  cp -p "$SRC_WEB/plugins/manifest.json" "$PLUGINS_SERVER_DIR/manifest.json"
  cp -p "$SRC_WEB/packs/vic-1.1.1.vxc" "$PLUGINS_SERVER_DIR/packs/vic-1.1.1.vxc"
  cp -p "$SRC_WEB/plugins/deep-decoder.js" "$PLUGINS_SERVER_DIR/plugins/deep-decoder.js"
  cp -p "$SRC_WEB/plugins/exif-forensics.js" "$PLUGINS_SERVER_DIR/plugins/exif-forensics.js"
else
  echo "[3/4] Packaging Vic-1.1.1 & plugins into ${DEPLOY_DIR}/{packs,plugins}/..."
  mkdir -p "$DEPLOY_DIR/packs" "$DEPLOY_DIR/plugins"
  cp -p "$SRC_WEB/plugins/manifest.json" "$DEPLOY_DIR/plugins/manifest.json"
  cp -p "$SRC_WEB/packs/vic-1.1.1.vxc" "$DEPLOY_DIR/packs/vic-1.1.1.vxc"
  cp -p "$SRC_WEB/plugins/deep-decoder.js" "$DEPLOY_DIR/plugins/deep-decoder.js"
  cp -p "$SRC_WEB/plugins/exif-forensics.js" "$DEPLOY_DIR/plugins/exif-forensics.js"
fi

# 4. Syntax check + Forbidden artifact check + Full SHA-256 verification against manifest.json
echo "[4/4] Auditing syntax, clean file whitelist, and SHA-256 integrity..."

node --check "$DEPLOY_DIR/app.js"
node --check "$DEPLOY_DIR/worker.js"
node --check "$DEPLOY_DIR/pkg/vyyxcrypt_wasm.js"
if [[ "$SEPARATE_PLUGINS" -eq 1 ]]; then
  node --check "$PLUGINS_SERVER_DIR/plugins/deep-decoder.js"
  node --check "$PLUGINS_SERVER_DIR/plugins/exif-forensics.js"
else
  node --check "$DEPLOY_DIR/plugins/deep-decoder.js"
  node --check "$DEPLOY_DIR/plugins/exif-forensics.js"
fi

python3 - "$DEPLOY_DIR" "$PLUGINS_SERVER_DIR" "$SEPARATE_PLUGINS" <<'PY'
import hashlib
import json
import pathlib
import sys

deploy_dir = pathlib.Path(sys.argv[1])
server_dir = pathlib.Path(sys.argv[2])
separate = sys.argv[3] == "1"

FORBIDDEN_SUFFIXES = (".md", ".d.ts", ".map")
FORBIDDEN_NAMES = {
    "package.json",
    ".gitignore",
    "README.md",
    "ai-studio.js",
    "lang-vi-en-ngram-v1.vxc",
    "vyyx-ai-small-v1.vxc",
}


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


roots_to_scan = [deploy_dir] + ([server_dir] if separate else [])
all_hashes = {}

for root in roots_to_scan:
    if not root.is_dir():
        raise SystemExit(f"ERROR: Missing expected directory: {root}")
    for file_path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = file_path.relative_to(root.parent).as_posix()
        if file_path.name in FORBIDDEN_NAMES or file_path.name.endswith(FORBIDDEN_SUFFIXES):
            raise SystemExit(f"ERROR: Forbidden dev file found in bundle: {rel}")
        all_hashes[rel] = (file_path.stat().st_size, sha256_file(file_path))

# Verify 0 HTML comments in index.html
index_text = (deploy_dir / "index.html").read_text(encoding="utf-8")
if "<!--" in index_text:
    raise SystemExit("ERROR: HTML comment marker '<!--' found in dist/deploy/index.html")
if not index_text.lstrip().lower().startswith("<!doctype html>"):
    raise SystemExit("ERROR: Missing <!DOCTYPE html> in dist/deploy/index.html")

if separate:
    if (deploy_dir / "packs").exists() or (deploy_dir / "plugins").exists():
        raise SystemExit("ERROR: --separate-plugins must not leave packs/ or plugins/ inside dist/deploy/")
    manifest_path = server_dir / "manifest.json"
    asset_base = server_dir
else:
    manifest_path = deploy_dir / "plugins" / "manifest.json"
    asset_base = deploy_dir

if not manifest_path.is_file():
    raise SystemExit(f"ERROR: Missing manifest.json at {manifest_path}")

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
verified_targets = set()

for item in manifest.get("models", []):
    item_id = item.get("id", "<unknown-model>")
    rel_url = str(item.get("url", "")).lstrip("./")
    target = asset_base / rel_url
    if not target.is_file():
        raise SystemExit(f"ERROR: Manifest model '{item_id}' missing file: {target}")
    actual_sha = sha256_file(target)
    expected_sha = str(item.get("sha256", "")).strip().lower()
    actual_size = target.stat().st_size
    expected_size = item.get("size_bytes")
    if actual_sha != expected_sha:
        raise SystemExit(
            f"ERROR: SHA-256 mismatch for model '{item_id}' ({target}):\n"
            f"  expected: {expected_sha}\n"
            f"  actual  : {actual_sha}"
        )
    if expected_size is not None and int(expected_size) != actual_size:
        raise SystemExit(
            f"ERROR: size_bytes mismatch for model '{item_id}': expected {expected_size}, got {actual_size}"
        )
    verified_targets.add(target.resolve())

for item in manifest.get("plugins", []):
    item_id = item.get("id", "<unknown-plugin>")
    rel_entry = str(item.get("entry", "")).lstrip("./")
    target = asset_base / rel_entry
    if not target.is_file():
        raise SystemExit(f"ERROR: Manifest plugin '{item_id}' missing file: {target}")
    actual_sha = sha256_file(target)
    expected_sha = str(item.get("sha256", "")).strip().lower()
    actual_size = target.stat().st_size
    expected_size = item.get("size_bytes")
    if actual_sha != expected_sha:
        raise SystemExit(
            f"ERROR: SHA-256 mismatch for plugin '{item_id}' ({target}):\n"
            f"  expected: {expected_sha}\n"
            f"  actual  : {actual_sha}"
        )
    if expected_size is not None and int(expected_size) != actual_size:
        raise SystemExit(
            f"ERROR: size_bytes mismatch for plugin '{item_id}': expected {expected_size}, got {actual_size}"
        )
    verified_targets.add(target.resolve())

# Ensure no unlisted files exist inside packs/ or plugins/
for sub in ("packs", "plugins"):
    sub_dir = asset_base / sub
    if not sub_dir.is_dir():
        continue
    for f in sorted(p for p in sub_dir.rglob("*") if p.is_file()):
        if f.resolve() == manifest_path.resolve():
            continue
        if f.resolve() not in verified_targets:
            raise SystemExit(f"ERROR: Unlisted file in {sub}/ not tracked by manifest.json: {f}")

print("  -> SHA-256 Manifest Verification: PASS (100% match)")
for rel, (sz, digest) in sorted(all_hashes.items()):
    print(f"     {digest}  {sz:>8d} B  dist/{rel}")
PY

echo "============================================================"
echo "  CLEAN DEPLOY BUNDLE READY (EXIT CODE 0)"
echo "============================================================"
