# VyyxCrypt (Web & CLI)

<p align="center">
  <a href="#english">English</a> · <a href="#tiếng-việt">Tiếng Việt</a>
</p>

<p align="center">
  <a href="https://vyyxcrypt.pages.dev/">Live Web (Cloudflare Pages)</a> ·
  <a href="https://vyyxcrypt.phuongvy.xyz">Own web live (Cloudflare Pages)</a> ·
  <a href="https://tpvy.github.io/VyyxCrypt/">Mirror (GitHub Pages)</a> ·
  <a href="https://github.com/tpvy/VyyxCrypt/">Repository</a>
</p>

---

## English

**VyyxCrypt** is a fast, offline-first encoding/decoding and steganography toolkit written in **Rust** (`#![forbid(unsafe_code)]`) for both **Web (WebAssembly)** and **CLI**.

### Features

- **Rust Core Engine:** 60 built-in codecs with zero `unsafe` code and deterministic decoding.
- **Smart Detection Modes:** `Pure` (direct decode), `Scan` (extract embedded payloads from containers such as HTML), and `Auto`.
- **Deep Decode:** Multi-layer recursive beam search with live progress tracking and `Target Aim` pattern matching.
- **Offline AI Scorer (`Vic-1.1.1`):** Optional local model pack verified with **Ed25519** signatures to rank candidates and prune noise.
- **Hidden Keys & Sneaky Bits:** Inspect, sanitize, encode, and decode invisible Unicode (`unicode_tags`, `variation_selectors`, `zero_width`, and `sneaky_bits` using UTF-8 MSB-first `U+2062` / `U+2064`) with an interactive X-ray viewer.
- **Modular Web UI:** Offline-first interface with `Auto`, `Codec` (61 entries incl. Sneaky Bits), `Recipe`, `AI`, `Packs`, `Hidden Keys`, and `About` tabs, VI/EN localization, and SHA-256 verified optional plugins (`DeepDecoder`, `EXIF Forensics`).

### Repository Structure

```text
.
├── core/           # Rust decoding/encoding engine & scoring logic
├── cli/            # Command-line interface (`vxc`)
├── wasm/           # WebAssembly bindings for the browser
├── apps/web/       # Static Web UI and verified plugins
├── packs/          # Offline model/language packs (`.vxc`)
├── scripts/        # Build and verification scripts
├── docs/fixtures/  # Sample test fixtures
└── web-cyberchef/  # Third-party reference assets (Apache-2.0)
```

### Quick Start

#### CLI
```bash
cargo build --release -p vyyxcrypt-cli
./target/release/vxc --help
```

#### Web (WASM)
Requires `wasm-pack` and Node.js:
```bash
./scripts/build_web.sh
node scripts/verify_web_wasm.mjs
./scripts/build_deploy.sh
```
Serve `dist/deploy/` with any local static file server (for example: `python3 -m http.server -d dist/deploy`).

### Contact & Support

- **Discord:** `fangwei281`
- **PayPal:** [paypal.me/PhVy3667](https://paypal.me/PhVy3667)

---

## Tiếng Việt

**VyyxCrypt** là công cụ mã hóa/giải mã và ẩn tin (steganography) chạy **offline-first**, viết bằng **Rust** (`#![forbid(unsafe_code)]`), hỗ trợ cả **Web (WebAssembly)** và **CLI**.

### Tính năng chính

- **Lõi Rust an toàn:** 60 codec tích hợp sẵn, không sử dụng mã `unsafe`, giải mã ổn định và tốc độ cao.
- **Chế độ nhận diện linh hoạt:** `Thuần` (giải trực tiếp), `Tìm` (bóc tách payload ẩn trong văn bản/HTML), và `Auto`.
- **Deep Decode:** Tìm kiếm giải mã đa tầng theo cây với tiến trình trực tiếp và hỗ trợ lọc mục tiêu `Target Aim`.
- **Chấm điểm AI offline (`Vic-1.1.1`):** Gói mô hình cục bộ tùy chọn, xác thực chữ ký **Ed25519**, giúp xếp hạng kết quả chính xác và loại bỏ nhánh rác.
- **Hidden Keys & Sneaky Bits:** Quét X-ray, lọc sạch, mã hóa và giải mã ký tự Unicode ẩn (`unicode_tags`, `variation_selectors`, `zero_width`, và `sneaky_bits` chuẩn UTF-8 MSB-first `U+2062` / `U+2064`).
- **Giao diện Web mô-đun:** Chạy hoàn toàn trên trình duyệt với các tab `Auto`, `Codec` (61 mục gồm Sneaky Bits), `Recipe`, `AI`, `Packs`, `Hidden Keys`, `About`; hỗ trợ song ngữ VI/EN và plugin tùy chọn xác thực **SHA-256** (`DeepDecoder`, `EXIF Forensics`).

### Cấu trúc thư mục

```text
.
├── core/           # Lõi giải mã/mã hóa và chấm điểm bằng Rust
├── cli/            # Ứng dụng dòng lệnh (`vxc`)
├── wasm/           # Binding WebAssembly cho trình duyệt
├── apps/web/       # Giao diện Web tĩnh và các plugin
├── packs/          # Gói mô hình / ngôn ngữ offline (`.vxc`)
├── scripts/        # Script build và kiểm chứng
├── docs/fixtures/  # Dữ liệu mẫu kiểm thử
└── web-cyberchef/  # Tài nguyên tham chiếu bên thứ ba (Apache-2.0)
```

### Hướng dẫn chạy nhanh

#### CLI
```bash
cargo build --release -p vyyxcrypt-cli
./target/release/vxc --help
```

#### Web (WASM)
Yêu cầu đã cài `wasm-pack` và Node.js:
```bash
./scripts/build_web.sh
node scripts/verify_web_wasm.mjs
./scripts/build_deploy.sh
```
Chạy thư mục `dist/deploy/` bằng bất kỳ static server nào (ví dụ: `python3 -m http.server -d dist/deploy`).

### Liên hệ & Ủng hộ

- **Discord:** `fangwei281`
- **PayPal:** [paypal.me/PhVy3667](https://paypal.me/PhVy3667)
