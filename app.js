export const ABOUT_CONFIG = {
  repoUrl: 'https://github.com/tpvy/VyyxCrypt/',
  paypalUrl: 'https://paypal.me/PhVy3667',
  authorBioUrl: 'https://phuongvy.xyz',
  feedbackUrl: 'https://phuongvy.xyz/question/',
  discordUsername: 'fangwei281',
};

// ==========================================
// CẤU HÌNH QUYÊN GÓP (DONATE QR)
// ==========================================
export const DONATE_CONFIG = {
  qrImage: './assets/donate-qr.png',
  bankName: 'SACOMBANK',
  accountNumber: '366736673667',
  accountName: 'TA PHUONG VY',
  transferContent: '',
};

const CORE_TABS = [
  { id: 'auto', labelVi: 'Auto', labelEn: 'Auto', locked: true },
  { id: 'codec', labelVi: 'Codec', labelEn: 'Codec', locked: false },
  { id: 'recipe', labelVi: 'Recipe', labelEn: 'Recipe', locked: false },
  { id: 'hidden', labelVi: 'Hidden Keys', labelEn: 'Hidden Keys', locked: false },
  { id: 'ai', labelVi: 'AI', labelEn: 'AI', locked: false },
  { id: 'packs', labelVi: 'Packs', labelEn: 'Packs', locked: true },
  { id: 'about', labelVi: 'About', labelEn: 'About', locked: false },
];

const CODEC_CATALOG = [
  { id: 'base64', name: 'Base64 Standard', cat: 'base' },
  { id: 'base64_url', name: 'Base64 URL-Safe', cat: 'base' },
  { id: 'base64_nopad', name: 'Base64 Unpadded', cat: 'base' },
  { id: 'base64_mime', name: 'Base64 MIME', cat: 'base' },
  { id: 'base32', name: 'Base32 RFC 4648', cat: 'base' },
  { id: 'base32_hex', name: 'Base32 Hex', cat: 'base' },
  { id: 'base32_crockford', name: 'Base32 Crockford', cat: 'base' },
  { id: 'base58_btc', name: 'Base58 Bitcoin', cat: 'base' },
  { id: 'hex', name: 'Hexadecimal', cat: 'base' },
  { id: 'base85', name: 'Base85 RFC 1924', cat: 'base' },
  { id: 'base85_ascii85', name: 'Ascii85', cat: 'base' },
  { id: 'base85_z85', name: 'ZeroMQ Z85', cat: 'base' },
  { id: 'base62', name: 'Base62', cat: 'base' },
  { id: 'base45', name: 'Base45', cat: 'base' },
  { id: 'binary_str', name: 'Binary String', cat: 'base' },
  { id: 'octal_str', name: 'Octal String', cat: 'base' },
  { id: 'decimal_ascii', name: 'Decimal ASCII', cat: 'base' },
  { id: 'url_percent', name: 'URL Percent', cat: 'text' },
  { id: 'url_form', name: 'URL Form', cat: 'text' },
  { id: 'html_entity', name: 'HTML Entities', cat: 'text' },
  { id: 'unicode_escape', name: 'Unicode Escape', cat: 'text' },
  { id: 'hex_escape', name: 'Hex Escape', cat: 'text' },
  { id: 'octal_escape', name: 'Octal Escape', cat: 'text' },
  { id: 'quoted_printable', name: 'Quoted-Printable', cat: 'text' },
  { id: 'punycode', name: 'Punycode IDNA', cat: 'text' },
  { id: 'morse', name: 'Morse', cat: 'text' },
  { id: 'nato_phonetic', name: 'NATO Phonetic', cat: 'text' },
  { id: 'a1z26', name: 'A1Z26', cat: 'text' },
  { id: 'reverse_bytes', name: 'Reverse Bytes', cat: 'text' },
  { id: 'reverse_chars', name: 'Reverse Chars', cat: 'text' },
  { id: 'plain', name: 'Plain Identity', cat: 'text' },
  { id: 'rot13', name: 'ROT13', cat: 'classic' },
  { id: 'rot47', name: 'ROT47', cat: 'classic' },
  { id: 'rot5', name: 'ROT5', cat: 'classic' },
  { id: 'rot18', name: 'ROT18', cat: 'classic' },
  { id: 'atbash', name: 'Atbash', cat: 'classic' },
  { id: 'caesar', name: 'Caesar Shift', cat: 'classic' },
  { id: 'caesar_auto', name: 'Caesar Auto', cat: 'classic' },
  { id: 'vigenere', name: 'Vigenere', cat: 'classic' },
  { id: 'rail_fence', name: 'Rail Fence', cat: 'classic' },
  { id: 'bacon', name: 'Baconian', cat: 'classic' },
  { id: 'polybius', name: 'Polybius', cat: 'classic' },
  { id: 'affine', name: 'Affine', cat: 'classic' },
  { id: 'xor_key', name: 'Repeating-Key XOR', cat: 'classic' },
  { id: 'xor_1byte', name: 'Single-Byte XOR', cat: 'classic' },
  { id: 'xor_single_byte_auto', name: 'Single-Byte XOR Auto', cat: 'classic' },
  { id: 'bit_not', name: 'Bitwise NOT', cat: 'classic' },
  { id: 'gzip', name: 'Gzip', cat: 'structured' },
  { id: 'zlib', name: 'Zlib', cat: 'structured' },
  { id: 'raw_deflate', name: 'Raw DEFLATE', cat: 'structured' },
  { id: 'jwt_unpack', name: 'JWT Unpack', cat: 'structured' },
  { id: 'json_string_unescape', name: 'JSON String', cat: 'structured' },
  { id: 'json_pretty', name: 'JSON Pretty', cat: 'structured' },
  { id: 'pem_extract_der', name: 'PEM / DER', cat: 'structured' },
  { id: 'uuencode', name: 'UUEncode', cat: 'structured' },
  { id: 'hex_dump_parse', name: 'Hexdump Parse', cat: 'structured' },
  { id: 'data_uri_unpack', name: 'Data URI', cat: 'structured' },
  { id: 'unicode_tags', name: 'Unicode Tags', cat: 'stego' },
  { id: 'variation_selectors', name: 'Variation Selectors', cat: 'stego' },
  { id: 'zero_width', name: 'Zero-Width', cat: 'stego' },
  { id: 'sneaky_bits', name: 'Sneaky Bits', cat: 'stego' },
];

const I18N = {
  vi: {
    settings: 'Cài đặt',
    navConfigTitle: 'Thanh điều hướng',
    lockedTab: 'Cố định',
    shownTab: 'Hiện',
    hiddenTab: 'Ẩn',
    close: 'Đóng',
    language: 'Ngôn ngữ',
    btnScale: 'Tỉ lệ nút',
    fontScale: 'Tỉ lệ chữ',
    resetScale: 'Đặt lại mặc định',
    paste: 'Dán',
    clear: 'Xóa',
    swap: 'Đảo',
    results: 'Kết quả',
    modePure: 'Thuần',
    modeScan: 'Tìm',
    sanitizeBtn: 'Lọc sạch',
    extractHiddenBtn: 'Tách mã ẩn',
    sanitizedInput: (n) => `Đã lọc ${n} ký tự ẩn`,
    extractedHiddenToPure: (op) => `Đã tách lớp ${op} sang chế độ Thuần`,
    noDecodableHidden: 'Không tách được payload ẩn hợp lệ',
    deepBeams: 'Số cây',
    deepLayers: 'Số tầng',
    runDeepSession: 'Chạy Deep',
    stopDeepSession: 'Dừng',
    showPruned: 'Nhánh cắt',
    showPrunedCount: (n) => `Nhánh cắt (${n})`,
    vicNotLoadedChip: 'Chưa tải Vic-1.1.1',
    vicLoadedChip: 'Vic-1.1.1 ✓',
    foundTerminals: 'Đích đã tìm thấy',
    noTerminalsYet: 'Chưa có đích',
    deepIdleHint: 'Bấm Chạy Deep',
    deepRunningLayer: (d, max) => `Tầng ${d}/${max}...`,
    deepDoneBadge: (ms) => `Hoàn tất · ${ms} ms`,
    deepStoppedBadge: 'Đã dừng',
    layerTitle: (d) => `Tầng ${d}`,
    statExpanded: (n) => `Mở rộng ${n}`,
    statKept: (n) => `Giữ lại ${n}`,
    statVicPruned: (n) => `Vic loại ${n}`,
    statJunkPruned: (n) => `Loại ${n}`,
    statTerminals: (n) => `Đích ${n}`,
    openInRecipe: 'Mở trong Recipe',
    openedRecipe: 'Đã mở trong Recipe',
    copyTop1: 'Copy Top-1',
    copyFinal: 'Copy cuối',
    copyFull: 'Copy toàn văn',
    useInput: 'Dùng Input',
    custom: 'Tùy chỉnh',
    hideZero: 'Ẩn 0%',
    desc: 'Giảm',
    asc: 'Tăng',
    catAllCount: (n) => `Tất cả (${n})`,
    clearPipeline: 'Xóa chuỗi',
    steps: 'Các bước',
    pushInput: 'Đẩy Input',
    enable: 'Bật',
    disable: 'Tắt',
    dropPack: 'Chọn hoặc kéo thả file .vxc',
    inputPlaceholder: 'Nhập hoặc dán dữ liệu...',
    targetPlaceholder: 'Mẫu đích (mỗi dòng 1 mẫu)...',
    targetPatternCount: (n) => `${n} mẫu`,
    filterCodec: 'Lọc codec...',
    filterStep: 'Lọc bước...',
    empty: 'Trống',
    noSteps: 'Chưa có bước nào',
    hiddenUnit: 'ẩn',
    up: '↑',
    down: '↓',
    remove: 'Bỏ',
    enterKey: 'Nhập Key',
    enterShift: 'Nhập Shift',
    enterRails: 'Nhập Rails',
    enterAB: 'Nhập a, b',
    keyPlaceholder: 'Nhập Key...',
    carrierPlaceholder: 'Văn bản bọc ngoài...',
    carrierCharPlaceholder: 'Ký tự bọc ngoài...',
    invPositionLabel: 'Vị trí chèn',
    invPosEnd: 'Cuối',
    invPosStart: 'Đầu',
    invPosAfterFirst: 'Sau ký tự đầu',
    invPosSpread: 'Rải đều',
    copied: 'Đã copy',
    copiedChars: (n) => `Đã copy (${n} ký tự)`,
    copiedBytes: (n) => `Đã copy (${n} B)`,
    copiedHidden: (c, b) => `Đã copy (${c} ẩn · ${b} B)`,
    copiedTop1: 'Đã copy Top-1',
    copiedFinal: 'Đã copy kết quả cuối',
    copiedStep: (i) => `Đã copy bước #${i}`,
    nothingToCopy: 'Không có nội dung để copy',
    copyFailed: 'Không thể copy',
    pasted: 'Đã dán',
    pastedChars: (n) => `Đã dán (${n} ký tự)`,
    clipboardEmpty: 'Clipboard trống',
    pasteManualHint: 'Nhấn Ctrl+V / Cmd+V để dán',
    syncOn: 'Sync: Bật',
    syncOff: 'Sync: Tắt',
    pushedInput: 'Đã đẩy Input',
    packRejected: 'Xác thực .vxc thất bại',
    packLoaded: (id) => `Đã nạp ${id}`,
    packUnloaded: 'Đã gỡ model .vxc',
    needParamForStep: (hint, idx, op) => `${hint} cho bước #${idx} (${op})`,
    settingsReset: 'Đã đặt lại mặc định',
    aiNotLoaded: 'Chưa tải',
    aiEd25519Valid: 'Ed25519 hợp lệ',
    aiTask1: 'Phân loại codec Nhóm B mơ hồ (Hex/Base/Caesar/XOR)',
    aiTask2: 'Lọc nhánh rác trung gian cho Deep Decode',
    aiTask3: 'Chấm độ đọc được văn bản Tiếng Việt & Tiếng Anh',
    aiDownloadActivate: 'Tải & Kích hoạt Vic-1.1.1',
    aiDownloading: 'Đang tải...',
    aiCacheOffline: 'Cache offline',
    aiLoadLocalVxc: 'Nạp .vxc từ máy',
    aiApplyToggleOn: 'Fast & Deep: Đang bật',
    aiApplyToggleOff: 'Fast & Deep: Đã tắt',
    aiUnloadModel: 'Gỡ model',
    aiReviewTitle: 'Soi đối chiếu',
    fromAuto: 'Từ Auto',
    runCompare: 'Soi đối chiếu',
    comparing: 'Đang chạy...',
    heuristicCard: 'Heuristic thuần',
    vicCard: 'Vic-1.1.1',
    deltaLabel: 'Δ%',
    compareNoInput: 'Nhập dữ liệu cần đối chiếu',
    pulledAuto: 'Đã lấy từ Auto',
    autoEmpty: 'Auto đang trống',
    applyUrl: 'Nạp',
    resetUrl: 'Mặc định',
    manifestLoaded: 'Đã nạp manifest máy chủ',
    manifestLoadFailed: 'Không tải được manifest máy chủ',
    sha256Mismatch: (id) => `Sai mã băm SHA-256 cho ${id} — đã từ chối nạp`,
    unexpectedHtmlFallback: (id) => `Lỗi URL / 404 cho ${id} (máy chủ trả về text/html)`,
    httpFetchStatusError: (id, status) => `Lỗi HTTP ${status} khi tải ${id}`,
    sha256Verified: 'SHA-256 ✓',
    checkUpdates: 'Kiểm tra cập nhật',
    pluginInstall: 'Tải về',
    pluginUpdate: 'Cập nhật',
    pluginUninstall: 'Gỡ',
    pluginStatusNotInstalled: 'Chưa tải',
    pluginStatusEnabled: 'Đang bật',
    pluginStatusDisabled: 'Đã tắt',
    pluginStatusUpdate: (v) => `Có bản v${v}`,
    pluginInstalled: (name) => `Đã tải & bật ${name}`,
    pluginUpdated: (name, v) => `Đã cập nhật ${name} v${v}`,
    pluginUninstalled: (name) => `Đã gỡ ${name}`,
    pluginUpToDate: 'Đã mới nhất',
    pluginUpdatesFound: (n) => `Có ${n} bản cập nhật`,
    pluginLoadError: 'Lỗi tải plugin',
    pluginManifestEmpty: 'Trống',
    dropImage: 'Chọn hoặc kéo thả ảnh (JPEG / PNG / GIF / WebP)',
    exifUrlPlaceholder: 'URL ảnh...',
    fetchUrl: 'Tải URL',
    exifFieldsTitle: 'Trường Metadata & EOF',
    exifNoFields: 'Không tìm thấy metadata hoặc EOF.',
    exifSendAuto: 'Đẩy sang Auto',
    exifSentAuto: 'Đã đẩy sang Auto',
    exifCorsHint: 'Bị chặn CORS — hãy tải ảnh về máy rồi kéo thả vào khung trên.',
    exifInvalidUrl: 'URL không hợp lệ',
    exifFetching: 'Đang tải...',
    navAbout: 'About',
    aboutDesc: 'Tự động phân tích & giải mã đa tầng.',
    statOffline: 'Chạy hoàn toàn tại trình duyệt',
    statRust: 'Hiệu năng cao, 0 unsafe',
    statCodecs: 'Base, Classic, Text, Struct, Stego',
    statTelemetry: 'Không lưu vết hay gửi dữ liệu',
    linkRepoTitle: 'GitHub Repository',
    linkRepoSub: 'github.com/tpvy/VyyxCrypt',
    linkBioTitle: 'About me (mybio)',
    linkBioSub: 'phuongvy.xyz',
    linkFeedbackTitle: 'Send Feedback',
    linkFeedbackSub: 'phuongvy.xyz/question',
    linkDiscordSub: 'fangwei281 · Copy',
    linkPaypalTitle: 'PayPal',
    linkPaypalSub: 'paypal.me/PhVy3667',
    donateTabPaypal: 'PayPal',
    donateTabVnBank: 'VN Banking',
    copyAccountNumber: 'Copy STK',
    donateTitle: 'Ủng hộ dự án',
    donateBank: 'Ngân hàng',
    donateAccountName: 'Chủ tài khoản',
    donateAccountNumber: 'Số tài khoản',
    donateContent: 'Nội dung',
    copy: 'Copy',
    hiddenTabTitle: 'Hidden Keys',
    hiddenModeXray: 'Quét & X-ray',
    hiddenPayloadLabel: 'Payload',
    hiddenInputLabelDecode: 'Văn bản chứa mã ẩn',
    hiddenCarrierLabel: 'Văn bản vỏ bọc (tùy chọn)',
    sendToAutoPure: '→ Auto (Thuần)',
    sentToAutoPure: 'Đã gửi payload sang Auto (Thuần)',
    nothingToSend: 'Không có payload hợp lệ để gửi',
    sneakyErrEmpty: 'Không tìm thấy ký tự Sneaky Bits (U+2062 / U+2064)',
    sneakyErrOddBits: (n) => `Lỗi Sneaky Bits: số bit lẻ (${n} bit, không chia hết cho 8)`,
    sneakyErrUtf8: 'Lỗi Sneaky Bits: dữ liệu UTF-8 không hợp lệ',
    info: {
      sync: 'Đồng bộ Input giữa Auto, Codec và Recipe.',
      scanMode: 'Thuần: giải nguyên khối 1 mạch. Tìm: bóc các cụm mã ẩn trong HTML/JSON/Header/Log kèm nhãn nguồn.',
      xray: 'Đánh dấu vị trí từng ký tự ẩn (Tags, Variation Selectors, Zero-Width, Sneaky Bits, BOM). Lọc sạch giữ chữ ngoài; Tách mã ẩn giải lớp ẩn sang chế độ Thuần.',
      hiddenTab: 'Nhúng, giải mã và soi X-ray ký tự ẩn (Unicode Tags, Variation Selectors, Zero-Width, Sneaky Bits).',
      target: 'Tối đa 12 mẫu đích (mỗi dòng 1 mẫu, OR). Ghim nhánh khớp lên Top-1 và kích hoạt Crib Attack.',
      rank: 'Ứng viên xếp theo độ tin cậy: xanh >=85%, vàng 50-84%, cam 20-49%, đỏ <20%.',
      deepMode: 'Fast: giải tức thì ~1-2ms. Deep: duyệt Beam rộng từng tầng qua WasmDeepSession kèm cổng lọc toán học & Vic-1.1.1.',
      hidezero: 'Ẩn nhánh dưới 0.5% (giữ nhánh khớp Target Aim).',
      stego: '61 codec hai chiều chạy 100% offline trên Rust WASM.',
      recipe: 'Ghép chuỗi biến đổi tuần tự từ trên xuống.',
      aiModel: 'Tải theo yêu cầu model Vic-1.1.1 (.vxc ký Ed25519), không chiếm RAM khi mới mở trang.',
      aiCompare: 'Chạy 2 lượt sạch trên Worker (Heuristic thuần vs Vic-1.1.1) rồi khôi phục nguyên trạng thái.',
      packs: 'Tải model .vxc từ máy chủ (kiểm SHA-256 + chữ ký Ed25519) hoặc nạp file từ máy.',
      plugins: 'Tải plugin từ máy chủ có kiểm tra toàn vẹn SHA-256 bằng Web Crypto trước khi nạp.',
      exif: 'Đọc JPEG EXIF/GPS/COM/XMP, PNG tEXt/iTXt/zTXt và dữ liệu sau EOF offline.',
    },
  },
  en: {
    settings: 'Settings',
    navConfigTitle: 'Navigation Bar',
    lockedTab: 'Locked',
    shownTab: 'Visible',
    hiddenTab: 'Hidden',
    close: 'Close',
    language: 'Language',
    btnScale: 'Button Scale',
    fontScale: 'Font Scale',
    resetScale: 'Reset Default',
    paste: 'Paste',
    clear: 'Clear',
    swap: 'Swap',
    results: 'Results',
    modePure: 'Pure',
    modeScan: 'Scan',
    sanitizeBtn: 'Sanitize',
    extractHiddenBtn: 'Extract Hidden',
    sanitizedInput: (n) => `Stripped ${n} hidden chars`,
    extractedHiddenToPure: (op) => `Extracted ${op} payload in Pure mode`,
    noDecodableHidden: 'No decodable hidden payload found',
    deepBeams: 'Beams',
    deepLayers: 'Layers',
    runDeepSession: 'Run Deep',
    stopDeepSession: 'Stop',
    showPruned: 'Pruned',
    showPrunedCount: (n) => `Pruned (${n})`,
    vicNotLoadedChip: 'Vic-1.1.1 not loaded',
    vicLoadedChip: 'Vic-1.1.1 ✓',
    foundTerminals: 'Found Destinations',
    noTerminalsYet: 'No destinations yet',
    deepIdleHint: 'Click Run Deep',
    deepRunningLayer: (d, max) => `Layer ${d}/${max}...`,
    deepDoneBadge: (ms) => `Done · ${ms} ms`,
    deepStoppedBadge: 'Stopped',
    layerTitle: (d) => `Layer ${d}`,
    statExpanded: (n) => `Exp ${n}`,
    statKept: (n) => `Kept ${n}`,
    statVicPruned: (n) => `Vic pruned ${n}`,
    statJunkPruned: (n) => `Pruned ${n}`,
    statTerminals: (n) => `Hits ${n}`,
    openInRecipe: 'Open in Recipe',
    openedRecipe: 'Opened in Recipe',
    copyTop1: 'Copy Top-1',
    copyFinal: 'Copy Final',
    copyFull: 'Copy Full',
    useInput: 'Use as Input',
    custom: 'Custom',
    hideZero: 'Hide 0%',
    desc: 'Desc',
    asc: 'Asc',
    catAllCount: (n) => `All (${n})`,
    clearPipeline: 'Clear Steps',
    steps: 'Steps',
    pushInput: 'Push Input',
    enable: 'Enable',
    disable: 'Disable',
    dropPack: 'Select or drop a .vxc file',
    inputPlaceholder: 'Enter or paste data...',
    targetPlaceholder: 'Target patterns (one per line)...',
    targetPatternCount: (n) => `${n} patterns`,
    filterCodec: 'Filter codecs...',
    filterStep: 'Filter steps...',
    empty: 'Empty',
    noSteps: 'No steps added',
    hiddenUnit: 'hidden',
    up: '↑',
    down: '↓',
    remove: 'Del',
    enterKey: 'Enter Key',
    enterShift: 'Enter Shift',
    enterRails: 'Enter Rails',
    enterAB: 'Enter a, b',
    keyPlaceholder: 'Enter Key...',
    carrierPlaceholder: 'Carrier text...',
    carrierCharPlaceholder: 'Carrier char...',
    invPositionLabel: 'Insert position',
    invPosEnd: 'End',
    invPosStart: 'Start',
    invPosAfterFirst: 'After 1st char',
    invPosSpread: 'Spread',
    copied: 'Copied',
    copiedChars: (n) => `Copied (${n} chars)`,
    copiedBytes: (n) => `Copied (${n} B)`,
    copiedHidden: (c, b) => `Copied (${c} hidden · ${b} B)`,
    copiedTop1: 'Copied Top-1',
    copiedFinal: 'Copied final output',
    copiedStep: (i) => `Copied step #${i}`,
    nothingToCopy: 'Nothing to copy',
    copyFailed: 'Copy failed',
    pasted: 'Pasted',
    pastedChars: (n) => `Pasted (${n} chars)`,
    clipboardEmpty: 'Clipboard is empty',
    pasteManualHint: 'Press Ctrl+V / Cmd+V to paste',
    syncOn: 'Sync: ON',
    syncOff: 'Sync: OFF',
    pushedInput: 'Pushed Input',
    packRejected: '.vxc verification failed',
    packLoaded: (id) => `Loaded ${id}`,
    packUnloaded: 'Unloaded .vxc model',
    needParamForStep: (hint, idx, op) => `${hint} for step #${idx} (${op})`,
    settingsReset: 'Reset to default',
    aiNotLoaded: 'Not loaded',
    aiEd25519Valid: 'Ed25519 Verified',
    aiTask1: 'Disambiguate ambiguous Group B codecs (Hex/Base/Caesar/XOR)',
    aiTask2: 'Prune wrong-decode intermediate branches in Deep Decode',
    aiTask3: 'Score Vietnamese & English natural readability',
    aiDownloadActivate: 'Download & Activate Vic-1.1.1',
    aiDownloading: 'Downloading...',
    aiCacheOffline: 'Offline cache',
    aiLoadLocalVxc: 'Load local .vxc',
    aiApplyToggleOn: 'Fast & Deep: ON',
    aiApplyToggleOff: 'Fast & Deep: OFF',
    aiUnloadModel: 'Unload model',
    aiReviewTitle: 'Review & Compare',
    fromAuto: 'From Auto',
    runCompare: 'Run Compare',
    comparing: 'Running...',
    heuristicCard: 'Pure Heuristic',
    vicCard: 'Vic-1.1.1',
    deltaLabel: 'Δ%',
    compareNoInput: 'Enter input to compare',
    pulledAuto: 'Loaded from Auto',
    autoEmpty: 'Auto input is empty',
    applyUrl: 'Load',
    resetUrl: 'Default',
    manifestLoaded: 'Loaded server manifest',
    manifestLoadFailed: 'Failed to fetch server manifest',
    sha256Mismatch: (id) => `SHA-256 mismatch for ${id} — rejected`,
    unexpectedHtmlFallback: (id) => `URL / 404 error for ${id} (server returned text/html)`,
    httpFetchStatusError: (id, status) => `HTTP ${status} while fetching ${id}`,
    sha256Verified: 'SHA-256 ✓',
    checkUpdates: 'Check Updates',
    pluginInstall: 'Download',
    pluginUpdate: 'Update',
    pluginUninstall: 'Uninstall',
    pluginStatusNotInstalled: 'Not downloaded',
    pluginStatusEnabled: 'Enabled',
    pluginStatusDisabled: 'Disabled',
    pluginStatusUpdate: (v) => `v${v} available`,
    pluginInstalled: (name) => `Downloaded & enabled ${name}`,
    pluginUpdated: (name, v) => `Updated ${name} to v${v}`,
    pluginUninstalled: (name) => `Uninstalled ${name}`,
    pluginUpToDate: 'All up to date',
    pluginUpdatesFound: (n) => `${n} update(s) available`,
    pluginLoadError: 'Plugin load error',
    pluginManifestEmpty: 'Empty',
    dropImage: 'Select or drop an image (JPEG / PNG / GIF / WebP)',
    exifUrlPlaceholder: 'Image URL...',
    fetchUrl: 'Fetch URL',
    exifFieldsTitle: 'Metadata & EOF Fields',
    exifNoFields: 'No metadata or EOF payload found.',
    exifSendAuto: 'Send to Auto',
    exifSentAuto: 'Sent to Auto',
    exifCorsHint: 'Blocked by CORS — download the image locally and drop it above.',
    exifInvalidUrl: 'Invalid URL',
    exifFetching: 'Fetching...',
    navAbout: 'About',
    aboutDesc: 'Automated multi-layer cipher analysis & decoder.',
    statOffline: 'Runs 100% in browser',
    statRust: 'High throughput, 0 unsafe',
    statCodecs: 'Base, Classic, Text, Struct, Stego',
    statTelemetry: 'Zero tracking or telemetry',
    linkRepoTitle: 'GitHub Repository',
    linkRepoSub: 'github.com/tpvy/VyyxCrypt',
    linkBioTitle: 'About me (mybio)',
    linkBioSub: 'phuongvy.xyz',
    linkFeedbackTitle: 'Send Feedback',
    linkFeedbackSub: 'phuongvy.xyz/question',
    linkDiscordSub: 'fangwei281 · Copy',
    linkPaypalTitle: 'PayPal',
    linkPaypalSub: 'paypal.me/PhVy3667',
    donateTabPaypal: 'PayPal',
    donateTabVnBank: 'VN Banking',
    copyAccountNumber: 'Copy Acc',
    donateTitle: 'Support the Project',
    donateBank: 'Bank',
    donateAccountName: 'Account Name',
    donateAccountNumber: 'Account Number',
    donateContent: 'Message',
    copy: 'Copy',
    hiddenTabTitle: 'Hidden Keys',
    hiddenModeXray: 'Scan & X-ray',
    hiddenPayloadLabel: 'Payload',
    hiddenInputLabelDecode: 'Text with hidden payload',
    hiddenCarrierLabel: 'Carrier text (optional)',
    sendToAutoPure: '→ Auto (Pure)',
    sentToAutoPure: 'Sent payload to Auto (Pure)',
    nothingToSend: 'No valid payload to send',
    sneakyErrEmpty: 'No Sneaky Bits characters found (U+2062 / U+2064)',
    sneakyErrOddBits: (n) => `Sneaky Bits error: odd bit count (${n} bits, not a multiple of 8)`,
    sneakyErrUtf8: 'Sneaky Bits error: invalid UTF-8 sequence',
    info: {
      sync: 'Sync Input across Auto, Codec, and Recipe tabs.',
      scanMode: 'Pure: decode whole input monolithically. Scan: extract hidden clusters from HTML/JSON/Header/Log with source badges.',
      xray: 'Marks invisible Unicode chars (Tags, Variation Selectors, Zero-Width, Sneaky Bits, BOM). Sanitize keeps outer text; Extract Hidden decodes hidden layer in Pure mode.',
      hiddenTab: 'Encode, decode, and X-ray invisible Unicode (Unicode Tags, Variation Selectors, Zero-Width, Sneaky Bits).',
      target: 'Up to 12 target patterns (one per line, OR). Pins matches to Top-1 and triggers Crib Attack.',
      rank: 'Candidates ranked by confidence: green >=85%, yellow 50-84%, orange 20-49%, red <20%.',
      deepMode: 'Fast: ~1-2ms instant decode. Deep: step-by-step wide Beam search via WasmDeepSession with math gate & Vic-1.1.1.',
      hidezero: 'Hides branches below 0.5% confidence (preserves Target Aim hits).',
      stego: '61 bidirectional codecs running 100% offline in Rust WASM.',
      recipe: 'Chain sequential transform steps from top to bottom.',
      aiModel: 'On-demand Ed25519-signed Vic-1.1.1 (.vxc) model; zero RAM used on initial load.',
      aiCompare: 'Runs 2 clean Worker passes (Pure Heuristic vs Vic-1.1.1) and restores original state.',
      packs: 'Download server .vxc models (SHA-256 + Ed25519 verified) or load local .vxc files.',
      plugins: 'Download server plugins with Web Crypto SHA-256 verification before dynamic import.',
      exif: 'Inspect JPEG EXIF/GPS/COM/XMP, PNG tEXt/iTXt/zTXt, and trailing EOF bytes offline.',
    },
  },
};

const RECIPE_PARAM_SCHEMA = {
  xor_key: {
    hintKey: 'enterKey',
    fields: [{ key: 'key', type: 'text', placeholderKey: 'keyPlaceholder' }],
  },
  xor_1byte: {
    hintKey: 'enterKey',
    fields: [{ key: 'key', type: 'text', placeholder: '0..255 / 0xNN' }],
  },
  caesar: {
    hintKey: 'enterShift',
    fields: [{ key: 'shift', type: 'number', min: 1, max: 25, placeholder: 'Shift 1..25' }],
  },
  vigenere: {
    hintKey: 'enterKey',
    fields: [{ key: 'key', type: 'text', placeholder: 'Key A-Za-z...' }],
  },
  rail_fence: {
    hintKey: 'enterRails',
    fields: [{ key: 'rails', type: 'number', min: 2, max: 64, placeholder: 'Rails 2..64' }],
  },
  affine: {
    hintKey: 'enterAB',
    fields: [
      { key: 'a', type: 'number', placeholder: 'a (coprime 26)' },
      { key: 'b', type: 'number', placeholder: 'b (0..25)' },
    ],
  },
};

const SETTINGS_STORAGE_KEY = 'vxc_settings_v2';
const NAV_STORAGE_KEY = 'vxc_nav_config_v1';
const PLUGINS_STORAGE_KEY = 'vxc_plugins_v2';
const DEFAULT_MANIFEST_URL = './plugins/manifest.json';
const MODEL_CACHE_NAME = 'vxc-models-cache-v1';
const VIC_PACK_ID = 'vic-1.1.1';
const VIC_DEFAULT_SHA256 = 'db4be53da9a9765203b6497434df72c59d49a31359e0931f7b1344ef7a450730';
const MAX_TARGET_PATTERNS = 12;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });
const fatalDecoder = new TextDecoder('utf-8', { fatal: true });

const state = {
  activeTab: 'auto',
  inputSync: true,
  settings: {
    lang: 'vi',
    btnScale: 100,
    fontScale: 100,
    cacheModelsOffline: false,
  },
  nav: {
    order: CORE_TABS.map((c) => c.id),
    hidden: [],
  },
  tabInputs: {
    auto: '',
    codec: '',
    recipe: '',
  },
  auto: {
    decodeMode: 'pure', // 'pure' | 'scan'
    speedMode: 'fast', // 'fast' | 'deep'
    xrayOpen: false,
    maxDepth: 5,
    minConfPct: 0,
    customDepth: false,
    targetPattern: '',
    targetCaseSensitive: false,
    viewMode: 'list',
    hideZero: false,
    sortKey: 'conf',
    sortDesc: true,
    rankExpanded: false,
    lastResponse: null,
    deep: {
      beamWidth: 20,
      maxDepth: 6,
      showPruned: false,
      running: false,
      sessionId: null,
      statusBadge: '',
      sourceInputText: '',
      sourceInputBytes: null,
      layers: [],
      terminals: [],
      nodeById: new Map(),
      finalResponse: null,
    },
  },
  codec: {
    selectedId: 'base64',
    mode: 'encode',
    category: 'all',
    search: '',
    params: {
      carrier: '',
      position: 'end',
      wrap_tags: true,
      preset: 'zwsp',
      shift: 3,
      key: '',
      byteKey: 42,
      rails: 3,
      a: 5,
      b: 8,
    },
  },
  recipe: {
    filter: '',
    steps: [],
    focusStepIdx: -1,
  },
  hidden: {
    mode: 'encode',
    tech: 'sneaky_bits',
    position: 'end',
    wrap_tags: true,
    zwPreset: 'zwsp',
    carrier: '',
    input: '',
    lastValidOutput: '',
    lastError: '',
    lastExtracted: '',
    lastExtractedOp: '',
  },
  about: {
    donateTab: 'paypal',
  },
  ai: {
    downloadingVic: false,
    comparing: false,
    reviewInput: '',
    compareResult: null,
  },
  packs: {
    serverModels: [],
    activePacksMemory: new Map(),
    packCatalog: new Map(),
    activeScorer: 'heuristic_v1',
    activeRanker: 'heuristic_v1',
  },
  plugins: {
    manifestUrl: DEFAULT_MANIFEST_URL,
    manifest: [],
    records: {},
    lastCheckedAt: null,
    controllers: new Map(),
  },
};

function t(key, ...args) {
  const dict = I18N[state.settings.lang] || I18N.vi;
  const val = dict[key] !== undefined ? dict[key] : I18N.vi[key];
  return typeof val === 'function' ? val(...args) : val;
}

// ============================================================================
// Safe DOM Construction Helpers (Zero HTML string injection — XSS Proof)
// ============================================================================

function domEl(tag, className = '', text = undefined) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function renderEmptyBox(container, message) {
  if (!container) return;
  container.replaceChildren(domEl('div', 'empty-state', message));
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatByteSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

// ============================================================================
// Web Crypto SHA-256 Integrity Verification & Strict URL Resolution
// ============================================================================

export async function computeSha256Hex(inputBytes) {
  const bytes =
    inputBytes instanceof Uint8Array
      ? inputBytes
      : new Uint8Array(inputBytes || []);
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle || typeof subtle.digest !== 'function') {
    throw new Error('Web Crypto subtle.digest is unavailable');
  }
  const digestBuf = await subtle.digest('SHA-256', bytes);
  const hashArr = new Uint8Array(digestBuf);
  let hex = '';
  for (let i = 0; i < hashArr.length; i++) {
    hex += hashArr[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function getPageBaseHref() {
  return typeof window !== 'undefined' && window.location && window.location.href
    ? window.location.href
    : 'http://localhost/';
}

export function resolveManifestFetchUrl(rawManifestUrl = undefined) {
  const raw = String(rawManifestUrl ?? state.plugins.manifestUrl ?? DEFAULT_MANIFEST_URL).trim();
  if (!raw) throw new Error(t('exifInvalidUrl'));
  let parsed = null;
  try {
    parsed = new URL(raw, getPageBaseHref());
  } catch (_) {
    throw new Error(t('exifInvalidUrl'));
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(t('exifInvalidUrl'));
  }
  return parsed.href;
}

export function resolveFromManifestUrl(relOrAbsUrl, overrideManifestUrl = undefined) {
  const raw = String(relOrAbsUrl || '').trim();
  if (!raw) throw new Error(t('exifInvalidUrl'));
  const manifestHref = resolveManifestFetchUrl(overrideManifestUrl);
  const manifestUrlObj = new URL(manifestHref);

  let resolved = null;
  try {
    if (
      manifestUrlObj.pathname.endsWith('/plugins/manifest.json') &&
      /^(?:\.\/)?(?:plugins|packs)\//.test(raw)
    ) {
      const rootBase = new URL('..', manifestUrlObj);
      resolved = new URL(raw.replace(/^\.\//, ''), rootBase);
    } else {
      resolved = new URL(raw, manifestUrlObj);
    }
  } catch (_) {
    throw new Error(t('exifInvalidUrl'));
  }

  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    throw new Error(t('exifInvalidUrl'));
  }
  return resolved.href;
}

export function buildHashVersionedUrl(resolvedUrl, expectedSha, extraBust = false) {
  const urlObj = new URL(resolvedUrl);
  const hashPrefix = String(expectedSha || '').trim().toLowerCase().slice(0, 12);
  if (hashPrefix) {
    urlObj.searchParams.set('v', hashPrefix);
  }
  if (extraBust) {
    urlObj.searchParams.set('t', String(Date.now()));
  }
  return urlObj.href;
}

function isHtmlContentType(resp) {
  const ct = String(resp?.headers?.get?.('content-type') || '').toLowerCase();
  return ct.includes('text/html') || ct.includes('application/xhtml+xml');
}

function looksLikeHtmlDocumentBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 5) return false;
  const head = decoder.decode(bytes.subarray(0, 96)).trimStart().toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html');
}

function assertNotHtmlFallback(resp, targetLabel, sampleBytes = undefined) {
  if (isHtmlContentType(resp) || (sampleBytes && looksLikeHtmlDocumentBytes(sampleBytes))) {
    throw new Error(t('unexpectedHtmlFallback', targetLabel));
  }
}

// ============================================================================
// WASM Web Worker Bridge + Streaming WasmDeepSession Handler
// ============================================================================

let worker = null;
let nextReqId = 1;
const pendingRequests = new Map();
const HARD_WORKER_TIMEOUT_MS = 8000;

function spawnWorker() {
  if (worker) {
    try {
      worker.terminate();
    } catch (_) {}
  }
  worker = new Worker('./worker.js', { type: 'module' });
  worker.onmessage = (e) => {
    const msg = e.data || {};
    if (msg.event) {
      handleWorkerStreamEvent(msg);
      return;
    }
    const { reqId, ok, data, error } = msg;
    const entry = pendingRequests.get(reqId);
    if (!entry) return;
    clearTimeout(entry.timer);
    pendingRequests.delete(reqId);
    if (ok) {
      entry.resolve(data);
    } else {
      entry.reject(new Error(error || 'Worker request failed'));
    }
  };
  worker.onerror = (err) => {
    console.error('WASM Worker error:', err);
  };
}

async function respawnWorkerAndRestorePacks() {
  for (const [, entry] of pendingRequests) {
    clearTimeout(entry.timer);
    entry.reject(new Error('Worker timed out and was respawned'));
  }
  pendingRequests.clear();
  state.auto.deep.running = false;
  state.auto.deep.sessionId = null;
  spawnWorker();
  await callWorker('init', {});
  for (const [, packBytes] of state.packs.activePacksMemory.entries()) {
    await callWorker('load_pack', { packBytes });
  }
}

function callWorker(action, payload = {}) {
  if (!worker) spawnWorker();
  const reqId = nextReqId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(async () => {
      pendingRequests.delete(reqId);
      await respawnWorkerAndRestorePacks();
      reject(new Error('Worker timeout; respawned and restored packs.'));
    }, HARD_WORKER_TIMEOUT_MS);

    pendingRequests.set(reqId, { resolve, reject, timer });
    worker.postMessage({ reqId, action, payload });
  });
}

// ============================================================================
// Invisible Character O(n) Scanner, Sneaky Bits Codec & X-ray Utilities
// ============================================================================

const SNEAKY_BIT_ZERO = '\u2062';
const SNEAKY_BIT_ONE = '\u2064';

const XRAY_BUCKET_LABELS = {
  unicode_tags: 'Unicode Tags',
  variation_selectors: 'Variation Selectors',
  zero_width: 'Zero-Width',
  sneaky_bits: 'Sneaky Bits',
  BOM: 'BOM',
};

function encodeSneakyBits(text, carrier = '', position = 'end') {
  const bytes = encoder.encode(String(text ?? ''));
  let hidden = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    for (let shift = 7; shift >= 0; shift--) {
      hidden += (b >> shift) & 1 ? SNEAKY_BIT_ONE : SNEAKY_BIT_ZERO;
    }
  }
  if (carrier) {
    return insertHiddenPayloadIntoCarrier(carrier, hidden, position, 'sneaky_bits', 'sneaky_bits');
  }
  return hidden;
}

function decodeSneakyBits(text) {
  const bits = [];
  for (const ch of String(text ?? '')) {
    const cp = ch.codePointAt(0);
    if (cp === 0x2062) bits.push(0);
    else if (cp === 0x2064) bits.push(1);
  }
  if (bits.length === 0) {
    return { ok: false, errorCode: 'empty', bitCount: 0, text: '' };
  }
  if (bits.length % 8 !== 0) {
    return { ok: false, errorCode: 'odd_bits', bitCount: bits.length, text: '' };
  }
  const bytes = new Uint8Array(bits.length / 8);
  for (let i = 0; i < bytes.length; i++) {
    let val = 0;
    const base = i * 8;
    for (let b = 0; b < 8; b++) {
      val = (val << 1) | bits[base + b];
    }
    bytes[i] = val;
  }
  try {
    const decoded = fatalDecoder.decode(bytes);
    return { ok: true, text: decoded, bytes, bitCount: bits.length };
  } catch (_) {
    return { ok: false, errorCode: 'invalid_utf8', bitCount: bits.length, bytes, text: '' };
  }
}

function formatSneakyDecodeError(res) {
  if (!res || res.ok) return '';
  if (res.errorCode === 'odd_bits') return t('sneakyErrOddBits', res.bitCount);
  if (res.errorCode === 'invalid_utf8') return t('sneakyErrUtf8');
  return t('sneakyErrEmpty');
}

function isInvisibleCodepoint(cp) {
  return (
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef) ||
    cp === 0x200b ||
    cp === 0x200c ||
    cp === 0x200d ||
    cp === 0x202c ||
    cp === 0x2060 ||
    cp === 0x2061 ||
    cp === 0x2062 ||
    cp === 0x2063 ||
    cp === 0x2064 ||
    cp === 0xfeff
  );
}

function analyzeInvisibleChars(str) {
  let count = 0;
  const buckets = {
    unicode_tags: 0,
    variation_selectors: 0,
    zero_width: 0,
    sneaky_bits: 0,
    BOM: 0,
  };
  const sampleHex = [];

  for (const ch of String(str || '')) {
    const cp = ch.codePointAt(0);
    if (!isInvisibleCodepoint(cp)) continue;
    count++;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      buckets.unicode_tags++;
    } else if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      buckets.variation_selectors++;
    } else if (cp === 0x2062 || cp === 0x2064) {
      buckets.sneaky_bits++;
    } else if (cp === 0xfeff) {
      buckets.BOM++;
    } else {
      buckets.zero_width++;
    }
    if (sampleHex.length < 6) {
      sampleHex.push('U+' + cp.toString(16).toUpperCase().padStart(4, '0'));
    }
  }
  const byteLen = encoder.encode(String(str || '')).length;
  return { count, byteLen, buckets, sampleHex };
}

function formatInvisibleCodepointTag(cp) {
  if (cp === 0xe0001) return '[TAG:BEGIN]';
  if (cp === 0xe007f) return '[TAG:END]';
  if (cp >= 0xe0020 && cp <= 0xe007e) {
    const ch = String.fromCharCode(cp - 0xe0000);
    return ch === ' ' ? '[TAG:SP]' : `[TAG:${ch}]`;
  }
  if (cp >= 0xe0000 && cp <= 0xe007f) {
    return `[TAG:${cp.toString(16).toUpperCase()}]`;
  }
  if (cp >= 0xfe00 && cp <= 0xfe0f) {
    return `[VS${cp - 0xfe00 + 1}]`;
  }
  if (cp >= 0xe0100 && cp <= 0xe01ef) {
    return `[VS:${cp.toString(16).toUpperCase()}]`;
  }
  if (cp === 0x2062) return '[SB:0]';
  if (cp === 0x2064) return '[SB:1]';
  if (cp === 0x200b) return '[ZWSP]';
  if (cp === 0x200c) return '[ZWNJ]';
  if (cp === 0x200d) return '[ZWJ]';
  if (cp === 0x202c) return '[PDF]';
  if (cp === 0x2060) return '[WJ]';
  if (cp === 0xfeff) return '[BOM]';
  return `[U+${cp.toString(16).toUpperCase().padStart(4, '0')}]`;
}

function sanitizeInvisibleString(str) {
  let removed = 0;
  let clean = '';
  for (const ch of String(str || '')) {
    const cp = ch.codePointAt(0);
    if (isInvisibleCodepoint(cp)) {
      removed++;
    } else {
      clean += ch;
    }
  }
  return { clean, removed };
}

function renderXrayInspector(text, statsWrap, box, precomputedStats = null) {
  if (!statsWrap || !box) return;
  const stats = precomputedStats || analyzeInvisibleChars(text);

  const statsFrag = document.createDocumentFragment();
  for (const [key, cnt] of Object.entries(stats.buckets)) {
    if (cnt > 0) {
      const label = XRAY_BUCKET_LABELS[key] || key;
      const cls = key === 'sneaky_bits' ? 'xray-stat-pill is-sb' : 'xray-stat-pill';
      statsFrag.appendChild(domEl('span', cls, `${label}: ${cnt}`));
    }
  }
  if (stats.count === 0) {
    statsFrag.appendChild(domEl('span', 'pill mono', `0 ${t('hiddenUnit')}`));
  }
  statsWrap.replaceChildren(statsFrag);

  if (!text) {
    box.replaceChildren(domEl('span', 'muted', t('empty')));
    return;
  }

  const frag = document.createDocumentFragment();
  let visibleBuffer = '';
  for (const ch of String(text)) {
    const cp = ch.codePointAt(0);
    if (isInvisibleCodepoint(cp)) {
      if (visibleBuffer) {
        frag.appendChild(document.createTextNode(visibleBuffer));
        visibleBuffer = '';
      }
      const isSb = cp === 0x2062 || cp === 0x2064;
      const chip = domEl('span', isSb ? 'xray-token xray-token-sb' : 'xray-token', formatInvisibleCodepointTag(cp));
      chip.title =
        cp === 0x2062
          ? 'U+2062 (Sneaky Bit 0)'
          : cp === 0x2064
            ? 'U+2064 (Sneaky Bit 1)'
            : `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
      frag.appendChild(chip);
    } else {
      visibleBuffer += ch;
    }
  }
  if (visibleBuffer) {
    frag.appendChild(document.createTextNode(visibleBuffer));
  }
  box.replaceChildren(frag);
}

function updateAutoHiddenLampAndXray(text) {
  const stats = analyzeInvisibleChars(text);
  const byteEl = document.getElementById('autoByteStat');
  if (byteEl) byteEl.textContent = `${stats.byteLen} B`;

  const lampBtn = document.getElementById('autoHiddenLampBtn');
  const lampTxt = document.getElementById('autoHiddenLampText');
  if (lampTxt) lampTxt.textContent = `${stats.count} ${t('hiddenUnit')}`;
  if (lampBtn) {
    lampBtn.classList.toggle('has-hidden', stats.count > 0);
    lampBtn.classList.toggle('open', state.auto.xrayOpen);
    lampBtn.setAttribute('aria-expanded', state.auto.xrayOpen ? 'true' : 'false');
  }

  const drawer = document.getElementById('autoXrayDrawer');
  if (drawer) {
    drawer.hidden = !state.auto.xrayOpen;
  }
  if (state.auto.xrayOpen) {
    renderAutoXrayDrawer(text, stats);
  }
  return stats;
}

function renderAutoXrayDrawer(text, precomputedStats = null) {
  renderXrayInspector(
    text,
    document.getElementById('autoXrayStats'),
    document.getElementById('autoXrayBox'),
    precomputedStats
  );
}

async function extractHiddenPayloadFromText(current) {
  const stats = analyzeInvisibleChars(current);
  if (stats.count === 0) {
    return { ok: false, op: '', text: '', errorMsg: t('noDecodableHidden') };
  }

  let specificErr = '';
  if (stats.buckets.sneaky_bits > 0) {
    const sb = decodeSneakyBits(current);
    if (sb.ok && sb.text.length > 0 && sb.text !== current) {
      return { ok: true, op: 'sneaky_bits', text: sb.text, errorMsg: '' };
    }
    if (!sb.ok) specificErr = formatSneakyDecodeError(sb);
  }

  const bytes = encoder.encode(current);
  const candidates = [];
  if (stats.buckets.unicode_tags > 0) candidates.push({ op: 'unicode_tags' });
  if (stats.buckets.variation_selectors > 0) candidates.push({ op: 'variation_selectors' });
  if (stats.buckets.zero_width > 0) {
    candidates.push(
      { op: 'zero_width', params: { preset: 'zwsp' } },
      { op: 'zero_width', params: { preset: '330k' } }
    );
  }

  for (const step of candidates) {
    try {
      const resp = await callWorker('recipe', {
        bytes,
        recipe: { pipeline: [step] },
      });
      if (resp && resp.status === 'ok' && Array.isArray(resp.tree) && resp.tree.length > 0) {
        const extracted = decodePayloadB64ToText(resp.tree[0]);
        if (extracted && extracted.length > 0 && extracted !== current) {
          return { ok: true, op: step.op, text: extracted, errorMsg: '' };
        }
      }
    } catch (_) {}
  }

  return { ok: false, op: '', text: '', errorMsg: specificErr || t('noDecodableHidden') };
}

async function handleAutoSanitize() {
  const current = document.getElementById('autoInput')?.value || '';
  if (!current) {
    showToast(t('empty'), 'warn');
    return;
  }
  const { clean, removed } = sanitizeInvisibleString(current);
  setTabInput('auto', clean, true);
  showToast(t('sanitizedInput', removed), 'ok');
}

async function handleAutoExtractHidden() {
  const current = document.getElementById('autoInput')?.value || '';
  if (!current) {
    showToast(t('empty'), 'warn');
    return;
  }
  const res = await extractHiddenPayloadFromText(current);
  if (res.ok) {
    setAutoScanMode('pure', false);
    state.auto.xrayOpen = false;
    setTabInput('auto', res.text, true);
    showToast(t('extractedHiddenToPure', res.op), 'ok');
    return;
  }
  showToast(res.errorMsg || t('noDecodableHidden'), 'warn');
}

function decodePayloadB64ToText(node) {
  if (node && node.payload_b64) {
    try {
      const binStr = atob(node.payload_b64);
      const bytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i++) {
        bytes[i] = binStr.charCodeAt(i);
      }
      return decoder.decode(bytes);
    } catch (_) {}
  }
  return (node && node.preview) || '';
}

// ============================================================================
// Toast & Clipboard Helpers
// ============================================================================

let toastTimer = null;
function showToast(msg, variant = 'default') {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.remove('toast-ok', 'toast-warn');
  if (variant === 'ok') el.classList.add('toast-ok');
  else if (variant === 'warn') el.classList.add('toast-warn');
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
}

function fallbackCopyExecCommand(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-9999px';
  ta.style.left = '-9999px';
  ta.style.opacity = '0';
  ta.style.fontSize = '16px';
  document.body.appendChild(ta);

  const prevFocus = document.activeElement;
  const isIOS = /ipad|iphone|ipod/i.test(navigator.userAgent);
  if (isIOS) {
    ta.contentEditable = 'true';
    ta.readOnly = false;
    const range = document.createRange();
    range.selectNodeContents(ta);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    ta.setSelectionRange(0, text.length);
  } else {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
  }

  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch (_) {
    ok = false;
  }
  document.body.removeChild(ta);
  if (prevFocus && typeof prevFocus.focus === 'function') {
    try {
      prevFocus.focus({ preventScroll: true });
    } catch (_) {}
  }
  return ok;
}

async function copyText(text, label) {
  if (text === undefined || text === null || String(text).length === 0) {
    showToast(t('nothingToCopy'), 'warn');
    return false;
  }
  const str = String(text);
  let copied = false;

  if (
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function' &&
    window.isSecureContext
  ) {
    try {
      await navigator.clipboard.writeText(str);
      copied = true;
    } catch (_) {
      copied = false;
    }
  }

  if (!copied) {
    copied = fallbackCopyExecCommand(str);
  }

  if (copied) {
    showToast(label || t('copied'), 'ok');
  } else {
    showToast(t('copyFailed'), 'warn');
  }
  return copied;
}

async function pasteIntoTab(tab) {
  const el = getTabTextarea(tab);

  if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
    try {
      const txt = await navigator.clipboard.readText();
      if (txt && txt.length > 0) {
        setTabInput(tab, txt, true);
        showToast(t('pastedChars', txt.length), 'ok');
        return true;
      }
      showToast(t('clipboardEmpty'), 'warn');
      return false;
    } catch (_) {}
  }

  if (el) {
    const before = el.value;
    el.focus();
    el.select();
    let execOk = false;
    try {
      execOk = document.execCommand('paste');
    } catch (_) {
      execOk = false;
    }
    if (execOk && el.value !== before) {
      setTabInput(tab, el.value, true);
      showToast(t('pastedChars', el.value.length), 'ok');
      return true;
    }
  }

  showToast(t('pasteManualHint'), 'warn');
  return false;
}

// ============================================================================
// Core 6 Navigation Customizer (Hide/Show + Reorder + localStorage) & Settings
// ============================================================================

function loadSettingsAndNav() {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed.lang === 'vi' || parsed.lang === 'en') state.settings.lang = parsed.lang;
      if (typeof parsed.btnScale === 'number' && parsed.btnScale >= 85 && parsed.btnScale <= 135) {
        state.settings.btnScale = parsed.btnScale;
      }
      if (typeof parsed.fontScale === 'number' && parsed.fontScale >= 85 && parsed.fontScale <= 135) {
        state.settings.fontScale = parsed.fontScale;
      }
      if (typeof parsed.cacheModelsOffline === 'boolean') {
        state.settings.cacheModelsOffline = parsed.cacheModelsOffline;
      }
    }
  } catch (_) {}

  try {
    const rawNav = localStorage.getItem(NAV_STORAGE_KEY);
    if (rawNav) {
      const parsedNav = JSON.parse(rawNav);
      const validIds = CORE_TABS.map((c) => c.id);
      if (Array.isArray(parsedNav.order)) {
        const cleaned = parsedNav.order.filter((id) => validIds.includes(id));
        for (const id of validIds) {
          if (!cleaned.includes(id)) cleaned.push(id);
        }
        state.nav.order = cleaned;
      }
      if (Array.isArray(parsedNav.hidden)) {
        state.nav.hidden = parsedNav.hidden.filter((id) => {
          const spec = CORE_TABS.find((c) => c.id === id);
          return spec && !spec.locked;
        });
      }
    }
  } catch (_) {}
}

function saveSettings() {
  try {
    localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(state.settings));
  } catch (_) {}
}

function saveNavConfig() {
  try {
    localStorage.setItem(NAV_STORAGE_KEY, JSON.stringify(state.nav));
  } catch (_) {}
}

function getCoreTabLabel(tabId) {
  const spec = CORE_TABS.find((c) => c.id === tabId);
  if (!spec) return tabId;
  return state.settings.lang === 'en' ? spec.labelEn : spec.labelVi;
}

let tabScrollRaf = 0;

function updateTabScrollControls() {
  const wrap = document.getElementById('tabScrollWrap');
  const bar = document.getElementById('mainTabBar');
  const leftBtn = document.getElementById('tabScrollLeftBtn');
  const rightBtn = document.getElementById('tabScrollRightBtn');
  if (!wrap || !bar || !leftBtn || !rightBtn) return;

  const style = typeof getComputedStyle === 'function' ? getComputedStyle(wrap) : null;
  const gap = style ? parseFloat(style.columnGap || style.gap || '0') || 0 : 0;
  const leftW = !leftBtn.hidden ? leftBtn.offsetWidth + gap : 0;
  const rightW = !rightBtn.hidden ? rightBtn.offsetWidth + gap : 0;
  const availableWithoutArrows = bar.clientWidth + leftW + rightW;
  const hasOverflow = bar.scrollWidth > availableWithoutArrows + 1;

  if (!hasOverflow) {
    leftBtn.hidden = true;
    rightBtn.hidden = true;
    bar.classList.remove('fade-left', 'fade-right');
    if (bar.scrollLeft > 0) bar.scrollLeft = 0;
    return;
  }

  const canLeft = bar.scrollLeft > 1;
  const canRight = bar.scrollLeft + bar.clientWidth < bar.scrollWidth - 1;
  leftBtn.hidden = !canLeft;
  rightBtn.hidden = !canRight;

  const finalCanLeft = bar.scrollLeft > 1;
  const finalCanRight = bar.scrollLeft + bar.clientWidth < bar.scrollWidth - 1;
  leftBtn.hidden = !finalCanLeft;
  rightBtn.hidden = !finalCanRight;
  bar.classList.toggle('fade-left', finalCanLeft);
  bar.classList.toggle('fade-right', finalCanRight);
}

function scheduleTabScrollUpdate() {
  if (typeof requestAnimationFrame !== 'function') {
    updateTabScrollControls();
    return;
  }
  if (tabScrollRaf) cancelAnimationFrame(tabScrollRaf);
  tabScrollRaf = requestAnimationFrame(() => {
    tabScrollRaf = 0;
    updateTabScrollControls();
  });
}

function initTabScrollControls() {
  const wrap = document.getElementById('tabScrollWrap');
  const bar = document.getElementById('mainTabBar');
  const leftBtn = document.getElementById('tabScrollLeftBtn');
  const rightBtn = document.getElementById('tabScrollRightBtn');
  if (!wrap || !bar || !leftBtn || !rightBtn) return;

  const scrollByStep = (dir) => {
    const step = Math.max(140, Math.round(bar.clientWidth * 0.65));
    bar.scrollBy({ left: dir * step, behavior: 'smooth' });
  };

  leftBtn.addEventListener('click', () => scrollByStep(-1));
  rightBtn.addEventListener('click', () => scrollByStep(1));

  bar.addEventListener('scroll', updateTabScrollControls, { passive: true });

  bar.addEventListener(
    'wheel',
    (e) => {
      if (bar.scrollWidth <= bar.clientWidth + 1) return;
      if (Math.abs(e.deltaY) >= Math.abs(e.deltaX) && e.deltaY !== 0) {
        e.preventDefault();
        bar.scrollLeft += e.deltaY;
        updateTabScrollControls();
      }
    },
    { passive: false }
  );

  window.addEventListener('resize', scheduleTabScrollUpdate, { passive: true });

  if (typeof ResizeObserver === 'function') {
    const ro = new ResizeObserver(() => scheduleTabScrollUpdate());
    ro.observe(wrap);
    ro.observe(bar);
  }

  if (document.fonts && typeof document.fonts.ready?.then === 'function') {
    document.fonts.ready.then(scheduleTabScrollUpdate);
  }

  scheduleTabScrollUpdate();
}

function applyNavOrderAndVisibility() {
  const bar = document.getElementById('mainTabBar');
  if (!bar) return;

  // Reorder the 6 core tab buttons first, keeping any active plugin tab buttons appended after
  const pluginButtons = Array.from(bar.querySelectorAll('.tab-btn[data-plugin-tab="true"]'));
  for (const tabId of state.nav.order) {
    const btn = document.getElementById(`navTab-${tabId}`);
    if (!btn) continue;
    const spec = CORE_TABS.find((c) => c.id === tabId);
    const isHidden = Boolean(spec && !spec.locked && state.nav.hidden.includes(tabId));
    btn.hidden = isHidden;
    btn.textContent = getCoreTabLabel(tabId);
    bar.appendChild(btn);
  }
  for (const pBtn of pluginButtons) {
    bar.appendChild(pBtn);
  }

  // Ensure activeTab is still visible; if hidden, fall back to 'auto'
  if (state.nav.hidden.includes(state.activeTab)) {
    switchActiveTab('auto');
  }
  scheduleTabScrollUpdate();
}

function renderNavConfigModal() {
  const listEl = document.getElementById('navConfigList');
  if (!listEl) return;

  const frag = document.createDocumentFragment();
  state.nav.order.forEach((tabId, idx) => {
    const spec = CORE_TABS.find((c) => c.id === tabId);
    if (!spec) return;
    const isHidden = !spec.locked && state.nav.hidden.includes(tabId);

    const row = domEl('div', 'nav-config-row' + (isHidden ? ' is-hidden' : ''));
    const left = domEl('div', 'nav-config-left');
    left.append(
      domEl('span', isHidden ? 'geo-dot' : 'geo-sq accent'),
      domEl('span', 'nav-config-name', getCoreTabLabel(tabId))
    );
    if (spec.locked) {
      left.appendChild(domEl('span', 'nav-lock-tag', t('lockedTab')));
    }

    const actions = domEl('div', 'btn-row');
    const btnUp = domEl('button', 'btn btn-xs', t('up'));
    btnUp.type = 'button';
    btnUp.disabled = idx === 0;
    btnUp.addEventListener('click', () => {
      if (idx <= 0) return;
      const tmp = state.nav.order[idx - 1];
      state.nav.order[idx - 1] = state.nav.order[idx];
      state.nav.order[idx] = tmp;
      saveNavConfig();
      applyNavOrderAndVisibility();
      renderNavConfigModal();
    });

    const btnDown = domEl('button', 'btn btn-xs', t('down'));
    btnDown.type = 'button';
    btnDown.disabled = idx === state.nav.order.length - 1;
    btnDown.addEventListener('click', () => {
      if (idx >= state.nav.order.length - 1) return;
      const tmp = state.nav.order[idx + 1];
      state.nav.order[idx + 1] = state.nav.order[idx];
      state.nav.order[idx] = tmp;
      saveNavConfig();
      applyNavOrderAndVisibility();
      renderNavConfigModal();
    });

    const btnVis = domEl(
      'button',
      'btn btn-xs toggle-pill' + (!isHidden ? ' active' : ''),
      !isHidden ? t('shownTab') : t('hiddenTab')
    );
    btnVis.type = 'button';
    btnVis.disabled = spec.locked;
    btnVis.addEventListener('click', () => {
      if (spec.locked) return;
      const pos = state.nav.hidden.indexOf(tabId);
      if (pos >= 0) {
        state.nav.hidden.splice(pos, 1);
      } else {
        state.nav.hidden.push(tabId);
      }
      saveNavConfig();
      applyNavOrderAndVisibility();
      renderNavConfigModal();
    });

    actions.append(btnUp, btnDown, btnVis);
    row.append(left, actions);
    frag.appendChild(row);
  });

  listEl.replaceChildren(frag);
}

function openNavConfigModal() {
  closeInfoPopover();
  renderNavConfigModal();
  document.getElementById('openNavConfigBtn')?.classList.add('open');
  const bd = document.getElementById('navConfigBackdrop');
  if (bd) bd.hidden = false;
}

function closeNavConfigModal() {
  document.getElementById('openNavConfigBtn')?.classList.remove('open');
  const bd = document.getElementById('navConfigBackdrop');
  if (bd) bd.hidden = true;
}

function openSettingsModal() {
  closeInfoPopover();
  const bd = document.getElementById('settingsBackdrop');
  if (bd) bd.hidden = false;
}

function closeSettingsModal() {
  const bd = document.getElementById('settingsBackdrop');
  if (bd) bd.hidden = true;
}

function switchActiveTab(targetTab) {
  state.activeTab = targetTab;
  let activeBtn = null;
  document.querySelectorAll('#mainTabBar .tab-btn').forEach((b) => {
    const isActive = b.dataset.tab === targetTab;
    b.classList.toggle('active', isActive);
    if (isActive) activeBtn = b;
  });
  if (activeBtn && typeof activeBtn.scrollIntoView === 'function') {
    activeBtn.scrollIntoView({ behavior: 'smooth', inline: 'nearest', block: 'nearest' });
  }
  scheduleTabScrollUpdate();
  document.querySelectorAll('.tab-pane').forEach((p) => {
    p.classList.toggle('active', p.id === `tab-${targetTab}`);
  });
  closeInfoPopover();

  if (targetTab === 'auto') {
    if (state.auto.speedMode === 'fast') scheduleAutoDecode();
    else renderDeepAll();
  } else if (targetTab === 'codec') {
    runCodecTransform();
  } else if (targetTab === 'recipe') {
    runRecipeExecution();
  } else if (targetTab === 'hidden') {
    renderHiddenTabSubOpts();
    runHiddenUnicodeTool();
  } else if (targetTab === 'ai') {
    renderAiTab();
  } else if (targetTab === 'packs') {
    renderPluginStore();
    renderServerModelList();
  } else if (targetTab === 'about') {
    renderAboutDonate();
  } else if (targetTab === 'exif') {
    const ctrl = state.plugins.controllers.get('exif-forensics');
    if (ctrl && typeof ctrl.render === 'function') ctrl.render();
  } else if (targetTab === 'deep-decoder') {
    const ctrl = state.plugins.controllers.get('deep-decoder');
    if (ctrl && typeof ctrl.render === 'function') ctrl.render();
  }
}

function applyScales() {
  const root = document.documentElement;
  root.style.setProperty('--btn-scale', String(state.settings.btnScale / 100));
  root.style.setProperty('--font-scale', String(state.settings.fontScale / 100));

  const btnSlider = document.getElementById('btnScaleRange');
  const fontSlider = document.getElementById('fontScaleRange');
  const btnVal = document.getElementById('btnScaleVal');
  const fontVal = document.getElementById('fontScaleVal');
  if (btnSlider) btnSlider.value = String(state.settings.btnScale);
  if (fontSlider) fontSlider.value = String(state.settings.fontScale);
  if (btnVal) btnVal.textContent = `${state.settings.btnScale}%`;
  if (fontVal) fontVal.textContent = `${state.settings.fontScale}%`;
  scheduleTabScrollUpdate();
}

function applyLanguage() {
  document.documentElement.lang = state.settings.lang;

  document.querySelectorAll('[data-i18n]').forEach((node) => {
    const key = node.dataset.i18n;
    const val = t(key);
    if (typeof val === 'string') node.textContent = val;
  });

  document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
    const key = node.dataset.i18nPlaceholder;
    const val = t(key);
    if (typeof val === 'string') node.placeholder = val;
  });

  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.lang === state.settings.lang);
  });

  const sortDirBtn = document.getElementById('sortDirBtn');
  if (sortDirBtn) sortDirBtn.textContent = state.auto.sortDesc ? t('desc') : t('asc');

  const codecAllBtn = document.getElementById('codecCatAllBtn');
  if (codecAllBtn) codecAllBtn.textContent = t('catAllCount', CODEC_CATALOG.length);

  applyNavOrderAndVisibility();
  updateAutoHiddenLampAndXray(document.getElementById('autoInput')?.value || '');
  updateTargetPatternUI();
  renderAutoResults();
  renderDeepAll();
  renderCodecCatalog();
  renderCodecParamForm();
  runCodecTransform();
  renderRecipePipeline();
  runRecipeExecution();
  renderHiddenTabSubOpts();
  runHiddenUnicodeTool();
  renderAiTab();
  renderPluginStore();
  renderServerModelList();
  for (const ctrl of state.plugins.controllers.values()) {
    if (ctrl && typeof ctrl.render === 'function') ctrl.render();
  }
  renderAboutDonate();
}

// ============================================================================
// Floating Info Popover Controller
// ============================================================================

let activeInfoBtn = null;

function closeInfoPopover() {
  const pop = document.getElementById('infoPopover');
  if (pop) pop.hidden = true;
  if (activeInfoBtn) {
    activeInfoBtn.classList.remove('open');
    activeInfoBtn = null;
  }
}

function openInfoPopover(btn) {
  const directText = btn.dataset.infoText;
  const key = btn.dataset.info;
  const infoDict = (I18N[state.settings.lang] && I18N[state.settings.lang].info) || I18N.vi.info;
  const text = directText || infoDict[key];
  if (!text) return;

  if (activeInfoBtn === btn) {
    closeInfoPopover();
    return;
  }

  closeInfoPopover();
  activeInfoBtn = btn;
  btn.classList.add('open');

  const pop = document.getElementById('infoPopover');
  pop.textContent = text;
  pop.hidden = false;

  const rect = btn.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  const margin = 12;

  let left = rect.left + rect.width / 2 - popRect.width / 2;
  left = Math.max(margin, Math.min(left, window.innerWidth - popRect.width - margin));

  let top = rect.bottom + 8;
  if (top + popRect.height + margin > window.innerHeight) {
    top = Math.max(margin, rect.top - popRect.height - 8);
  }

  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(top)}px`;
}

// ============================================================================
// Cross-Tab Input Sync
// ============================================================================

function getTabTextarea(tab) {
  if (tab === 'auto') return document.getElementById('autoInput');
  if (tab === 'codec') return document.getElementById('codecInput');
  if (tab === 'hidden') return document.getElementById('hiddenInput');
  return document.getElementById('recipeInput');
}

function setTabInput(tab, value, triggerRun = true) {
  if (tab === 'hidden') {
    state.hidden.input = value;
    const el = document.getElementById('hiddenInput');
    if (el && el.value !== value) el.value = value;
    if (triggerRun) runHiddenUnicodeTool();
    return;
  }
  if (state.inputSync) {
    state.tabInputs.auto = value;
    state.tabInputs.codec = value;
    state.tabInputs.recipe = value;
    for (const tabKey of ['auto', 'codec', 'recipe']) {
      const el = getTabTextarea(tabKey);
      if (el && el.value !== value) el.value = value;
    }
  } else {
    state.tabInputs[tab] = value;
    const el = getTabTextarea(tab);
    if (el && el.value !== value) el.value = value;
  }

  if (tab === 'auto' || state.inputSync) {
    updateAutoHiddenLampAndXray(document.getElementById('autoInput')?.value || '');
  }

  if (!triggerRun) return;
  if (state.activeTab === 'auto') {
    if (state.auto.speedMode === 'fast') scheduleAutoDecode();
  } else if (state.activeTab === 'codec') {
    runCodecTransform();
  } else if (state.activeTab === 'recipe') {
    runRecipeExecution();
  }
}

function updateSyncButtonsUI() {
  document.querySelectorAll('.sync-toggle-btn').forEach((btn) => {
    btn.classList.toggle('active', state.inputSync);
  });
}

function toggleInputSync() {
  state.inputSync = !state.inputSync;
  updateSyncButtonsUI();
  if (state.inputSync) {
    const activeTab = ['auto', 'codec', 'recipe'].includes(state.activeTab)
      ? state.activeTab
      : 'auto';
    const currentVal = getTabTextarea(activeTab)?.value || '';
    setTabInput(activeTab, currentVal, false);
    showToast(t('syncOn'), 'ok');
  } else {
    showToast(t('syncOff'), 'warn');
  }
}

// ============================================================================
// Target Aim & Safe DOM Highlighting
// ============================================================================

function parseTargetPatterns(rawPattern) {
  if (!rawPattern) return [];
  const out = [];
  for (const line of String(rawPattern).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || /^\*+$/.test(trimmed)) continue;
    if (!out.includes(trimmed)) {
      out.push(trimmed);
      if (out.length >= MAX_TARGET_PATTERNS) break;
    }
  }
  return out;
}

function autoResizeTargetTextarea() {
  const el = document.getElementById('targetPatternInput');
  if (!el) return;
  el.style.height = 'auto';
  const maxPx = window.innerWidth <= 639 ? 112 : 98;
  const minPx = window.innerWidth <= 639 ? 38 : 34;
  const next = Math.max(minPx, Math.min(el.scrollHeight, maxPx));
  el.style.height = `${next}px`;
}

function updateTargetPatternUI() {
  const patterns = parseTargetPatterns(state.auto.targetPattern);
  const badge = document.getElementById('targetPatternBadge');
  if (badge) {
    if (patterns.length >= 2) {
      badge.textContent = t('targetPatternCount', patterns.length);
      badge.hidden = false;
    } else {
      badge.hidden = true;
    }
  }
  autoResizeTargetTextarea();
}

function buildGlobRegex(pattern, caseSensitive) {
  if (!pattern || !pattern.trim()) return null;
  let regexSrc = '';
  for (const ch of pattern.trim()) {
    if (ch === '*') regexSrc += '.*?';
    else if (ch === '?') regexSrc += '.';
    else regexSrc += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  if (!regexSrc) return null;
  try {
    return new RegExp(regexSrc, caseSensitive ? '' : 'i');
  } catch (_) {
    return null;
  }
}

function resolvePatternsForNode(rawPattern, explain) {
  const list = parseTargetPatterns(rawPattern);
  if (Array.isArray(explain)) {
    const tag = explain.find((x) => typeof x === 'string' && x.startsWith('target_pattern='));
    if (tag) {
      const matchedPat = tag.slice('target_pattern='.length);
      if (matchedPat) {
        return [matchedPat, ...list.filter((p) => p !== matchedPat)];
      }
    }
  }
  return list;
}

function extractMatchedSnippet(fullText, pattern, caseSensitive, matched, explain) {
  if (matched && pattern && pattern.trim()) {
    const patterns = resolvePatternsForNode(pattern, explain);
    for (const pat of patterns) {
      const re = buildGlobRegex(pat, caseSensitive);
      if (re) {
        const m = re.exec(fullText);
        if (m && m[0].length > 0) return m[0];
      }
    }
  }
  return String(fullText || '').replace(/\s+/g, ' ').trim();
}

/**
 * Appends safe DOM text nodes with optional <span class="target-highlight">.
 */
function appendHighlightedTextNodes(container, text, pattern, caseSensitive, matched, explain) {
  const str = String(text ?? '');
  if (!matched || !pattern || !pattern.trim()) {
    container.appendChild(document.createTextNode(str));
    return;
  }
  const patterns = resolvePatternsForNode(pattern, explain);
  for (const pat of patterns) {
    const re = buildGlobRegex(pat, caseSensitive);
    if (!re) continue;
    const m = re.exec(str);
    if (m && m[0].length > 0) {
      if (m.index > 0) {
        container.appendChild(document.createTextNode(str.slice(0, m.index)));
      }
      container.appendChild(domEl('span', 'target-highlight', m[0]));
      const rest = str.slice(m.index + m[0].length);
      if (rest) {
        container.appendChild(document.createTextNode(rest));
      }
      return;
    }
  }
  container.appendChild(document.createTextNode(str));
}

function stabilityClass(conf) {
  if (conf >= 0.85) return 'green';
  if (conf >= 0.50) return 'yellow';
  if (conf >= 0.20) return 'orange';
  return 'red';
}

function confBadgeClass(conf) {
  if (conf >= 0.85) return 'conf-high';
  if (conf >= 0.50) return 'conf-mid';
  if (conf >= 0.20) return 'conf-warn';
  return 'conf-low';
}

function extractNodeScanSource(node) {
  if (!node) return null;
  if (node.op === 'extract_embedded' && node.op_params && typeof node.op_params.source === 'string') {
    return node.op_params.source;
  }
  if (Array.isArray(node.explain)) {
    const tag = node.explain.find((x) => typeof x === 'string' && x.startsWith('embedded_source='));
    if (tag) return tag.slice('embedded_source='.length);
  }
  return null;
}

function formatOpWithParams(node) {
  const p = node.op_params || node.params;
  if (!p || typeof p !== 'object') return node.op;
  if (node.op === 'extract_embedded' && p.source) {
    return `${node.op}[${p.source}]`;
  }
  if (node.op === 'xor_repeating_auto') {
    if (p.key !== undefined) return `${node.op}[key="${p.key}"]`;
    if (p.key_hex !== undefined) return `${node.op}[key_hex=${p.key_hex}]`;
  }
  if ((node.op === 'caesar' || node.op === 'caesar_auto') && p.shift !== undefined) {
    return `${node.op}[shift=${p.shift}]`;
  }
  if ((node.op === 'xor_1byte' || node.op === 'xor_single_byte_auto') && p.key_hex) {
    return `${node.op}[${p.key_hex}]`;
  }
  if (p.preset) return `${node.op}[${p.preset}]`;
  if (p.rails !== undefined) return `${node.op}[rails=${p.rails}]`;
  return node.op;
}

function convertOpNodeToRecipeStep(op, params) {
  if (!op || op === 'plain' || op === 'extract_embedded') return null;
  if (op === 'xor_repeating_auto') {
    if (params && typeof params.key === 'string' && params.key.length > 0) {
      return { op: 'xor_key', params: { key: params.key } };
    }
    if (params && typeof params.key_hex === 'string' && params.key_hex.length > 0) {
      const hex = params.key_hex.startsWith('0x') ? params.key_hex : `0x${params.key_hex}`;
      return { op: 'xor_key', params: { key: hex } };
    }
    return null;
  }
  if (op === 'caesar_auto' || op === 'caesar') {
    if (params && params.shift !== undefined) {
      return { op: 'caesar', params: { shift: params.shift } };
    }
    return 'caesar_auto';
  }
  if (op === 'xor_single_byte_auto' || op === 'xor_1byte') {
    const k = params && (params.key_hex !== undefined ? params.key_hex : params.key);
    if (k !== undefined) {
      return { op: 'xor_1byte', params: { key: String(k) } };
    }
    return 'xor_single_byte_auto';
  }
  if (params && typeof params === 'object' && Object.keys(params).length > 0) {
    return { op, params: { ...params } };
  }
  return op;
}

// ============================================================================
// TAB 1: AUTO — Pure|Scan + Fast|Deep (WasmDeepSession Live Tree)
// ============================================================================

let autoCurrentTicket = 0;
let autoDebounceTimer = null;

function setAutoScanMode(mode, trigger = true) {
  state.auto.decodeMode = mode === 'scan' ? 'scan' : 'pure';
  document.getElementById('autoModePureBtn')?.classList.toggle('active', state.auto.decodeMode === 'pure');
  document.getElementById('autoModeScanBtn')?.classList.toggle('active', state.auto.decodeMode === 'scan');
  if (trigger) {
    if (state.auto.speedMode === 'fast') scheduleAutoDecode();
  }
}

function setAutoSpeedMode(speed) {
  state.auto.speedMode = speed === 'deep' ? 'deep' : 'fast';
  const isDeep = state.auto.speedMode === 'deep';

  document.getElementById('autoSpeedFastBtn')?.classList.toggle('active', !isDeep);
  document.getElementById('autoSpeedDeepBtn')?.classList.toggle('active', isDeep);

  const fastToolbar = document.getElementById('autoFastToolbar');
  const deepToolbar = document.getElementById('autoDeepToolbar');
  const fastResults = document.getElementById('autoResultsContainer');
  const deepResults = document.getElementById('autoDeepContainer');
  const rankCard = document.getElementById('rankMatchCard');

  if (fastToolbar) fastToolbar.hidden = isDeep;
  if (deepToolbar) deepToolbar.hidden = !isDeep;
  if (fastResults) fastResults.hidden = isDeep;
  if (deepResults) deepResults.hidden = !isDeep;

  if (isDeep) {
    if (rankCard) rankCard.hidden = true;
    renderDeepAll();
  } else {
    renderAutoResults();
    scheduleAutoDecode();
  }
}

function scheduleAutoDecode() {
  if (state.auto.speedMode !== 'fast') return;
  clearTimeout(autoDebounceTimer);
  autoDebounceTimer = setTimeout(runAutoDecode, 50);
}

async function runAutoDecode() {
  const ticket = ++autoCurrentTicket;
  const text = document.getElementById('autoInput')?.value || '';
  updateAutoHiddenLampAndXray(text);

  if (!text) {
    state.auto.lastResponse = null;
    const elapsedEl = document.getElementById('autoElapsedStat');
    if (elapsedEl) elapsedEl.textContent = '0.00 ms';
    renderAutoResults();
    return;
  }

  const bytes = encoder.encode(text);
  const config = {
    mode: state.auto.decodeMode,
    max_depth: state.auto.maxDepth,
    target_case_sensitive: state.auto.targetCaseSensitive,
  };
  const parsedPatterns = parseTargetPatterns(state.auto.targetPattern);
  if (parsedPatterns.length > 0) {
    config.target_pattern = parsedPatterns.join('\n');
  }

  try {
    const resp = await callWorker('decode', { bytes, config });
    if (ticket !== autoCurrentTicket) return;
    state.auto.lastResponse = resp;
    const elapsedEl = document.getElementById('autoElapsedStat');
    if (elapsedEl) elapsedEl.textContent = `${(resp.elapsed_ms || 0).toFixed(2)} ms`;
    updateScorerPill(resp.active_scorer, resp.active_ranker);
    renderAutoResults();
  } catch (err) {
    if (ticket !== autoCurrentTicket) return;
    const rankCard = document.getElementById('rankMatchCard');
    if (rankCard) rankCard.hidden = true;
    renderEmptyBox(document.getElementById('autoResultsContainer'), err.message);
  }
}

function flattenTreeNodes(nodes, parentChain = [], inheritedSource = null, inheritedEmbeddedInput = null, parentSteps = []) {
  const list = [];
  for (const n of nodes || []) {
    const stepLabel = formatOpWithParams(n);
    const chain = [...parentChain, stepLabel];
    const ownSource = extractNodeScanSource(n);
    const scanSource = ownSource || inheritedSource;
    const embeddedInput =
      n.op === 'extract_embedded' ? decodePayloadB64ToText(n) : inheritedEmbeddedInput;
    const recipeStep = convertOpNodeToRecipeStep(n.op, n.op_params);
    const steps = recipeStep ? [...parentSteps, recipeStep] : [...parentSteps];

    const explain = Array.isArray(n.explain) ? n.explain : [];
    const isTarget = explain.includes('target_match');
    const isRawTarget = explain.includes('raw_target_match');

    list.push({
      node: n,
      chain,
      scanSource,
      embeddedInput,
      steps,
      isTarget,
      isRawTarget,
    });

    if (n.children && n.children.length > 0) {
      list.push(
        ...flattenTreeNodes(n.children, chain, scanSource, embeddedInput, steps)
      );
    }
  }
  return list;
}

function hasAnyTargetDescendant(node) {
  const explain = Array.isArray(node.explain) ? node.explain : [];
  if (explain.includes('target_match') || explain.includes('raw_target_match')) return true;
  for (const c of node.children || []) {
    if (hasAnyTargetDescendant(c)) return true;
  }
  return false;
}

let rankTopCopyText = '';

function renderRankMatch(flat) {
  const card = document.getElementById('rankMatchCard');
  const body = document.getElementById('rankMatchBody');
  if (!card || !body) return;

  if (state.auto.speedMode !== 'fast') {
    card.hidden = true;
    return;
  }

  const pat = state.auto.targetPattern;
  const cs = state.auto.targetCaseSensitive;

  const targetHits = flat.filter((item) => item.isTarget || item.isRawTarget);
  let ranked = [];

  if (targetHits.length > 0) {
    ranked = [...targetHits];
  } else {
    ranked = flat.filter((item) => item.node.op !== 'extract_embedded' && item.node.final_conf >= 0.20);
    if (ranked.length === 0) {
      ranked = flat.filter((item) => item.node.op !== 'extract_embedded').slice(0, 5);
    }
  }

  if (ranked.length === 0) {
    card.hidden = true;
    body.replaceChildren();
    return;
  }

  ranked.sort((a, b) => {
    const diff = b.node.final_conf - a.node.final_conf;
    if (Math.abs(diff) > 1e-6) return diff;
    if (a.isTarget !== b.isTarget) return a.isTarget ? -1 : 1;
    return a.node.depth - b.node.depth;
  });

  const top = ranked[0];
  const topFull = decodePayloadB64ToText(top.node);
  const topMatched = top.isTarget || top.isRawTarget;
  const topSnippet = extractMatchedSnippet(topFull, pat, cs, topMatched, top.node.explain);
  rankTopCopyText = topMatched ? topSnippet : topFull;

  document.getElementById('rankMatchCount').textContent = String(ranked.length);
  document.getElementById('rankMatchTopDot').className = `stab-dot ${stabilityClass(top.node.final_conf)}`;
  document.getElementById('rankMatchTopText').textContent = topSnippet || top.node.preview || '';
  document.getElementById('rankMatchTopRaw').hidden = !top.isRawTarget;
  document.getElementById('rankMatchTopPct').textContent = `${(top.node.final_conf * 100).toFixed(1)}%`;

  card.hidden = false;
  card.classList.toggle('expanded', state.auto.rankExpanded);
  body.hidden = !state.auto.rankExpanded;

  const frag = document.createDocumentFragment();
  for (const item of ranked) {
    const fullText = decodePayloadB64ToText(item.node);
    const matched = item.isTarget || item.isRawTarget;
    const snippet = extractMatchedSnippet(fullText, pat, cs, matched, item.node.explain);
    const pct = `${(item.node.final_conf * 100).toFixed(1)}%`;
    const stab = stabilityClass(item.node.final_conf);
    const copyVal = matched ? snippet : fullText;

    const wrap = domEl('div', 'rank-item');
    const row = domEl('div', 'rank-item-row');
    row.append(
      domEl('span', `stab-dot ${stab}`),
      domEl('span', 'rank-item-text', snippet || item.node.preview || '')
    );
    if (item.scanSource) {
      row.appendChild(domEl('span', 'badge-source', item.scanSource));
    }
    if (item.isRawTarget) {
      row.appendChild(domEl('span', 'badge-raw', 'raw'));
    }
    row.appendChild(domEl('span', 'rank-item-pct', pct));

    const btnCopy = domEl('button', 'btn btn-xs act-rank-copy', 'Copy');
    btnCopy.type = 'button';
    btnCopy.addEventListener('click', (e) => {
      e.stopPropagation();
      copyText(copyVal, t('copiedChars', copyVal.length));
    });
    row.append(btnCopy, domEl('span', 'geo-toggle'));
    row.addEventListener('click', () => wrap.classList.toggle('expanded'));

    const detail = domEl('div', 'rank-item-detail');
    const meta1 = domEl('div', 'detail-meta');
    meta1.append(
      domEl('span', 'chain-pill', item.chain.join(' -> ')),
      domEl('span', 'pill mono', `${item.node.kind} · ${item.node.byte_len} B`)
    );
    if (item.scanSource) {
      meta1.appendChild(domEl('span', 'badge-source', item.scanSource));
    }

    const meta2 = domEl('div', 'detail-meta');
    for (const tag of item.node.explain || []) {
      const isHitTag =
        tag === 'target_match' ||
        tag === 'raw_target_match' ||
        (typeof tag === 'string' && tag.startsWith('target_pattern='));
      meta2.appendChild(domEl('span', 'explain-tag' + (isHitTag ? ' match' : ''), tag));
    }

    const previewBox = domEl('div', 'full-preview-box');
    appendHighlightedTextNodes(previewBox, fullText, pat, cs, matched, item.node.explain);

    const btnRow = domEl('div', 'btn-row');
    const btnFullCopy = domEl('button', 'btn btn-xs primary', t('copyFull'));
    btnFullCopy.type = 'button';
    btnFullCopy.addEventListener('click', (e) => {
      e.stopPropagation();
      copyText(fullText, t('copiedBytes', item.node.byte_len));
    });
    const btnUseInput = domEl('button', 'btn btn-xs', t('useInput'));
    btnUseInput.type = 'button';
    btnUseInput.addEventListener('click', (e) => {
      e.stopPropagation();
      setTabInput('auto', fullText, true);
    });
    btnRow.append(btnFullCopy, btnUseInput);

    detail.append(meta1, meta2, previewBox, btnRow);
    wrap.append(row, detail);
    frag.appendChild(wrap);
  }
  body.replaceChildren(frag);
}

function buildNodeCardElement(item, index, includeChildrenTree = false) {
  const { node, chain, scanSource, embeddedInput, steps, isTarget, isRawTarget } = item;
  const matched = isTarget || isRawTarget;
  const pct = `${(node.final_conf * 100).toFixed(1)}%`;
  const stab = stabilityClass(node.final_conf);
  const fullText = decodePayloadB64ToText(node);

  const card = domEl(
    'div',
    'node-card' +
      (isTarget ? ' target-hit' : isRawTarget ? ' raw-hit' : index === 0 ? ' top-hit' : '')
  );
  if (index === 0 || isTarget) {
    card.classList.add('expanded');
  }

  const opLabel = formatOpWithParams(node);
  const summary = domEl('div', 'node-summary');
  summary.append(domEl('span', `stab-dot ${stab}`), domEl('span', 'badge-depth', `d${node.depth}`));

  const opSpan = domEl('span', 'badge-op', opLabel);
  opSpan.title = opLabel;
  summary.appendChild(opSpan);

  if (scanSource) {
    const srcBadge = domEl('span', 'badge-source', scanSource);
    srcBadge.title = scanSource;
    summary.appendChild(srcBadge);
  }

  if (isTarget) {
    summary.appendChild(domEl('span', 'badge-target', 'match'));
  } else if (isRawTarget) {
    summary.appendChild(domEl('span', 'badge-raw', 'raw'));
  }

  summary.appendChild(domEl('span', `badge-conf ${confBadgeClass(node.final_conf)}`, pct));

  const inlinePrev = domEl('span', 'node-preview-inline');
  appendHighlightedTextNodes(
    inlinePrev,
    node.preview || '',
    state.auto.targetPattern,
    state.auto.targetCaseSensitive,
    matched,
    node.explain
  );
  summary.appendChild(inlinePrev);

  const inlineCopy = domEl('button', 'btn btn-xs act-inline-copy', 'Copy');
  inlineCopy.type = 'button';
  inlineCopy.addEventListener('click', (e) => {
    e.stopPropagation();
    copyText(fullText, t('copiedBytes', node.byte_len));
  });
  summary.append(inlineCopy, domEl('span', 'geo-toggle'));
  summary.addEventListener('click', () => card.classList.toggle('expanded'));

  const details = domEl('div', 'node-details');
  const meta1 = domEl('div', 'detail-meta');
  meta1.append(
    domEl('span', 'chain-pill', chain.join(' -> ')),
    domEl('span', 'pill mono', `${node.kind} · ${node.byte_len} B`),
    domEl('span', 'pill mono', `final=${node.final_conf.toFixed(3)} · out=${node.output_conf.toFixed(3)}`)
  );
  if (scanSource) {
    meta1.appendChild(domEl('span', 'badge-source', scanSource));
  }

  const meta2 = domEl('div', 'detail-meta');
  for (const tag of node.explain || []) {
    const hit =
      tag === 'target_match' ||
      tag === 'raw_target_match' ||
      (typeof tag === 'string' && tag.startsWith('target_pattern='));
    meta2.appendChild(domEl('span', 'explain-tag' + (hit ? ' match' : ''), tag));
  }

  const fullBox = domEl('div', 'full-preview-box');
  appendHighlightedTextNodes(
    fullBox,
    fullText,
    state.auto.targetPattern,
    state.auto.targetCaseSensitive,
    matched,
    node.explain
  );

  const btnRow = domEl('div', 'btn-row');
  const btnCopyFull = domEl('button', 'btn btn-xs primary', `Copy (${node.byte_len} B)`);
  btnCopyFull.type = 'button';
  btnCopyFull.addEventListener('click', (e) => {
    e.stopPropagation();
    copyText(fullText, t('copiedBytes', node.byte_len));
  });

  const btnUseInput = domEl('button', 'btn btn-xs', t('useInput'));
  btnUseInput.type = 'button';
  btnUseInput.addEventListener('click', (e) => {
    e.stopPropagation();
    setTabInput('auto', fullText, true);
  });

  btnRow.append(btnCopyFull, btnUseInput);

  if (Array.isArray(steps) && steps.length > 0) {
    const btnOpenRec = domEl('button', 'btn btn-xs', t('openInRecipe'));
    btnOpenRec.type = 'button';
    btnOpenRec.addEventListener('click', (e) => {
      e.stopPropagation();
      const baseInput = embeddedInput || document.getElementById('autoInput')?.value || '';
      openInRecipeFromPlugin(baseInput, steps);
      showToast(t('openedRecipe'), 'ok');
    });
    btnRow.appendChild(btnOpenRec);
  }

  details.append(meta1, meta2, fullBox, btnRow);
  card.append(summary, details);

  if (includeChildrenTree && node.children && node.children.length > 0) {
    const childWrap = domEl('div', 'tree-children');
    const nextScanSource = extractNodeScanSource(node) || scanSource;
    const nextEmbeddedInput = node.op === 'extract_embedded' ? fullText : embeddedInput;
    for (const child of node.children) {
      const cExp = Array.isArray(child.explain) ? child.explain : [];
      const childIsTarget = cExp.includes('target_match');
      const childIsRaw = cExp.includes('raw_target_match');
      if (
        state.auto.hideZero &&
        child.final_conf < 0.005 &&
        !childIsTarget &&
        !childIsRaw &&
        !hasAnyTargetDescendant(child)
      ) {
        continue;
      }
      const cStep = convertOpNodeToRecipeStep(child.op, child.op_params);
      const childEl = buildNodeCardElement(
        {
          node: child,
          chain: [...chain, formatOpWithParams(child)],
          scanSource: extractNodeScanSource(child) || nextScanSource,
          embeddedInput: nextEmbeddedInput,
          steps: cStep ? [...(steps || []), cStep] : [...(steps || [])],
          isTarget: childIsTarget,
          isRawTarget: childIsRaw,
        },
        99,
        true
      );
      childWrap.appendChild(childEl);
    }
    if (childWrap.children.length > 0) {
      details.appendChild(childWrap);
    }
  }

  return card;
}

function renderAutoResults() {
  const container = document.getElementById('autoResultsContainer');
  if (!container) return;

  if (state.auto.speedMode !== 'fast') {
    return;
  }

  const resp = state.auto.lastResponse;
  if (!resp || resp.status !== 'ok' || !resp.tree || resp.tree.length === 0) {
    document.getElementById('autoResultCount').textContent = '0';
    const rankCard = document.getElementById('rankMatchCard');
    if (rankCard) rankCard.hidden = true;
    renderEmptyBox(container, t('empty'));
    return;
  }

  const allFlat = flattenTreeNodes(resp.tree);
  renderRankMatch(allFlat);

  // In Scan mode List view, hide raw extract_embedded wrapper rows when decoded children exist
  let flat = [...allFlat];
  if (state.auto.decodeMode === 'scan' && state.auto.viewMode === 'list') {
    const nonWrapper = flat.filter((item) => item.node.op !== 'extract_embedded');
    if (nonWrapper.length > 0) flat = nonWrapper;
  }

  const minConfThreshold = Math.max(
    state.auto.hideZero ? 0.005 : 0,
    (Number(state.auto.minConfPct) || 0) / 100
  );
  if (minConfThreshold > 0) {
    flat = flat.filter(
      (item) => item.isTarget || item.isRawTarget || item.node.final_conf >= minConfThreshold
    );
  }

  flat.sort((a, b) => {
    if (state.auto.sortKey === 'conf') {
      if (a.isTarget !== b.isTarget) return a.isTarget ? -1 : 1;
      let cmp = a.node.final_conf - b.node.final_conf;
      if (Math.abs(cmp) < 1e-6) cmp = b.node.depth - a.node.depth;
      return state.auto.sortDesc ? -cmp : cmp;
    }
    let cmp = a.node.depth - b.node.depth;
    if (cmp === 0) cmp = a.node.final_conf - b.node.final_conf;
    return state.auto.sortDesc ? -cmp : cmp;
  });

  document.getElementById('autoResultCount').textContent = String(flat.length);

  const frag = document.createDocumentFragment();
  if (state.auto.viewMode === 'list') {
    if (flat.length === 0) {
      renderEmptyBox(container, t('empty'));
      return;
    }
    flat.forEach((item, idx) => {
      frag.appendChild(buildNodeCardElement(item, idx, false));
    });
  } else {
    let rendered = 0;
    for (let idx = 0; idx < resp.tree.length; idx++) {
      const rootNode = resp.tree[idx];
      const rExp = Array.isArray(rootNode.explain) ? rootNode.explain : [];
      const isTarget = rExp.includes('target_match');
      const isRawTarget = rExp.includes('raw_target_match');
      if (
        minConfThreshold > 0 &&
        rootNode.final_conf < minConfThreshold &&
        !isTarget &&
        !isRawTarget &&
        !hasAnyTargetDescendant(rootNode)
      ) {
        continue;
      }
      const rootStep = convertOpNodeToRecipeStep(rootNode.op, rootNode.op_params);
      frag.appendChild(
        buildNodeCardElement(
          {
            node: rootNode,
            chain: [formatOpWithParams(rootNode)],
            scanSource: extractNodeScanSource(rootNode),
            embeddedInput: rootNode.op === 'extract_embedded' ? decodePayloadB64ToText(rootNode) : null,
            steps: rootStep ? [rootStep] : [],
            isTarget,
            isRawTarget,
          },
          idx,
          true
        )
      );
      rendered++;
    }
    if (rendered === 0) {
      renderEmptyBox(container, t('empty'));
      return;
    }
  }
  container.replaceChildren(frag);
}

// ============================================================================
// Deep Decode Session Controller (`WasmDeepSession` Live Progress Tree)
// ============================================================================

let nextDeepSeq = 1;

function isVicActive() {
  const vicEntry = state.packs.packCatalog.get(VIC_PACK_ID);
  return Boolean(vicEntry && vicEntry.applied && state.packs.activeScorer === VIC_PACK_ID);
}

function updateDeepVicChip() {
  const chip = document.getElementById('deepVicStatusChip');
  if (!chip) return;
  const active = isVicActive();
  chip.classList.toggle('loaded', active);
  chip.classList.toggle('unloaded', !active);
  chip.textContent = active ? t('vicLoadedChip') : t('vicNotLoadedChip');
}

function parseDeepPathStepToRecipe(stepStr) {
  const s = String(stepStr || '').trim();
  if (!s || s === 'plain' || s.startsWith('extract_embedded')) return null;
  const m = s.match(/^([a-z0-9_]+)\((.+)\)$/i);
  if (!m) return s;
  const op = m[1];
  const inner = m[2];
  if (op === 'caesar' || op === 'caesar_auto') {
    const sm = inner.match(/shift=(\d+)/);
    if (sm) return { op: 'caesar', params: { shift: parseInt(sm[1], 10) } };
  }
  if (op === 'xor_1byte' || op === 'xor_single_byte_auto') {
    const km = inner.match(/key=([^\s,)]+)/);
    if (km) return { op: 'xor_1byte', params: { key: km[1] } };
  }
  if (op === 'xor_repeating_auto') {
    const km = inner.match(/key=(.+)$/);
    if (km) return { op: 'xor_key', params: { key: km[1] } };
  }
  return op;
}

function buildDeepTerminalRecipePayload(term) {
  const nodeMap = state.auto.deep.nodeById;
  let baseInput = state.auto.deep.sourceInputText || document.getElementById('autoInput')?.value || '';
  const chainNodes = [];

  if (term && term.id && nodeMap.has(term.id)) {
    let curr = nodeMap.get(term.id);
    const guard = new Set();
    while (curr && curr.id !== 'root' && !guard.has(curr.id)) {
      guard.add(curr.id);
      chainNodes.push(curr);
      curr = curr.parent_id ? nodeMap.get(curr.parent_id) : null;
    }
    chainNodes.reverse();
  }

  if (chainNodes.length > 0) {
    const steps = [];
    for (const cn of chainNodes) {
      if (cn.op === 'extract_embedded' && cn.params && Array.isArray(cn.params.span)) {
        const [s, e] = cn.params.span;
        if (
          state.auto.deep.sourceInputBytes &&
          typeof s === 'number' &&
          typeof e === 'number' &&
          s >= 0 &&
          e <= state.auto.deep.sourceInputBytes.length &&
          e > s
        ) {
          baseInput = decoder.decode(state.auto.deep.sourceInputBytes.subarray(s, e));
        }
        continue;
      }
      const recStep = convertOpNodeToRecipeStep(cn.op, cn.params);
      if (recStep) steps.push(recStep);
    }
    return { baseInput, steps };
  }

  const fallbackSteps = (term.path || []).map(parseDeepPathStepToRecipe).filter(Boolean);
  return { baseInput, steps: fallbackSteps };
}

function extractScanSourceFromPath(pathArr, explainArr) {
  if (Array.isArray(explainArr)) {
    const ex = explainArr.find((x) => typeof x === 'string' && x.startsWith('embedded_source='));
    if (ex) return ex.slice('embedded_source='.length);
  }
  for (const step of pathArr || []) {
    const m = String(step).match(/^extract_embedded\((.+)\)$/);
    if (m && m[1]) return m[1];
  }
  return null;
}

async function startDeepDecodeSession() {
  const inputText = document.getElementById('autoInput')?.value || '';
  if (!inputText) {
    showToast(t('empty'), 'warn');
    return;
  }

  const rawBeam = parseInt(document.getElementById('deepBeamInput')?.value || '20', 10);
  const beamWidth = Number.isNaN(rawBeam) ? 20 : Math.max(5, Math.min(64, rawBeam));
  const beamEl = document.getElementById('deepBeamInput');
  if (beamEl) beamEl.value = String(beamWidth);

  const rawDepth = parseInt(document.getElementById('deepDepthSelect')?.value || '6', 10);
  const maxDepth = Number.isNaN(rawDepth) ? 6 : Math.max(2, Math.min(10, rawDepth));

  state.auto.deep.beamWidth = beamWidth;
  state.auto.deep.maxDepth = maxDepth;

  const sessionId = `deep_${nextDeepSeq++}_${Date.now()}`;
  const inputBytes = encoder.encode(inputText);

  state.auto.deep.running = true;
  state.auto.deep.sessionId = sessionId;
  state.auto.deep.sourceInputText = inputText;
  state.auto.deep.sourceInputBytes = inputBytes;
  state.auto.deep.layers = [];
  state.auto.deep.terminals = [];
  state.auto.deep.nodeById = new Map();
  state.auto.deep.finalResponse = null;
  state.auto.deep.statusBadge = t('deepRunningLayer', 1, maxDepth);

  renderDeepAll();

  const config = {
    beam_width: beamWidth,
    max_depth: maxDepth,
    mode: state.auto.decodeMode,
    target_case_sensitive: state.auto.targetCaseSensitive,
  };
  const parsedPatterns = parseTargetPatterns(state.auto.targetPattern);
  if (parsedPatterns.length > 0) {
    config.target_pattern = parsedPatterns.join('\n');
  }

  try {
    await callWorker('deep_start', { sessionId, bytes: inputBytes, config });
  } catch (err) {
    if (state.auto.deep.sessionId === sessionId) {
      state.auto.deep.running = false;
      state.auto.deep.sessionId = null;
      state.auto.deep.statusBadge = err.message;
      renderDeepAll();
    }
  }
}

async function stopDeepDecodeSession() {
  const sid = state.auto.deep.sessionId;
  state.auto.deep.running = false;
  state.auto.deep.sessionId = null;
  state.auto.deep.statusBadge = t('deepStoppedBadge');
  renderDeepAll();

  if (!worker) return;

  // Send immediate cancel (.free()) to Worker; if Worker is mid-heavy-step >250ms, respawn cleanly
  let acked = false;
  const guardTimer = setTimeout(() => {
    if (!acked) {
      respawnWorkerAndRestorePacks().catch(() => {});
    }
  }, 250);

  try {
    await callWorker('deep_cancel', { sessionId: sid });
    acked = true;
  } catch (_) {
    acked = true;
  } finally {
    clearTimeout(guardTimer);
  }
}

function handleWorkerStreamEvent(msg) {
  const { event, sessionId, data, error } = msg;
  if (!sessionId || sessionId !== state.auto.deep.sessionId) return;

  if (event === 'deep_layer' && data) {
    for (const n of data.nodes || []) {
      if (n && n.id) state.auto.deep.nodeById.set(n.id, n);
    }
    // Collapse previous layers automatically to keep tree scannable while expanding newest layer
    for (const prev of state.auto.deep.layers) {
      prev._expanded = false;
    }
    data._expanded = true;
    state.auto.deep.layers.push(data);
    state.auto.deep.terminals = Array.isArray(data.terminals) ? data.terminals : [];

    const totalMs = state.auto.deep.layers.reduce(
      (acc, l) => acc + Number(l.layer_wall_ms ?? l.elapsed_ms ?? 0),
      0
    );
    const elapsedEl = document.getElementById('autoElapsedStat');
    if (elapsedEl) elapsedEl.textContent = `${totalMs.toFixed(2)} ms`;

    if (!data.done) {
      const nextLayer = Math.min(state.auto.deep.maxDepth, (data.depth || 0) + 1);
      state.auto.deep.statusBadge = t('deepRunningLayer', nextLayer, state.auto.deep.maxDepth);
    }
    renderDeepAll();
    return;
  }

  if (event === 'deep_done') {
    state.auto.deep.running = false;
    state.auto.deep.sessionId = null;
    state.auto.deep.finalResponse = data || null;
    const totalMs =
      data && data.elapsed_ms
        ? Number(data.elapsed_ms).toFixed(1)
        : state.auto.deep.layers
            .reduce((acc, l) => acc + Number(l.layer_wall_ms ?? l.elapsed_ms ?? 0), 0)
            .toFixed(1);
    state.auto.deep.statusBadge = t('deepDoneBadge', totalMs);
    if (data && data.active_scorer) {
      updateScorerPill(data.active_scorer, data.active_ranker);
    }
    renderDeepAll();
    return;
  }

  if (event === 'deep_cancelled') {
    state.auto.deep.running = false;
    state.auto.deep.sessionId = null;
    state.auto.deep.statusBadge = t('deepStoppedBadge');
    renderDeepAll();
    return;
  }

  if (event === 'deep_error') {
    state.auto.deep.running = false;
    state.auto.deep.sessionId = null;
    state.auto.deep.statusBadge = error || 'Deep error';
    renderDeepAll();
  }
}

function renderDeepTerminals() {
  const listEl = document.getElementById('deepTerminalsList');
  const countEl = document.getElementById('deepTerminalCount');
  const statusEl = document.getElementById('deepRunStatusBadge');
  if (!listEl || !countEl) return;

  const terminals = state.auto.deep.terminals || [];
  countEl.textContent = String(terminals.length);

  if (state.auto.speedMode === 'deep') {
    document.getElementById('autoResultCount').textContent = String(terminals.length);
  }

  if (statusEl) {
    if (state.auto.deep.statusBadge) {
      statusEl.textContent = state.auto.deep.statusBadge;
      statusEl.hidden = false;
    } else {
      statusEl.hidden = true;
    }
  }

  if (terminals.length === 0) {
    renderEmptyBox(listEl, state.auto.deep.running ? '...' : t('noTerminalsYet'));
    return;
  }

  const frag = document.createDocumentFragment();
  terminals.forEach((term, idx) => {
    const fullText = decodePayloadB64ToText(term);
    const pct = `${((term.final_conf || 0) * 100).toFixed(1)}%`;
    const stab = stabilityClass(term.final_conf || 0);
    const scanSource = extractScanSourceFromPath(term.path, term.explain);

    const card = domEl(
      'div',
      'node-card expanded' + (term.target_matched ? ' target-hit' : idx === 0 ? ' top-hit' : '')
    );

    const summary = domEl('div', 'node-summary');
    summary.append(
      domEl('span', `stab-dot ${stab}`),
      domEl('span', 'badge-depth', `d${term.depth}`),
      domEl('span', 'pill mono', `T${term.tier || 1}`)
    );

    const pathStr = (term.path || []).join(' → ') || term.op;
    const opBadge = domEl('span', 'badge-op', pathStr);
    opBadge.title = pathStr;
    summary.appendChild(opBadge);

    if (scanSource) {
      summary.appendChild(domEl('span', 'badge-source', scanSource));
    }
    if (term.target_matched) {
      summary.appendChild(domEl('span', 'badge-target', 'match'));
    }

    summary.appendChild(domEl('span', `badge-conf ${confBadgeClass(term.final_conf || 0)}`, pct));

    const inlinePrev = domEl('span', 'node-preview-inline');
    appendHighlightedTextNodes(
      inlinePrev,
      term.preview || '',
      state.auto.targetPattern,
      state.auto.targetCaseSensitive,
      Boolean(term.target_matched),
      term.explain
    );
    summary.appendChild(inlinePrev);

    const btnCopyQuick = domEl('button', 'btn btn-xs primary', 'Copy');
    btnCopyQuick.type = 'button';
    btnCopyQuick.addEventListener('click', (e) => {
      e.stopPropagation();
      copyText(fullText, t('copiedBytes', term.byte_len || fullText.length));
    });
    summary.append(btnCopyQuick, domEl('span', 'geo-toggle'));
    summary.addEventListener('click', () => card.classList.toggle('expanded'));

    const details = domEl('div', 'node-details');
    const fullBox = domEl('div', 'full-preview-box');
    appendHighlightedTextNodes(
      fullBox,
      fullText,
      state.auto.targetPattern,
      state.auto.targetCaseSensitive,
      Boolean(term.target_matched),
      term.explain
    );

    const btnRow = domEl('div', 'btn-row');
    const btnCopyFull = domEl('button', 'btn btn-xs primary', `Copy (${term.byte_len || 0} B)`);
    btnCopyFull.type = 'button';
    btnCopyFull.addEventListener('click', (e) => {
      e.stopPropagation();
      copyText(fullText, t('copiedBytes', term.byte_len || 0));
    });

    const btnRecipe = domEl('button', 'btn btn-xs primary', t('openInRecipe'));
    btnRecipe.type = 'button';
    btnRecipe.addEventListener('click', (e) => {
      e.stopPropagation();
      const { baseInput, steps } = buildDeepTerminalRecipePayload(term);
      openInRecipeFromPlugin(baseInput, steps);
      showToast(t('openedRecipe'), 'ok');
    });

    const btnUseInp = domEl('button', 'btn btn-xs', t('useInput'));
    btnUseInp.type = 'button';
    btnUseInp.addEventListener('click', (e) => {
      e.stopPropagation();
      setTabInput('auto', fullText, false);
    });

    btnRow.append(btnCopyFull, btnRecipe, btnUseInp);
    details.append(fullBox, btnRow);
    card.append(summary, details);
    frag.appendChild(card);
  });

  listEl.replaceChildren(frag);
}

function renderDeepLayers() {
  const wrap = document.getElementById('deepLayersList');
  const prunedBtn = document.getElementById('deepTogglePrunedBtn');
  if (!wrap) return;

  const layers = state.auto.deep.layers || [];
  let totalPrunedNodes = 0;
  for (const snap of layers) {
    for (const n of snap.nodes || []) {
      if (n.depth === snap.depth && (n.status === 'pruned_junk' || n.status === 'pruned_beam')) {
        totalPrunedNodes++;
      }
    }
  }
  if (prunedBtn) {
    prunedBtn.classList.toggle('active', state.auto.deep.showPruned);
    prunedBtn.textContent =
      totalPrunedNodes > 0 ? t('showPrunedCount', totalPrunedNodes) : t('showPruned');
  }

  if (layers.length === 0) {
    renderEmptyBox(wrap, t('deepIdleHint'));
    return;
  }

  const frag = document.createDocumentFragment();
  for (const snap of layers) {
    const layerNodes = (snap.nodes || []).filter((n) => n.depth === snap.depth);
    const vicPrunedCount = layerNodes.filter((n) => n.viability_reason === 'vic_junk_pruned').length;
    const layerTermCount = layerNodes.filter((n) => n.status === 'terminal').length;
    const ms = Number(snap.layer_wall_ms ?? snap.elapsed_ms ?? 0).toFixed(1);

    const card = domEl('div', 'deep-layer-card' + (snap._expanded ? ' expanded' : ''));
    const head = domEl('div', 'deep-layer-head');

    const statsBar = domEl('div', 'deep-layer-stats');
    statsBar.append(
      domEl('span', 'badge-depth', t('layerTitle', snap.depth)),
      domEl('span', 'deep-stat-pill', t('statExpanded', snap.expanded_count || 0)),
      domEl('span', 'deep-stat-pill', t('statKept', snap.kept_count || 0))
    );

    if (vicPrunedCount > 0 || isVicActive()) {
      statsBar.appendChild(domEl('span', 'deep-stat-pill vic', t('statVicPruned', vicPrunedCount)));
    } else {
      statsBar.appendChild(
        domEl('span', 'deep-stat-pill', t('statJunkPruned', snap.pruned_junk_count || 0))
      );
    }

    statsBar.append(
      domEl('span', 'deep-stat-pill term', t('statTerminals', layerTermCount)),
      domEl('span', 'deep-stat-pill', `${ms} ms`)
    );

    head.append(statsBar, domEl('span', 'geo-toggle'));
    head.addEventListener('click', () => {
      snap._expanded = !snap._expanded;
      card.classList.toggle('expanded', snap._expanded);
    });

    const body = domEl('div', 'deep-layer-body');
    const visibleNodes = layerNodes.filter((n) => {
      if (state.auto.deep.showPruned) return true;
      return n.status === 'terminal' || n.status === 'active';
    });

    if (visibleNodes.length === 0) {
      body.appendChild(domEl('div', 'muted', t('empty')));
    } else {
      for (const n of visibleNodes) {
        const isTerm = n.status === 'terminal';
        const isActive = n.status === 'active';
        const rowClass = isTerm ? 'status-terminal' : isActive ? 'status-active' : 'status-pruned';
        const badgeVariant = isTerm ? 'terminal' : isActive ? 'active' : 'pruned';
        const statusLabel =
          n.viability_reason === 'vic_junk_pruned' ? 'vic_junk_pruned' : n.status;

        const bRow = domEl('div', `deep-branch-row ${rowClass}`);
        const bTop = domEl('div', 'deep-branch-top');

        const dotClass = isTerm ? 'stab-dot green' : isActive ? 'geo-dot accent' : 'geo-dot';
        const pathLabel = (n.path || []).join(' → ') || n.op;
        const scanSrc = extractScanSourceFromPath(n.path, null);

        bTop.append(
          domEl('span', dotClass),
          domEl('span', `deep-status-badge ${badgeVariant}`, statusLabel),
          domEl('span', 'chain-pill', pathLabel)
        );
        if (scanSrc) {
          bTop.appendChild(domEl('span', 'badge-source', scanSrc));
        }
        bTop.appendChild(domEl('span', 'pill mono', `${((n.score || 0) * 100).toFixed(1)}% · ${n.byte_len} B`));
        if (n.viability_reason && n.viability_reason !== 'vic_junk_pruned') {
          bTop.appendChild(domEl('span', 'deep-reason-tag', n.viability_reason));
        }

        const bPrev = domEl('div', 'deep-branch-preview', n.preview || '');
        bRow.append(bTop, bPrev);
        body.appendChild(bRow);
      }
    }

    card.append(head, body);
    frag.appendChild(card);
  }

  wrap.replaceChildren(frag);
}

function renderDeepAll() {
  const runBtn = document.getElementById('deepRunBtn');
  const stopBtn = document.getElementById('deepStopBtn');
  if (runBtn) runBtn.disabled = state.auto.deep.running;
  if (stopBtn) stopBtn.disabled = !state.auto.deep.running;
  updateDeepVicChip();
  renderDeepTerminals();
  renderDeepLayers();
}

// ============================================================================
// TAB 2: CODEC (All 60 Codecs with Safe DOM Rendering)
// ============================================================================

function renderCodecCatalog() {
  const grid = document.getElementById('codecGrid');
  if (!grid) return;
  const q = state.codec.search.trim().toLowerCase();

  const filtered = CODEC_CATALOG.filter((c) => {
    if (state.codec.category !== 'all' && c.cat !== state.codec.category) return false;
    if (q && !c.id.toLowerCase().includes(q) && !c.name.toLowerCase().includes(q)) return false;
    return true;
  });

  const frag = document.createDocumentFragment();
  for (const c of filtered) {
    const isStego = c.cat === 'stego';
    const item = domEl(
      'div',
      'codec-item' +
        (isStego ? ' codec-item-stego' : '') +
        (c.id === state.codec.selectedId ? ' selected' : '')
    );
    if (isStego) {
      const head = domEl('div', 'codec-item-head');
      head.append(domEl('span', 'codec-item-id', c.id), domEl('span', 'codec-stego-badge', 'STEGO'));
      item.append(head, domEl('span', 'codec-item-name', c.name));
    } else {
      item.append(domEl('span', 'codec-item-id', c.id), domEl('span', 'codec-item-name', c.name));
    }
    item.addEventListener('click', () => {
      state.codec.selectedId = c.id;
      renderCodecCatalog();
      renderCodecParamForm();
      runCodecTransform();
    });
    frag.appendChild(item);
  }
  grid.replaceChildren(frag);
}

function segmentGraphemes(str) {
  if (!str) return [];
  if (typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function') {
    const seg = new Intl.Segmenter(undefined, { granularity: 'grapheme' });
    return Array.from(seg.segment(str), (s) => s.segment);
  }
  return Array.from(str);
}

function insertHiddenPayloadIntoCarrier(carrier, hiddenStr, position, method, preset) {
  if (!carrier) return hiddenStr;
  if (!hiddenStr) return carrier;
  if (position === 'start') return hiddenStr + carrier;
  if (position === 'end') return carrier + hiddenStr;

  const graphemes = segmentGraphemes(carrier);
  if (graphemes.length === 0) return hiddenStr;

  if (position === 'after_first' || graphemes.length === 1) {
    return graphemes[0] + hiddenStr + graphemes.slice(1).join('');
  }

  if (position === 'spread') {
    const hiddenChars = Array.from(hiddenStr);
    let minChunk = 2;
    if (method === 'zero_width' || method === 'sneaky_bits') {
      const byteChunk = method === 'zero_width' && preset === '330k' ? 4 : 8;
      if (hiddenChars.length >= byteChunk * 2) minChunk = byteChunk;
    }
    const numSlots = Math.min(graphemes.length, Math.floor(hiddenChars.length / minChunk));
    if (numSlots <= 1) {
      return graphemes[0] + hiddenStr + graphemes.slice(1).join('');
    }
    const slotChunks = new Map();
    const baseSize = Math.floor(hiddenChars.length / numSlots);
    const rem = hiddenChars.length % numSlots;
    let cursor = 0;
    for (let k = 0; k < numSlots; k++) {
      const len = baseSize + (k < rem ? 1 : 0);
      const slotIdx = Math.floor((k * graphemes.length) / numSlots);
      slotChunks.set(slotIdx, hiddenChars.slice(cursor, cursor + len).join(''));
      cursor += len;
    }
    let out = '';
    for (let i = 0; i < graphemes.length; i++) {
      out += graphemes[i];
      if (slotChunks.has(i)) out += slotChunks.get(i);
    }
    return out;
  }

  return carrier + hiddenStr;
}

function renderCodecParamForm() {
  const box = document.getElementById('codecParamBox');
  if (!box) return;
  const id = state.codec.selectedId;
  const p = state.codec.params;
  const frag = document.createDocumentFragment();

  const appendPositionSelector = () => {
    if (state.codec.mode !== 'encode') return;
    const posRow = domEl('div', 'form-row');
    posRow.appendChild(domEl('label', '', t('invPositionLabel')));
    const bar = domEl('div', 'btn-row');
    for (const [posKey, i18nKey] of [
      ['end', 'invPosEnd'],
      ['start', 'invPosStart'],
      ['after_first', 'invPosAfterFirst'],
      ['spread', 'invPosSpread'],
    ]) {
      const b = domEl('button', 'btn btn-xs' + (p.position === posKey ? ' active' : ''), t(i18nKey));
      b.type = 'button';
      b.addEventListener('click', () => {
        p.position = posKey;
        renderCodecParamForm();
        runCodecTransform();
      });
      bar.appendChild(b);
    }
    posRow.appendChild(bar);
    frag.appendChild(posRow);
  };

  if (
    id === 'unicode_tags' ||
    id === 'variation_selectors' ||
    id === 'zero_width' ||
    id === 'sneaky_bits'
  ) {
    if (id === 'zero_width') {
      const presetRow = domEl('div', 'form-row');
      presetRow.appendChild(domEl('label', '', 'Preset'));
      const bar = domEl('div', 'btn-row');
      for (const preset of ['zwsp', 'sneaky_bits', '330k']) {
        const b = domEl('button', 'btn btn-xs' + (p.preset === preset ? ' active' : ''), preset);
        b.type = 'button';
        b.addEventListener('click', () => {
          p.preset = preset;
          renderCodecParamForm();
          runCodecTransform();
        });
        bar.appendChild(b);
      }
      presetRow.appendChild(bar);
      frag.appendChild(presetRow);
    }

    const cRow = domEl('div', 'form-row');
    cRow.appendChild(domEl('label', '', 'Carrier'));
    const cInp = domEl('input');
    cInp.type = 'text';
    cInp.spellcheck = false;
    cInp.value = p.carrier;
    cInp.placeholder = id === 'variation_selectors' ? t('carrierCharPlaceholder') : t('carrierPlaceholder');
    cInp.addEventListener('input', (e) => {
      p.carrier = e.target.value;
      runCodecTransform();
    });
    cRow.appendChild(cInp);
    frag.appendChild(cRow);

    appendPositionSelector();

    if (id === 'unicode_tags') {
      const wRow = domEl('div', 'btn-row');
      const wBtn = domEl('button', 'btn btn-xs' + (p.wrap_tags ? ' active' : ''), 'wrap_tags');
      wBtn.type = 'button';
      wBtn.addEventListener('click', () => {
        p.wrap_tags = !p.wrap_tags;
        renderCodecParamForm();
        runCodecTransform();
      });
      wRow.appendChild(wBtn);
      frag.appendChild(wRow);
    }
  } else if (id === 'caesar') {
    const row = domEl('div', 'form-row');
    row.appendChild(domEl('label', '', 'Shift (1..25)'));
    const inp = domEl('input');
    inp.type = 'number';
    inp.min = '1';
    inp.max = '25';
    inp.value = String(p.shift);
    inp.addEventListener('input', (e) => {
      p.shift = parseInt(e.target.value, 10) || 0;
      runCodecTransform();
    });
    row.appendChild(inp);
    frag.appendChild(row);
  } else if (id === 'vigenere' || id === 'xor_key') {
    const row = domEl('div', 'form-row');
    row.appendChild(domEl('label', '', 'Key'));
    const inp = domEl('input');
    inp.type = 'text';
    inp.spellcheck = false;
    inp.value = p.key;
    inp.placeholder = t('keyPlaceholder');
    inp.addEventListener('input', (e) => {
      p.key = e.target.value;
      runCodecTransform();
    });
    row.appendChild(inp);
    frag.appendChild(row);
  } else if (id === 'rail_fence') {
    const row = domEl('div', 'form-row');
    row.appendChild(domEl('label', '', 'Rails (2..64)'));
    const inp = domEl('input');
    inp.type = 'number';
    inp.min = '2';
    inp.max = '64';
    inp.value = String(p.rails);
    inp.addEventListener('input', (e) => {
      p.rails = parseInt(e.target.value, 10) || 2;
      runCodecTransform();
    });
    row.appendChild(inp);
    frag.appendChild(row);
  } else if (id === 'xor_1byte') {
    const row = domEl('div', 'form-row');
    row.appendChild(domEl('label', '', 'Byte Key (0..255)'));
    const inp = domEl('input');
    inp.type = 'number';
    inp.min = '0';
    inp.max = '255';
    inp.value = String(p.byteKey);
    inp.addEventListener('input', (e) => {
      const n = parseInt(e.target.value, 10);
      p.byteKey = Number.isNaN(n) ? 0 : Math.max(0, Math.min(255, n));
      runCodecTransform();
    });
    row.appendChild(inp);
    frag.appendChild(row);
  } else if (id === 'affine') {
    const row = domEl('div', 'btn-row');
    const colA = domEl('div', 'form-row');
    colA.style.flex = '1';
    colA.appendChild(domEl('label', '', 'a (coprime 26)'));
    const inpA = domEl('input');
    inpA.type = 'number';
    inpA.value = String(p.a);
    inpA.addEventListener('input', (e) => {
      p.a = parseInt(e.target.value, 10) || 1;
      runCodecTransform();
    });
    colA.appendChild(inpA);

    const colB = domEl('div', 'form-row');
    colB.style.flex = '1';
    colB.appendChild(domEl('label', '', 'b'));
    const inpB = domEl('input');
    inpB.type = 'number';
    inpB.value = String(p.b);
    inpB.addEventListener('input', (e) => {
      p.b = parseInt(e.target.value, 10) || 0;
      runCodecTransform();
    });
    colB.appendChild(inpB);
    row.append(colA, colB);
    frag.appendChild(row);
  }

  if (frag.childNodes.length === 0) {
    box.hidden = true;
    box.replaceChildren();
  } else {
    box.hidden = false;
    box.replaceChildren(frag);
  }
}

function buildCodecParamsObject(id, forEncode = true) {
  const p = state.codec.params;
  if (id === 'unicode_tags') {
    return { wrap_tags: Boolean(p.wrap_tags) };
  }
  if (id === 'variation_selectors') {
    return undefined;
  }
  if (id === 'zero_width') {
    return { preset: p.preset || 'zwsp' };
  }
  if (id === 'caesar') return { shift: Number(p.shift) };
  if (id === 'xor_key') {
    if (/^0x(?:[0-9a-f]{2})+$/i.test(p.key.trim())) {
      return { key_hex: p.key.trim().slice(2) };
    }
    return { key: p.key };
  }
  if (id === 'vigenere') return { key: p.key };
  if (id === 'rail_fence') return { rails: Number(p.rails) };
  if (id === 'xor_1byte') return { key: Number(p.byteKey) };
  if (id === 'affine') return { a: Number(p.a), b: Number(p.b) };
  void forEncode;
  return undefined;
}

async function runCodecTransform() {
  const id = state.codec.selectedId;
  const mode = state.codec.mode;
  const badge = document.getElementById('activeCodecBadge');
  if (badge) badge.textContent = `${id} · ${mode === 'encode' ? 'Encode' : 'Decode'}`;

  const inputText = document.getElementById('codecInput')?.value || '';
  const outEl = document.getElementById('codecOutput');
  const banner = document.getElementById('codecInvisibleBanner');
  if (!outEl || !banner) return;

  if (!inputText) {
    outEl.value = '';
    document.getElementById('codecInvisibleStat').textContent = `0 ${t('hiddenUnit')} · 0 B`;
    document.getElementById('codecCodepointPreview').textContent = '';
    document.getElementById('codecCopyBtn').textContent = 'Copy (0 B)';
    banner.classList.remove('has-hidden');
    return;
  }

  if ((id === 'vigenere' || id === 'xor_key') && !state.codec.params.key) {
    outEl.value = '';
    outEl.placeholder = t('keyPlaceholder');
    return;
  }

  const inputBytes = encoder.encode(inputText);
  const params = buildCodecParamsObject(id, mode === 'encode');
  const isStego =
    id === 'unicode_tags' ||
    id === 'variation_selectors' ||
    id === 'zero_width' ||
    id === 'sneaky_bits';

  try {
    let outText = '';
    if (id === 'sneaky_bits') {
      if (mode === 'encode') {
        outText = encodeSneakyBits(
          inputText,
          state.codec.params.carrier || '',
          state.codec.params.position || 'end'
        );
      } else {
        const res = decodeSneakyBits(inputText);
        if (!res.ok) throw new Error(formatSneakyDecodeError(res));
        outText = res.text;
      }
    } else if (mode === 'encode') {
      const opSpec = params ? { op: id, params } : id;
      const resp = await callWorker('encode', { bytes: inputBytes, opSpec });
      if (resp.status !== 'ok') throw new Error(resp.error || 'Encode failed');
      const rawOut = resp.text || '';
      outText =
        isStego && state.codec.params.carrier
          ? insertHiddenPayloadIntoCarrier(
              state.codec.params.carrier,
              rawOut,
              state.codec.params.position || 'end',
              id,
              state.codec.params.preset
            )
          : rawOut;
    } else {
      const step = params ? { op: id, params } : id;
      const resp = await callWorker('recipe', {
        bytes: inputBytes,
        recipe: { pipeline: [step] },
      });
      if (resp.status !== 'ok' || !resp.tree || resp.tree.length === 0) {
        throw new Error(resp.error || 'Decode failed');
      }
      outText = decodePayloadB64ToText(resp.tree[0]);
    }

    outEl.value = outText;
    const stats = analyzeInvisibleChars(outText);
    document.getElementById('codecInvisibleStat').textContent = `${stats.count} ${t('hiddenUnit')} · ${stats.byteLen} B`;
    document.getElementById('codecCodepointPreview').textContent =
      stats.sampleHex.length > 0 ? stats.sampleHex.join(' ') : '';
    banner.classList.toggle('has-hidden', stats.count > 0);
    document.getElementById('codecCopyBtn').textContent =
      stats.count > 0
        ? `Copy (${stats.count} ${t('hiddenUnit')} · ${stats.byteLen} B)`
        : `Copy (${stats.byteLen} B)`;
  } catch (err) {
    outEl.value = err.message;
    document.getElementById('codecInvisibleStat').textContent = `0 ${t('hiddenUnit')} · 0 B`;
    document.getElementById('codecCodepointPreview').textContent = '';
    banner.classList.remove('has-hidden');
  }
}

// ============================================================================
// TAB 3: RECIPE PIPELINE (Safe DOM Rendering + Lazy CyberChef)
// ============================================================================

function parseRecipeStepPayload(step) {
  if (step.op === 'sneaky_bits') {
    return { ready: true, spec: { op: 'zero_width', params: { preset: 'sneaky_bits' } } };
  }
  const schema = RECIPE_PARAM_SCHEMA[step.op];
  if (!schema) {
    if (step.params && typeof step.params === 'object' && Object.keys(step.params).length > 0) {
      return { ready: true, spec: { op: step.op, params: step.params } };
    }
    return { ready: true, spec: step.op };
  }
  const hint = t(schema.hintKey);
  const raw = step.params || {};
  const parsed = {};
  for (const field of schema.fields) {
    const val = raw[field.key];
    if (val === undefined || val === null || String(val).trim() === '') {
      return { ready: false, hint };
    }
    const strVal = String(val).trim();
    if (step.op === 'xor_1byte' && field.key === 'key') {
      if (/^0x[0-9a-f]{1,2}$/i.test(strVal)) {
        parsed.key = strVal;
      } else {
        const num = Number(strVal);
        if (!Number.isInteger(num) || num < 0 || num > 255) {
          return { ready: false, hint: 'Key 0..255 / 0xNN' };
        }
        parsed.key = num;
      }
    } else if (step.op === 'xor_key' && field.key === 'key') {
      if (/^0x(?:[0-9a-f]{2})+$/i.test(strVal)) {
        return { ready: true, spec: { op: 'xor_key', params: { key_hex: strVal.slice(2) } } };
      }
      parsed.key = strVal;
    } else if (field.type === 'number') {
      const num = Number(strVal);
      if (!Number.isInteger(num)) {
        return { ready: false, hint };
      }
      parsed[field.key] = num;
    } else {
      parsed[field.key] = strVal;
    }
  }
  return { ready: true, spec: { op: step.op, params: parsed } };
}

function renderRecipeQuickChips() {
  const wrap = document.getElementById('recipeQuickChips');
  if (!wrap) return;
  const q = state.recipe.filter.trim().toLowerCase();
  const list = CODEC_CATALOG.filter(
    (c) => !q || c.id.toLowerCase().includes(q) || c.name.toLowerCase().includes(q)
  );
  const frag = document.createDocumentFragment();
  for (const c of list) {
    const btn = domEl('button', 'chip', `+ ${c.id}`);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      const hasParams = Boolean(RECIPE_PARAM_SCHEMA[c.id]);
      state.recipe.steps.push({ op: c.id, params: {} });
      state.recipe.focusStepIdx = hasParams ? state.recipe.steps.length - 1 : -1;
      renderRecipePipeline();
      runRecipeExecution();
    });
    frag.appendChild(btn);
  }
  wrap.replaceChildren(frag);
}

function renderRecipePipeline() {
  const list = document.getElementById('recipePipelineList');
  if (!list) return;
  if (state.recipe.steps.length === 0) {
    renderEmptyBox(list, t('noSteps'));
    return;
  }

  let inputToFocus = null;
  const frag = document.createDocumentFragment();

  state.recipe.steps.forEach((step, idx) => {
    const schema = RECIPE_PARAM_SCHEMA[step.op];
    const check = parseRecipeStepPayload(step);
    const card = domEl('div', 'step-card' + (!check.ready ? ' needs-param' : ''));

    const top = domEl('div', 'step-top');
    const titleWrap = domEl('div', 'step-title');
    titleWrap.append(
      domEl('span', 'badge-depth', `#${idx + 1}`),
      domEl('span', 'mono bold', step.op)
    );
    if (!check.ready) {
      titleWrap.appendChild(domEl('span', 'step-hint', check.hint));
    }

    const btns = domEl('div', 'btn-row');
    const btnUp = domEl('button', 'btn btn-xs', t('up'));
    btnUp.type = 'button';
    btnUp.disabled = idx === 0;
    btnUp.addEventListener('click', () => {
      if (idx > 0) {
        const tmp = state.recipe.steps[idx - 1];
        state.recipe.steps[idx - 1] = state.recipe.steps[idx];
        state.recipe.steps[idx] = tmp;
        renderRecipePipeline();
        runRecipeExecution();
      }
    });

    const btnDown = domEl('button', 'btn btn-xs', t('down'));
    btnDown.type = 'button';
    btnDown.disabled = idx === state.recipe.steps.length - 1;
    btnDown.addEventListener('click', () => {
      if (idx + 1 < state.recipe.steps.length) {
        const tmp = state.recipe.steps[idx + 1];
        state.recipe.steps[idx + 1] = state.recipe.steps[idx];
        state.recipe.steps[idx] = tmp;
        renderRecipePipeline();
        runRecipeExecution();
      }
    });

    const btnDel = domEl('button', 'btn btn-xs danger', t('remove'));
    btnDel.type = 'button';
    btnDel.addEventListener('click', () => {
      state.recipe.steps.splice(idx, 1);
      renderRecipePipeline();
      runRecipeExecution();
    });

    btns.append(btnUp, btnDown, btnDel);
    top.append(titleWrap, btns);
    card.appendChild(top);

    if (schema) {
      const paramRow = domEl('div', 'step-param-row');
      schema.fields.forEach((field, fIdx) => {
        const inp = domEl('input');
        inp.type = field.type;
        inp.spellcheck = false;
        inp.placeholder = field.placeholderKey ? t(field.placeholderKey) : field.placeholder || '';
        if (field.min !== undefined) inp.min = String(field.min);
        if (field.max !== undefined) inp.max = String(field.max);
        inp.value =
          step.params && step.params[field.key] !== undefined ? String(step.params[field.key]) : '';

        inp.addEventListener('input', (e) => {
          step.params[field.key] = e.target.value;
          const nextCheck = parseRecipeStepPayload(step);
          card.classList.toggle('needs-param', !nextCheck.ready);
          const hintEl = titleWrap.querySelector('.step-hint');
          if (!nextCheck.ready) {
            if (hintEl) hintEl.textContent = nextCheck.hint;
            else titleWrap.appendChild(domEl('span', 'step-hint', nextCheck.hint));
          } else if (hintEl) {
            hintEl.remove();
          }
          runRecipeExecution();
        });

        paramRow.appendChild(inp);
        if (idx === state.recipe.focusStepIdx && fIdx === 0) {
          inputToFocus = inp;
        }
      });
      card.appendChild(paramRow);
    }

    frag.appendChild(card);
  });

  list.replaceChildren(frag);
  if (inputToFocus) {
    state.recipe.focusStepIdx = -1;
    inputToFocus.focus();
  }
}

let lastRecipeFinalText = '';

async function runRecipeExecution() {
  const outWrap = document.getElementById('recipeStepsOutput');
  if (!outWrap) return;
  const text = document.getElementById('recipeInput')?.value || '';

  if (!text || state.recipe.steps.length === 0) {
    lastRecipeFinalText = '';
    renderEmptyBox(outWrap, t('empty'));
    return;
  }

  const pipeline = [];
  for (let i = 0; i < state.recipe.steps.length; i++) {
    const check = parseRecipeStepPayload(state.recipe.steps[i]);
    if (!check.ready) {
      lastRecipeFinalText = '';
      renderEmptyBox(outWrap, t('needParamForStep', check.hint, i + 1, state.recipe.steps[i].op));
      return;
    }
    pipeline.push(check.spec);
  }

  try {
    const resp = await callWorker('recipe', {
      bytes: encoder.encode(text),
      recipe: { pipeline },
    });
    if (resp.status !== 'ok') {
      renderEmptyBox(outWrap, resp.error || 'Recipe error');
      return;
    }

    const nodes = resp.tree || [];
    const frag = document.createDocumentFragment();
    nodes.forEach((n, idx) => {
      const stepText = decodePayloadB64ToText(n);
      if (idx === nodes.length - 1) lastRecipeFinalText = stepText;

      const card = domEl('div', 'node-card expanded' + (idx === nodes.length - 1 ? ' top-hit' : ''));
      const summary = domEl('div', 'node-summary');
      summary.append(
        domEl('span', 'badge-depth', `#${idx + 1}`),
        domEl('span', 'badge-op', formatOpWithParams(n)),
        domEl('span', 'pill mono', `${n.byte_len} B · ${n.kind}`),
        domEl('span', 'node-preview-inline', '')
      );
      const copyBtn = domEl('button', 'btn btn-xs act-step-copy', 'Copy');
      copyBtn.type = 'button';
      copyBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyText(stepText, t('copiedStep', idx + 1));
      });
      summary.appendChild(copyBtn);

      const details = domEl('div', 'node-details');
      details.style.display = 'block';
      const box = domEl('div', 'full-preview-box', stepText);
      box.style.marginBottom = '0';
      details.appendChild(box);

      card.append(summary, details);
      frag.appendChild(card);
    });
    outWrap.replaceChildren(frag);
  } catch (err) {
    renderEmptyBox(outWrap, err.message);
  }
}

// ============================================================================
// MODEL PACKS (.vxc Ed25519 + pack_info) & CORE AI TAB (Vic-1.1.1 + Review)
// ============================================================================

function updateScorerPill(scorerId, rankerId = undefined) {
  const id = scorerId || 'heuristic_v1';
  state.packs.activeScorer = id;
  if (rankerId) state.packs.activeRanker = rankerId;

  const pill = document.getElementById('scorerStatusPill');
  const pillText = document.getElementById('scorerStatusText');
  const badge = document.getElementById('packActiveBadge');
  if (pillText) pillText.textContent = id;
  if (badge) badge.textContent = id;

  const isCustom = id !== 'heuristic_v1';
  if (pill) pill.classList.toggle('pack-active', isCustom);
  if (badge) badge.classList.toggle('pack-active', isCustom);
  const sq = pill && pill.querySelector('.geo-sq');
  if (sq) sq.classList.toggle('accent', isCustom);

  updateDeepVicChip();
}

function syncPacksAndAiUI(lastResp = null) {
  const statusBox = document.getElementById('packStatusOutput');
  if (statusBox && lastResp) {
    statusBox.textContent = JSON.stringify(lastResp, null, 2);
  }
  updateDeepVicChip();
  renderAiTab();
  renderServerModelList();
}

async function loadPackBytesIntoWorker(packBytes, sourceLabel = 'custom.vxc', options = {}) {
  const bytesCopy = new Uint8Array(packBytes);
  const statusBox = document.getElementById('packStatusOutput');
  try {
    const resp = await callWorker('load_pack', { packBytes: bytesCopy });
    if (options.temporary) {
      return { ok: resp.status === 'ok', resp, error: resp.error || null };
    }
    if (resp.status !== 'ok') {
      if (statusBox) statusBox.textContent = `[REJECT ${sourceLabel}]\n${resp.error}`;
      if (!options.silent) showToast(t('packRejected'), 'warn');
      return { ok: false, resp, error: resp.error || 'Pack rejected' };
    }

    // Query authoritative verified metadata directly from WASM pack_info()
    let infoResp = resp;
    try {
      const queried = await callWorker('pack_info', { packId: resp.pack_id });
      if (queried && queried.status === 'ok') {
        infoResp = queried;
      }
    } catch (_) {}

    state.packs.activePacksMemory.set(resp.pack_id, bytesCopy);
    state.packs.packCatalog.set(resp.pack_id, {
      pack_id: resp.pack_id,
      display_name: infoResp.display_name || resp.display_name || resp.pack_id,
      version: infoResp.version || resp.version || '1.0.0',
      pack_type: infoResp.pack_type || resp.pack_type || 'scorer',
      engine_format: infoResp.engine_format || resp.engine_format || 'vxc',
      size_bytes: bytesCopy.byteLength,
      recommended_ram_mb: infoResp.recommended_ram_mb ?? resp.recommended_ram_mb ?? 1,
      description_vi: infoResp.description_vi || resp.description_vi || '',
      description_en: infoResp.description_en || resp.description_en || '',
      capabilities: Array.isArray(infoResp.capabilities) ? infoResp.capabilities : [],
      sourceLabel: sourceLabel || `${resp.pack_id}.vxc`,
      verified: true,
      applied: true,
      bytes: bytesCopy,
    });

    updateScorerPill(infoResp.active_scorer || resp.active_scorer, infoResp.active_ranker);
    syncPacksAndAiUI(infoResp);
    if (!options.silent) showToast(t('packLoaded', infoResp.display_name || resp.pack_id), 'ok');
    scheduleAutoDecode();
    return { ok: true, resp: infoResp };
  } catch (err) {
    if (!options.temporary && statusBox) statusBox.textContent = err.message;
    return { ok: false, error: err.message };
  }
}

async function setPackAppliedInWorker(packId, applied) {
  const entry = state.packs.packCatalog.get(packId);
  if (!entry) return { ok: false, error: 'Pack not found' };
  if (applied) {
    return loadPackBytesIntoWorker(entry.bytes, entry.sourceLabel);
  }
  const resp = await callWorker('unload_pack', { packId });
  state.packs.activePacksMemory.delete(packId);
  entry.applied = false;
  updateScorerPill(resp.active_scorer, 'heuristic_v1');
  syncPacksAndAiUI(resp);
  scheduleAutoDecode();
  return { ok: true, resp };
}

async function unloadPackFromWorker(packId, options = {}) {
  const resp = await callWorker('unload_pack', { packId });
  if (options.temporary) {
    return { ok: resp.status === 'ok', resp };
  }
  state.packs.activePacksMemory.delete(packId);
  state.packs.packCatalog.delete(packId);
  updateScorerPill(resp.active_scorer, 'heuristic_v1');
  syncPacksAndAiUI(resp);
  if (!options.silent) showToast(t('packUnloaded'), 'ok');
  scheduleAutoDecode();
  return { ok: true, resp };
}

export async function fetchVerifiedModelBytes(modelMeta) {
  if (!modelMeta || typeof modelMeta !== 'object') {
    throw new Error(t('sha256Mismatch', 'model'));
  }
  const modelLabel = modelMeta.id || 'model';
  const expectedSha = String(modelMeta.sha256 || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
    throw new Error(t('sha256Mismatch', modelLabel));
  }

  const resolvedUrl = resolveFromManifestUrl(modelMeta.url || './packs/vic-1.1.1.vxc');
  const fetchUrl = buildHashVersionedUrl(resolvedUrl, expectedSha);

  if (state.settings.cacheModelsOffline && typeof caches !== 'undefined') {
    try {
      const cache = await caches.open(MODEL_CACHE_NAME);
      const cachedResp = await cache.match(fetchUrl);
      if (cachedResp && cachedResp.ok && !isHtmlContentType(cachedResp)) {
        const cachedBytes = new Uint8Array(await cachedResp.arrayBuffer());
        if (!looksLikeHtmlDocumentBytes(cachedBytes)) {
          const cachedSha = await computeSha256Hex(cachedBytes);
          if (cachedSha === expectedSha) {
            return cachedBytes;
          }
        }
      }
      await cache.delete(fetchUrl);
      await cache.delete(resolvedUrl);
    } catch (_) {}
  }

  const resp = await fetch(fetchUrl, { cache: 'no-store' });
  if (!resp.ok) {
    throw new Error(t('httpFetchStatusError', modelLabel, resp.status));
  }
  assertNotHtmlFallback(resp, modelLabel);

  const rawBytes = new Uint8Array(await resp.arrayBuffer());
  assertNotHtmlFallback(resp, modelLabel, rawBytes);

  const actualSha = await computeSha256Hex(rawBytes);
  if (actualSha !== expectedSha) {
    if (typeof caches !== 'undefined') {
      try {
        const cache = await caches.open(MODEL_CACHE_NAME);
        await cache.delete(fetchUrl);
        await cache.delete(resolvedUrl);
      } catch (_) {}
    }
    throw new Error(t('sha256Mismatch', modelLabel));
  }

  if (state.settings.cacheModelsOffline && typeof caches !== 'undefined') {
    try {
      const cache = await caches.open(MODEL_CACHE_NAME);
      await cache.put(
        fetchUrl,
        new Response(rawBytes, {
          headers: { 'Content-Type': 'application/octet-stream' },
        })
      );
    } catch (_) {}
  }

  return rawBytes;
}

function getVicManifestEntry() {
  const found = (state.packs.serverModels || []).find((m) => m.id === VIC_PACK_ID);
  if (found) return found;
  return {
    id: VIC_PACK_ID,
    name: 'Vic-1.1.1',
    version: '1.1.1',
    size: '78.3 KB',
    url: './packs/vic-1.1.1.vxc',
    sha256: VIC_DEFAULT_SHA256,
  };
}

async function downloadAndActivateVicModel() {
  if (state.ai.downloadingVic) return;
  state.ai.downloadingVic = true;
  renderAiTab();
  renderServerModelList();
  try {
    const meta = getVicManifestEntry();
    const bytes = await fetchVerifiedModelBytes(meta);
    await loadPackBytesIntoWorker(bytes, 'vic-1.1.1.vxc');
  } catch (err) {
    showToast(err && err.message ? err.message : String(err), 'warn');
  } finally {
    state.ai.downloadingVic = false;
    renderAiTab();
    renderServerModelList();
  }
}

function renderAiVicCard() {
  const bodyEl = document.getElementById('aiVicCardBody');
  const statusPill = document.getElementById('aiVicStatusPill');
  const sizeBadge = document.getElementById('aiVicSizeBadge');
  const headerName = document.getElementById('aiVicHeaderName');
  if (!bodyEl || !statusPill) return;

  const vicEntry = state.packs.packCatalog.get(VIC_PACK_ID);
  const activeCustomEntry =
    vicEntry || Array.from(state.packs.packCatalog.values())[0] || null;
  const manifestMeta = getVicManifestEntry();

  if (!activeCustomEntry) {
    if (headerName) headerName.textContent = 'Vic-1.1.1';
    if (sizeBadge) sizeBadge.textContent = manifestMeta.size || '~78 KB';
    statusPill.textContent = t('aiNotLoaded');
    statusPill.classList.remove('ok', 'pack-active');

    const frag = document.createDocumentFragment();
    const taskList = domEl('div', 'ai-task-list');
    for (const key of ['aiTask1', 'aiTask2', 'aiTask3']) {
      const row = domEl('div', 'ai-task-item');
      row.append(domEl('span', 'geo-dot accent'), domEl('span', '', t(key)));
      taskList.appendChild(row);
    }
    frag.appendChild(taskList);

    const btnRow = domEl('div', 'btn-row');
    const dlBtn = domEl(
      'button',
      'btn primary',
      state.ai.downloadingVic ? t('aiDownloading') : t('aiDownloadActivate')
    );
    dlBtn.type = 'button';
    dlBtn.disabled = state.ai.downloadingVic;
    dlBtn.addEventListener('click', downloadAndActivateVicModel);

    const cacheBtn = domEl(
      'button',
      'btn btn-xs' + (state.settings.cacheModelsOffline ? ' active' : ''),
      t('aiCacheOffline')
    );
    cacheBtn.type = 'button';
    cacheBtn.addEventListener('click', () => {
      state.settings.cacheModelsOffline = !state.settings.cacheModelsOffline;
      saveSettings();
      renderAiVicCard();
    });

    const localBtn = domEl('button', 'btn btn-xs', t('aiLoadLocalVxc'));
    localBtn.type = 'button';
    localBtn.addEventListener('click', () => {
      document.getElementById('aiLocalVxcInput')?.click();
    });

    btnRow.append(dlBtn, cacheBtn, localBtn);
    frag.appendChild(btnRow);
    bodyEl.replaceChildren(frag);
    return;
  }

  // Loaded state: display authoritative WASM pack_info() metadata
  if (headerName) headerName.textContent = activeCustomEntry.display_name || activeCustomEntry.pack_id;
  if (sizeBadge) {
    sizeBadge.textContent = `v${activeCustomEntry.version} · ${formatByteSize(activeCustomEntry.size_bytes)}`;
  }
  statusPill.textContent = t('aiEd25519Valid');
  statusPill.classList.add('ok');
  statusPill.classList.toggle('pack-active', activeCustomEntry.applied);

  const frag = document.createDocumentFragment();
  const desc =
    state.settings.lang === 'en'
      ? activeCustomEntry.description_en || activeCustomEntry.description_vi
      : activeCustomEntry.description_vi || activeCustomEntry.description_en;
  if (desc) {
    frag.appendChild(domEl('div', 'ai-vic-desc', desc));
  }

  if (Array.isArray(activeCustomEntry.capabilities) && activeCustomEntry.capabilities.length > 0) {
    const capRow = domEl('div', 'ai-cap-row');
    for (const cap of activeCustomEntry.capabilities) {
      capRow.appendChild(domEl('span', 'explain-tag match', cap));
    }
    frag.appendChild(capRow);
  }

  const actions = domEl('div', 'btn-row');
  const toggleBtn = domEl(
    'button',
    'btn btn-xs' + (activeCustomEntry.applied ? ' active' : ''),
    activeCustomEntry.applied ? t('aiApplyToggleOn') : t('aiApplyToggleOff')
  );
  toggleBtn.type = 'button';
  toggleBtn.addEventListener('click', async () => {
    await setPackAppliedInWorker(activeCustomEntry.pack_id, !activeCustomEntry.applied);
  });

  const unloadBtn = domEl('button', 'btn btn-xs danger', t('aiUnloadModel'));
  unloadBtn.type = 'button';
  unloadBtn.addEventListener('click', async () => {
    await unloadPackFromWorker(activeCustomEntry.pack_id);
  });

  const localBtn = domEl('button', 'btn btn-xs', t('aiLoadLocalVxc'));
  localBtn.type = 'button';
  localBtn.addEventListener('click', () => {
    document.getElementById('aiLocalVxcInput')?.click();
  });

  actions.append(toggleBtn, unloadBtn, localBtn);
  frag.appendChild(actions);
  bodyEl.replaceChildren(frag);
}

function pickTopForCompare(resp) {
  if (!resp || resp.status !== 'ok' || !Array.isArray(resp.tree) || resp.tree.length === 0) {
    return null;
  }
  const all = flattenTreeNodes(resp.tree).filter((x) => x.node.op !== 'extract_embedded');
  if (all.length === 0) return null;
  all.sort((a, b) => {
    if (a.isTarget !== b.isTarget) return a.isTarget ? -1 : 1;
    const diff = (b.node.final_conf || 0) - (a.node.final_conf || 0);
    if (Math.abs(diff) > 1e-6) return diff;
    return (b.node.depth || 0) - (a.node.depth || 0);
  });
  return all[0];
}

async function runAiReviewCompare() {
  if (state.ai.comparing) return;
  const inputEl = document.getElementById('aiReviewInput');
  const inputText = inputEl ? inputEl.value : state.ai.reviewInput;
  state.ai.reviewInput = inputText;

  if (!inputText.trim()) {
    showToast(t('compareNoInput'), 'warn');
    return;
  }

  state.ai.comparing = true;
  renderAiCompareResults();
  const runBtn = document.getElementById('aiRunCompareBtn');
  if (runBtn) {
    runBtn.disabled = true;
    runBtn.textContent = t('comparing');
  }

  const originallyApplied = Array.from(state.packs.packCatalog.values()).filter(
    (p) => p.applied && p.bytes
  );
  let targetEntry =
    state.packs.packCatalog.get(VIC_PACK_ID) || originallyApplied[0] || null;
  let targetBytes = targetEntry ? targetEntry.bytes : null;
  let tempPackId = targetEntry ? targetEntry.pack_id : VIC_PACK_ID;

  try {
    if (!targetBytes) {
      targetBytes = await fetchVerifiedModelBytes(getVicManifestEntry());
    }

    const bytes = encoder.encode(inputText);
    const maxDepth = state.auto.maxDepth || 5;

    // Pass 1: Pure Heuristic (no_packs: true)
    const respHeur = await callWorker('decode', {
      bytes,
      config: { mode: state.auto.decodeMode, max_depth: maxDepth, no_packs: true },
    });
    const topHeur = pickTopForCompare(respHeur);

    // Pass 2: With Vic-1.1.1 (or loaded .vxc pack)
    for (const p of originallyApplied) {
      await unloadPackFromWorker(p.pack_id, { temporary: true });
    }
    const tmpLoad = await loadPackBytesIntoWorker(targetBytes, 'vic-1.1.1.vxc', { temporary: true });
    if (!tmpLoad.ok) {
      throw new Error(tmpLoad.error || 'Pack verification failed');
    }
    tempPackId = tmpLoad.resp.pack_id || VIC_PACK_ID;

    const respPack = await callWorker('decode', {
      bytes,
      config: { mode: state.auto.decodeMode, max_depth: maxDepth, no_packs: false },
    });
    const topPack = pickTopForCompare(respPack);

    const hPct = topHeur ? (topHeur.node.final_conf || 0) * 100 : 0;
    const pPct = topPack ? (topPack.node.final_conf || 0) * 100 : 0;

    state.ai.compareResult = {
      heuristic: {
        scorer: respHeur.active_scorer || 'heuristic_v1',
        elapsedMs: respHeur.elapsed_ms || 0,
        top: topHeur,
      },
      pack: {
        scorer: tmpLoad.resp.display_name || respPack.active_scorer || tempPackId,
        elapsedMs: respPack.elapsed_ms || 0,
        top: topPack,
      },
      deltaPct: pPct - hPct,
    };
  } catch (err) {
    state.ai.compareResult = { error: err && err.message ? err.message : String(err) };
  } finally {
    try {
      await unloadPackFromWorker(tempPackId, { temporary: true });
    } catch (_) {}
    for (const p of originallyApplied) {
      try {
        await loadPackBytesIntoWorker(p.bytes, p.sourceLabel, { temporary: true });
      } catch (_) {}
    }
    state.ai.comparing = false;
    if (runBtn) {
      runBtn.disabled = false;
      runBtn.textContent = t('runCompare');
    }
    renderAiCompareResults();
  }
}

function renderAiCompareResults() {
  const wrap = document.getElementById('aiCompareResults');
  if (!wrap) return;

  const cmp = state.ai.compareResult;
  if (!cmp) {
    renderEmptyBox(wrap, t('empty'));
    return;
  }
  if (cmp.error) {
    renderEmptyBox(wrap, cmp.error);
    return;
  }

  const buildSideCard = (title, sideData, isPackSide, deltaPct) => {
    const top = sideData.top;
    const confVal = top ? (top.node.final_conf || 0) * 100 : 0;
    const confStr = `${confVal.toFixed(1)}%`;
    const chainStr = top && top.chain.length > 0 ? top.chain.join(' → ') : '-';
    const fullText = top ? decodePayloadB64ToText(top.node) : '-';

    const card = domEl('div', 'ai-compare-card' + (isPackSide ? ' is-pack' : ''));
    const head = domEl('div', 'ai-compare-head');
    const titleWrap = domEl('div', 'panel-title');
    titleWrap.append(
      domEl('span', 'geo-sq' + (isPackSide ? ' accent' : '')),
      domEl('span', '', title)
    );
    head.append(titleWrap, domEl('span', 'pill mono', sideData.scorer));

    const metrics = domEl('div', 'ai-compare-metrics');
    metrics.appendChild(
      domEl('span', `badge-conf ${confBadgeClass(confVal / 100)}`, confStr)
    );
    if (isPackSide) {
      const sign = deltaPct > 0.05 ? '+' : '';
      const dCls = deltaPct > 0.05 ? 'conf-high' : deltaPct < -0.05 ? 'conf-warn' : 'conf-low';
      metrics.appendChild(
        domEl('span', `badge-conf ${dCls}`, `${t('deltaLabel')}: ${sign}${deltaPct.toFixed(1)}%`)
      );
    }
    metrics.appendChild(domEl('span', 'pill mono', `${Number(sideData.elapsedMs || 0).toFixed(2)} ms`));

    const chainPill = domEl('div', 'chain-pill', chainStr);
    const prevBox = domEl('div', 'full-preview-box ai-compare-preview', fullText);

    const btnRow = domEl('div', 'btn-row');
    const copyBtn = domEl('button', 'btn btn-xs', t('copy'));
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', () => {
      if (top) copyText(fullText, t('copied'));
    });
    btnRow.appendChild(copyBtn);

    card.append(head, metrics, chainPill, prevBox, btnRow);
    return card;
  };

  const grid = domEl('div', 'ai-compare-grid');
  grid.append(
    buildSideCard(t('heuristicCard'), cmp.heuristic, false, 0),
    buildSideCard(cmp.pack.scorer || t('vicCard'), cmp.pack, true, cmp.deltaPct)
  );
  wrap.replaceChildren(grid);
}

function renderAiTab() {
  renderAiVicCard();
  renderAiCompareResults();
}

// ============================================================================
// TAB: HIDDEN UNICODE (Encode / Decode / Scan & X-ray + Sneaky Bits)
// ============================================================================

let hiddenRunSeq = 0;

function renderHiddenTabSubOpts() {
  const box = document.getElementById('hiddenSubOpts');
  if (!box) return;
  const { mode, tech } = state.hidden;
  const frag = document.createDocumentFragment();

  if (mode === 'encode' && tech === 'unicode_tags') {
    const wrapBtn = domEl('button', 'btn btn-xs' + (state.hidden.wrap_tags ? ' active' : ''), 'wrap_tags');
    wrapBtn.type = 'button';
    wrapBtn.addEventListener('click', () => {
      state.hidden.wrap_tags = !state.hidden.wrap_tags;
      renderHiddenTabSubOpts();
      runHiddenUnicodeTool();
    });
    frag.appendChild(wrapBtn);
  } else if (tech === 'zero_width' && mode !== 'xray') {
    for (const preset of ['zwsp', '330k']) {
      const b = domEl('button', 'btn btn-xs' + (state.hidden.zwPreset === preset ? ' active' : ''), preset);
      b.type = 'button';
      b.addEventListener('click', () => {
        state.hidden.zwPreset = preset;
        renderHiddenTabSubOpts();
        runHiddenUnicodeTool();
      });
      frag.appendChild(b);
    }
  }

  if (frag.childNodes.length === 0) {
    box.hidden = true;
    box.replaceChildren();
  } else {
    box.hidden = false;
    box.replaceChildren(frag);
  }
}

function updateHiddenModeAndTechUI() {
  const { mode, tech, position } = state.hidden;
  document.querySelectorAll('#hiddenModeGroup [data-hidden-mode]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.hiddenMode === mode);
  });
  document.querySelectorAll('#hiddenTechBar [data-hidden-tech]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.hiddenTech === tech);
  });
  document.querySelectorAll('#hiddenPosBar [data-hidden-pos]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.hiddenPos === position);
  });

  const techSec = document.getElementById('hiddenTechSection');
  if (techSec) techSec.hidden = mode === 'xray';

  const carrierSec = document.getElementById('hiddenCarrierSection');
  if (carrierSec) carrierSec.hidden = mode !== 'encode';

  const inLbl = document.getElementById('hiddenInputLabel');
  if (inLbl) inLbl.textContent = mode === 'encode' ? t('hiddenPayloadLabel') : t('hiddenInputLabelDecode');

  const resTitle = document.getElementById('hiddenResultTitle');
  if (resTitle) resTitle.textContent = mode === 'xray' ? 'X-ray' : t('results');

  const badge = document.getElementById('hiddenActiveBadge');
  if (badge) {
    badge.textContent =
      mode === 'xray' ? 'X-ray' : `${tech} · ${mode === 'encode' ? 'Encode' : 'Decode'}`;
  }
}

function updateHiddenOutputBanner(outText) {
  const stats = analyzeInvisibleChars(outText);
  const statEl = document.getElementById('hiddenOutputStat');
  const prevEl = document.getElementById('hiddenCodepointPreview');
  const banner = document.getElementById('hiddenOutputBanner');
  if (statEl) statEl.textContent = `${stats.count} ${t('hiddenUnit')} · ${stats.byteLen} B`;
  if (prevEl) prevEl.textContent = stats.sampleHex.length > 0 ? stats.sampleHex.join(' ') : '';
  if (banner) banner.classList.toggle('has-hidden', stats.count > 0);
  return stats;
}

async function runHiddenUnicodeTool() {
  const seq = ++hiddenRunSeq;
  updateHiddenModeAndTechUI();

  const inputEl = document.getElementById('hiddenInput');
  const outEl = document.getElementById('hiddenOutput');
  const outWrap = document.getElementById('hiddenOutputWrap');
  const errBox = document.getElementById('hiddenErrorBox');
  const xrayWrap = document.getElementById('hiddenXrayWrap');
  const xrayStatsEl = document.getElementById('hiddenXrayStats');
  const xrayBoxEl = document.getElementById('hiddenXrayBox');
  const inStatEl = document.getElementById('hiddenInputStat');
  if (!inputEl || !outEl || !outWrap || !errBox || !xrayWrap) return;

  const inputText = inputEl.value || '';
  state.hidden.input = inputText;
  const inStats = analyzeInvisibleChars(inputText);
  if (inStatEl) inStatEl.textContent = `${inStats.count} ${t('hiddenUnit')} · ${inStats.byteLen} B`;

  const { mode, tech, carrier, position, wrap_tags, zwPreset } = state.hidden;

  const showErr = (msg) => {
    errBox.textContent = msg;
    errBox.hidden = !msg;
  };

  if (mode === 'xray') {
    xrayWrap.hidden = false;
    renderXrayInspector(inputText, xrayStatsEl, xrayBoxEl, inStats);
    state.hidden.lastExtracted = '';
    state.hidden.lastExtractedOp = '';
    state.hidden.lastValidOutput = '';
    state.hidden.lastError = '';

    if (!inputText || inStats.count === 0) {
      outWrap.hidden = true;
      outEl.value = '';
      showErr('');
      return;
    }

    const res = await extractHiddenPayloadFromText(inputText);
    if (seq !== hiddenRunSeq) return;
    if (res.ok) {
      showErr('');
      outWrap.hidden = false;
      outEl.value = res.text;
      updateHiddenOutputBanner(res.text);
      state.hidden.lastExtracted = res.text;
      state.hidden.lastExtractedOp = res.op;
      state.hidden.lastValidOutput = res.text;
    } else {
      outWrap.hidden = true;
      outEl.value = '';
      state.hidden.lastError = res.errorMsg || '';
      showErr(inStats.buckets.sneaky_bits > 0 ? res.errorMsg : '');
    }
    return;
  }

  outWrap.hidden = false;
  if (!inputText) {
    showErr('');
    outEl.value = '';
    state.hidden.lastValidOutput = '';
    state.hidden.lastError = '';
    updateHiddenOutputBanner('');
    xrayWrap.hidden = true;
    return;
  }

  if (mode === 'encode') {
    xrayWrap.hidden = false;
    try {
      let outText = '';
      if (tech === 'sneaky_bits') {
        outText = encodeSneakyBits(inputText, carrier, position);
      } else {
        const inputBytes = encoder.encode(inputText);
        let params;
        if (tech === 'unicode_tags') params = { wrap_tags: Boolean(wrap_tags) };
        else if (tech === 'zero_width') params = { preset: zwPreset || 'zwsp' };
        const opSpec = params ? { op: tech, params } : tech;
        const resp = await callWorker('encode', { bytes: inputBytes, opSpec });
        if (seq !== hiddenRunSeq) return;
        if (!resp || resp.status !== 'ok') throw new Error((resp && resp.error) || 'Encode failed');
        const rawOut = resp.text || '';
        outText = carrier
          ? insertHiddenPayloadIntoCarrier(carrier, rawOut, position || 'end', tech, zwPreset)
          : rawOut;
      }

      showErr('');
      outEl.value = outText;
      state.hidden.lastValidOutput = outText;
      state.hidden.lastError = '';
      const outStats = updateHiddenOutputBanner(outText);
      renderXrayInspector(outText, xrayStatsEl, xrayBoxEl, outStats);
    } catch (err) {
      if (seq !== hiddenRunSeq) return;
      outEl.value = '';
      state.hidden.lastValidOutput = '';
      state.hidden.lastError = err.message || 'Encode failed';
      showErr(state.hidden.lastError);
      updateHiddenOutputBanner('');
      xrayWrap.hidden = true;
    }
    return;
  }

  // mode === 'decode'
  xrayWrap.hidden = true;
  if (tech === 'sneaky_bits') {
    const res = decodeSneakyBits(inputText);
    if (!res.ok) {
      const msg = formatSneakyDecodeError(res);
      outEl.value = '';
      state.hidden.lastValidOutput = '';
      state.hidden.lastError = msg;
      showErr(msg);
      updateHiddenOutputBanner('');
      return;
    }
    showErr('');
    outEl.value = res.text;
    state.hidden.lastValidOutput = res.text;
    state.hidden.lastError = '';
    updateHiddenOutputBanner(res.text);
    return;
  }

  try {
    const inputBytes = encoder.encode(inputText);
    const params = tech === 'zero_width' ? { preset: zwPreset || 'zwsp' } : undefined;
    const step = params ? { op: tech, params } : tech;
    const resp = await callWorker('recipe', {
      bytes: inputBytes,
      recipe: { pipeline: [step] },
    });
    if (seq !== hiddenRunSeq) return;
    if (!resp || resp.status !== 'ok' || !Array.isArray(resp.tree) || resp.tree.length === 0) {
      throw new Error((resp && resp.error) || t('noDecodableHidden'));
    }
    const decoded = decodePayloadB64ToText(resp.tree[0]);
    showErr('');
    outEl.value = decoded;
    state.hidden.lastValidOutput = decoded;
    state.hidden.lastError = '';
    updateHiddenOutputBanner(decoded);
  } catch (err) {
    if (seq !== hiddenRunSeq) return;
    outEl.value = '';
    state.hidden.lastValidOutput = '';
    state.hidden.lastError = err.message || t('noDecodableHidden');
    showErr(state.hidden.lastError);
    updateHiddenOutputBanner('');
  }
}

function handleHiddenSanitize() {
  const inputEl = document.getElementById('hiddenInput');
  const outEl = document.getElementById('hiddenOutput');
  const inText = inputEl ? inputEl.value : '';
  const inStats = analyzeInvisibleChars(inText);

  if (state.hidden.mode === 'encode' && inStats.count === 0 && state.hidden.lastValidOutput) {
    const { clean, removed } = sanitizeInvisibleString(state.hidden.lastValidOutput);
    if (outEl) outEl.value = clean;
    state.hidden.lastValidOutput = clean;
    const outStats = updateHiddenOutputBanner(clean);
    renderXrayInspector(
      clean,
      document.getElementById('hiddenXrayStats'),
      document.getElementById('hiddenXrayBox'),
      outStats
    );
    showToast(t('sanitizedInput', removed), 'ok');
    return;
  }

  if (!inText) {
    showToast(t('empty'), 'warn');
    return;
  }
  const { clean, removed } = sanitizeInvisibleString(inText);
  setTabInput('hidden', clean, true);
  showToast(t('sanitizedInput', removed), 'ok');
}

async function handleHiddenSendToAutoPure() {
  if (state.hidden.mode === 'xray') {
    const current = document.getElementById('hiddenInput')?.value || '';
    if (!current) {
      showToast(t('nothingToSend'), 'warn');
      return;
    }
    let payload = state.hidden.lastExtracted;
    let op = state.hidden.lastExtractedOp;
    if (!payload) {
      const res = await extractHiddenPayloadFromText(current);
      if (res.ok) {
        payload = res.text;
        op = res.op;
      } else {
        showToast(res.errorMsg || t('noDecodableHidden'), 'warn');
        return;
      }
    }
    setAutoScanMode('pure', false);
    state.auto.xrayOpen = false;
    switchActiveTab('auto');
    setTabInput('auto', payload, true);
    showToast(op ? t('extractedHiddenToPure', op) : t('sentToAutoPure'), 'ok');
    return;
  }

  const payload = state.hidden.lastValidOutput;
  if (!payload) {
    showToast(t('nothingToSend'), 'warn');
    return;
  }
  setAutoScanMode('pure', false);
  state.auto.xrayOpen = false;
  switchActiveTab('auto');
  setTabInput('auto', payload, true);
  showToast(t('sentToAutoPure'), 'ok');
}

// ============================================================================
// TAB 5: SERVER PLUGIN STORE & MODEL PACKS (SHA-256 Web Crypto Verified)
// ============================================================================

function sendTextToAutoDecode(payloadText) {
  setTabInput('auto', payloadText, false);
  switchActiveTab('auto');
  showToast(t('exifSentAuto'), 'ok');
}

function compareSemver(a, b) {
  const pa = String(a || '0.0.0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0.0.0').split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

function loadPluginStoreState() {
  try {
    const raw = localStorage.getItem(PLUGINS_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (typeof parsed.manifestUrl === 'string' && parsed.manifestUrl.trim()) {
      state.plugins.manifestUrl = parsed.manifestUrl.trim();
    }
    if (parsed && typeof parsed.records === 'object' && parsed.records !== null) {
      state.plugins.records = parsed.records;
    }
    if (typeof parsed.lastCheckedAt === 'string') {
      state.plugins.lastCheckedAt = parsed.lastCheckedAt;
    }
  } catch (_) {}
}

function savePluginStoreState() {
  try {
    localStorage.setItem(
      PLUGINS_STORAGE_KEY,
      JSON.stringify({
        manifestUrl: state.plugins.manifestUrl,
        records: state.plugins.records,
        lastCheckedAt: state.plugins.lastCheckedAt,
      })
    );
  } catch (_) {}
}

function getPluginRecord(pluginId) {
  const rec = state.plugins.records[pluginId];
  if (!rec || typeof rec !== 'object') {
    return { installed: false, enabled: false, installedVersion: null };
  }
  return {
    installed: Boolean(rec.installed),
    enabled: Boolean(rec.enabled),
    installedVersion: rec.installedVersion || null,
  };
}

function syncPluginTabsAndButtons() {
  const bar = document.getElementById('mainTabBar');
  if (!bar) return;

  for (const meta of [
    { id: 'deep-decoder', tabId: 'deep-decoder', label: 'DeepDecoder' },
    { id: 'exif-forensics', tabId: 'exif', label: 'EXIF' },
  ]) {
    const rec = getPluginRecord(meta.id);
    const isActive = rec.installed && rec.enabled && state.plugins.controllers.has(meta.id);
    let btn = document.getElementById(`navPluginTab-${meta.tabId}`);

    if (isActive) {
      if (!btn) {
        btn = domEl('button', 'tab-btn', meta.label);
        btn.type = 'button';
        btn.id = `navPluginTab-${meta.tabId}`;
        btn.dataset.tab = meta.tabId;
        btn.dataset.pluginTab = 'true';
        btn.addEventListener('click', () => switchActiveTab(meta.tabId));
        bar.appendChild(btn);
      }
      btn.classList.toggle('active', state.activeTab === meta.tabId);
    } else {
      if (btn) btn.remove();
      if (state.activeTab === meta.tabId) {
        switchActiveTab('auto');
      }
    }
  }

  // Strictly hide ⚡ DeepDecoder shortcut in Auto unless deep-decoder plugin is installed & enabled
  const autoDeepPluginBtn = document.getElementById('autoDeepPluginBtn');
  if (autoDeepPluginBtn) {
    const ddRec = getPluginRecord('deep-decoder');
    autoDeepPluginBtn.hidden = !(
      ddRec.installed &&
      ddRec.enabled &&
      state.plugins.controllers.has('deep-decoder')
    );
  }
  scheduleTabScrollUpdate();
}

function normalizeInputBytes(inputOrBytes) {
  if (inputOrBytes instanceof Uint8Array) return inputOrBytes;
  if (ArrayBuffer.isView(inputOrBytes)) {
    return new Uint8Array(inputOrBytes.buffer, inputOrBytes.byteOffset, inputOrBytes.byteLength);
  }
  return encoder.encode(String(inputOrBytes ?? ''));
}

function openInRecipeFromPlugin(inputText, pipelineSteps) {
  const normalizedSteps = (Array.isArray(pipelineSteps) ? pipelineSteps : [])
    .map((step) => {
      if (typeof step === 'string' && step.trim()) {
        return { op: step.trim(), params: {} };
      }
      if (step && typeof step === 'object' && step.op) {
        const paramsObj = {};
        if (step.params && typeof step.params === 'object') {
          for (const [k, v] of Object.entries(step.params)) {
            paramsObj[k] = v;
          }
        }
        return { op: String(step.op), params: paramsObj };
      }
      return null;
    })
    .filter(Boolean);

  state.recipe.steps = normalizedSteps;
  state.recipe.focusStepIdx = -1;
  setTabInput('recipe', String(inputText ?? ''), false);
  switchActiveTab('recipe');
  renderRecipePipeline();
  runRecipeExecution();
}

function createExifHostContext() {
  return {
    copyText,
    sendToAuto: sendTextToAutoDecode,
    t,
    showToast,
    escapeHtml,
  };
}

function createDeepDecoderBridge() {
  return {
    decode: (inputOrBytes, config = undefined) =>
      callWorker('decode', { bytes: normalizeInputBytes(inputOrBytes), config }),
    encode: (inputOrBytes, opSpec) =>
      callWorker('encode', { bytes: normalizeInputBytes(inputOrBytes), opSpec }),
    runRecipe: (inputOrBytes, pipeline) => {
      const recipe = Array.isArray(pipeline)
        ? { pipeline }
        : pipeline && typeof pipeline === 'object'
          ? pipeline
          : { pipeline: [] };
      return callWorker('recipe', { bytes: normalizeInputBytes(inputOrBytes), recipe });
    },
    getAutoInput: () => document.getElementById('autoInput')?.value || '',
    getTargetPattern: () => ({
      raw: state.auto.targetPattern,
      patterns: parseTargetPatterns(state.auto.targetPattern),
      caseSensitive: state.auto.targetCaseSensitive,
    }),
    openInRecipe: (inputText, pipelineSteps) => openInRecipeFromPlugin(inputText, pipelineSteps),
    t,
    getLang: () => state.settings.lang,
    copyText,
    showToast,
    escapeHtml,
    sendToAuto: sendTextToAutoDecode,
  };
}

/**
 * Fetches plugin JS bytes from server, verifies SHA-256 via Web Crypto against manifest.json,
 * and imports exclusively from the verified in-memory Blob (zero TOCTOU).
 */
export async function ensurePluginLoadedVerified(meta, bustCache = false) {
  if (!meta || !meta.entry) throw new Error('Invalid plugin metadata');
  const pluginLabel = meta.id || 'plugin';

  if (!bustCache && state.plugins.controllers.has(meta.id)) {
    const existing = state.plugins.controllers.get(meta.id);
    if (existing && typeof existing.mount === 'function') existing.mount();
    return existing;
  }

  const expectedSha = String(meta.sha256 || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
    throw new Error(t('sha256Mismatch', pluginLabel));
  }

  const entryUrl = resolveFromManifestUrl(meta.entry);
  const fetchUrl = buildHashVersionedUrl(entryUrl, expectedSha, bustCache);
  const resp = await fetch(fetchUrl, { cache: 'no-store' });
  if (!resp.ok) {
    throw new Error(t('httpFetchStatusError', pluginLabel, resp.status));
  }
  assertNotHtmlFallback(resp, pluginLabel);

  const jsBytes = new Uint8Array(await resp.arrayBuffer());
  assertNotHtmlFallback(resp, pluginLabel, jsBytes);

  const actualSha = await computeSha256Hex(jsBytes);
  if (actualSha !== expectedSha) {
    throw new Error(t('sha256Mismatch', pluginLabel));
  }

  const blob = new Blob([jsBytes], { type: 'text/javascript' });
  const blobUrl = URL.createObjectURL(blob);
  let mod = null;
  try {
    mod = await import(blobUrl);
  } finally {
    URL.revokeObjectURL(blobUrl);
  }

  let buildCtrl = null;
  if (meta.id === 'exif-forensics' && typeof mod.createExifPluginController === 'function') {
    buildCtrl = () => mod.createExifPluginController(createExifHostContext());
  } else if (meta.id === 'deep-decoder' && typeof mod.createDeepDecoderPluginController === 'function') {
    buildCtrl = () => mod.createDeepDecoderPluginController(createDeepDecoderBridge());
  }

  if (!buildCtrl) {
    throw new Error(`Invalid plugin entrypoint: ${meta.id}`);
  }

  // Only tear down any previous controller AFTER SHA-256 + ESM import + factory check succeed
  const prevCtrl = state.plugins.controllers.get(meta.id);
  if (prevCtrl) {
    if (typeof prevCtrl.abort === 'function') prevCtrl.abort();
    if (typeof prevCtrl.reset === 'function') prevCtrl.reset();
    state.plugins.controllers.delete(meta.id);
  }

  const ctrl = buildCtrl();
  ctrl.mount();
  state.plugins.controllers.set(meta.id, ctrl);
  return ctrl;
}

export async function fetchPluginManifest(bustCache = true) {
  const baseUrl = resolveManifestFetchUrl(state.plugins.manifestUrl || DEFAULT_MANIFEST_URL);
  const urlObj = new URL(baseUrl);
  if (bustCache) {
    urlObj.searchParams.set('t', String(Date.now()));
  }
  const resp = await fetch(urlObj.href, { cache: 'no-store' });
  if (!resp.ok) {
    throw new Error(t('httpFetchStatusError', 'manifest.json', resp.status));
  }
  assertNotHtmlFallback(resp, 'manifest.json');
  const rawText = await resp.text();
  const trimmedLower = rawText.trimStart().slice(0, 32).toLowerCase();
  if (trimmedLower.startsWith('<!doctype html') || trimmedLower.startsWith('<html')) {
    throw new Error(t('unexpectedHtmlFallback', 'manifest.json'));
  }
  let data = null;
  try {
    data = JSON.parse(rawText);
  } catch (_) {
    throw new Error('Invalid JSON');
  }
  if (!data || typeof data !== 'object') {
    throw new Error('Invalid manifest');
  }
  state.plugins.manifest = Array.isArray(data.plugins) ? data.plugins : [];
  state.packs.serverModels = Array.isArray(data.models) ? data.models : [];
  return data;
}

function getPluginLocalizedName(meta) {
  return state.settings.lang === 'en'
    ? meta.name_en || meta.id
    : meta.name_vi || meta.name_en || meta.id;
}

function getPluginLocalizedDesc(meta) {
  return state.settings.lang === 'en'
    ? meta.desc_en || ''
    : meta.desc_vi || meta.desc_en || '';
}

async function installPlugin(meta) {
  try {
    await ensurePluginLoadedVerified(meta, false);
    state.plugins.records[meta.id] = {
      installed: true,
      enabled: true,
      installedVersion: meta.version,
    };
    savePluginStoreState();
    syncPluginTabsAndButtons();
    renderPluginStore();
    showToast(t('pluginInstalled', getPluginLocalizedName(meta)), 'ok');
  } catch (err) {
    console.error(err);
    showToast(err && err.message ? err.message : t('pluginLoadError'), 'warn');
  }
}

async function togglePluginEnabled(meta) {
  const rec = getPluginRecord(meta.id);
  if (!rec.installed) return;
  const nextEnabled = !rec.enabled;
  if (nextEnabled) {
    try {
      await ensurePluginLoadedVerified(meta, false);
    } catch (err) {
      showToast(err && err.message ? err.message : t('pluginLoadError'), 'warn');
      return;
    }
  } else {
    const ctrl = state.plugins.controllers.get(meta.id);
    if (ctrl && typeof ctrl.abort === 'function') ctrl.abort();
    if (ctrl && typeof ctrl.reset === 'function') ctrl.reset();
    state.plugins.controllers.delete(meta.id);
  }
  state.plugins.records[meta.id] = {
    installed: true,
    enabled: nextEnabled,
    installedVersion: rec.installedVersion || meta.version,
  };
  savePluginStoreState();
  syncPluginTabsAndButtons();
  renderPluginStore();
}

async function updatePlugin(meta) {
  const rec = getPluginRecord(meta.id);
  if (!rec.installed) return;
  try {
    if (rec.enabled) {
      await ensurePluginLoadedVerified(meta, true);
    } else {
      const expectedSha = String(meta.sha256 || '').trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
        throw new Error(t('sha256Mismatch', meta.id));
      }
      const entryUrl = resolveFromManifestUrl(meta.entry);
      const fetchUrl = buildHashVersionedUrl(entryUrl, expectedSha, true);
      const resp = await fetch(fetchUrl, { cache: 'no-store' });
      if (!resp.ok) {
        throw new Error(t('httpFetchStatusError', meta.id, resp.status));
      }
      assertNotHtmlFallback(resp, meta.id);
      const jsBytes = new Uint8Array(await resp.arrayBuffer());
      assertNotHtmlFallback(resp, meta.id, jsBytes);
      const actualSha = await computeSha256Hex(jsBytes);
      if (actualSha !== expectedSha) {
        throw new Error(t('sha256Mismatch', meta.id));
      }
    }
    state.plugins.records[meta.id] = {
      installed: true,
      enabled: rec.enabled,
      installedVersion: meta.version,
    };
    savePluginStoreState();
    syncPluginTabsAndButtons();
    renderPluginStore();
    showToast(t('pluginUpdated', getPluginLocalizedName(meta), meta.version), 'ok');
  } catch (err) {
    showToast(err && err.message ? err.message : t('pluginLoadError'), 'warn');
  }
}

function uninstallPlugin(meta) {
  const ctrl = state.plugins.controllers.get(meta.id);
  if (ctrl && typeof ctrl.abort === 'function') ctrl.abort();
  if (ctrl && typeof ctrl.reset === 'function') ctrl.reset();
  state.plugins.controllers.delete(meta.id);
  delete state.plugins.records[meta.id];
  savePluginStoreState();
  syncPluginTabsAndButtons();
  renderPluginStore();
  showToast(t('pluginUninstalled', getPluginLocalizedName(meta)), 'ok');
}

async function checkPluginUpdates() {
  try {
    await fetchPluginManifest(true);
    const now = new Date();
    state.plugins.lastCheckedAt = now.toTimeString().slice(0, 8);
    savePluginStoreState();
    renderPluginStore();
    renderServerModelList();
    renderAiTab();

    let updates = 0;
    for (const meta of state.plugins.manifest) {
      const rec = getPluginRecord(meta.id);
      if (rec.installed && compareSemver(meta.version, rec.installedVersion) > 0) {
        updates++;
      }
    }
    showToast(updates > 0 ? t('pluginUpdatesFound', updates) : t('pluginUpToDate'), 'ok');
  } catch (err) {
    const detail = err && err.message ? ` (${err.message})` : '';
    showToast(`${t('manifestLoadFailed')}${detail}`, 'warn');
  }
}

function renderPluginStore() {
  const listEl = document.getElementById('pluginStoreList');
  const checkBadge = document.getElementById('pluginLastCheckBadge');
  const urlInput = document.getElementById('manifestUrlInput');
  if (urlInput && urlInput.value !== state.plugins.manifestUrl) {
    urlInput.value = state.plugins.manifestUrl;
  }
  if (checkBadge) {
    if (state.plugins.lastCheckedAt) {
      checkBadge.textContent = state.plugins.lastCheckedAt;
      checkBadge.hidden = false;
    } else {
      checkBadge.hidden = true;
    }
  }
  if (!listEl) return;

  const list = state.plugins.manifest || [];
  if (list.length === 0) {
    renderEmptyBox(listEl, t('pluginManifestEmpty'));
    return;
  }

  const frag = document.createDocumentFragment();
  for (const meta of list) {
    const rec = getPluginRecord(meta.id);
    const hasUpdate = rec.installed && compareSemver(meta.version, rec.installedVersion) > 0;
    const name = getPluginLocalizedName(meta);
    const desc = getPluginLocalizedDesc(meta);

    let statusClass = 'plugin-status-pill';
    let statusLabel = t('pluginStatusNotInstalled');
    if (hasUpdate) {
      statusClass += ' update-avail';
      statusLabel = t('pluginStatusUpdate', meta.version);
    } else if (rec.installed && rec.enabled) {
      statusClass += ' enabled';
      statusLabel = t('pluginStatusEnabled');
    } else if (rec.installed && !rec.enabled) {
      statusClass += ' disabled';
      statusLabel = t('pluginStatusDisabled');
    }

    const verLabel =
      rec.installed && rec.installedVersion ? `v${rec.installedVersion}` : `v${meta.version}`;
    const shortSha = meta.sha256 ? `sha256:${String(meta.sha256).slice(0, 8)}…` : '';

    const card = domEl('div', 'plugin-card' + (rec.installed && rec.enabled ? ' enabled' : ''));
    const head = domEl('div', 'plugin-card-head');
    const info = domEl('div', 'plugin-card-info');
    const titleRow = domEl('div', 'plugin-card-title-row');
    titleRow.appendChild(domEl('span', 'plugin-card-name', name));
    if (desc) {
      const infoBtn = domEl('button', 'info-btn', 'i');
      infoBtn.type = 'button';
      infoBtn.dataset.infoText = desc;
      infoBtn.setAttribute('aria-label', `${name} info`);
      titleRow.appendChild(infoBtn);
    }

    const metaRow = domEl('div', 'plugin-card-meta');
    metaRow.append(
      domEl('span', '', meta.id),
      domEl('span', '', '·'),
      domEl('span', '', verLabel)
    );
    if (meta.size) {
      metaRow.append(domEl('span', '', '·'), domEl('span', '', meta.size));
    }
    if (shortSha) {
      metaRow.append(domEl('span', '', '·'), domEl('span', '', shortSha));
    }

    info.append(titleRow, metaRow);
    head.append(info, domEl('span', statusClass, statusLabel));

    const actions = domEl('div', 'plugin-card-actions');
    if (!rec.installed) {
      const btnInstall = domEl('button', 'btn btn-xs primary', t('pluginInstall'));
      btnInstall.type = 'button';
      btnInstall.addEventListener('click', () => installPlugin(meta));
      actions.appendChild(btnInstall);
    } else {
      if (hasUpdate) {
        const btnUpd = domEl('button', 'btn btn-xs primary', `${t('pluginUpdate')} v${meta.version}`);
        btnUpd.type = 'button';
        btnUpd.addEventListener('click', () => updatePlugin(meta));
        actions.appendChild(btnUpd);
      }
      const btnToggle = domEl(
        'button',
        rec.enabled ? 'btn btn-xs active' : 'btn btn-xs',
        rec.enabled ? t('disable') : t('enable')
      );
      btnToggle.type = 'button';
      btnToggle.addEventListener('click', () => togglePluginEnabled(meta));

      const btnUninst = domEl('button', 'btn btn-xs danger', t('pluginUninstall'));
      btnUninst.type = 'button';
      btnUninst.addEventListener('click', () => uninstallPlugin(meta));
      actions.append(btnToggle, btnUninst);
    }

    card.append(head, actions);
    frag.appendChild(card);
  }
  listEl.replaceChildren(frag);
}

function renderServerModelList() {
  const listEl = document.getElementById('serverModelList');
  if (!listEl) return;

  const frag = document.createDocumentFragment();
  const models = state.packs.serverModels.length > 0 ? state.packs.serverModels : [getVicManifestEntry()];

  for (const m of models) {
    const loadedEntry = state.packs.packCatalog.get(m.id);
    const desc = state.settings.lang === 'en' ? m.desc_en || '' : m.desc_vi || m.desc_en || '';
    const shortSha = m.sha256 ? `sha256:${String(m.sha256).slice(0, 8)}…` : '';

    const card = domEl('div', 'plugin-card' + (loadedEntry && loadedEntry.applied ? ' enabled' : ''));
    const head = domEl('div', 'plugin-card-head');
    const info = domEl('div', 'plugin-card-info');
    const titleRow = domEl('div', 'plugin-card-title-row');
    titleRow.appendChild(domEl('span', 'plugin-card-name', m.name || m.id));
    if (desc) {
      const infoBtn = domEl('button', 'info-btn', 'i');
      infoBtn.type = 'button';
      infoBtn.dataset.infoText = desc;
      infoBtn.setAttribute('aria-label', `${m.name || m.id} info`);
      titleRow.appendChild(infoBtn);
    }

    const metaRow = domEl('div', 'plugin-card-meta');
    metaRow.append(
      domEl('span', '', `v${m.version || '1.0.0'}`),
      domEl('span', '', '·'),
      domEl('span', '', m.size || '~78 KB'),
      domEl('span', '', '·'),
      domEl('span', '', 'Ed25519')
    );
    if (shortSha) {
      metaRow.append(domEl('span', '', '·'), domEl('span', '', shortSha));
    }

    const statusClass = loadedEntry
      ? loadedEntry.applied
        ? 'plugin-status-pill enabled'
        : 'plugin-status-pill disabled'
      : 'plugin-status-pill';
    const statusLabel = loadedEntry
      ? loadedEntry.applied
        ? t('pluginStatusEnabled')
        : t('pluginStatusDisabled')
      : t('pluginStatusNotInstalled');

    info.append(titleRow, metaRow);
    head.append(info, domEl('span', statusClass, statusLabel));

    const actions = domEl('div', 'plugin-card-actions');
    if (!loadedEntry) {
      const btnDl = domEl(
        'button',
        'btn btn-xs primary',
        state.ai.downloadingVic && m.id === VIC_PACK_ID ? t('aiDownloading') : t('pluginInstall')
      );
      btnDl.type = 'button';
      btnDl.disabled = state.ai.downloadingVic && m.id === VIC_PACK_ID;
      btnDl.addEventListener('click', async () => {
        if (m.id === VIC_PACK_ID) {
          await downloadAndActivateVicModel();
        } else {
          try {
            const bytes = await fetchVerifiedModelBytes(m);
            await loadPackBytesIntoWorker(bytes, `${m.id}.vxc`);
          } catch (err) {
            showToast(err && err.message ? err.message : String(err), 'warn');
          }
        }
      });
      actions.appendChild(btnDl);
    } else {
      const btnToggle = domEl(
        'button',
        loadedEntry.applied ? 'btn btn-xs active' : 'btn btn-xs',
        loadedEntry.applied ? t('disable') : t('enable')
      );
      btnToggle.type = 'button';
      btnToggle.addEventListener('click', () =>
        setPackAppliedInWorker(loadedEntry.pack_id, !loadedEntry.applied)
      );

      const btnUnload = domEl('button', 'btn btn-xs danger', t('pluginUninstall'));
      btnUnload.type = 'button';
      btnUnload.addEventListener('click', () => unloadPackFromWorker(loadedEntry.pack_id));
      actions.append(btnToggle, btnUnload);
    }

    card.append(head, actions);
    frag.appendChild(card);
  }

  // Also show any custom local .vxc packs not in server manifest
  for (const [packId, entry] of state.packs.packCatalog.entries()) {
    if (models.some((m) => m.id === packId)) continue;
    const card = domEl('div', 'plugin-card' + (entry.applied ? ' enabled' : ''));
    const head = domEl('div', 'plugin-card-head');
    const info = domEl('div', 'plugin-card-info');
    info.append(
      domEl('span', 'plugin-card-name', entry.display_name || packId),
      domEl('span', 'plugin-card-meta', `v${entry.version} · ${formatByteSize(entry.size_bytes)} · Ed25519 ✓`)
    );
    head.append(
      info,
      domEl('span', entry.applied ? 'plugin-status-pill enabled' : 'plugin-status-pill', entry.applied ? t('pluginStatusEnabled') : t('pluginStatusDisabled'))
    );
    const actions = domEl('div', 'plugin-card-actions');
    const btnToggle = domEl('button', entry.applied ? 'btn btn-xs active' : 'btn btn-xs', entry.applied ? t('disable') : t('enable'));
    btnToggle.type = 'button';
    btnToggle.addEventListener('click', () => setPackAppliedInWorker(packId, !entry.applied));
    const btnUnload = domEl('button', 'btn btn-xs danger', t('pluginUninstall'));
    btnUnload.type = 'button';
    btnUnload.addEventListener('click', () => unloadPackFromWorker(packId));
    actions.append(btnToggle, btnUnload);
    card.append(head, actions);
    frag.appendChild(card);
  }

  listEl.replaceChildren(frag);
}

// ============================================================================
// TAB 6: ABOUT & DONATE (Safe DOM Rendering)
// ============================================================================

function setDonateTab(tab, focusTab = false) {
  const active = tab === 'vnbank' ? 'vnbank' : 'paypal';
  state.about.donateTab = active;

  const paypalBtn = document.getElementById('donateTabPaypalBtn');
  const vnBtn = document.getElementById('donateTabVnBankBtn');
  const paypalPane = document.getElementById('donatePanePaypal');
  const vnPane = document.getElementById('donatePaneVnBank');

  const isPaypal = active === 'paypal';
  if (paypalBtn) {
    paypalBtn.classList.toggle('active', isPaypal);
    paypalBtn.setAttribute('aria-selected', isPaypal ? 'true' : 'false');
    paypalBtn.setAttribute('tabindex', isPaypal ? '0' : '-1');
    if (focusTab && isPaypal) paypalBtn.focus();
  }
  if (vnBtn) {
    vnBtn.classList.toggle('active', !isPaypal);
    vnBtn.setAttribute('aria-selected', !isPaypal ? 'true' : 'false');
    vnBtn.setAttribute('tabindex', !isPaypal ? '0' : '-1');
    if (focusTab && !isPaypal) vnBtn.focus();
  }
  if (paypalPane) paypalPane.hidden = !isPaypal;
  if (vnPane) vnPane.hidden = isPaypal;
}

function renderAboutDonate() {
  const topRepo = document.getElementById('topbarRepoLink');
  if (topRepo && ABOUT_CONFIG.repoUrl) topRepo.href = ABOUT_CONFIG.repoUrl;

  const repoLink = document.getElementById('aboutRepoLink');
  if (repoLink && ABOUT_CONFIG.repoUrl) repoLink.href = ABOUT_CONFIG.repoUrl;

  const paypalLink = document.getElementById('aboutPaypalLink');
  if (paypalLink && ABOUT_CONFIG.paypalUrl) paypalLink.href = ABOUT_CONFIG.paypalUrl;

  const bioLink = document.getElementById('aboutBioLink');
  if (bioLink && ABOUT_CONFIG.authorBioUrl) bioLink.href = ABOUT_CONFIG.authorBioUrl;

  const fbLink = document.getElementById('aboutFeedbackLink');
  if (fbLink && ABOUT_CONFIG.feedbackUrl) fbLink.href = ABOUT_CONFIG.feedbackUrl;

  const discSub = document.getElementById('aboutDiscordSub');
  if (discSub && ABOUT_CONFIG.discordUsername) discSub.textContent = t('linkDiscordSub');

  setDonateTab(state.about.donateTab, false);

  const qrImg = document.getElementById('donateQrImg');
  const qrFallback = document.getElementById('donateQrFallback');
  if (qrImg && qrFallback) {
    if (DONATE_CONFIG.qrImage) {
      qrImg.src = DONATE_CONFIG.qrImage;
      qrImg.onerror = () => {
        qrImg.hidden = true;
        qrFallback.hidden = false;
      };
      qrImg.onload = () => {
        qrImg.hidden = false;
        qrFallback.hidden = true;
      };
    } else {
      qrImg.hidden = true;
      qrFallback.hidden = false;
    }
  }

  const listEl = document.getElementById('donateInfoList');
  if (!listEl) return;

  const rows = [];
  if (DONATE_CONFIG.bankName) {
    rows.push({ label: t('donateBank'), value: DONATE_CONFIG.bankName, copyable: false });
  }
  if (DONATE_CONFIG.accountName) {
    rows.push({ label: t('donateAccountName'), value: DONATE_CONFIG.accountName, copyable: false });
  }
  if (DONATE_CONFIG.accountNumber) {
    rows.push({
      label: t('donateAccountNumber'),
      value: DONATE_CONFIG.accountNumber,
      copyable: true,
      copyLabel: t('copyAccountNumber'),
      accent: true,
    });
  }
  if (DONATE_CONFIG.transferContent) {
    rows.push({ label: t('donateContent'), value: DONATE_CONFIG.transferContent, copyable: true });
  }

  const frag = document.createDocumentFragment();
  for (const r of rows) {
    const row = domEl('div', 'donate-row');
    row.appendChild(domEl('span', 'donate-label', r.label));
    const valClass = `donate-val mono ${r.accent ? 'accent-text bold' : 'bold'}`;
    if (r.copyable) {
      const wrap = domEl('div', 'donate-copy-wrap');
      wrap.appendChild(domEl('span', valClass, r.value));
      const cBtn = domEl('button', 'btn btn-xs donate-copy-btn', r.copyLabel || t('copy'));
      cBtn.type = 'button';
      cBtn.addEventListener('click', async () => {
        const ok = await copyText(r.value);
        if (ok) {
          const orig = cBtn.textContent;
          cBtn.textContent = t('copied');
          setTimeout(() => {
            cBtn.textContent = orig;
          }, 1400);
        }
      });
      wrap.appendChild(cBtn);
      row.appendChild(wrap);
    } else {
      row.appendChild(domEl('span', valClass, r.value));
    }
    frag.appendChild(row);
  }
  listEl.replaceChildren(frag);
}

// ============================================================================
// Event Wiring & Initialization
// ============================================================================

function insertTargetSyntax(syntax) {
  const ta = document.getElementById('targetPatternInput');
  if (!ta) return;

  const val = ta.value;
  let start = typeof ta.selectionStart === 'number' ? ta.selectionStart : val.length;
  let end = typeof ta.selectionEnd === 'number' ? ta.selectionEnd : val.length;

  let textToInsert = syntax;
  if (syntax === '\\n' || syntax === '\n') {
    if (start === end && start === val.length) {
      textToInsert = val.length === 0 || val.endsWith('\n') ? '' : '\n';
    } else {
      textToInsert = '\n';
    }
  }

  if (textToInsert.length > 0) {
    ta.value = val.slice(0, start) + textToInsert + val.slice(end);
    const nextCursor = start + textToInsert.length;
    ta.setSelectionRange(nextCursor, nextCursor);
  }

  ta.focus();
  state.auto.targetPattern = ta.value;
  updateTargetPatternUI();
  scheduleAutoDecode();
}

function wireEvents() {
  // Info Popover & Escape
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('.info-btn');
    if (btn) {
      e.stopPropagation();
      openInfoPopover(btn);
      return;
    }
    if (!e.target.closest('#infoPopover')) {
      closeInfoPopover();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeInfoPopover();
      closeNavConfigModal();
      closeSettingsModal();
    }
  });

  window.addEventListener('resize', () => {
    closeInfoPopover();
    autoResizeTargetTextarea();
  });

  // Nav Customizer Modal
  const navBackdrop = document.getElementById('navConfigBackdrop');
  document.getElementById('openNavConfigBtn')?.addEventListener('click', openNavConfigModal);
  document.getElementById('closeNavConfigBtn')?.addEventListener('click', closeNavConfigModal);
  navBackdrop?.addEventListener('click', (e) => {
    if (e.target === navBackdrop) closeNavConfigModal();
  });
  document.getElementById('resetNavConfigBtn')?.addEventListener('click', () => {
    state.nav.order = CORE_TABS.map((c) => c.id);
    state.nav.hidden = [];
    saveNavConfig();
    applyNavOrderAndVisibility();
    renderNavConfigModal();
    showToast(t('settingsReset'), 'ok');
  });

  // Settings Modal
  const settingsBackdrop = document.getElementById('settingsBackdrop');
  document.getElementById('openSettingsBtn')?.addEventListener('click', openSettingsModal);
  document.getElementById('closeSettingsBtn')?.addEventListener('click', closeSettingsModal);
  settingsBackdrop?.addEventListener('click', (e) => {
    if (e.target === settingsBackdrop) closeSettingsModal();
  });

  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const lang = btn.dataset.lang;
      if (lang === 'vi' || lang === 'en') {
        state.settings.lang = lang;
        saveSettings();
        applyLanguage();
      }
    });
  });

  document.getElementById('btnScaleRange')?.addEventListener('input', (e) => {
    const val = parseInt(e.target.value, 10);
    if (!Number.isNaN(val)) {
      state.settings.btnScale = Math.max(85, Math.min(135, val));
      applyScales();
      saveSettings();
    }
  });

  document.getElementById('fontScaleRange')?.addEventListener('input', (e) => {
    const val = parseInt(e.target.value, 10);
    if (!Number.isNaN(val)) {
      state.settings.fontScale = Math.max(85, Math.min(135, val));
      applyScales();
      saveSettings();
    }
  });

  document.getElementById('resetSettingsBtn')?.addEventListener('click', () => {
    state.settings.btnScale = 100;
    state.settings.fontScale = 100;
    applyScales();
    saveSettings();
    showToast(t('settingsReset'), 'ok');
  });

  // Core Tab Buttons
  document.querySelectorAll('#mainTabBar .tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchActiveTab(btn.dataset.tab));
  });

  // Sync Button
  document.querySelectorAll('.sync-toggle-btn').forEach((btn) => {
    btn.addEventListener('click', toggleInputSync);
  });

  // Tab 1: Auto — Pure|Scan, Passive Lamp + X-ray, Fast|Deep
  document.getElementById('autoModePureBtn')?.addEventListener('click', () => setAutoScanMode('pure', true));
  document.getElementById('autoModeScanBtn')?.addEventListener('click', () => setAutoScanMode('scan', true));

  document.getElementById('autoHiddenLampBtn')?.addEventListener('click', () => {
    state.auto.xrayOpen = !state.auto.xrayOpen;
    updateAutoHiddenLampAndXray(document.getElementById('autoInput')?.value || '');
  });
  document.getElementById('autoXraySanitizeBtn')?.addEventListener('click', handleAutoSanitize);
  document.getElementById('autoXrayExtractBtn')?.addEventListener('click', handleAutoExtractHidden);

  const autoInput = document.getElementById('autoInput');
  autoInput?.addEventListener('input', () => setTabInput('auto', autoInput.value, true));
  autoInput?.addEventListener('paste', () => showToast(t('pasted'), 'ok'));
  document.getElementById('autoPasteBtn')?.addEventListener('click', () => pasteIntoTab('auto'));
  document.getElementById('autoClearBtn')?.addEventListener('click', () => {
    if (state.auto.deep.running) {
      stopDeepDecodeSession();
    }
    setTabInput('auto', '', true);
  });

  document.getElementById('autoSpeedFastBtn')?.addEventListener('click', () => setAutoSpeedMode('fast'));
  document.getElementById('autoSpeedDeepBtn')?.addEventListener('click', () => setAutoSpeedMode('deep'));

  document.getElementById('deepRunBtn')?.addEventListener('click', startDeepDecodeSession);
  document.getElementById('deepStopBtn')?.addEventListener('click', stopDeepDecodeSession);
  document.getElementById('deepTogglePrunedBtn')?.addEventListener('click', () => {
    state.auto.deep.showPruned = !state.auto.deep.showPruned;
    renderDeepLayers();
  });
  document.getElementById('deepVicStatusChip')?.addEventListener('click', () => {
    if (!isVicActive()) {
      switchActiveTab('ai');
    }
  });

  // Optional DeepDecoder plugin shortcut (visible strictly when deep-decoder plugin is installed & enabled)
  document.getElementById('autoDeepPluginBtn')?.addEventListener('click', () => {
    const rec = getPluginRecord('deep-decoder');
    if (!rec.installed || !rec.enabled) return;
    const ctrl = state.plugins.controllers.get('deep-decoder');
    if (!ctrl) return;
    switchActiveTab('deep-decoder');
    if (typeof ctrl.openDeepDecoderFromAuto === 'function') {
      ctrl.openDeepDecoderFromAuto();
    }
  });

  // Rank Match Header
  const rankHeader = document.getElementById('rankMatchHeader');
  const toggleRank = () => {
    state.auto.rankExpanded = !state.auto.rankExpanded;
    document.getElementById('rankMatchCard')?.classList.toggle('expanded', state.auto.rankExpanded);
    const body = document.getElementById('rankMatchBody');
    if (body) body.hidden = !state.auto.rankExpanded;
  };
  rankHeader?.addEventListener('click', toggleRank);
  rankHeader?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      toggleRank();
    }
  });
  document.getElementById('rankMatchTopCopy')?.addEventListener('click', (e) => {
    e.stopPropagation();
    copyText(rankTopCopyText, t('copiedTop1'));
  });

  // Copy Top-1 (supports both Fast and Deep)
  document.getElementById('copyTop1Btn')?.addEventListener('click', () => {
    if (state.auto.speedMode === 'deep') {
      const topTerm = state.auto.deep.terminals[0];
      if (!topTerm) {
        showToast(t('nothingToCopy'), 'warn');
        return;
      }
      copyText(decodePayloadB64ToText(topTerm), t('copiedTop1'));
      return;
    }
    const resp = state.auto.lastResponse;
    if (!resp || !resp.tree || resp.tree.length === 0) {
      showToast(t('nothingToCopy'), 'warn');
      return;
    }
    let curr = resp.tree[0];
    while (curr.children && curr.children.length > 0) {
      curr = curr.children[0];
    }
    copyText(decodePayloadB64ToText(curr), t('copiedTop1'));
  });

  // Target Aim
  const targetInput = document.getElementById('targetPatternInput');
  targetInput?.addEventListener('input', (e) => {
    state.auto.targetPattern = e.target.value;
    updateTargetPatternUI();
    scheduleAutoDecode();
  });
  const targetCaseBtn = document.getElementById('targetCaseBtn');
  targetCaseBtn?.addEventListener('click', () => {
    state.auto.targetCaseSensitive = !state.auto.targetCaseSensitive;
    targetCaseBtn.classList.toggle('active', state.auto.targetCaseSensitive);
    scheduleAutoDecode();
  });
  document.getElementById('targetClearBtn')?.addEventListener('click', () => {
    state.auto.targetPattern = '';
    if (targetInput) targetInput.value = '';
    updateTargetPatternUI();
    scheduleAutoDecode();
  });
  document.querySelectorAll('#targetChipBar [data-target-syntax]').forEach((btn) => {
    btn.addEventListener('mousedown', (e) => e.preventDefault());
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      insertTargetSyntax(btn.dataset.targetSyntax);
    });
  });

  // Fast Depth & View Controls
  const depthCustomBtn = document.getElementById('depthCustomBtn');
  const depthCustomInput = document.getElementById('depthCustomInput');

  document.querySelectorAll('.depth-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.depth-btn').forEach((b) => b.classList.remove('active'));
      depthCustomBtn?.classList.remove('active');
      if (depthCustomInput) depthCustomInput.hidden = true;
      btn.classList.add('active');
      state.auto.customDepth = false;
      state.auto.maxDepth = parseInt(btn.dataset.depth, 10) || 5;
      scheduleAutoDecode();
    });
  });

  depthCustomBtn?.addEventListener('click', () => {
    document.querySelectorAll('.depth-btn').forEach((b) => b.classList.remove('active'));
    depthCustomBtn.classList.add('active');
    if (depthCustomInput) {
      depthCustomInput.hidden = false;
      state.auto.customDepth = true;
      const raw = parseInt(depthCustomInput.value, 10);
      const val = Number.isNaN(raw) ? 12 : Math.max(1, Math.min(32, raw));
      depthCustomInput.value = String(val);
      state.auto.maxDepth = val;
      depthCustomInput.focus();
      depthCustomInput.select();
    }
    scheduleAutoDecode();
  });

  depthCustomInput?.addEventListener('input', () => {
    const raw = parseInt(depthCustomInput.value, 10);
    if (!Number.isNaN(raw) && raw >= 1) {
      state.auto.maxDepth = Math.max(1, Math.min(32, raw));
      scheduleAutoDecode();
    }
  });

  const listBtn = document.getElementById('viewModeListBtn');
  const treeBtn = document.getElementById('viewModeTreeBtn');
  listBtn?.addEventListener('click', () => {
    state.auto.viewMode = 'list';
    listBtn.classList.add('active');
    treeBtn?.classList.remove('active');
    renderAutoResults();
  });
  treeBtn?.addEventListener('click', () => {
    state.auto.viewMode = 'tree';
    treeBtn.classList.add('active');
    listBtn?.classList.remove('active');
    renderAutoResults();
  });

  const hideZeroBtn = document.getElementById('hideZeroBtn');
  hideZeroBtn?.addEventListener('click', () => {
    state.auto.hideZero = !state.auto.hideZero;
    hideZeroBtn.classList.toggle('active', state.auto.hideZero);
    renderAutoResults();
  });

  const sortKeyBtn = document.getElementById('sortKeyBtn');
  sortKeyBtn?.addEventListener('click', () => {
    state.auto.sortKey = state.auto.sortKey === 'conf' ? 'depth' : 'conf';
    sortKeyBtn.textContent = state.auto.sortKey === 'conf' ? 'Sort: %' : 'Sort: Depth';
    renderAutoResults();
  });

  const sortDirBtn = document.getElementById('sortDirBtn');
  sortDirBtn?.addEventListener('click', () => {
    state.auto.sortDesc = !state.auto.sortDesc;
    sortDirBtn.textContent = state.auto.sortDesc ? t('desc') : t('asc');
    renderAutoResults();
  });

  // Tab 2: Codec
  const encBtn = document.getElementById('codecModeEncodeBtn');
  const decBtn = document.getElementById('codecModeDecodeBtn');
  encBtn?.addEventListener('click', () => {
    state.codec.mode = 'encode';
    encBtn.classList.add('active');
    decBtn?.classList.remove('active');
    renderCodecParamForm();
    runCodecTransform();
  });
  decBtn?.addEventListener('click', () => {
    state.codec.mode = 'decode';
    decBtn.classList.add('active');
    encBtn?.classList.remove('active');
    renderCodecParamForm();
    runCodecTransform();
  });

  document.getElementById('codecSearchInput')?.addEventListener('input', (e) => {
    state.codec.search = e.target.value;
    renderCodecCatalog();
  });

  document.querySelectorAll('#codecCategoryBar [data-cat]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#codecCategoryBar [data-cat]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      state.codec.category = btn.dataset.cat;
      renderCodecCatalog();
    });
  });

  const codecInput = document.getElementById('codecInput');
  codecInput?.addEventListener('input', () => setTabInput('codec', codecInput.value, true));
  codecInput?.addEventListener('paste', () => showToast(t('pasted'), 'ok'));
  document.getElementById('codecPasteBtn')?.addEventListener('click', () => pasteIntoTab('codec'));
  document.getElementById('codecClearBtn')?.addEventListener('click', () => setTabInput('codec', '', true));
  document.getElementById('codecSwapBtn')?.addEventListener('click', () => {
    const outVal = document.getElementById('codecOutput')?.value || '';
    state.codec.mode = state.codec.mode === 'encode' ? 'decode' : 'encode';
    encBtn?.classList.toggle('active', state.codec.mode === 'encode');
    decBtn?.classList.toggle('active', state.codec.mode === 'decode');
    renderCodecParamForm();
    setTabInput('codec', outVal, true);
  });
  document.getElementById('codecCopyBtn')?.addEventListener('click', () => {
    const val = document.getElementById('codecOutput')?.value || '';
    const stats = analyzeInvisibleChars(val);
    copyText(
      val,
      stats.count > 0 ? t('copiedHidden', stats.count, stats.byteLen) : t('copiedBytes', stats.byteLen)
    );
  });

  // Tab 3: Recipe & Lazy CyberChef
  document.getElementById('recipeFilterInput')?.addEventListener('input', (e) => {
    state.recipe.filter = e.target.value;
    renderRecipeQuickChips();
  });
  document.getElementById('recipeClearStepsBtn')?.addEventListener('click', () => {
    state.recipe.steps = [];
    renderRecipePipeline();
    runRecipeExecution();
  });

  const recipeInput = document.getElementById('recipeInput');
  recipeInput?.addEventListener('input', () => setTabInput('recipe', recipeInput.value, true));
  recipeInput?.addEventListener('paste', () => showToast(t('pasted'), 'ok'));
  document.getElementById('recipePasteBtn')?.addEventListener('click', () => pasteIntoTab('recipe'));
  document.getElementById('recipeClearBtn')?.addEventListener('click', () => setTabInput('recipe', '', true));
  document.getElementById('recipeCopyFinalBtn')?.addEventListener('click', () => {
    copyText(lastRecipeFinalText, t('copiedFinal'));
  });

  const ccModal = document.getElementById('cyberchefModal');
  const ccFrame = document.getElementById('cyberchefFrame');
  document.getElementById('openCyberChefBtn')?.addEventListener('click', () => {
    if (!ccModal || !ccFrame) return;
    ccModal.hidden = false;
    if (!ccFrame.getAttribute('src')) {
      ccFrame.setAttribute('src', './web-cyberchef/index.html');
    }
  });
  document.getElementById('closeCyberChefBtn')?.addEventListener('click', () => {
    if (ccModal) ccModal.hidden = true;
  });
  document.getElementById('pushToCyberChefBtn')?.addEventListener('click', () => {
    const txt = document.getElementById('recipeInput')?.value || '';
    if (ccFrame?.contentWindow && typeof ccFrame.contentWindow.vxcSetInput === 'function') {
      ccFrame.contentWindow.vxcSetInput(txt);
      showToast(t('pushedInput'), 'ok');
    }
  });
  document.getElementById('toggleLicenseBtn')?.addEventListener('click', async () => {
    const box = document.getElementById('cyberchefLicenseBox');
    if (!box) return;
    if (box.hidden) {
      box.hidden = false;
      if (!box.textContent) {
        try {
          const [lic, not] = await Promise.all([
            fetch('./web-cyberchef/LICENSE').then((r) => r.text()),
            fetch('./web-cyberchef/NOTICE').then((r) => r.text()),
          ]);
          box.textContent = `${not}\n\n${'='.repeat(60)}\n\n${lic}`;
        } catch (err) {
          box.textContent = err.message;
        }
      }
    } else {
      box.hidden = true;
    }
  });

  // Tab: Hidden Unicode (Encode / Decode / Scan & X-ray + Sneaky Bits)
  document.querySelectorAll('#hiddenModeGroup [data-hidden-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.hidden.mode = btn.dataset.hiddenMode;
      renderHiddenTabSubOpts();
      runHiddenUnicodeTool();
    });
  });

  document.querySelectorAll('#hiddenTechBar [data-hidden-tech]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.hidden.tech = btn.dataset.hiddenTech;
      renderHiddenTabSubOpts();
      runHiddenUnicodeTool();
    });
  });

  document.querySelectorAll('#hiddenPosBar [data-hidden-pos]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.hidden.position = btn.dataset.hiddenPos;
      runHiddenUnicodeTool();
    });
  });

  const hiddenInputEl = document.getElementById('hiddenInput');
  hiddenInputEl?.addEventListener('input', () => {
    state.hidden.input = hiddenInputEl.value;
    runHiddenUnicodeTool();
  });
  hiddenInputEl?.addEventListener('paste', () => showToast(t('pasted'), 'ok'));

  const hiddenCarrierEl = document.getElementById('hiddenCarrierInput');
  hiddenCarrierEl?.addEventListener('input', () => {
    state.hidden.carrier = hiddenCarrierEl.value;
    runHiddenUnicodeTool();
  });

  document.getElementById('hiddenPasteBtn')?.addEventListener('click', () => pasteIntoTab('hidden'));
  document.getElementById('hiddenClearBtn')?.addEventListener('click', () => setTabInput('hidden', '', true));

  document.getElementById('hiddenCopyBtn')?.addEventListener('click', () => {
    let val = '';
    if (state.hidden.mode === 'xray') {
      if (state.hidden.lastExtracted) {
        val = state.hidden.lastExtracted;
      } else {
        const raw = document.getElementById('hiddenInput')?.value || '';
        val = raw ? sanitizeInvisibleString(raw).clean : '';
      }
    } else {
      val = state.hidden.lastValidOutput;
    }
    if (!val) {
      showToast(t('nothingToCopy'), 'warn');
      return;
    }
    const stats = analyzeInvisibleChars(val);
    copyText(
      val,
      stats.count > 0 ? t('copiedHidden', stats.count, stats.byteLen) : t('copiedBytes', stats.byteLen)
    );
  });

  document.getElementById('hiddenSanitizeBtn')?.addEventListener('click', handleHiddenSanitize);
  document.getElementById('hiddenSendAutoBtn')?.addEventListener('click', handleHiddenSendToAutoPure);

  // Tab 4: Core AI (Vic-1.1.1 Local File + Review Compare)
  const aiLocalInput = document.getElementById('aiLocalVxcInput');
  aiLocalInput?.addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) {
      const buf = new Uint8Array(await file.arrayBuffer());
      await loadPackBytesIntoWorker(buf, file.name);
      aiLocalInput.value = '';
    }
  });

  const aiRevInput = document.getElementById('aiReviewInput');
  aiRevInput?.addEventListener('input', (e) => {
    state.ai.reviewInput = e.target.value;
  });
  document.getElementById('aiReviewFromAutoBtn')?.addEventListener('click', () => {
    const txt = document.getElementById('autoInput')?.value || '';
    if (!txt) {
      showToast(t('autoEmpty'), 'warn');
      return;
    }
    state.ai.reviewInput = txt;
    if (aiRevInput) aiRevInput.value = txt;
    showToast(t('pulledAuto'), 'ok');
  });
  document.getElementById('aiRunCompareBtn')?.addEventListener('click', runAiReviewCompare);

  // Tab 5: Packs (Server Manifest URL + Plugins + .vxc Dropzone)
  document.getElementById('checkPluginUpdatesBtn')?.addEventListener('click', checkPluginUpdates);
  document.getElementById('applyManifestUrlBtn')?.addEventListener('click', async () => {
    const raw = (document.getElementById('manifestUrlInput')?.value || '').trim();
    const nextUrl = raw || DEFAULT_MANIFEST_URL;
    try {
      resolveManifestFetchUrl(nextUrl);
    } catch (urlErr) {
      showToast(urlErr && urlErr.message ? urlErr.message : t('exifInvalidUrl'), 'warn');
      return;
    }
    state.plugins.manifestUrl = nextUrl;
    savePluginStoreState();
    try {
      await fetchPluginManifest(true);
      renderPluginStore();
      renderServerModelList();
      renderAiTab();
      showToast(t('manifestLoaded'), 'ok');
    } catch (err) {
      state.plugins.manifest = [];
      state.packs.serverModels = [];
      renderPluginStore();
      renderServerModelList();
      renderAiTab();
      const detail = err && err.message ? ` (${err.message})` : '';
      showToast(`${t('manifestLoadFailed')}${detail}`, 'warn');
    }
  });
  document.getElementById('resetManifestUrlBtn')?.addEventListener('click', async () => {
    state.plugins.manifestUrl = DEFAULT_MANIFEST_URL;
    const inp = document.getElementById('manifestUrlInput');
    if (inp) inp.value = DEFAULT_MANIFEST_URL;
    savePluginStoreState();
    try {
      await fetchPluginManifest(true);
      renderPluginStore();
      renderServerModelList();
      renderAiTab();
      showToast(t('manifestLoaded'), 'ok');
    } catch (err) {
      state.plugins.manifest = [];
      state.packs.serverModels = [];
      renderPluginStore();
      renderServerModelList();
      renderAiTab();
      const detail = err && err.message ? ` (${err.message})` : '';
      showToast(`${t('manifestLoadFailed')}${detail}`, 'warn');
    }
  });

  const dropzone = document.getElementById('packDropzone');
  const fileInput = document.getElementById('packFileInput');
  dropzone?.addEventListener('click', () => fileInput?.click());
  dropzone?.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('dragover');
  });
  dropzone?.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
  dropzone?.addEventListener('drop', async (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragover');
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      const buf = new Uint8Array(await file.arrayBuffer());
      await loadPackBytesIntoWorker(buf, file.name);
    }
  });
  fileInput?.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (file) {
      const buf = new Uint8Array(await file.arrayBuffer());
      await loadPackBytesIntoWorker(buf, file.name);
      fileInput.value = '';
    }
  });

  // Tab 6: About Discord Copy
  document.getElementById('aboutDiscordBtn')?.addEventListener('click', async () => {
    const ok = await copyText(ABOUT_CONFIG.discordUsername);
    if (ok) {
      const badge = document.getElementById('aboutDiscordBadge');
      if (badge) {
        const orig = badge.textContent;
        badge.textContent = t('copied');
        badge.classList.add('pack-active');
        setTimeout(() => {
          badge.textContent = orig;
          badge.classList.remove('pack-active');
        }, 1400);
      }
    }
  });

  const donateTabBtns = Array.from(document.querySelectorAll('#donateTabBar [data-donate-tab]'));
  donateTabBtns.forEach((btn, idx) => {
    btn.addEventListener('click', () => setDonateTab(btn.dataset.donateTab, false));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const nextIdx = (idx + (e.key === 'ArrowRight' ? 1 : -1) + donateTabBtns.length) % donateTabBtns.length;
        setDonateTab(donateTabBtns[nextIdx].dataset.donateTab, true);
      } else if (e.key === 'Home') {
        e.preventDefault();
        setDonateTab(donateTabBtns[0].dataset.donateTab, true);
      } else if (e.key === 'End') {
        e.preventDefault();
        setDonateTab(donateTabBtns[donateTabBtns.length - 1].dataset.donateTab, true);
      }
    });
  });

  initTabScrollControls();
}

async function initApp() {
  loadSettingsAndNav();
  loadPluginStoreState();
  wireEvents();
  applyScales();
  updateSyncButtonsUI();
  renderRecipeQuickChips();
  applyLanguage();

  // Fetch server manifest (NEVER auto-loads .vxc models into RAM; only restores user-enabled SHA-256 verified plugins)
  try {
    await fetchPluginManifest(true);
    for (const meta of state.plugins.manifest) {
      const rec = getPluginRecord(meta.id);
      if (rec.installed && rec.enabled) {
        await ensurePluginLoadedVerified(meta, false).catch((err) => {
          console.error('Plugin verify/load error:', err);
        });
      }
    }
  } catch (err) {
    console.error('Manifest fetch error:', err);
  }
  syncPluginTabsAndButtons();
  renderPluginStore();
  renderServerModelList();
  renderAiTab();

  const pill = document.getElementById('wasmStatusPill');
  const dot = pill?.querySelector('.geo-dot');
  const txt = document.getElementById('wasmStatusText');

  try {
    const caps = await callWorker('init', {});
    if (txt) txt.textContent = `v${caps.version} · ${(caps.codecs || []).length}`;
    if (pill) pill.classList.add('ok');
    if (dot) dot.className = 'geo-dot ok';
    updateScorerPill(caps.active_scorer, caps.active_ranker);
    const aboutVer = document.getElementById('aboutVersionBadge');
    if (aboutVer && caps.version) aboutVer.textContent = `v${caps.version}`;
  } catch (err) {
    if (txt) txt.textContent = 'WASM Error';
    if (dot) dot.className = 'geo-dot err';
    console.error(err);
  }
  scheduleTabScrollUpdate();
}

if (typeof document !== 'undefined') {
  initApp();
}

export {
  encodeSneakyBits,
  decodeSneakyBits,
  analyzeInvisibleChars,
  sanitizeInvisibleString,
  formatInvisibleCodepointTag,
  insertHiddenPayloadIntoCarrier,
};
