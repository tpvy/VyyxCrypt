use base64::Engine;
use serde::{Deserialize, Serialize};

pub use crate::search::DecodeConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecodeMode {

    #[default]
    Auto,

    Pure,

    Scan,
}

pub const JSON_CONTRACT_VERSION: u32 = 1;

pub const MAX_PREVIEW_CHARS: usize = 256;

pub const MAX_PAYLOAD_B64_BYTES: usize = 65536;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecodeNode {
    pub id: String,
    pub depth: usize,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_params: Option<serde_json::Value>,
    pub detect_conf: f32,
    pub output_conf: f32,
    pub final_conf: f32,
    pub explain: Vec<String>,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic: Option<String>,
    pub byte_len: usize,
    pub preview: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_b64: Option<String>,
    pub payload_truncated: bool,
    pub children: Vec<DecodeNode>,
}

impl DecodeNode {

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        depth: usize,
        op: String,
        detect_conf: f32,
        output_conf: f32,
        final_conf: f32,
        explain: Vec<String>,
        bytes: &[u8],
        magic: Option<String>,
    ) -> Self {
        let byte_len = bytes.len();
        let treat_as_binary =
            is_binary_magic(magic.as_deref()) || has_binary_control_bytes(bytes);
        let valid_utf8_text = if treat_as_binary {
            None
        } else {
            std::str::from_utf8(bytes).ok()
        };

        let (kind, preview) = match valid_utf8_text {
            Some(s) => {

                let preview = match s.char_indices().nth(MAX_PREVIEW_CHARS) {
                    Some((byte_idx, _)) => format!("{}...", &s[..byte_idx]),
                    None => s.to_string(),
                };
                ("utf8".to_string(), preview)
            }
            None if !treat_as_binary && explain.iter().any(|t| t == "target_match") => {
                let lossy = String::from_utf8_lossy(bytes);
                let preview = match lossy.char_indices().nth(MAX_PREVIEW_CHARS) {
                    Some((byte_idx, _)) => format!("{}...", &lossy[..byte_idx]),
                    None => lossy.into_owned(),
                };
                ("utf8".to_string(), preview)
            }
            None => {
                let sample_len = bytes.len().min(32);
                let mut hex_preview = String::with_capacity(sample_len * 3);
                for &b in &bytes[..sample_len] {
                    use std::fmt::Write;
                    let _ = write!(hex_preview, "{:02x} ", b);
                }
                if bytes.len() > 32 {
                    hex_preview.push_str("...");
                }
                ("binary".to_string(), hex_preview.trim().to_string())
            }
        };

        let (payload_b64, payload_truncated) = if byte_len > MAX_PAYLOAD_B64_BYTES {
            let cut = match valid_utf8_text {
                Some(s) => floor_utf8_boundary(s, MAX_PAYLOAD_B64_BYTES),
                None => MAX_PAYLOAD_B64_BYTES,
            };
            let slice = &bytes[..cut];
            let b64 = base64::engine::general_purpose::STANDARD.encode(slice);
            (Some(b64), true)
        } else {
            let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
            (Some(b64), false)
        };

        Self {
            id,
            depth,
            op,
            op_params: None,
            detect_conf,
            output_conf,
            final_conf,
            explain,
            kind,
            magic,
            byte_len,
            preview,
            payload_b64,
            payload_truncated,
            children: Vec::new(),
        }
    }

    pub fn with_op_params(mut self, op_params: Option<serde_json::Value>) -> Self {
        self.op_params = op_params;
        self
    }
}

fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    let mut cut = max_bytes.min(s.len());
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    cut
}

fn is_binary_magic(magic: Option<&str>) -> bool {
    matches!(
        magic,
        Some(
            "png"
                | "jpeg"
                | "gif"
                | "webp"
                | "pdf"
                | "zip"
                | "gzip"
                | "zlib"
                | "elf"
                | "macho"
                | "pe"
                | "sqlite"
        )
    )
}

fn has_binary_control_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut ctrl_count = 0usize;
    for &b in bytes {
        if b == 0x00 {
            return true;
        }
        if (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f {
            ctrl_count += 1;
        }
    }
    ctrl_count > 0 && ctrl_count.saturating_mul(20) >= bytes.len()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecodeResponse {
    pub schema_version: u32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub elapsed_ms: f64,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncation_reason: Option<String>,
    pub active_ranker: String,
    pub active_scorer: String,
    pub tree: Vec<DecodeNode>,
}

impl DecodeResponse {
    pub fn ok(
        tree: Vec<DecodeNode>,
        elapsed_ms: f64,
        ranker: &str,
        scorer: &str,
    ) -> Self {
        Self {
            schema_version: JSON_CONTRACT_VERSION,
            status: "ok".to_string(),
            error: None,
            elapsed_ms,
            truncated: false,
            truncation_reason: None,
            active_ranker: ranker.to_string(),
            active_scorer: scorer.to_string(),
            tree,
        }
    }

    pub fn error(err: String, elapsed_ms: f64) -> Self {
        Self {
            schema_version: JSON_CONTRACT_VERSION,
            status: "error".to_string(),
            error: Some(err),
            elapsed_ms,
            truncated: false,
            truncation_reason: None,
            active_ranker: "none".to_string(),
            active_scorer: "none".to_string(),
            tree: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EncodeResponse {
    pub schema_version: u32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub text: String,
    pub byte_len: usize,
}

impl EncodeResponse {
    pub fn ok(text: String, byte_len: usize) -> Self {
        Self {
            schema_version: JSON_CONTRACT_VERSION,
            status: "ok".to_string(),
            error: None,
            text,
            byte_len,
        }
    }

    pub fn error(err: String) -> Self {
        Self {
            schema_version: JSON_CONTRACT_VERSION,
            status: "error".to_string(),
            error: Some(err),
            text: String::new(),
            byte_len: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecipeResponse {
    pub schema_version: u32,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub text: String,
    pub byte_len: usize,
    pub steps: Vec<String>,
}

pub const DEFAULT_DEEP_BEAM_WIDTH: usize = 20;

pub const MIN_DEEP_BEAM_WIDTH: usize = 1;
pub const MAX_DEEP_BEAM_WIDTH: usize = 64;

pub const DEFAULT_DEEP_MAX_DEPTH: usize = 6;

pub const MIN_DEEP_MAX_DEPTH: usize = 1;
pub const MAX_DEEP_MAX_DEPTH: usize = 10;

pub const DEFAULT_DEEP_MAX_XOR_KEY_LEN: usize = 8;
pub const MIN_DEEP_XOR_KEY_LEN: usize = 2;
pub const MAX_DEEP_XOR_KEY_LEN: usize = 8;

pub const DEEP_ROOT_NODE_ID: &str = "root";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DeepDecodeConfig {

    pub beam_width: usize,

    pub max_depth: usize,

    pub mode: DecodeMode,

    pub target_pattern: Option<String>,

    pub target_case_sensitive: bool,

    pub exhaustive_xor_1byte: bool,

    pub max_xor_key_len: usize,

    pub no_packs: bool,
}

impl Default for DeepDecodeConfig {
    fn default() -> Self {
        Self {
            beam_width: DEFAULT_DEEP_BEAM_WIDTH,
            max_depth: DEFAULT_DEEP_MAX_DEPTH,
            mode: DecodeMode::Pure,
            target_pattern: None,
            target_case_sensitive: false,
            exhaustive_xor_1byte: true,
            max_xor_key_len: DEFAULT_DEEP_MAX_XOR_KEY_LEN,
            no_packs: false,
        }
    }
}

impl DeepDecodeConfig {

    pub fn sanitized(mut self) -> Self {
        self.beam_width = self.beam_width.clamp(MIN_DEEP_BEAM_WIDTH, MAX_DEEP_BEAM_WIDTH);
        self.max_depth = self.max_depth.clamp(MIN_DEEP_MAX_DEPTH, MAX_DEEP_MAX_DEPTH);
        self.max_xor_key_len = self
            .max_xor_key_len
            .clamp(MIN_DEEP_XOR_KEY_LEN, MAX_DEEP_XOR_KEY_LEN);
        if let Some(raw) = self.target_pattern.take() {
            let trimmed = raw.trim();
            if !crate::search::split_target_patterns(trimmed).is_empty() {
                self.target_pattern = Some(trimmed.to_string());
            }
        }
        self
    }

    pub fn from_json(config_json: Option<&str>) -> Result<Self, String> {
        match config_json {
            None => Ok(Self::default()),
            Some(s) if s.trim().is_empty() => Ok(Self::default()),
            Some(s) => serde_json::from_str::<Self>(s)
                .map(Self::sanitized)
                .map_err(|e| format!("Invalid DeepDecodeConfig JSON: {e}")),
        }
    }
}

pub(crate) fn format_safe_preview(bytes: &[u8], magic: Option<&str>) -> (String, String) {
    let treat_as_binary = is_binary_magic(magic) || has_binary_control_bytes(bytes);
    match if treat_as_binary {
        None
    } else {
        std::str::from_utf8(bytes).ok()
    } {
        Some(s) => {
            let preview = match s.char_indices().nth(MAX_PREVIEW_CHARS) {
                Some((byte_idx, _)) => format!("{}...", &s[..byte_idx]),
                None => s.to_string(),
            };
            ("utf8".to_string(), preview)
        }
        None => {
            let sample_len = bytes.len().min(32);
            let mut hex_preview = String::with_capacity(sample_len * 3);
            for &b in &bytes[..sample_len] {
                use std::fmt::Write;
                let _ = write!(hex_preview, "{:02x} ", b);
            }
            if bytes.len() > 32 {
                hex_preview.push_str("...");
            }
            ("binary".to_string(), hex_preview.trim().to_string())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeepTreeNode {
    pub id: String,
    pub parent_id: Option<String>,
    pub depth: usize,
    pub op: String,
    pub params: Option<serde_json::Value>,

    pub status: String,
    pub score: f32,
    pub viability_reason: String,
    pub preview: String,
    pub byte_len: usize,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecodeCandidate {
    pub id: String,
    pub depth: usize,

    pub tier: u8,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_params: Option<serde_json::Value>,
    pub path: Vec<String>,
    pub output_conf: f32,
    pub final_conf: f32,
    pub score: f32,
    pub target_matched: bool,
    pub explain: Vec<String>,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic: Option<String>,
    pub byte_len: usize,
    pub preview: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_b64: Option<String>,
    pub payload_truncated: bool,
}

impl DecodeCandidate {

    #[allow(clippy::too_many_arguments)]
    pub fn from_bytes(
        id: String,
        depth: usize,
        tier: u8,
        op: String,
        op_params: Option<serde_json::Value>,
        path: Vec<String>,
        output_conf: f32,
        final_conf: f32,
        target_matched: bool,
        explain: Vec<String>,
        bytes: &[u8],
        magic: Option<String>,
    ) -> Self {
        let base_node = DecodeNode::new(
            id,
            depth,
            op,
            1.0,
            output_conf,
            final_conf,
            explain,
            bytes,
            magic,
        )
        .with_op_params(op_params);
        Self {
            id: base_node.id,
            depth: base_node.depth,
            tier,
            op: base_node.op,
            op_params: base_node.op_params,
            path,
            output_conf: base_node.output_conf,
            final_conf: base_node.final_conf,
            score: base_node.final_conf,
            target_matched,
            explain: base_node.explain,
            kind: base_node.kind,
            magic: base_node.magic,
            byte_len: base_node.byte_len,
            preview: base_node.preview,
            payload_b64: base_node.payload_b64,
            payload_truncated: base_node.payload_truncated,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeepLayerSnapshot {
    pub depth: usize,
    pub done: bool,
    pub elapsed_ms: f64,
    pub expanded_count: usize,
    pub kept_count: usize,
    pub pruned_junk_count: usize,
    pub pruned_algebra_count: usize,
    pub pruned_duplicate_count: usize,
    pub nodes: Vec<DeepTreeNode>,
    pub terminals: Vec<DecodeCandidate>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_node_utf8_preview() {
        let text = b"Plaintext result";
        let node = DecodeNode::new(
            "node_1".to_string(),
            1,
            "base64".to_string(),
            0.9,
            0.95,
            0.95,
            vec!["len%4==0".to_string()],
            text,
            None,
        );
        assert_eq!(node.kind, "utf8");
        assert_eq!(node.preview, "Plaintext result");
        assert_eq!(node.byte_len, 16);
        assert!(!node.payload_truncated);
    }

    #[test]
    fn test_decode_node_binary_preview() {
        let binary = &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
        let node = DecodeNode::new(
            "node_2".to_string(),
            1,
            "base64".to_string(),
            0.9,
            0.98,
            0.98,
            vec!["magic_png".to_string()],
            binary,
            Some("png".to_string()),
        );
        assert_eq!(node.kind, "binary");
        assert!(node.preview.starts_with("89 50 4e 47"));
        assert_eq!(node.magic.as_deref(), Some("png"));
    }

    #[test]
    fn test_payload_b64_truncation_preserves_vietnamese_utf8() {

        let vn_text = "ệ".repeat(25_000);
        assert_eq!(vn_text.len(), 75_000);

        let node = DecodeNode::new(
            "node_vn".to_string(),
            1,
            "base64".to_string(),
            0.9,
            0.95,
            0.95,
            vec![],
            vn_text.as_bytes(),
            None,
        );
        assert_eq!(node.kind, "utf8");
        assert!(node.payload_truncated);
        assert_eq!(node.byte_len, 75_000);
        assert_eq!(node.preview.chars().count(), MAX_PREVIEW_CHARS + 3);
        assert!(node.preview.ends_with("..."));

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(node.payload_b64.as_ref().unwrap())
            .expect("payload_b64 must be valid base64");
        assert_eq!(decoded.len(), 65_535);
        let decoded_str =
            std::str::from_utf8(&decoded).expect("truncated utf8 payload_b64 must stay valid UTF-8");
        assert!(decoded_str.chars().all(|c| c == 'ệ'));
    }

    #[test]
    fn test_preview_exact_256_chars_not_truncated() {
        let exact = "á".repeat(MAX_PREVIEW_CHARS);
        let node = DecodeNode::new(
            "node_exact".to_string(),
            1,
            "base64".to_string(),
            0.9,
            0.9,
            0.9,
            vec![],
            exact.as_bytes(),
            None,
        );
        assert_eq!(node.preview, exact);
        assert!(!node.preview.ends_with("..."));
    }

    #[test]
    fn test_binary_classification_for_nul_control_and_magic() {

        let with_nul = b"SQLite format 3\x00header";
        let node_nul = DecodeNode::new(
            "n_nul".to_string(),
            1,
            "base64".to_string(),
            0.8,
            0.8,
            0.8,
            vec![],
            with_nul,
            None,
        );
        assert_eq!(node_nul.kind, "binary");
        assert!(node_nul.preview.starts_with("53 51 4c 69"));

        let pdf_ascii = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n";
        let node_pdf = DecodeNode::new(
            "n_pdf".to_string(),
            1,
            "base64".to_string(),
            0.8,
            0.9,
            0.9,
            vec![],
            pdf_ascii,
            Some("pdf".to_string()),
        );
        assert_eq!(node_pdf.kind, "binary");

        let ctrl = b"\x01\x02\x03\x07\x1babc";
        let node_ctrl = DecodeNode::new(
            "n_ctrl".to_string(),
            1,
            "base64".to_string(),
            0.8,
            0.5,
            0.5,
            vec![],
            ctrl,
            None,
        );
        assert_eq!(node_ctrl.kind, "binary");
    }
}

