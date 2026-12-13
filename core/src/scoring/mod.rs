pub mod calibration;

use crate::features::FeatureSnapshot;
use crate::validators::{has_disallowed_control_bytes, ValidationReport};

pub use calibration::{
    calibrate_score, compute_ece_10bin, fit_isotonic_lut_11, CALIBRATION_LUT_HEURISTIC,
    CALIBRATION_LUT_PACK,
};

pub trait CandidateRanker: Send + Sync {
    fn id(&self) -> &str;

    fn rank(&self, features: &FeatureSnapshot) -> Vec<(String, f32, Vec<String>)>;
}

pub trait OutputScorer: Send + Sync {
    fn id(&self) -> &str;

    fn score(&self, bytes: &[u8], features: &FeatureSnapshot) -> (f32, Vec<String>);

    fn score_with_report(
        &self,
        bytes: &[u8],
        features: &FeatureSnapshot,
        report: &ValidationReport,
    ) -> (f32, Vec<String>) {
        let _ = report;
        self.score(bytes, features)
    }

    fn calibrate(&self, raw: f32) -> f32 {
        calibrate_score(raw, self.id())
    }
}

pub(crate) struct TrimmedFeatureView<'a> {
    pub trimmed_len: usize,
    pub mod2: bool,
    pub mod4: bool,
    pub mod8: bool,
    pub head: &'a [u8],
    pub tail: &'a [u8],
    pub inner_ws_count: usize,
    pub inner_ws_ratio: f32,
    pub printable_ascii_ratio: f32,
    pub digit_ratio: f32,
    pub alpha_upper_ratio: f32,
    pub alpha_lower_ratio: f32,
    pub hex_char_ratio: f32,
    pub base32_char_ratio: f32,
    pub base64_char_ratio: f32,
    pub trailing_equals_count: usize,

    pub is_mime_multiline_ws: bool,

    pub non_ws_len: usize,
}

impl<'a> TrimmedFeatureView<'a> {
    pub(crate) fn from_snapshot(features: &'a FeatureSnapshot) -> Self {
        let empty = Self {
            trimmed_len: 0,
            mod2: true,
            mod4: true,
            mod8: true,
            head: &[],
            tail: &[],
            inner_ws_count: 0,
            inner_ws_ratio: 0.0,
            printable_ascii_ratio: 0.0,
            digit_ratio: 0.0,
            alpha_upper_ratio: 0.0,
            alpha_lower_ratio: 0.0,
            hex_char_ratio: 0.0,
            base32_char_ratio: 0.0,
            base64_char_ratio: 0.0,
            trailing_equals_count: 0,
            is_mime_multiline_ws: false,
            non_ws_len: 0,
        };

        let raw_len = features.byte_len;
        if raw_len == 0 {
            return empty;
        }

        let raw_head = &features.head_bytes[..features.head_len];
        let raw_tail = &features.tail_bytes[..features.tail_len];

        if raw_len <= raw_head.len() {
            let trimmed = raw_head.trim_ascii();
            if trimmed.is_empty() {
                return empty;
            }
            if trimmed.len() == raw_len {
                let mut inner_ws = 0usize;
                let mut has_lb = false;
                let mut has_non_lb_ws = false;
                for &b in trimmed {
                    if b == b'\r' || b == b'\n' {
                        inner_ws += 1;
                        has_lb = true;
                    } else if b.is_ascii_whitespace() {
                        inner_ws += 1;
                        has_non_lb_ws = true;
                    }
                }
                let inner_ws_ratio = features.whitespace_ratio;
                let is_mime_multiline_ws =
                    inner_ws > 0 && has_lb && !has_non_lb_ws && inner_ws_ratio <= 0.08;
                return Self {
                    trimmed_len: raw_len,
                    mod2: features.mod2,
                    mod4: features.mod4,
                    mod8: features.mod8,
                    head: raw_head,
                    tail: raw_tail,
                    inner_ws_count: inner_ws,
                    inner_ws_ratio,
                    printable_ascii_ratio: features.printable_ascii_ratio,
                    digit_ratio: features.digit_ratio,
                    alpha_upper_ratio: features.alpha_upper_ratio,
                    alpha_lower_ratio: features.alpha_lower_ratio,
                    hex_char_ratio: features.hex_char_ratio,
                    base32_char_ratio: features.base32_char_ratio,
                    base64_char_ratio: features.base64_char_ratio,
                    trailing_equals_count: features.trailing_equals_count,
                    is_mime_multiline_ws,
                    non_ws_len: raw_len.saturating_sub(inner_ws),
                };
            }

            let n = trimmed.len();
            let mut inner_ws = 0usize;
            let mut has_lb = false;
            let mut has_non_lb_ws = false;
            let mut printable = 0usize;
            let mut digits = 0usize;
            let mut upper = 0usize;
            let mut lower = 0usize;
            let mut hex = 0usize;
            let mut b32 = 0usize;
            let mut b64 = 0usize;
            for &b in trimmed {
                if b.is_ascii_graphic() || b == b' ' {
                    printable += 1;
                }
                if b == b'\r' || b == b'\n' {
                    inner_ws += 1;
                    has_lb = true;
                } else if b.is_ascii_whitespace() {
                    inner_ws += 1;
                    has_non_lb_ws = true;
                }
                if b.is_ascii_digit() {
                    digits += 1;
                }
                if b.is_ascii_uppercase() {
                    upper += 1;
                }
                if b.is_ascii_lowercase() {
                    lower += 1;
                }
                if b.is_ascii_hexdigit() {
                    hex += 1;
                }
                if matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7' | b'=') {
                    b32 += 1;
                }
                if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_') {
                    b64 += 1;
                }
            }
            let n_f64 = n as f64;
            let inner_ws_ratio = (inner_ws as f64 / n_f64) as f32;
            let is_mime_multiline_ws =
                inner_ws > 0 && has_lb && !has_non_lb_ws && inner_ws_ratio <= 0.08;
            return Self {
                trimmed_len: n,
                mod2: n.is_multiple_of(2),
                mod4: n.is_multiple_of(4),
                mod8: n.is_multiple_of(8),
                head: trimmed,
                tail: trimmed,
                inner_ws_count: inner_ws,
                inner_ws_ratio,
                printable_ascii_ratio: (printable as f64 / n_f64) as f32,
                digit_ratio: (digits as f64 / n_f64) as f32,
                alpha_upper_ratio: (upper as f64 / n_f64) as f32,
                alpha_lower_ratio: (lower as f64 / n_f64) as f32,
                hex_char_ratio: (hex as f64 / n_f64) as f32,
                base32_char_ratio: (b32 as f64 / n_f64) as f32,
                base64_char_ratio: (b64 as f64 / n_f64) as f32,
                trailing_equals_count: features.trailing_equals_count,
                is_mime_multiline_ws,
                non_ws_len: n.saturating_sub(inner_ws),
            };
        }

        let lead_ws = raw_head
            .iter()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let trail_ws = raw_tail
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let total_ws = ((features.whitespace_ratio as f64) * (raw_len as f64)).round() as usize;

        if lead_ws == 0 && trail_ws == 0 {
            let has_lb = raw_head
                .iter()
                .chain(raw_tail.iter())
                .any(|&b| b == b'\r' || b == b'\n');
            let has_non_lb_ws = raw_head
                .iter()
                .chain(raw_tail.iter())
                .any(|&b| b.is_ascii_whitespace() && b != b'\r' && b != b'\n');
            let is_mime_multiline_ws =
                total_ws > 0 && has_lb && !has_non_lb_ws && features.whitespace_ratio <= 0.08;
            return Self {
                trimmed_len: raw_len,
                mod2: features.mod2,
                mod4: features.mod4,
                mod8: features.mod8,
                head: raw_head,
                tail: raw_tail,
                inner_ws_count: total_ws,
                inner_ws_ratio: features.whitespace_ratio,
                printable_ascii_ratio: features.printable_ascii_ratio,
                digit_ratio: features.digit_ratio,
                alpha_upper_ratio: features.alpha_upper_ratio,
                alpha_lower_ratio: features.alpha_lower_ratio,
                hex_char_ratio: features.hex_char_ratio,
                base32_char_ratio: features.base32_char_ratio,
                base64_char_ratio: features.base64_char_ratio,
                trailing_equals_count: features.trailing_equals_count,
                is_mime_multiline_ws,
                non_ws_len: raw_len.saturating_sub(total_ws),
            };
        }

        if lead_ws < raw_head.len() && trail_ws < raw_tail.len() {
            let edge_ws = lead_ws.saturating_add(trail_ws);
            let trimmed_len = raw_len.saturating_sub(edge_ws);
            if trimmed_len == 0 {
                return empty;
            }
            let head = &raw_head[lead_ws..];
            let tail = &raw_tail[..raw_tail.len() - trail_ws];
            let inner_ws_count = total_ws.saturating_sub(edge_ws);
            let trimmed_f64 = trimmed_len as f64;
            let raw_f64 = raw_len as f64;
            let scale = raw_f64 / trimmed_f64;
            let inner_ws_ratio = (inner_ws_count as f64 / trimmed_f64) as f32;

            let edge_spaces = raw_head[..lead_ws]
                .iter()
                .filter(|&&b| b == b' ')
                .count()
                + raw_tail[raw_tail.len() - trail_ws..]
                    .iter()
                    .filter(|&&b| b == b' ')
                    .count();
            let total_printable = ((features.printable_ascii_ratio as f64) * raw_f64).round();
            let printable_ascii_ratio =
                (((total_printable - edge_spaces as f64).max(0.0)) / trimmed_f64).min(1.0) as f32;

            let has_lb = head
                .iter()
                .chain(tail.iter())
                .any(|&b| b == b'\r' || b == b'\n');
            let has_non_lb_ws = head
                .iter()
                .chain(tail.iter())
                .any(|&b| b.is_ascii_whitespace() && b != b'\r' && b != b'\n');
            let is_mime_multiline_ws =
                inner_ws_count > 0 && has_lb && !has_non_lb_ws && inner_ws_ratio <= 0.08;

            return Self {
                trimmed_len,
                mod2: trimmed_len.is_multiple_of(2),
                mod4: trimmed_len.is_multiple_of(4),
                mod8: trimmed_len.is_multiple_of(8),
                head,
                tail,
                inner_ws_count,
                inner_ws_ratio,
                printable_ascii_ratio,
                digit_ratio: ((features.digit_ratio as f64) * scale).min(1.0) as f32,
                alpha_upper_ratio: ((features.alpha_upper_ratio as f64) * scale).min(1.0) as f32,
                alpha_lower_ratio: ((features.alpha_lower_ratio as f64) * scale).min(1.0) as f32,
                hex_char_ratio: ((features.hex_char_ratio as f64) * scale).min(1.0) as f32,
                base32_char_ratio: ((features.base32_char_ratio as f64) * scale).min(1.0) as f32,
                base64_char_ratio: ((features.base64_char_ratio as f64) * scale).min(1.0) as f32,
                trailing_equals_count: features.trailing_equals_count,
                is_mime_multiline_ws,
                non_ws_len: trimmed_len.saturating_sub(inner_ws_count),
            };
        }

        Self {
            trimmed_len: raw_len,
            mod2: features.mod2,
            mod4: features.mod4,
            mod8: features.mod8,
            head: raw_head,
            tail: raw_tail,
            inner_ws_count: total_ws,
            inner_ws_ratio: features.whitespace_ratio,
            printable_ascii_ratio: features.printable_ascii_ratio,
            digit_ratio: features.digit_ratio,
            alpha_upper_ratio: features.alpha_upper_ratio,
            alpha_lower_ratio: features.alpha_lower_ratio,
            hex_char_ratio: features.hex_char_ratio,
            base32_char_ratio: features.base32_char_ratio,
            base64_char_ratio: features.base64_char_ratio,
            trailing_equals_count: features.trailing_equals_count,
            is_mime_multiline_ws: false,
            non_ws_len: raw_len.saturating_sub(total_ws),
        }
    }
}

pub struct HeuristicRanker;

impl CandidateRanker for HeuristicRanker {
    fn id(&self) -> &str {
        "heuristic_v1"
    }

    fn rank(&self, features: &FeatureSnapshot) -> Vec<(String, f32, Vec<String>)> {
        if features.byte_len == 0 {
            return Vec::new();
        }

        let mut candidates: Vec<(String, f32, Vec<String>)> = Vec::new();
        let head = &features.head_bytes[..features.head_len];

        if features.magic_hint.as_deref() == Some("gzip") || head.starts_with(b"\x1f\x8b") {
            candidates.push(("gzip".to_string(), 0.99, vec!["magic_gzip".to_string()]));
            return candidates;
        }
        if head.len() >= 2
            && head[0] == 0x78
            && matches!(head[1], 0x01 | 0x5e | 0x9c | 0xda)
            && ((u16::from(head[0]) << 8) | u16::from(head[1])).is_multiple_of(31)
            && (!features.is_valid_utf8 || has_disallowed_control_bytes(head))
        {
            candidates.push(("zlib".to_string(), 0.96, vec!["magic_zlib".to_string()]));
        }
        if features.magic_hint.as_deref() == Some("pem") {
            candidates.push((
                "pem_extract_der".to_string(),
                0.95,
                vec!["magic_pem".to_string()],
            ));
        }
        if features.magic_hint.as_deref() == Some("jwt") {
            candidates.push((
                "plain".to_string(),
                0.96,
                vec!["valid_jwt_token".to_string()],
            ));
            candidates.push((
                "jwt_unpack".to_string(),
                0.92,
                vec!["magic_jwt".to_string()],
            ));
            candidates.push((
                "base64_url".to_string(),
                0.85,
                vec!["jwt_b64url".to_string()],
            ));
        }

        if (!features.is_valid_utf8 || has_disallowed_control_bytes(head))
            && !matches!(
                features.magic_hint.as_deref(),
                Some("png" | "jpeg" | "gif" | "webp" | "pdf" | "zip" | "elf" | "sqlite" | "macho")
            )
        {
            let tail = &features.tail_bytes[..features.tail_len];
            if has_reversed_compression_magic(tail) {
                candidates.push((
                    "reverse_bytes".to_string(),
                    0.95,
                    vec!["reversed_compression_magic".to_string()],
                ));
            } else if !features.is_valid_utf8
                && !has_disallowed_control_bytes(head)
                && !has_disallowed_control_bytes(tail)
                && has_reversed_utf8_signature(head, tail)
            {
                candidates.push((
                    "reverse_bytes".to_string(),
                    0.94,
                    vec!["reversed_utf8_multibyte".to_string()],
                ));
            }
            candidates.push((
                "xor_1byte".to_string(),
                0.91,
                vec!["binary_xor_candidate".to_string()],
            ));
            return candidates;
        }

        if features.is_valid_utf8 && features.printable_ascii_ratio < 0.999 {
            use crate::codecs::text::{
                UnicodeTagsCodec, VariationSelectorsCodec, ZeroWidthCodec,
            };
            use crate::codecs::Codec;
            if UnicodeTagsCodec.can_accept_fast(features) {
                candidates.push((
                    "unicode_tags".to_string(),
                    0.97,
                    vec!["invisible_unicode_tags".to_string()],
                ));
            }
            if VariationSelectorsCodec.can_accept_fast(features) {
                candidates.push((
                    "variation_selectors".to_string(),
                    0.97,
                    vec!["invisible_variation_selectors".to_string()],
                ));
            }
            if ZeroWidthCodec.can_accept_fast(features) {
                candidates.push((
                    "zero_width".to_string(),
                    0.97,
                    vec!["invisible_zero_width".to_string()],
                ));
            }
        }

        let v = TrimmedFeatureView::from_snapshot(features);

        if features.percent_escape_ratio > 0.0 && v.printable_ascii_ratio >= 0.90 {
            candidates.push((
                "url_percent".to_string(),
                0.93,
                vec![format!("pct_escape={:.2}", features.percent_escape_ratio)],
            ));
        }

        if features.is_valid_utf8 && v.trimmed_len >= 4 {
            use crate::codecs::structured::JsonStringUnescapeCodec;
            use crate::codecs::text::{HexEscapeCodec, UnicodeEscapeCodec};
            use crate::codecs::Codec;
            if v.trimmed_len >= 5 && UnicodeEscapeCodec.can_accept_fast(features) {
                candidates.push((
                    "unicode_escape".to_string(),
                    0.94,
                    vec!["unicode_escape_syntax".to_string()],
                ));
            }
            if HexEscapeCodec.can_accept_fast(features) {
                candidates.push((
                    "hex_escape".to_string(),
                    0.94,
                    vec!["hex_escape_syntax".to_string()],
                ));
            }
            if v.trimmed_len >= 5
                && JsonStringUnescapeCodec.can_accept_fast(features)
                && (v.head.contains(&b'\\') || v.tail.contains(&b'\\'))
            {
                candidates.push((
                    "json_string_unescape".to_string(),
                    0.92,
                    vec!["json_escaped_string".to_string()],
                ));
            }
        }

        if v.trimmed_len >= 2
            && v.mod2
            && v.hex_char_ratio >= 0.999
            && v.inner_ws_count == 0
        {
            let has_hex_letters = (v.alpha_lower_ratio + v.alpha_upper_ratio) > 0.0;
            if has_hex_letters {
                candidates.push((
                    "hex".to_string(),
                    0.95,
                    vec!["len%2==0".to_string(), "hex_ratio=1.00".to_string()],
                ));
            } else if v.digit_ratio >= 0.999 {

                if is_all_digit_hex_printable_ascii(v.head) && v.trimmed_len <= 12 {
                    candidates.push((
                        "hex".to_string(),
                        0.94,
                        vec!["len%2==0".to_string(), "printable_digit_hex".to_string()],
                    ));
                } else {
                    candidates.push((
                        "plain".to_string(),
                        0.95,
                        vec!["numeric_plaintext".to_string()],
                    ));
                    candidates.push((
                        "hex".to_string(),
                        0.45,
                        vec!["len%2==0".to_string(), "all_digits".to_string()],
                    ));
                }
            }
        } else if is_0x_prefixed_contiguous_hex(v.head, v.tail, v.trimmed_len, v.inner_ws_count) {
            candidates.push((
                "hex".to_string(),
                0.96,
                vec!["0x_prefixed_hex".to_string()],
            ));
        } else if is_whitespace_separated_hex(v.head, v.tail, v.inner_ws_count) {
            candidates.push((
                "hex".to_string(),
                0.95,
                vec!["spaced_hex_tokens".to_string()],
            ));
        } else if is_colon_separated_hex(v.head, v.tail, v.trimmed_len)
            && !(v.trimmed_len == 17 && crate::validators::validate_mac_address(v.head))
        {
            candidates.push((
                "hex".to_string(),
                0.92,
                vec!["colon_separated_hex".to_string()],
            ));
        } else if v.trimmed_len > 0 && v.digit_ratio >= 0.999 && v.inner_ws_count == 0 {
            candidates.push((
                "plain".to_string(),
                0.95,
                vec!["numeric_plaintext".to_string()],
            ));
        }

        if v.trimmed_len >= 8
            && v.base32_char_ratio >= 0.999
            && v.alpha_lower_ratio == 0.0
            && v.alpha_upper_ratio > 0.0
            && v.inner_ws_count == 0
        {
            let mut explain = vec![format!("b32_ratio={:.2}", v.base32_char_ratio)];
            let mut conf = 0.84f32;
            if v.mod8 {
                explain.push("len%8==0".to_string());
                conf += 0.05;
            }
            if v.trailing_equals_count > 0 {
                explain.push(format!("padding={}", v.trailing_equals_count));
                conf += 0.04;
            }
            candidates.push(("base32".to_string(), conf.min(0.94), explain));
        } else if v.is_mime_multiline_ws
            && v.non_ws_len >= 8
            && (v.base32_char_ratio + v.inner_ws_ratio) >= 0.999
            && v.alpha_lower_ratio == 0.0
            && v.alpha_upper_ratio > 0.0
            && matches!(v.non_ws_len % 8, 0 | 2 | 4 | 5 | 7)
            && (v.trailing_equals_count == 0 || v.non_ws_len.is_multiple_of(8))
        {
            let mut explain = vec!["b32_mime_multiline".to_string()];
            let mut conf = 0.84f32;
            if v.non_ws_len.is_multiple_of(8) {
                explain.push("len%8==0".to_string());
                conf += 0.05;
            }
            if v.trailing_equals_count > 0 {
                explain.push(format!("padding={}", v.trailing_equals_count));
                conf += 0.04;
            }
            candidates.push(("base32".to_string(), conf.min(0.94), explain));
        } else if v.trimmed_len >= 8
            && v.alpha_lower_ratio == 0.0
            && v.alpha_upper_ratio > 0.0
            && v.inner_ws_count == 0
        {
            let has_non_std_b32_digit = v
                .head
                .iter()
                .chain(v.tail.iter())
                .any(|&b| matches!(b, b'0' | b'1' | b'8' | b'9'));
            let has_non_hex_upper = v
                .head
                .iter()
                .chain(v.tail.iter())
                .any(|&b| (b'G'..=b'Z').contains(&b));
            if has_non_std_b32_digit && has_non_hex_upper {
                if is_base32_hex_window(v.head)
                    && is_base32_hex_window(v.tail)
                    && (v.trailing_equals_count > 0 && v.mod8
                        || (v.trailing_equals_count == 0
                            && matches!(v.trimmed_len % 8, 0 | 2 | 4 | 5 | 7)))
                {
                    candidates.push((
                        "base32_hex".to_string(),
                        0.89,
                        vec!["b32_hex_charset".to_string()],
                    ));
                }
                if v.trailing_equals_count == 0
                    && is_base32_crockford_window(v.head)
                    && is_base32_crockford_window(v.tail)
                    && (v.head.contains(&b'-')
                        || matches!(v.trimmed_len % 8, 0 | 2 | 4 | 5 | 7))
                {
                    candidates.push((
                        "base32_crockford".to_string(),
                        0.87,
                        vec!["b32_crockford_charset".to_string()],
                    ));
                }
            }
        }

        let has_b64url_delim = v.head.contains(&b'-')
            || v.head.contains(&b'_')
            || v.tail.contains(&b'-')
            || v.tail.contains(&b'_');
        let has_b64std_delim = v.head.contains(&b'+')
            || v.head.contains(&b'/')
            || v.tail.contains(&b'+')
            || v.tail.contains(&b'/');

        if v.trimmed_len >= 4
            && v.mod4
            && v.base64_char_ratio >= 0.98
            && v.inner_ws_count == 0
            && v.trailing_equals_count <= 2
            && !has_b64url_delim
        {
            let mut explain = vec![
                "len%4==0".to_string(),
                format!("b64_ratio={:.2}", v.base64_char_ratio),
            ];
            let mut conf = 0.85f32;
            if v.trailing_equals_count > 0 {
                explain.push(format!("padding={}", v.trailing_equals_count));
                conf = 0.92;
            } else if v.alpha_upper_ratio > 0.0 && v.alpha_lower_ratio > 0.0 {
                conf = 0.89;
            }
            candidates.push(("base64".to_string(), conf, explain));
        } else if v.trimmed_len >= 4
            && v.trimmed_len % 4 != 1
            && v.base64_char_ratio >= 0.98
            && v.inner_ws_count == 0
            && v.trailing_equals_count <= 2
            && has_b64url_delim
            && !has_b64std_delim
        {
            candidates.push((
                "base64_url".to_string(),
                0.90,
                vec!["b64url_charset".to_string()],
            ));
        } else if v.trimmed_len >= 2
            && !v.mod4
            && v.trimmed_len % 4 != 1
            && v.base64_char_ratio >= 0.99
            && v.inner_ws_count == 0
            && v.trailing_equals_count == 0
        {
            if !has_b64url_delim {
                candidates.push((
                    "base64_nopad".to_string(),
                    0.87,
                    vec!["len%4!=1".to_string(), "b64_nopad_ratio=1.00".to_string()],
                ));
            }
            if !has_b64std_delim {
                candidates.push((
                    "base64_url".to_string(),
                    0.82,
                    vec!["b64url_charset".to_string()],
                ));
            }
        } else if v.is_mime_multiline_ws
            && v.non_ws_len >= 4
            && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.999
            && v.trailing_equals_count <= 2
        {
            if v.non_ws_len.is_multiple_of(4) && !has_b64url_delim {
                let mut explain = vec!["len%4==0".to_string(), "b64_mime_multiline".to_string()];
                let mut conf = 0.85f32;
                if v.trailing_equals_count > 0 {
                    explain.push(format!("padding={}", v.trailing_equals_count));
                    conf = 0.92;
                } else if v.alpha_upper_ratio > 0.0 && v.alpha_lower_ratio > 0.0 {
                    conf = 0.89;
                }
                candidates.push(("base64".to_string(), conf, explain));
            } else if v.non_ws_len % 4 != 1 && has_b64url_delim && !has_b64std_delim {
                candidates.push((
                    "base64_url".to_string(),
                    0.90,
                    vec!["b64url_mime_multiline".to_string()],
                ));
            } else if !v.non_ws_len.is_multiple_of(4)
                && v.non_ws_len % 4 != 1
                && v.trailing_equals_count == 0
            {
                if !has_b64url_delim {
                    candidates.push((
                        "base64_nopad".to_string(),
                        0.87,
                        vec!["b64_nopad_mime_multiline".to_string()],
                    ));
                }
                if !has_b64std_delim {
                    candidates.push((
                        "base64_url".to_string(),
                        0.82,
                        vec!["b64url_mime_multiline".to_string()],
                    ));
                }
            }
        }

        if (12..=512).contains(&v.trimmed_len)
            && v.inner_ws_count == 0
            && v.trailing_equals_count == 0
            && v.alpha_upper_ratio > 0.0
            && v.alpha_lower_ratio > 0.0
            && v.digit_ratio > 0.0
            && is_base58_window(v.head)
            && is_base58_window(v.tail)
        {
            let conf = if v.mod4 { 0.79 } else { 0.83 };
            candidates.push((
                "base58_btc".to_string(),
                conf,
                vec!["base58_btc_charset".to_string()],
            ));
        }

        if v.trimmed_len >= 6 && v.head.starts_with(b"<~") && v.tail.ends_with(b"~>") {
            candidates.push((
                "base85_ascii85".to_string(),
                0.96,
                vec!["ascii85_delimiters".to_string()],
            ));
        }

        let b85_sym_ratio = (v.printable_ascii_ratio
            - v.alpha_upper_ratio
            - v.alpha_lower_ratio
            - v.digit_ratio)
            .max(0.0);

        let is_rfc1924_b85 = v.trimmed_len >= 5
            && v.trimmed_len % 5 != 1
            && v.inner_ws_count == 0
            && v.printable_ascii_ratio >= 0.999
            && is_rfc1924_base85_window(v.head)
            && is_rfc1924_base85_window(v.tail);

        if is_rfc1924_b85 {
            let conf = if b85_sym_ratio > 0.02 { 0.89 } else { 0.72 };
            candidates.push((
                "base85".to_string(),
                conf,
                vec![
                    "rfc1924_b85_charset".to_string(),
                    format!("sym_ratio={:.2}", b85_sym_ratio),
                ],
            ));
        }

        if v.trimmed_len >= 5
            && v.trimmed_len % 5 != 1
            && v.inner_ws_count == 0
            && v.printable_ascii_ratio >= 0.999
            && (b85_sym_ratio >= 0.02 || v.head.starts_with(b"abZy8"))
            && is_z85_window(v.head)
            && is_z85_window(v.tail)
        {
            let has_z85_only_char = v
                .head
                .iter()
                .chain(v.tail.iter())
                .any(|&b| matches!(b, b'.' | b':' | b'/' | b'[' | b']'));
            let conf = if has_z85_only_char || v.head.starts_with(b"abZy8") {
                0.86
            } else {
                0.81
            };
            candidates.push((
                "base85_z85".to_string(),
                conf,
                vec![
                    "z85_charset".to_string(),
                    format!("sym_ratio={:.2}", b85_sym_ratio),
                ],
            ));
        }

        if v.trimmed_len >= 3
            && v.inner_ws_count == 0
            && v.printable_ascii_ratio >= 0.95
            && v.head.contains(&b'+')
            && (features.percent_escape_ratio > 0.0
                || (!v.head.contains(&b'/')
                    && v.trailing_equals_count == 0
                    && has_url_form_plus_words(v.head)))
        {
            candidates.push((
                "url_form".to_string(),
                0.84,
                vec!["url_form_plus".to_string()],
            ));
        }

        if v.trimmed_len >= 8
            && v.digit_ratio >= 0.70
            && (v.digit_ratio + v.inner_ws_ratio) >= 0.999
            && v.head
                .iter()
                .all(|&b| b == b'0' || b == b'1' || b.is_ascii_whitespace())
        {
            candidates.push((
                "binary_str".to_string(),
                0.94,
                vec!["binary_01_charset".to_string()],
            ));
        } else if v.trimmed_len >= 5
            && v.inner_ws_ratio > 0.10
            && (v.digit_ratio + v.inner_ws_ratio) >= 0.999
        {
            if v.head
                .iter()
                .all(|&b| (b'0'..=b'7').contains(&b) || b.is_ascii_whitespace())
            {
                candidates.push((
                    "octal_str".to_string(),
                    0.90,
                    vec!["octal_tokens".to_string()],
                ));
            }
            candidates.push((
                "decimal_ascii".to_string(),
                0.86,
                vec!["decimal_tokens".to_string()],
            ));
        }

        if v.trimmed_len >= 3
            && v.head
                .iter()
                .all(|&b| matches!(b, b'.' | b'-' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
            && v.head.iter().any(|&b| b == b'.' || b == b'-')
        {
            candidates.push(("morse".to_string(), 0.94, vec!["morse_charset".to_string()]));
        }

        if v.trimmed_len >= 4 && v.head.contains(&b'&') && v.head.contains(&b';') {
            candidates.push((
                "html_entity".to_string(),
                0.86,
                vec!["html_entity_ syntax".to_string()],
            ));
        }

        let symbol_ratio = (v.printable_ascii_ratio
            - v.alpha_upper_ratio
            - v.alpha_lower_ratio
            - v.digit_ratio
            - v.inner_ws_ratio)
            .max(0.0);
        if features.is_valid_utf8
            && (v.printable_ascii_ratio >= 0.85
                || (features.has_vietnamese_diacritics && v.printable_ascii_ratio >= 0.55))
            && symbol_ratio >= 0.08
        {
            candidates.push((
                "rot47".to_string(),
                0.83,
                vec![format!("rot47_sym_ratio={:.2}", symbol_ratio)],
            ));
        }

        if features.is_valid_utf8 {
            if has_reversed_structure_hint(&v) {
                candidates.push((
                    "reverse_bytes".to_string(),
                    0.88,
                    vec!["reversed_structure_hint".to_string()],
                ));
            } else if let Some(radix_tag) = detect_reversed_radix_hint(&v) {
                candidates.push((
                    "reverse_bytes".to_string(),
                    0.89,
                    vec![radix_tag.to_string()],
                ));
            }
        }

        let alpha_ratio = v.alpha_upper_ratio + v.alpha_lower_ratio;
        if features.is_valid_utf8 && alpha_ratio >= 0.15 {
            candidates.push((
                "rot13".to_string(),
                0.76,
                vec![format!("alpha_ratio={:.2}", alpha_ratio)],
            ));
            candidates.push((
                "atbash".to_string(),
                0.75,
                vec![format!("alpha_ratio={:.2}", alpha_ratio)],
            ));

            let has_delim_word_boundary = alpha_ratio >= 0.45
                && features.percent_escape_ratio == 0.0
                && ((v.head.iter().any(|&b| matches!(b, b'_' | b'-' | b'.' | b'{'))
                    && v.head.iter().all(|&b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'_' | b'-' | b'.' | b'{' | b'}' | b'!')
                    }))
                    || v.head.windows(3).any(|w| w == b"://")
                    || ((v.head.starts_with(b"{\"") || v.head.starts_with(b"[\""))
                        && (v.tail.ends_with(b"}") || v.tail.ends_with(b"]"))));
            if v.inner_ws_count > 0 || v.trimmed_len <= 32 || has_delim_word_boundary {
                candidates.push((
                    "caesar".to_string(),
                    0.72,
                    vec!["caesar_25_shifts".to_string()],
                ));
            }
        } else if features.is_valid_utf8
            && v.mod2
            && v.trimmed_len >= 4
            && v.inner_ws_count == 0
            && alpha_ratio > 0.0
            && (v.digit_ratio + alpha_ratio) >= 0.999
        {

            if v.head
                .iter()
                .chain(v.tail.iter())
                .all(|&b| b.is_ascii_digit() || matches!(b, b'n'..=b's' | b'N'..=b'S'))
            {
                candidates.push((
                    "rot13".to_string(),
                    0.88,
                    vec!["rot13_hex_charset".to_string()],
                ));
            }
            if v.head
                .iter()
                .chain(v.tail.iter())
                .all(|&b| b.is_ascii_digit() || matches!(b, b'u'..=b'z' | b'U'..=b'Z'))
            {
                candidates.push((
                    "atbash".to_string(),
                    0.88,
                    vec!["atbash_hex_charset".to_string()],
                ));
            }
        }

        let head_trimmed = head.trim_ascii();
        let is_non_xor_plain_literal = is_decimal_number(head_trimmed)
            || (v.trimmed_len >= 2
                && v.mod2
                && v.hex_char_ratio >= 0.999
                && v.inner_ws_count == 0)
            || looks_like_ipv4_endpoint(head_trimmed)
            || head_trimmed.starts_with(b"https://")
            || head_trimmed.starts_with(b"http://");
        if features.byte_len >= 6
            && !head.contains(&b' ')
            && features.magic_hint.is_none()
            && !is_non_xor_plain_literal
            && !candidates.iter().any(|(id, _, _)| id == "xor_1byte")
        {
            candidates.push((
                "xor_1byte".to_string(),
                0.70,
                vec!["spaceless_xor_candidate".to_string()],
            ));
        }

        if features.is_valid_utf8 && !candidates.iter().any(|(id, _, _)| id == "plain") {
            candidates.push((
                "plain".to_string(),
                0.65,
                vec!["identity_candidate".to_string()],
            ));
        }

        candidates.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        candidates
    }
}

fn is_all_digit_hex_printable_ascii(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    for pair in bytes.chunks_exact(2) {
        if !pair[0].is_ascii_digit() || !pair[1].is_ascii_digit() {
            return false;
        }
        let val = ((pair[0] - b'0') << 4) | (pair[1] - b'0');
        if !(0x20..=0x7e).contains(&val) {
            return false;
        }
    }
    true
}

fn is_contiguous_printable_binary_str(bytes: &[u8]) -> bool {
    if bytes.len() < 16 || !bytes.len().is_multiple_of(8) {
        return false;
    }
    let mut has_zero = false;
    let mut has_one = false;
    for chunk in bytes.chunks_exact(8) {
        let mut val = 0u8;
        for &b in chunk {
            match b {
                b'0' => {
                    has_zero = true;
                    val <<= 1;
                }
                b'1' => {
                    has_one = true;
                    val = (val << 1) | 1;
                }
                _ => return false,
            }
        }
        if !((0x20..=0x7e).contains(&val) || matches!(val, b'\t' | b'\n' | b'\r')) {
            return false;
        }
    }
    has_zero && has_one
}

pub(crate) fn is_decimal_number(bytes: &[u8]) -> bool {
    if bytes.is_empty() || is_contiguous_printable_binary_str(bytes) {
        return false;
    }
    let body = bytes
        .strip_prefix(b"-")
        .or_else(|| bytes.strip_prefix(b"+"))
        .unwrap_or(bytes);
    if body.is_empty() {
        return false;
    }
    let mut dot_seen = false;
    let mut digits_before_dot = 0usize;
    let mut digits_after_dot = 0usize;
    for &b in body {
        if b.is_ascii_digit() {
            if dot_seen {
                digits_after_dot += 1;
            } else {
                digits_before_dot += 1;
            }
        } else if b == b'.' && !dot_seen {
            dot_seen = true;
        } else {
            return false;
        }
    }
    digits_before_dot > 0 && (!dot_seen || digits_after_dot > 0)
}

fn looks_like_ipv4_endpoint(bytes: &[u8]) -> bool {
    if bytes.len() < 7 {
        return false;
    }
    let host_end = bytes
        .iter()
        .position(|&b| b == b':' || b == b'/')
        .unwrap_or(bytes.len());
    let host = &bytes[..host_end];
    if host.len() < 7 || host.len() > 15 {
        return false;
    }
    let mut octets = 0usize;
    for part in host.split(|&b| b == b'.') {
        if part.is_empty() || part.len() > 3 || !part.iter().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(s) = std::str::from_utf8(part) else {
            return false;
        };
        if s.parse::<u8>().is_err() {
            return false;
        }
        octets += 1;
    }
    octets == 4
}

fn is_colon_separated_hex(head: &[u8], tail: &[u8], total_len: usize) -> bool {
    let trimmed_h = head.trim_ascii_start();
    let trimmed_t = tail.trim_ascii_end();
    if total_len < 5 || trimmed_h.len() < 5 || trimmed_t.len() < 5 || trimmed_h[2] != b':' {
        return false;
    }
    let check_window = |w: &[u8], from_start: bool| -> bool {
        if from_start {
            w.iter().enumerate().all(|(i, &b)| {
                if i % 3 == 2 {
                    b == b':'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        } else {
            let n = w.len();
            w.iter().enumerate().all(|(i, &b)| {
                let from_end = n - 1 - i;
                if from_end % 3 == 2 {
                    b == b':'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        }
    };
    check_window(trimmed_h, true) && check_window(trimmed_t, false)
}

fn is_0x_prefixed_contiguous_hex(
    head: &[u8],
    tail: &[u8],
    trimmed_len: usize,
    inner_ws_count: usize,
) -> bool {
    if trimmed_len < 4
        || !trimmed_len.is_multiple_of(2)
        || inner_ws_count != 0
        || head.len() < 4
        || !(head.starts_with(b"0x") || head.starts_with(b"0X"))
    {
        return false;
    }
    head[2..].iter().all(|b| b.is_ascii_hexdigit())
        && if trimmed_len <= head.len() {
            true
        } else {
            tail.iter().all(|b| b.is_ascii_hexdigit())
        }
}

fn is_whitespace_separated_hex(head: &[u8], tail: &[u8], inner_ws_count: usize) -> bool {
    if inner_ws_count == 0 || head.len() < 5 {
        return false;
    }
    let is_valid_hex_token = |tok: &[u8]| -> bool {
        let body = tok
            .strip_prefix(b"0x")
            .or_else(|| tok.strip_prefix(b"0X"))
            .unwrap_or(tok);
        body.len() == 2 && body[0].is_ascii_hexdigit() && body[1].is_ascii_hexdigit()
    };

    let head_tokens: Vec<&[u8]> = head
        .split(|b| b.is_ascii_whitespace())
        .filter(|t| !t.is_empty())
        .collect();
    if head_tokens.len() < 2 {
        return false;
    }

    let head_check_count = if head.len() >= 250 {
        head_tokens.len().saturating_sub(1).max(1)
    } else {
        head_tokens.len()
    };
    if !head_tokens[..head_check_count]
        .iter()
        .all(|&t| is_valid_hex_token(t))
    {
        return false;
    }

    let tail_tokens: Vec<&[u8]> = tail
        .split(|b| b.is_ascii_whitespace())
        .filter(|t| !t.is_empty())
        .collect();
    if tail_tokens.is_empty() {
        return false;
    }
    let tail_start = if tail.len() >= 250 && tail_tokens.len() > 1 {
        1
    } else {
        0
    };
    tail_tokens[tail_start..]
        .iter()
        .all(|&t| is_valid_hex_token(t))
}

pub fn has_reversed_utf8_signature(head: &[u8], tail: &[u8]) -> bool {
    let check_slice = |s: &[u8]| -> usize {
        let mut hits = 0usize;
        let mut i = 0usize;
        while i + 1 < s.len() {

            if i + 2 < s.len()
                && (0x80..=0xBF).contains(&s[i])
                && (0x80..=0xBF).contains(&s[i + 1])
                && (0xE0..=0xEF).contains(&s[i + 2])
            {
                let rev = [s[i + 2], s[i + 1], s[i]];
                if std::str::from_utf8(&rev).is_ok() {
                    hits += 1;
                    i += 3;
                    continue;
                }
            }

            if (0x80..=0xBF).contains(&s[i]) && (0xC2..=0xDF).contains(&s[i + 1]) {
                let rev = [s[i + 1], s[i]];
                if std::str::from_utf8(&rev).is_ok() {
                    hits += 1;
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }
        hits
    };
    (check_slice(head) + check_slice(tail)) >= 2
}

fn is_base32_hex_window(window: &[u8]) -> bool {
    !window.is_empty()
        && window
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'A'..=b'V').contains(&b) || b == b'=')
}

fn is_base32_crockford_window(window: &[u8]) -> bool {
    !window.is_empty()
        && window.iter().all(|&b| {
            b.is_ascii_digit()
                || b == b'-'
                || matches!(
                    b,
                    b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z'
                )
        })
}

fn is_base58_window(window: &[u8]) -> bool {
    !window.is_empty()
        && window.iter().all(|&b| {
            matches!(
                b,
                b'1'..=b'9'
                    | b'A'..=b'H'
                    | b'J'..=b'N'
                    | b'P'..=b'Z'
                    | b'a'..=b'k'
                    | b'm'..=b'z'
            )
        })
}

#[inline]
fn is_z85_byte(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
            | b'.'
            | b'-'
            | b':'
            | b'+'
            | b'='
            | b'^'
            | b'!'
            | b'/'
            | b'*'
            | b'?'
            | b'&'
            | b'<'
            | b'>'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'@'
            | b'%'
            | b'$'
            | b'#'
    )
}

fn is_z85_window(window: &[u8]) -> bool {
    !window.is_empty() && window.iter().all(|&b| is_z85_byte(b))
}

fn has_url_form_plus_words(head: &[u8]) -> bool {
    if head.len() < 3 || head.starts_with(b"+") || head.ends_with(b"+") {
        return false;
    }
    let plus_count = head.iter().filter(|&&b| b == b'+').count();
    if plus_count == 0 {
        return false;
    }
    let valid_chars = head.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_' | b'.' | b'~' | b'=' | b'&' | b'%')
    });
    if !valid_chars {
        return false;
    }
    let has_upper = head.iter().any(|b| b.is_ascii_uppercase());
    let has_lower = head.iter().any(|b| b.is_ascii_lowercase());
    let has_kv = head.contains(&b'=') && head.contains(&b'&');

    has_kv || (has_lower && !has_upper)
}

pub fn has_reversed_compression_magic(tail: &[u8]) -> bool {
    let n = tail.len();
    if n < 6 {
        return false;
    }
    if n >= 10 && tail[n - 2] == 0x8b && tail[n - 1] == 0x1f {
        return true;
    }
    if tail[n - 1] == 0x78 && matches!(tail[n - 2], 0x01 | 0x5e | 0x9c | 0xda) {
        let cmf_flg = (u16::from(tail[n - 1]) << 8) | u16::from(tail[n - 2]);
        if cmf_flg.is_multiple_of(31) {
            return true;
        }
    }
    false
}

fn has_reversed_structure_hint(v: &TrimmedFeatureView<'_>) -> bool {
    let th = v.head;
    let tt = v.tail;
    if th.len() < 4 || tt.len() < 4 {
        return false;
    }

    if th.starts_with(b"}") && tt.contains(&b'{') {
        return true;
    }

    if th.starts_with(b"]") && tt.ends_with(b"[") {
        return true;
    }

    if v.trimmed_len >= 6 && th.starts_with(b"~>") && tt.ends_with(b"<~") {
        return true;
    }

    if tt.ends_with(b"//:sptth") || tt.ends_with(b"//:ptth") {
        return true;
    }

    if th.starts_with(b"=")
        && !tt.ends_with(b"=")
        && (v.inner_ws_count == 0 || v.is_mime_multiline_ws)
        && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.98
    {
        return true;
    }

    if v.mod2
        && v.inner_ws_count == 0
        && v.hex_char_ratio >= 0.999
        && (tt.ends_with(b"ad87")
            || tt.ends_with(b"AD87")
            || tt.ends_with(b"c987")
            || tt.ends_with(b"C987")
            || tt.ends_with(b"e587")
            || tt.ends_with(b"E587")
            || tt.ends_with(b"1087")
            || tt.ends_with(b"b8f1")
            || tt.ends_with(b"B8F1"))
    {
        return true;
    }

    if (v.inner_ws_count == 0 || v.is_mime_multiline_ws)
        && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.98
        && tt.ends_with(b"Is4H")
    {
        return true;
    }
    false
}

const fn make_b85_probe_lut(alphabet: &[u8; 85]) -> [u8; 128] {
    let mut lut = [0xFFu8; 128];
    let mut i = 0usize;
    while i < 85 {
        lut[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    lut
}

const RFC1924_PROBE_LUT: [u8; 128] = make_b85_probe_lut(
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~",
);
const Z85_PROBE_LUT: [u8; 128] = make_b85_probe_lut(
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#",
);

fn is_plausible_reversed_radix_decoded(decoded: &[u8], truncated: bool) -> bool {
    if decoded.len() < 4 {
        return false;
    }

    if decoded.starts_with(b"\x1f\x8b")
        || (decoded[0] == 0x78
            && matches!(decoded[1], 0x01 | 0x5e | 0x9c | 0xda)
            && ((u16::from(decoded[0]) << 8) | u16::from(decoded[1])).is_multiple_of(31))
        || decoded.starts_with(b"\x89PNG\r\n\x1a\n")
        || decoded.starts_with(b"%PDF-")
        || decoded.starts_with(b"PK\x03\x04")
        || decoded.starts_with(b"\xff\xd8\xff")
        || decoded.starts_with(b"GIF87a")
        || decoded.starts_with(b"GIF89a")
        || decoded.starts_with(b"SQLite format 3\0")
    {
        return true;
    }

    let utf8_slice_opt: Option<&str> = match std::str::from_utf8(decoded) {
        Ok(s) => Some(s),
        Err(e) if truncated && e.error_len().is_none() && e.valid_up_to() >= 4 => {
            std::str::from_utf8(&decoded[..e.valid_up_to()]).ok()
        }
        Err(_) => None,
    };

    if let Some(s) = utf8_slice_opt {
        let sb = s.as_bytes();
        if sb.len() >= 4 && !has_disallowed_control_bytes(sb) {
            if sb.len() < 8 {
                if sb.iter().all(|&b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b' ' | b'_'
                                | b'-'
                                | b'{'
                                | b'}'
                                | b'.'
                                | b','
                                | b':'
                                | b'/'
                                | b'='
                                | b'+'
                                | b'\t'
                                | b'\n'
                                | b'\r'
                        )
                }) {
                    return true;
                }
            } else if sb
                .iter()
                .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
            {
                return true;
            } else {
                let total = s.chars().count().max(1);
                let good = s
                    .chars()
                    .filter(|c| c.is_alphanumeric() || c.is_whitespace() || c.is_ascii_punctuation())
                    .count();
                let alpha = s.chars().filter(|c| c.is_alphabetic()).count();
                if good * 4 >= total * 3 && alpha * 5 >= total * 2 {
                    return true;
                }
            }
        }
    }

    if decoded.len() >= 14 {
        if crate::codecs::classic::is_ascii_xor_binary(decoded) {
            return true;
        }
        let high = decoded.iter().filter(|&&b| b >= 0x80).count();
        if high.saturating_mul(100) >= decoded.len().saturating_mul(90) {
            return true;
        }
    }

    false
}

fn probe_decode_base32_into(src: &[u8], hex_variant: bool, out: &mut [u8; 40]) -> Option<usize> {
    if src.is_empty() || src.len() > 64 || !matches!(src.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return None;
    }
    let mut bit_buf: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut out_len = 0usize;
    for &b in src {
        let val = if hex_variant {
            match b {
                b'0'..=b'9' => b - b'0',
                b'A'..=b'V' => b - b'A' + 10,
                _ => return None,
            }
        } else {
            match b {
                b'A'..=b'Z' => b - b'A',
                b'2'..=b'7' => b - b'2' + 26,
                _ => return None,
            }
        };
        bit_buf = (bit_buf << 5) | u32::from(val);
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            if out_len >= out.len() {
                return None;
            }
            out[out_len] = ((bit_buf >> bit_count) & 0xFF) as u8;
            out_len += 1;
        }
    }
    if bit_count > 0 && (bit_buf & ((1u32 << bit_count) - 1)) != 0 {
        return None;
    }
    Some(out_len)
}

fn probe_decode_base85_into(src: &[u8], lut: &[u8; 128], out: &mut [u8; 48]) -> Option<usize> {
    let rem = src.len() % 5;
    if src.len() < 5 || rem == 1 || src.len() > 60 {
        return None;
    }
    let full = src.len() / 5;
    let mut out_len = 0usize;
    for chunk in src[..full * 5].chunks_exact(5) {
        let mut val: u64 = 0;
        for &b in chunk {
            if b >= 128 {
                return None;
            }
            let d = lut[b as usize];
            if d == 0xFF {
                return None;
            }
            val = val * 85 + u64::from(d);
        }
        if val > u32::MAX as u64 {
            return None;
        }
        out[out_len..out_len + 4].copy_from_slice(&(val as u32).to_be_bytes());
        out_len += 4;
    }
    if rem > 0 {
        let mut val: u64 = 0;
        for &b in &src[full * 5..] {
            if b >= 128 {
                return None;
            }
            let d = lut[b as usize];
            if d == 0xFF {
                return None;
            }
            val = val * 85 + u64::from(d);
        }
        for _ in rem..5 {
            val = val * 85 + 84;
        }
        if val > u32::MAX as u64 {
            return None;
        }
        let bytes = (val as u32).to_be_bytes();
        out[out_len..out_len + (rem - 1)].copy_from_slice(&bytes[..rem - 1]);
        out_len += rem - 1;
    }
    Some(out_len)
}

fn probe_decode_hex_into(src: &[u8], out: &mut [u8; 32]) -> Option<usize> {
    if src.len() < 2 || !src.len().is_multiple_of(2) || src.len() > 64 {
        return None;
    }
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out_len = 0usize;
    for pair in src.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out[out_len] = (hi << 4) | lo;
        out_len += 1;
    }
    Some(out_len)
}

fn detect_reversed_radix_hint(v: &TrimmedFeatureView<'_>) -> Option<&'static str> {
    use base64::Engine;

    if v.trimmed_len < 8
        || v.trailing_equals_count > 0
        || v.digit_ratio >= 0.999
        || (v.alpha_upper_ratio + v.alpha_lower_ratio) == 0.0
    {
        return None;
    }
    if v.inner_ws_count > 0 && !v.is_mime_multiline_ws {
        return None;
    }

    let b64_eff_len = if v.inner_ws_count == 0 {
        v.trimmed_len
    } else {
        v.non_ws_len
    };
    let b64_charset_ok = if v.inner_ws_count == 0 {
        v.base64_char_ratio >= 0.999
    } else {
        (v.base64_char_ratio + v.inner_ws_ratio) >= 0.999
    };
    if b64_eff_len >= 8 && b64_eff_len % 4 != 1 && b64_charset_ok {
        let has_b64url_delim = v.head.contains(&b'-')
            || v.head.contains(&b'_')
            || v.tail.contains(&b'-')
            || v.tail.contains(&b'_');
        let has_b64std_delim = v.head.contains(&b'+')
            || v.head.contains(&b'/')
            || v.tail.contains(&b'+')
            || v.tail.contains(&b'/');
        let target_len = b64_eff_len.min(64);
        let mut rev = [0u8; 64];
        let mut n = 0usize;
        for &b in v.tail.iter().rev() {
            if b == b'\r' || b == b'\n' {
                continue;
            }
            rev[n] = b;
            n += 1;
            if n == target_len {
                break;
            }
        }
        if n >= 8 && n % 4 != 1 {
            let truncated = n < b64_eff_len;
            let mut dec_buf = [0u8; 48];
            if !has_b64url_delim {
                if let Ok(dlen) = base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode_slice(&rev[..n], &mut dec_buf)
                {
                    if is_plausible_reversed_radix_decoded(&dec_buf[..dlen], truncated) {
                        return Some("reversed_base64_hint");
                    }
                }
            }
            if has_b64url_delim && !has_b64std_delim {
                if let Ok(dlen) = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode_slice(&rev[..n], &mut dec_buf)
                {
                    if is_plausible_reversed_radix_decoded(&dec_buf[..dlen], truncated) {
                        return Some("reversed_base64_url_hint");
                    }
                }
            }
        }
    }

    if v.inner_ws_count > 0 || v.printable_ascii_ratio < 0.999 {
        return None;
    }

    if v.alpha_lower_ratio == 0.0
        && v.alpha_upper_ratio > 0.0
        && matches!(v.trimmed_len % 8, 0 | 2 | 4 | 5 | 7)
    {
        let probe_len = v.trimmed_len.min(64);
        if probe_len <= v.tail.len() {
            let mut rev = [0u8; 64];
            for (i, &b) in v.tail[v.tail.len() - probe_len..].iter().rev().enumerate() {
                rev[i] = b;
            }
            let truncated = probe_len < v.trimmed_len;
            let mut dec = [0u8; 40];
            if v.base32_char_ratio >= 0.999 {
                if let Some(dlen) = probe_decode_base32_into(&rev[..probe_len], false, &mut dec) {
                    if is_plausible_reversed_radix_decoded(&dec[..dlen], truncated) {
                        return Some("reversed_base32_hint");
                    }
                }
            } else if is_base32_hex_window(v.head) && is_base32_hex_window(v.tail) {
                if let Some(dlen) = probe_decode_base32_into(&rev[..probe_len], true, &mut dec) {
                    if is_plausible_reversed_radix_decoded(&dec[..dlen], truncated) {
                        return Some("reversed_base32_hex_hint");
                    }
                }
            }
        }
    }

    let b85_sym_ratio = (v.printable_ascii_ratio
        - v.alpha_upper_ratio
        - v.alpha_lower_ratio
        - v.digit_ratio)
        .max(0.0);
    if v.trimmed_len >= 10
        && v.trimmed_len % 5 != 1
        && (b85_sym_ratio > 0.0 || v.tail.ends_with(b"8yZba") || v.tail.ends_with(b"8YzBA"))
    {
        let probe_len = v.trimmed_len.min(60);
        if probe_len <= v.tail.len() {
            let mut rev = [0u8; 60];
            for (i, &b) in v.tail[v.tail.len() - probe_len..].iter().rev().enumerate() {
                rev[i] = b;
            }
            let truncated = probe_len < v.trimmed_len;
            let mut dec = [0u8; 48];
            if is_rfc1924_base85_window(v.head) && is_rfc1924_base85_window(v.tail) {
                if let Some(dlen) =
                    probe_decode_base85_into(&rev[..probe_len], &RFC1924_PROBE_LUT, &mut dec)
                {
                    if is_plausible_reversed_radix_decoded(&dec[..dlen], truncated) {
                        return Some("reversed_base85_hint");
                    }
                }
            }
            if is_z85_window(v.head) && is_z85_window(v.tail) {
                if let Some(dlen) =
                    probe_decode_base85_into(&rev[..probe_len], &Z85_PROBE_LUT, &mut dec)
                {
                    if is_plausible_reversed_radix_decoded(&dec[..dlen], truncated) {
                        return Some("reversed_base85_z85_hint");
                    }
                }
            }
        }
    }

    if (12..=256).contains(&v.trimmed_len)
        && v.trimmed_len == v.head.len()
        && v.alpha_upper_ratio > 0.0
        && v.alpha_lower_ratio > 0.0
        && v.digit_ratio > 0.0
        && is_base58_window(v.head)
        && is_base58_window(v.tail)
    {
        use crate::codecs::Codec;
        let mut rev = [0u8; 256];
        for (i, &b) in v.head.iter().rev().enumerate() {
            rev[i] = b;
        }
        let budget = crate::budget::Budget::default();
        if let Ok(out) =
            crate::codecs::base::Base58BtcCodec.decode(&rev[..v.trimmed_len], None, &budget)
        {
            if is_plausible_reversed_radix_decoded(&out.bytes, false) {
                return Some("reversed_base58_hint");
            }
        }
    }

    if v.mod2 && v.hex_char_ratio >= 0.999 && (v.alpha_lower_ratio + v.alpha_upper_ratio) > 0.0 {
        let probe_len = v.trimmed_len.min(64) & !1;
        if probe_len >= 8 && probe_len <= v.head.len() && probe_len <= v.tail.len() {
            let truncated = probe_len < v.trimmed_len;
            let mut fwd_dec = [0u8; 32];
            let forward_ok = probe_decode_hex_into(&v.head[..probe_len], &mut fwd_dec)
                .is_some_and(|dlen| is_plausible_reversed_radix_decoded(&fwd_dec[..dlen], truncated));
            if !forward_ok {
                let mut rev = [0u8; 64];
                for (i, &b) in v.tail[v.tail.len() - probe_len..].iter().rev().enumerate() {
                    rev[i] = b;
                }
                let mut rev_dec = [0u8; 32];
                if let Some(dlen) = probe_decode_hex_into(&rev[..probe_len], &mut rev_dec) {
                    if is_plausible_reversed_radix_decoded(&rev_dec[..dlen], truncated) {
                        return Some("reversed_hex_hint");
                    }
                }
            }
        }
    }

    None
}

pub fn is_cipher_substituted_json(trimmed: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(trimmed) else {
        return false;
    };
    let mut words: Vec<String> = Vec::new();
    let mut in_quotes = false;
    let mut escape = false;
    let mut curr = String::new();

    for b in s.bytes() {
        if in_quotes {
            if escape {
                escape = false;
                curr.clear();
            } else if b == b'\\' {
                escape = true;
                curr.clear();
            } else if b == b'"' {
                if curr.len() >= 3 {
                    words.push(curr.clone());
                }
                curr.clear();
                in_quotes = false;
            } else if b.is_ascii_alphabetic() {
                curr.push(b.to_ascii_lowercase() as char);
            } else {
                if curr.len() >= 3 {
                    words.push(curr.clone());
                }
                curr.clear();
            }
        } else if b == b'"' {
            in_quotes = true;
            curr.clear();
        }
    }

    if words.len() < 2 {
        return false;
    }

    let is_known_json_word = |w: &str| -> bool {
        COMMON_EN_WORDS.binary_search(&w).is_ok()
            || COMMON_VI_WORDS.binary_search(&w).is_ok()
            || matches!(
                w,
                "env"
                    | "uid"
                    | "sub"
                    | "iss"
                    | "iat"
                    | "alg"
                    | "typ"
                    | "url"
                    | "uri"
                    | "key"
                    | "msg"
                    | "err"
                    | "app"
                    | "ver"
                    | "src"
                    | "dst"
                    | "ttl"
                    | "jwt"
                    | "b64"
                    | "hex"
                    | "raw"
                    | "cal"
                    | "val"
                    | "res"
                    | "req"
                    | "cmd"
                    | "ops"
                    | "tag"
                    | "log"
                    | "dir"
                    | "cfg"
                    | "opt"
                    | "arg"
                    | "len"
                    | "idx"
                    | "num"
                    | "str"
                    | "obj"
                    | "arr"
                    | "map"
                    | "vec"
                    | "buf"
                    | "ptr"
                    | "ctx"
                    | "net"
                    | "web"
                    | "api"
                    | "cli"
                    | "gui"
                    | "ios"
                    | "dev"
                    | "prod"
                    | "admin"
                    | "roles"
                    | "status"
                    | "user"
                    | "session"
                    | "service"
                    | "depth"
                    | "verified"
                    | "event"
                    | "auth"
                    | "challenge"
                    | "auditor"
                    | "pipeline"
                    | "radix"
                    | "compress"
                    | "classic"
                    | "score"
                    | "valid"
                    | "node"
                    | "leaf"
                    | "lang"
                    | "entropy"
                    | "codec"
                    | "flag"
                    | "layer"
                    | "count"
                    | "version"
                    | "offline"
                    | "timeout"
                    | "name"
                    | "type"
                    | "token"
                    | "secret"
                    | "header"
                    | "headers"
                    | "webhook"
                    | "retry"
            )
    };

    let orig_known = words.iter().filter(|w| is_known_json_word(w)).count();
    if orig_known > 0 {
        return false;
    }
    let orig_plausible = words
        .iter()
        .filter(|w| is_plausible_english_word(w) || is_valid_vietnamese_syllable(w))
        .count();

    for shift in 1u8..=25 {
        let mut known = 0usize;
        let mut plausible = 0usize;
        for w in &words {
            let shifted: String = w
                .bytes()
                .map(|b| (b'a' + (b - b'a' + shift) % 26) as char)
                .collect();
            if is_known_json_word(&shifted) {
                known += 1;
            }
            if is_plausible_english_word(&shifted) || is_valid_vietnamese_syllable(&shifted) {
                plausible += 1;
            }
        }
        if known >= 1 && plausible >= orig_plausible {
            return true;
        }
    }

    let mut atbash_known = 0usize;
    let mut atbash_plausible = 0usize;
    for w in &words {
        let shifted: String = w.bytes().map(|b| (b'z' - (b - b'a')) as char).collect();
        if is_known_json_word(&shifted) {
            atbash_known += 1;
        }
        if is_plausible_english_word(&shifted) || is_valid_vietnamese_syllable(&shifted) {
            atbash_plausible += 1;
        }
    }
    atbash_known >= 1 && atbash_plausible >= orig_plausible
}

#[inline]
pub fn is_rfc1924_base85_byte(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b'-'
            | b';'
            | b'<'
            | b'='
            | b'>'
            | b'?'
            | b'@'
            | b'^'
            | b'_'
            | b'`'
            | b'{'
            | b'|'
            | b'}'
            | b'~'
    )
}

fn is_rfc1924_base85_window(window: &[u8]) -> bool {
    !window.is_empty() && window.iter().all(|&b| is_rfc1924_base85_byte(b))
}

pub struct HeuristicScorer;

impl OutputScorer for HeuristicScorer {
    fn id(&self) -> &str {
        "heuristic_v1"
    }

    fn score(&self, bytes: &[u8], features: &FeatureSnapshot) -> (f32, Vec<String>) {
        let report = ValidationReport::analyze(bytes, features);
        self.score_with_report(bytes, features, &report)
    }

    fn score_with_report(
        &self,
        bytes: &[u8],
        features: &FeatureSnapshot,
        report: &ValidationReport,
    ) -> (f32, Vec<String>) {
        score_baseline_with_report(bytes, features, report)
    }
}

pub fn score_baseline_with_report(
    bytes: &[u8],
    features: &FeatureSnapshot,
    report: &ValidationReport,
) -> (f32, Vec<String>) {
    if bytes.is_empty() {
        return (0.0, vec!["empty_output".to_string()]);
    }

    let mut explain = Vec::new();

    if report.is_terminal_binary_magic() {
        let m = report.magic.as_deref().unwrap_or("binary");
        explain.push(format!("magic_{m}"));
        return (0.95, explain);
    }

    if report.is_compression_magic() {
        let m = report.magic.as_deref().unwrap_or("compress");
        explain.push(format!("magic_{m}"));
        return (0.58, explain);
    }

    if report.is_json {
        explain.push("valid_utf8".to_string());
        if is_cipher_substituted_json(bytes.trim_ascii()) {
            explain.push("cipher_json_structure".to_string());
            return (0.55, explain);
        }
        explain.push("valid_json".to_string());
        return (0.97, explain);
    }
    if report.is_jwt {
        explain.push("valid_utf8".to_string());
        explain.push("valid_jwt".to_string());
        return (0.95, explain);
    }
    if report.is_url {
        explain.push("valid_utf8".to_string());
        explain.push("valid_url".to_string());
        return (0.96, explain);
    }
    if report.is_http_log {
        explain.push("valid_utf8".to_string());
        explain.push("valid_http_log".to_string());
        return (0.96, explain);
    }
    if report.is_xml_html {
        explain.push("valid_utf8".to_string());
        explain.push("valid_xml_html".to_string());
        return (0.93, explain);
    }
    if report.is_uuid
        || report.is_email
        || report.is_ipv4
        || report.is_ipv6
        || report.is_mac_addr
        || report.is_iso_timestamp
        || report.is_file_path
        || report.is_crypto_hash
        || report.is_source_code
    {
        explain.push("valid_utf8".to_string());
        explain.push("valid_structure".to_string());
        return (0.92, explain);
    }

    if !report.is_clean_utf8 {

        if bytes.len() >= 16 && features.printable_ascii_ratio >= 0.85 {
            let lossy = String::from_utf8_lossy(bytes);
            let (ls, _) = score_natural_text(&lossy, features);
            if ls >= 0.70 {
                explain.push("mostly_ascii_text".to_string());
                return ((ls * 0.85).min(0.82), explain);
            }
        }
        explain.push("raw_binary".to_string());

        let score = if bytes.len() <= 32 { 0.22 } else { 0.04 };
        return (score, explain);
    }

    explain.push("valid_utf8".to_string());
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (0.04, vec!["invalid_utf8".to_string()]);
    };

    let (lang_score, lang_tags) = score_natural_text(text, features);
    explain.extend(lang_tags);

    (lang_score.clamp(0.0, 1.0), explain)
}

pub fn score_natural_text(text: &str, features: &FeatureSnapshot) -> (f32, Vec<String>) {
    let mut tags = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (0.05, vec!["whitespace_only".to_string()]);
    }

    if features.percent_escape_ratio > 0.0 {
        tags.push(format!("remaining_pct={:.2}", features.percent_escape_ratio));
        let pct_score = if features.percent_escape_ratio >= 0.15
            || trimmed.contains(char::is_whitespace)
        {
            0.36
        } else {
            0.24
        };
        return (pct_score, tags);
    }

    if is_contiguous_printable_binary_str(trimmed.as_bytes()) {
        tags.push("binary_str_ciphertext_shape".to_string());
        return (0.24, tags);
    }

    if is_decimal_number(trimmed.as_bytes()) {
        if !trimmed.contains('.')
            && is_all_digit_hex_printable_ascii(trimmed.as_bytes())
            && trimmed.len() <= 8
        {
            tags.push("short_digit_hex_ambiguous".to_string());
            return (0.42, tags);
        }
        tags.push("numeric_digits".to_string());
        return (0.82, tags);
    }

    if !trimmed.contains(char::is_whitespace) {

        let trimmed_bytes = trimmed.as_bytes();
        if trimmed_bytes.len() >= 6
            && trimmed_bytes.len().is_multiple_of(2)
            && trimmed_bytes.iter().all(|b| b.is_ascii_hexdigit())
            && trimmed_bytes.iter().any(|b| b.is_ascii_alphabetic())
            && trimmed_bytes.iter().any(|b| b.is_ascii_digit())
        {
            tags.push("hex_ciphertext_shape".to_string());
            return (0.06, tags);
        }

        if trimmed.len() >= 12 {
            let (s, tok_tag) = score_spaceless_long_token(trimmed, features);
            tags.push(tok_tag.to_string());
            return (s, tags);
        }

        let word_score = score_short_token(trimmed, features);
        tags.push(format!("short_token={:.2}", word_score));
        return (word_score, tags);
    }

    let mut total_words = 0usize;
    let mut pure_alpha_words = 0usize;
    let mut accented_words = 0usize;
    let mut accented_valid_vi = 0usize;
    let mut neutral_alnum_tokens = 0usize;
    let mut stemmed_alnum_tokens: Vec<(bool, bool, bool, bool, usize)> = Vec::new();
    let mut en_common_hits = 0usize;
    let mut vi_common_hits = 0usize;
    let mut vi_valid_syllables = 0usize;
    let mut en_vowel_valid_words = 0usize;
    let mut total_alpha_word_len = 0usize;
    let mut has_fjwz_in_accented_word = false;
    let has_mixed_case_prose = features.alpha_lower_ratio >= 0.20;

    for raw_token in trimmed.split_whitespace() {
        let has_corrupt_sym = raw_token.chars().any(|c| {
            matches!(
                c,
                '#' | '$' | '%' | '&' | '*' | '<' | '>' | '@' | '\\' | '^' | '`' | '{' | '|' | '}' | '~'
            )
        });
        let allow_bracket_split = !has_corrupt_sym
            && ((raw_token.contains('(') && raw_token.contains(')'))
                || (raw_token.contains('[') && raw_token.contains(']')));

        let clean = raw_token.trim_matches(|c: char| {
            c.is_ascii_punctuation() || matches!(c, '—' | '–' | '“' | '”' | '‘' | '’' | '…')
        });
        if clean.is_empty() {
            continue;
        }

        let split_fn = |c: char| {
            c == '-'
                || c == '/'
                || (allow_bracket_split && matches!(c, '(' | ')' | '[' | ']'))
        };
        for sub in clean.split(split_fn) {
            if sub.is_empty() || !sub.chars().any(|c| c.is_alphabetic()) {
                continue;
            }
            if sub.bytes().any(|b| b.is_ascii_digit()) {
                match classify_prose_alnum_subword(sub, has_mixed_case_prose) {
                    ProseAlnumKind::NeutralUnitOrVersion => {
                        neutral_alnum_tokens += 1;
                    }
                    ProseAlnumKind::ValidAlphaStem {
                        en_plausible,
                        en_common,
                        vi_valid,
                        vi_common,
                        stem_len,
                    } => {
                        stemmed_alnum_tokens.push((
                            en_plausible,
                            en_common,
                            vi_valid,
                            vi_common,
                            stem_len,
                        ));
                    }
                    ProseAlnumKind::DirtyAlnum => {
                        total_words += 1;
                    }
                }
                continue;
            }

            total_words += 1;
            let (base_lower, word_has_vi_diacritic, all_latin) = normalize_vietnamese_word(sub);
            if !all_latin || base_lower.is_empty() {
                continue;
            }
            pure_alpha_words += 1;
            total_alpha_word_len += base_lower.len();

            let vi_syl_ok = is_valid_vietnamese_syllable(&base_lower);
            if word_has_vi_diacritic {
                accented_words += 1;
                if vi_syl_ok {
                    accented_valid_vi += 1;
                }
                if base_lower
                    .bytes()
                    .any(|b| matches!(b, b'f' | b'j' | b'w' | b'z'))
                {
                    has_fjwz_in_accented_word = true;
                }
            }

            if COMMON_EN_WORDS.binary_search(&base_lower.as_str()).is_ok() {
                en_common_hits += 1;
            }
            if COMMON_VI_WORDS.binary_search(&base_lower.as_str()).is_ok() {
                vi_common_hits += 1;
            }
            if vi_syl_ok {
                vi_valid_syllables += 1;
            }
            let is_short_upper_acronym = has_mixed_case_prose
                && !word_has_vi_diacritic
                && (2..=4).contains(&sub.len())
                && sub.bytes().all(|b| b.is_ascii_uppercase());
            if is_short_upper_acronym || is_plausible_english_word(&base_lower) {
                en_vowel_valid_words += 1;
            }
        }
    }

    let clean_alnum_total = neutral_alnum_tokens + stemmed_alnum_tokens.len();
    if pure_alpha_words >= 3 && clean_alnum_total * 2 <= pure_alpha_words * 3 {
        for (en_ok, en_com, vi_ok, vi_com, slen) in stemmed_alnum_tokens {
            total_words += 1;
            total_alpha_word_len += slen;
            if en_ok {
                en_vowel_valid_words += 1;
            }
            if en_com {
                en_common_hits += 1;
            }
            if vi_ok {
                vi_valid_syllables += 1;
            }
            if vi_com {
                vi_common_hits += 1;
            }
        }
    } else {
        total_words += clean_alnum_total;
    }

    if total_words == 0 {
        return (0.20, vec!["no_alpha_words".to_string()]);
    }

    let total_f = total_words as f32;
    let en_common_ratio = (en_common_hits as f32) / total_f;
    let vi_common_ratio = (vi_common_hits as f32) / total_f;
    let vi_syllable_ratio = (vi_valid_syllables as f32) / total_f;
    let en_plausible_ratio = (en_vowel_valid_words as f32) / total_f;
    let bigram_ratio = compute_latin_bigram_ratio(trimmed.as_bytes());
    let (en_unigram_logp, rare_jqxz_ratio) = compute_en_letter_stats(trimmed.as_bytes());

    let alpha_ratio = features.alpha_upper_ratio + features.alpha_lower_ratio;
    let symbol_ratio = (features.printable_ascii_ratio
        - alpha_ratio
        - features.digit_ratio
        - features.whitespace_ratio)
        .max(0.0);

    if features.has_vietnamese_diacritics {
        let mixed_vi_tech_ok = accented_words >= 2
            && accented_valid_vi * 5 >= accented_words * 4
            && (vi_syllable_ratio >= 0.45 || vi_common_ratio >= 0.25)
            && en_plausible_ratio >= 0.75;
        if !has_fjwz_in_accented_word
            && (vi_syllable_ratio >= 0.65 || vi_common_ratio >= 0.35 || mixed_vi_tech_ok)
        {
            tags.push("vietnamese_text".to_string());
            tags.push(format!("vi_syl={:.2}", vi_syllable_ratio));
            let eff_syl = if mixed_vi_tech_ok {
                vi_syllable_ratio.max(en_plausible_ratio * 0.85)
            } else {
                vi_syllable_ratio
            };
            let score = (0.82 + 0.12 * eff_syl + 0.06 * vi_common_ratio).min(0.98);
            return (score, tags);
        } else {

            tags.push("corrupted_vietnamese_syllables".to_string());
            let score = (0.18 + 0.20 * vi_syllable_ratio).min(0.34);
            return (score, tags);
        }
    }

    let vi_prose_shape_ok = total_words <= 3 || features.whitespace_ratio >= 0.04;
    let vi_score = if vi_syllable_ratio >= 0.75 && vi_common_ratio >= 0.35 && vi_prose_shape_ok {
        0.72 + 0.14 * vi_syllable_ratio + 0.14 * vi_common_ratio.min(0.85)
    } else if vi_syllable_ratio >= 0.60 && vi_common_ratio >= 0.20 && vi_prose_shape_ok {
        0.55 + 0.18 * vi_syllable_ratio + 0.18 * vi_common_ratio
    } else {
        0.15 + 0.25 * vi_syllable_ratio + 0.20 * vi_common_ratio
    };

    let en_prose_shape_ok =
        total_words <= 3 || (bigram_ratio >= 0.10 && features.whitespace_ratio >= 0.04);
    let mut en_score = if en_common_ratio >= 0.22
        && en_plausible_ratio >= 0.80
        && en_prose_shape_ok
    {
        0.74 + 0.22 * en_common_ratio.min(0.75) + 0.10 * bigram_ratio + 0.05 * en_plausible_ratio
    } else if en_common_ratio >= 0.10 && en_plausible_ratio >= 0.75 && en_prose_shape_ok {
        0.60 + 0.30 * en_common_ratio + 0.14 * bigram_ratio + 0.08 * en_plausible_ratio
    } else if en_plausible_ratio >= 0.85
        && (bigram_ratio >= 0.22
            || (bigram_ratio >= 0.14 && en_unigram_logp >= -3.05 && rare_jqxz_ratio <= 0.06))
    {

        0.68 + 0.20 * bigram_ratio + 0.15 * en_common_ratio
    } else {
        0.12 + 0.22 * en_plausible_ratio + 0.20 * bigram_ratio + 0.20 * en_common_ratio
    };

    if en_common_ratio < 0.15 && (rare_jqxz_ratio > 0.10 || en_unigram_logp < -3.45) {
        let penalty = ((rare_jqxz_ratio - 0.08).max(0.0) * 2.2)
            + ((-3.35 - en_unigram_logp).max(0.0) * 0.35);
        en_score = (en_score - penalty).max(0.05);
    }

    let mut best = vi_score.max(en_score);

    if symbol_ratio > 0.14 {
        best -= (symbol_ratio - 0.10) * 1.4;
        tags.push(format!("high_sym_penalty={:.2}", symbol_ratio));
    }
    if total_words >= 3 && alpha_ratio > 0.0 && symbol_ratio > alpha_ratio * 0.65 {
        best = best.min(0.28);
        tags.push("symbol_dominated_noise".to_string());
    }

    if (alpha_ratio < 0.35 && symbol_ratio >= 0.15) || (total_words == 1 && trimmed.len() >= 10) {
        best = best.min(0.28);
        tags.push("low_alpha_prose_noise".to_string());
    }

    let avg_word_len = (total_alpha_word_len as f32) / total_f;
    if !trimmed.contains(' ') && total_words >= 4 && avg_word_len <= 4.2 {
        best *= 0.40;
        tags.push("newline_only_tiny_tokens".to_string());
    }

    if vi_score >= en_score && vi_score >= 0.65 && best >= 0.60 {
        tags.push("lang_vi".to_string());
        tags.push(format!("vi_syl={:.2}", vi_syllable_ratio));
    } else if en_score >= 0.65 && best >= 0.60 {
        tags.push("lang_en".to_string());
        tags.push(format!("en_bigram={:.2}", bigram_ratio));
    } else {
        tags.push(format!("low_lang_fit={:.2}", best));
    }

    if features.shannon_entropy > 3.0 && features.shannon_entropy < 5.5 {
        tags.push(format!("entropy={:.2}", features.shannon_entropy));
    }

    (best.clamp(0.05, 0.98), tags)
}

fn compute_en_letter_stats(bytes: &[u8]) -> (f32, f32) {
    const EN_LOG_PROB: [f32; 26] = [
        -2.505,
        -4.205,
        -3.582,
        -3.158,
        -2.063,
        -3.804,
        -3.905,
        -2.798,
        -2.664,
        -6.482,
        -4.864,
        -3.213,
        -3.727,
        -2.696,
        -2.589,
        -3.948,
        -6.959,
        -2.816,
        -2.760,
        -2.402,
        -3.591,
        -4.627,
        -3.747,
        -6.502,
        -3.925,
        -7.209,
    ];
    let mut count = 0usize;
    let mut rare = 0usize;
    let mut logp_sum = 0.0f32;
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            let lower = b.to_ascii_lowercase();
            let idx = (lower - b'a') as usize;
            logp_sum += EN_LOG_PROB[idx];
            if matches!(lower, b'j' | b'q' | b'x' | b'z') {
                rare += 1;
            }
            count += 1;
        }
    }
    if count == 0 {
        return (-4.5, 0.0);
    }
    (logp_sum / (count as f32), (rare as f32) / (count as f32))
}

enum ProseAlnumKind {
    NeutralUnitOrVersion,
    ValidAlphaStem {
        en_plausible: bool,
        en_common: bool,
        vi_valid: bool,
        vi_common: bool,
        stem_len: usize,
    },
    DirtyAlnum,
}

fn classify_prose_alnum_subword(sub: &str, has_mixed_case_prose: bool) -> ProseAlnumKind {
    let b = sub.as_bytes();
    if b.len() < 2 {
        return ProseAlnumKind::DirtyAlnum;
    }

    if matches!(b[0], b'v' | b'V')
        && !b.ends_with(b".")
        && b[1..].iter().all(|&x| x.is_ascii_digit() || x == b'.')
        && b[1..].iter().any(|x| x.is_ascii_digit())
    {
        return ProseAlnumKind::NeutralUnitOrVersion;
    }

    if !b.iter().all(|x| x.is_ascii_alphanumeric()) {
        return ProseAlnumKind::DirtyAlnum;
    }

    if b[0].is_ascii_digit() {
        let d_len = b.iter().take_while(|x| x.is_ascii_digit()).count();
        if d_len < b.len() && b[d_len..].iter().all(|x| x.is_ascii_alphabetic()) {
            let alpha = &sub[d_len..];
            if alpha.len() <= 2 {
                return ProseAlnumKind::NeutralUnitOrVersion;
            }
            let lower = alpha.to_ascii_lowercase();
            let en_plausible = is_plausible_english_word(&lower);
            let vi_valid = is_valid_vietnamese_syllable(&lower);
            if en_plausible || vi_valid {
                return ProseAlnumKind::ValidAlphaStem {
                    en_plausible,
                    en_common: COMMON_EN_WORDS.binary_search(&lower.as_str()).is_ok(),
                    vi_valid,
                    vi_common: COMMON_VI_WORDS.binary_search(&lower.as_str()).is_ok(),
                    stem_len: lower.len(),
                };
            }
            if alpha.len() <= 4 {
                return ProseAlnumKind::NeutralUnitOrVersion;
            }
        }
        return ProseAlnumKind::DirtyAlnum;
    }

    if b[0].is_ascii_alphabetic() {
        let a_len = b.iter().take_while(|x| x.is_ascii_alphabetic()).count();
        if a_len < b.len() && b[a_len..].iter().all(|x| x.is_ascii_digit()) {
            let alpha = &sub[..a_len];
            let lower = alpha.to_ascii_lowercase();
            let is_acronym = has_mixed_case_prose
                && (2..=4).contains(&alpha.len())
                && alpha.bytes().all(|x| x.is_ascii_uppercase());
            let en_plausible = is_acronym || is_plausible_english_word(&lower);
            let vi_valid = is_valid_vietnamese_syllable(&lower);
            if alpha.len() >= 3 && (en_plausible || vi_valid) {
                return ProseAlnumKind::ValidAlphaStem {
                    en_plausible,
                    en_common: COMMON_EN_WORDS.binary_search(&lower.as_str()).is_ok(),
                    vi_valid,
                    vi_common: COMMON_VI_WORDS.binary_search(&lower.as_str()).is_ok(),
                    stem_len: lower.len(),
                };
            }
            if alpha.len() <= 3 {
                return ProseAlnumKind::NeutralUnitOrVersion;
            }
        }
    }

    ProseAlnumKind::DirtyAlnum
}

fn normalize_flag_subword(seg: &str) -> String {
    let alpha_count = seg.bytes().filter(|b| b.is_ascii_alphabetic()).count();
    let digit_count = seg.bytes().filter(|b| b.is_ascii_digit()).count();

    if alpha_count == 0
        || (alpha_count == 1 && digit_count > 0)
        || (digit_count > 0
            && digit_count * 2 >= seg.len()
            && seg.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return String::new();
    }

    let mut core = seg.trim_matches(|c: char| c.is_ascii_digit());
    if core.len() <= 1 && digit_count > 0 {
        return String::new();
    }

    let core_bytes = core.as_bytes();
    if core_bytes.len() >= 4
        && core_bytes[0].is_ascii_alphabetic()
        && core_bytes[1].is_ascii_digit()
    {
        let d_end = 1 + core_bytes[1..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if core_bytes.len() - d_end >= 2
            && core_bytes[d_end..].iter().all(|b| b.is_ascii_alphabetic())
        {
            core = &core[d_end..];
        }
    }

    let cb = core.as_bytes();
    if cb.len() >= 5
        && matches!(cb[cb.len() - 1].to_ascii_lowercase(), b'a'..=b'f')
        && cb[cb.len() - 2].is_ascii_digit()
        && cb[..cb.len() - 2].iter().all(|b| b.is_ascii_alphabetic())
    {
        core = &core[..cb.len() - 2];
    }

    let inner_alpha = core.bytes().filter(|b| b.is_ascii_alphabetic()).count();
    let inner_digit = core.bytes().filter(|b| b.is_ascii_digit()).count();
    let allow_leet = inner_alpha >= 2 && inner_digit > 0 && inner_digit <= inner_alpha / 2;

    let mut out = String::with_capacity(core.len());
    for b in core.bytes() {
        if b.is_ascii_alphabetic() {
            out.push(b.to_ascii_lowercase() as char);
        } else if allow_leet {
            match b {
                b'0' => out.push('o'),
                b'1' => out.push('i'),
                b'3' => out.push('e'),
                b'4' => out.push('a'),
                b'5' => out.push('s'),
                b'7' => out.push('t'),
                _ => {}
            }
        }
    }
    out
}

fn is_common_tech_or_flag_stem(w: &str) -> bool {
    COMMON_EN_WORDS.binary_search(&w).is_ok()
        || COMMON_VI_WORDS.binary_search(&w).is_ok()
        || matches!(
            w,
            "flag"
                | "ctf"
                | "vxc"
                | "dao"
                | "base"
                | "hex"
                | "rot"
                | "xor"
                | "caesar"
                | "atbash"
                | "vigenere"
                | "morse"
                | "zlib"
                | "gzip"
                | "utf"
                | "ascii"
                | "unicode"
                | "emoji"
                | "zero"
                | "width"
                | "zw"
                | "zwsp"
                | "vs"
                | "tag"
                | "stego"
                | "smuggle"
                | "interleave"
                | "wrap"
                | "stream"
                | "http"
                | "https"
                | "url"
                | "uri"
                | "query"
                | "ticket"
                | "token"
                | "secret"
                | "payload"
                | "header"
                | "cookie"
                | "session"
                | "auth"
                | "admin"
                | "user"
                | "key"
                | "crib"
                | "recovery"
                | "recover"
                | "byte"
                | "bit"
                | "shift"
                | "pad"
                | "nopad"
                | "safe"
                | "mix"
                | "btc"
                | "rfc"
                | "zeromq"
                | "quaternary"
                | "binary"
                | "octal"
                | "decimal"
                | "radix"
                | "codec"
                | "cipher"
                | "crypto"
                | "hash"
                | "digest"
                | "sha"
                | "md"
                | "aes"
                | "rsa"
                | "hmac"
                | "jwt"
                | "json"
                | "xml"
                | "html"
                | "sql"
                | "api"
                | "cli"
                | "ssh"
                | "tls"
                | "ssl"
                | "dns"
                | "tcp"
                | "udp"
                | "uuid"
                | "env"
                | "cfg"
                | "log"
                | "msg"
                | "err"
                | "src"
                | "dst"
                | "cmd"
                | "ops"
                | "dir"
                | "file"
                | "path"
                | "code"
                | "test"
                | "train"
                | "audit"
                | "bench"
                | "core"
                | "wasm"
                | "ffi"
                | "rust"
                | "python"
                | "cyber"
                | "security"
                | "repeat"
                | "alternate"
                | "verify"
                | "require"
                | "assist"
                | "column"
                | "score"
                | "stat"
                | "statistical"
                | "joint"
                | "prefix"
                | "suffix"
                | "space"
                | "layer"
                | "family"
                | "seven"
                | "ten"
                | "four"
        )
}

fn is_known_flag_subword(norm: &str) -> bool {
    if is_common_tech_or_flag_stem(norm) {
        return true;
    }
    if norm.len() >= 4 {
        for suf in ["ing", "tion", "ed", "es", "er", "ly", "al", "s"] {
            if let Some(stem) = norm.strip_suffix(suf) {
                if stem.len() >= 2 {
                    if is_common_tech_or_flag_stem(stem) {
                        return true;
                    }

                    let with_e = format!("{stem}e");
                    if is_common_tech_or_flag_stem(&with_e) {
                        return true;
                    }

                    let sb = stem.as_bytes();
                    if sb.len() >= 3
                        && sb[sb.len() - 1] == sb[sb.len() - 2]
                        && is_common_tech_or_flag_stem(&stem[..stem.len() - 1])
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn score_spaceless_long_token(trimmed: &str, features: &FeatureSnapshot) -> (f32, &'static str) {
    let bytes = trimmed.as_bytes();
    let base_fallback = if bytes.iter().all(|b| b.is_ascii_graphic()) {
        0.28
    } else {
        0.15
    };

    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if (2..=12).contains(&open)
            && close == trimmed.len() - 1
            && close > open + 4
            && trimmed[..open].bytes().all(|b| b.is_ascii_alphabetic())
            && trimmed[open + 1..close].bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'_' | b'-' | b'!' | b'.' | b':' | b'@' | b'+' | b'?' | b'/'
                    )
            })
        {
            let body = &trimmed[open + 1..close];
            let mut total_segs = 0usize;
            let mut plausible_segs = 0usize;
            let mut common_hits = 0usize;
            let mut normalized_joined = String::with_capacity(body.len());

            for seg in body
                .split(['_', '-', '!', '.', ':', '@', '+', '?', '/'])
                .filter(|s| !s.is_empty())
            {
                let norm = normalize_flag_subword(seg);
                if norm.is_empty() {
                    continue;
                }
                total_segs += 1;
                if !normalized_joined.is_empty() {
                    normalized_joined.push(' ');
                }
                normalized_joined.push_str(&norm);

                if is_known_flag_subword(&norm) {
                    common_hits += 1;
                    plausible_segs += 1;
                } else if is_plausible_english_word(&norm) || is_valid_vietnamese_syllable(&norm) {
                    plausible_segs += 1;
                }
            }

            if total_segs >= 1 {
                let plausible_ratio = (plausible_segs as f32) / (total_segs as f32);
                let common_ratio = (common_hits as f32) / (total_segs as f32);
                let bigram_ratio = compute_latin_bigram_ratio(normalized_joined.as_bytes());
                let (logp, rare_ratio) = compute_en_letter_stats(normalized_joined.as_bytes());
                let valid_single = total_segs == 1
                    && normalized_joined.len() >= 4
                    && plausible_segs == 1
                    && (common_hits >= 1
                        || (logp >= -3.35 && rare_ratio <= 0.14 && bigram_ratio >= 0.20));
                let valid_multi = total_segs >= 2
                    && ((common_ratio >= 0.50 && plausible_ratio >= 0.72)
                        || (plausible_ratio >= 0.72
                            && logp >= -3.50
                            && (rare_ratio <= 0.16
                                || (plausible_ratio >= 0.85 && total_segs >= 3))
                            && (bigram_ratio >= 0.16 || common_hits >= 1)));
                if valid_single || valid_multi {
                    let score = (0.76
                        + 0.08 * bigram_ratio.min(0.45)
                        + 0.08 * common_ratio)
                        .min(0.86);
                    return (score, "structured_flag_token");
                }
            }
            return (base_fallback, "scrambled_flag_shape");
        }
    }

    if bytes.contains(&b'_')
        && bytes.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'-' | b'!' | b'#' | b'~' | b'.' | b':')
        })
    {
        let mut total_segs = 0usize;
        let mut plausible_segs = 0usize;
        let mut common_hits = 0usize;
        let mut mixed_case_segs = 0usize;
        let mut normalized_joined = String::with_capacity(trimmed.len());

        for seg in trimmed
            .split(['_', '-', '!', '#', '~', '.', ':'])
            .filter(|s| !s.is_empty())
        {
            let alpha_count = seg.bytes().filter(|b| b.is_ascii_alphabetic()).count();
            if alpha_count == 0 {
                continue;
            }
            let sb = seg.as_bytes();
            let has_upper = sb.iter().any(|b| b.is_ascii_uppercase());
            let has_lower = sb.iter().any(|b| b.is_ascii_lowercase());
            let is_title_case =
                sb[0].is_ascii_uppercase() && sb[1..].iter().all(|b| !b.is_ascii_uppercase());
            let is_clean_pascal = sb[0].is_ascii_uppercase()
                && sb.iter().all(|b| b.is_ascii_alphabetic())
                && !sb
                    .windows(2)
                    .any(|w| w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase());
            if has_upper && has_lower && !is_title_case && !is_clean_pascal {
                mixed_case_segs += 1;
            }

            let norm = normalize_flag_subword(seg);
            if norm.is_empty() {
                continue;
            }
            total_segs += 1;
            if !normalized_joined.is_empty() {
                normalized_joined.push(' ');
            }
            normalized_joined.push_str(&norm);

            if is_known_flag_subword(&norm) {
                common_hits += 1;
                plausible_segs += 1;
            } else if is_plausible_english_word(&norm) || is_valid_vietnamese_syllable(&norm) {
                plausible_segs += 1;
            }
        }

        if total_segs >= 2 && mixed_case_segs == 0 {
            let plausible_ratio = (plausible_segs as f32) / (total_segs as f32);
            let common_ratio = (common_hits as f32) / (total_segs as f32);
            let bigram_ratio = compute_latin_bigram_ratio(normalized_joined.as_bytes());
            let (logp, rare_ratio) = compute_en_letter_stats(normalized_joined.as_bytes());
            if plausible_ratio >= 0.80
                && logp >= -3.35
                && rare_ratio <= 0.10
                && (bigram_ratio >= 0.18 || common_hits >= 1)
            {
                let score = (0.66
                    + 0.08 * bigram_ratio.min(0.45)
                    + 0.10 * common_ratio)
                    .min(0.80);
                return (score, "snake_case_identifier");
            }
        }
    }

    if bytes.iter().all(|b| b.is_ascii_alphabetic())
        && features.alpha_upper_ratio > 0.0
        && features.alpha_lower_ratio >= 0.65
    {

        let has_consec_upper = bytes
            .windows(2)
            .any(|w| w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase());
        if !has_consec_upper {
            let mut words: Vec<String> = Vec::new();
            let mut start = 0usize;
            for i in 1..bytes.len() {
                if bytes[i].is_ascii_uppercase() {
                    words.push(trimmed[start..i].to_ascii_lowercase());
                    start = i;
                }
            }
            words.push(trimmed[start..].to_ascii_lowercase());

            if words.len() >= 3 && words.iter().all(|w| w.len() >= 2) {
                let plausible = words
                    .iter()
                    .filter(|w| is_plausible_english_word(w))
                    .count();
                let common = words
                    .iter()
                    .filter(|w| COMMON_EN_WORDS.binary_search(&w.as_str()).is_ok())
                    .count();
                let plausible_ratio = (plausible as f32) / (words.len() as f32);
                let joined = words.join(" ");
                let bigram_ratio = compute_latin_bigram_ratio(joined.as_bytes());
                let (logp, rare_ratio) = compute_en_letter_stats(joined.as_bytes());

                if plausible_ratio >= 0.85
                    && logp >= -3.10
                    && rare_ratio <= 0.10
                    && bigram_ratio >= 0.20
                {
                    let score = (0.68
                        + 0.12 * bigram_ratio.min(0.45)
                        + 0.04 * (common.min(2) as f32 / 2.0))
                        .min(0.78);
                    return (score, "camel_case_phrase");
                }
            }
        }
    }

    if bytes.iter().all(|b| b.is_ascii_graphic()) && features.digit_ratio >= 0.30 {
        let mut cur_alpha_run = 0usize;
        let mut max_alpha_run = 0usize;
        let mut has_upper = false;
        let mut has_lower = false;
        let mut alnum_flips = 0usize;
        let mut prev_kind = 0u8;

        for &b in bytes {
            if b.is_ascii_alphabetic() {
                cur_alpha_run += 1;
                if cur_alpha_run > max_alpha_run {
                    max_alpha_run = cur_alpha_run;
                }
                if b.is_ascii_uppercase() {
                    has_upper = true;
                } else {
                    has_lower = true;
                }
                if prev_kind == 2 {
                    alnum_flips += 1;
                }
                prev_kind = 1;
            } else {
                cur_alpha_run = 0;
                if b.is_ascii_digit() {
                    if prev_kind == 1 {
                        alnum_flips += 1;
                    }
                    prev_kind = 2;
                } else {
                    prev_kind = 0;
                }
            }
        }

        let uniform_case = !has_upper || !has_lower;
        if max_alpha_run <= 3
            || (uniform_case && features.digit_ratio >= 0.35 && alnum_flips >= 4)
        {
            return (0.08, "spaceless_token");
        }
    }

    (base_fallback, "spaceless_token")
}

fn score_short_token(trimmed: &str, features: &FeatureSnapshot) -> f32 {
    let bytes = trimmed.as_bytes();
    let (base_lower, has_vi, all_chars_valid) = normalize_vietnamese_word(trimmed);
    let has_digit = bytes.iter().any(|b| b.is_ascii_digit());
    let has_alpha = bytes.iter().any(|b| b.is_ascii_alphabetic());

    if all_chars_valid && !has_digit {
        if has_vi && is_valid_vietnamese_syllable(&base_lower) {
            return 0.88;
        }
        if COMMON_EN_WORDS.binary_search(&base_lower.as_str()).is_ok()
            || COMMON_VI_WORDS.binary_search(&base_lower.as_str()).is_ok()
        {
            return 0.86;
        }
    }

    if bytes.contains(&b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return 0.78;
    }

    if all_chars_valid
        && !has_digit
        && !base_lower.is_empty()
        && (is_valid_vietnamese_syllable(&base_lower) || is_plausible_english_word(&base_lower))
    {
        let bigram = compute_latin_bigram_ratio(bytes);
        return (0.64 + 0.18 * bigram).min(0.84);
    }

    let has_chaotic_symbol = bytes.iter().any(|&b| {
        b.is_ascii_punctuation() && !matches!(b, b'_' | b'-' | b'.' | b'{' | b'}' | b':')
    });
    let has_upper = bytes.iter().any(|b| b.is_ascii_uppercase());
    let has_lower = bytes.iter().any(|b| b.is_ascii_lowercase());
    let mixed_case = has_upper && has_lower;
    let has_mid_digit = has_alpha
        && has_digit
        && bytes.windows(3).any(|w| {
            (w[0].is_ascii_alphabetic() && w[1].is_ascii_digit() && w[2].is_ascii_alphabetic())
                || (w[0].is_ascii_digit() && w[1].is_ascii_alphabetic() && w[2].is_ascii_digit())
        });

    if has_chaotic_symbol {
        return if mixed_case || has_digit { 0.24 } else { 0.34 };
    }
    if has_mid_digit && mixed_case {
        return 0.28;
    }
    if has_mid_digit && bytes.len() >= 6 && features.digit_ratio >= 0.30 {
        return 0.18;
    }

    if features.printable_ascii_ratio >= 0.95 {
        0.52
    } else {
        0.25
    }
}

pub fn normalize_vietnamese_word(word: &str) -> (String, bool, bool) {
    let mut out = String::with_capacity(word.len());
    let mut has_vi = false;
    for c in word.chars() {
        if c.is_ascii_alphabetic() {
            out.push(c.to_ascii_lowercase());
        } else if c.is_ascii_digit() {
            continue;
        } else if matches!(
            c,
            '\u{0300}'
                | '\u{0301}'
                | '\u{0302}'
                | '\u{0303}'
                | '\u{0306}'
                | '\u{0309}'
                | '\u{031B}'
                | '\u{0323}'
        ) {
            has_vi = true;
        } else if let Some(mapped) = map_vietnamese_char_to_ascii(c) {
            has_vi = true;
            out.push(mapped);
        } else {
            return (out, has_vi, false);
        }
    }
    (out, has_vi, true)
}

#[inline]
fn map_vietnamese_char_to_ascii(c: char) -> Option<char> {
    match c {
        'à' | 'á' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ằ' | 'ắ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ầ' | 'ấ'
        | 'ẩ' | 'ẫ' | 'ậ' | 'À' | 'Á' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ằ' | 'Ắ' | 'Ẳ' | 'Ẵ' | 'Ặ'
        | 'Â' | 'Ầ' | 'Ấ' | 'Ẩ' | 'Ẫ' | 'Ậ' => Some('a'),
        'è' | 'é' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ề' | 'ế' | 'ể' | 'ễ' | 'ệ' | 'È' | 'É' | 'Ẻ'
        | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ề' | 'Ế' | 'Ể' | 'Ễ' | 'Ệ' => Some('e'),
        'ì' | 'í' | 'ỉ' | 'ĩ' | 'ị' | 'Ì' | 'Í' | 'Ỉ' | 'Ĩ' | 'Ị' => Some('i'),
        'ò' | 'ó' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ồ' | 'ố' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ờ' | 'ớ'
        | 'ở' | 'ỡ' | 'ợ' | 'Ò' | 'Ó' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ồ' | 'Ố' | 'Ổ' | 'Ỗ' | 'Ộ'
        | 'Ơ' | 'Ờ' | 'Ớ' | 'Ở' | 'Ỡ' | 'Ợ' => Some('o'),
        'ù' | 'ú' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ừ' | 'ứ' | 'ử' | 'ữ' | 'ự' | 'Ù' | 'Ú' | 'Ủ'
        | 'Ũ' | 'Ụ' | 'Ư' | 'Ừ' | 'Ứ' | 'Ử' | 'Ữ' | 'Ự' => Some('u'),
        'ỳ' | 'ý' | 'ỷ' | 'ỹ' | 'ỵ' | 'Ỳ' | 'Ý' | 'Ỷ' | 'Ỹ' | 'Ỵ' => Some('y'),
        'đ' | 'Đ' => Some('d'),
        _ => None,
    }
}

pub fn is_valid_vietnamese_syllable(lower_ascii: &str) -> bool {
    let b = lower_ascii.as_bytes();
    if b.is_empty() || b.len() > 7 {
        return false;
    }

    if b.iter().any(|&ch| matches!(ch, b'f' | b'j' | b'w' | b'z')) {
        return false;
    }

    let is_vowel = |ch: u8| matches!(ch, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');

    if b == b"gi" {
        return true;
    }

    let rest_after_onset: &[u8] = if b.starts_with(b"ngh") {
        &b[3..]
    } else if b.starts_with(b"ch")
        || b.starts_with(b"gh")
        || b.starts_with(b"gi")
        || b.starts_with(b"kh")
        || b.starts_with(b"ng")
        || b.starts_with(b"nh")
        || b.starts_with(b"ph")
        || b.starts_with(b"qu")
        || b.starts_with(b"th")
        || b.starts_with(b"tr")
    {
        &b[2..]
    } else if matches!(
        b[0],
        b'b' | b'c' | b'd' | b'g' | b'h' | b'k' | b'l' | b'm' | b'n' | b'r' | b's' | b't'
            | b'v' | b'x'
    ) {
        &b[1..]
    } else if is_vowel(b[0]) {
        b
    } else {

        return false;
    };

    if rest_after_onset.is_empty() || !is_vowel(rest_after_onset[0]) {
        return false;
    }

    let nucleus: &[u8] = if rest_after_onset.ends_with(b"ch")
        || rest_after_onset.ends_with(b"ng")
        || rest_after_onset.ends_with(b"nh")
    {
        &rest_after_onset[..rest_after_onset.len() - 2]
    } else if matches!(
        rest_after_onset.last().copied(),
        Some(b'c' | b'm' | b'n' | b'p' | b't')
    ) {
        &rest_after_onset[..rest_after_onset.len() - 1]
    } else {
        rest_after_onset
    };

    !nucleus.is_empty() && nucleus.len() <= 3 && nucleus.iter().all(|&ch| is_vowel(ch))
}

fn is_plausible_english_word(lower_ascii: &str) -> bool {
    let b = lower_ascii.as_bytes();
    if b.is_empty() {
        return false;
    }
    let is_vowel = |ch: u8| matches!(ch, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
    if !b.iter().any(|&ch| is_vowel(ch)) {
        return false;
    }

    if b.len() >= 3 && !is_vowel(b[0]) && b[0] == b[1] && b[0] != b'l' {
        return false;
    }

    let mut cons_run = 0usize;
    for i in 0..b.len() {
        if i >= 2 && b[i] == b[i - 1] && b[i] == b[i - 2] {
            return false;
        }
        if is_vowel(b[i]) {
            cons_run = 0;
        } else {
            cons_run += 1;
            if cons_run > 4 {
                return false;
            }
        }
    }
    true
}

pub fn compute_latin_bigram_ratio(bytes: &[u8]) -> f32 {
    let mut prev: Option<u8> = None;
    let mut total = 0usize;
    let mut hits = 0usize;
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            let l = b.to_ascii_lowercase();
            if let Some(p) = prev {
                total += 1;
                if is_common_en_vi_bigram(p, l) {
                    hits += 1;
                }
            }
            prev = Some(l);
        } else {
            prev = None;
        }
    }
    if total == 0 {
        0.0
    } else {
        (hits as f32) / (total as f32)
    }
}

#[inline]
pub fn is_common_en_vi_bigram(a: u8, b: u8) -> bool {
    matches!(
        (a, b),
        (b't', b'h')
            | (b'h', b'e')
            | (b'i', b'n')
            | (b'e', b'r')
            | (b'a', b'n')
            | (b'r', b'e')
            | (b'o', b'n')
            | (b'a', b't')
            | (b'e', b'n')
            | (b'n', b'd')
            | (b't', b'i')
            | (b'e', b's')
            | (b'o', b'r')
            | (b't', b'e')
            | (b'o', b'f')
            | (b'e', b'd')
            | (b'i', b's')
            | (b'i', b't')
            | (b'a', b'l')
            | (b'a', b'r')
            | (b's', b't')
            | (b't', b'o')
            | (b'n', b't')
            | (b'n', b'g')
            | (b's', b'e')
            | (b'h', b'a')
            | (b'a', b's')
            | (b'o', b'u')
            | (b'i', b'o')
            | (b'l', b'e')
            | (b'v', b'e')
            | (b'c', b'o')
            | (b'm', b'e')
            | (b'd', b'e')
            | (b'h', b'i')
            | (b'r', b'i')
            | (b'r', b'o')
            | (b'i', b'c')
            | (b'n', b'e')
            | (b'e', b'a')
            | (b'r', b'a')
            | (b'c', b'e')
            | (b'c', b'h')
            | (b'n', b'h')
            | (b't', b'r')
            | (b'k', b'h')
            | (b'p', b'h')
            | (b'q', b'u')
            | (b'g', b'i')
            | (b'u', b'o')
            | (b'i', b'e')
            | (b'o', b'a')
            | (b'u', b'y')
            | (b'a', b'i')
            | (b'a', b'o')
            | (b'a', b'u')
            | (b'a', b'y')
            | (b'o', b'i')
            | (b'u', b'a')
            | (b'u', b'i')
    )
}

pub const COMMON_EN_WORDS: &[&str] = &[
    "a", "about", "after", "against", "all", "also", "an", "and", "another", "any", "are", "as",
    "at", "back", "be", "because", "been", "before", "being", "between", "both", "but", "by",
    "came", "can", "clear", "close", "code", "come", "could", "data", "day", "did", "do", "down",
    "each", "even", "eyes", "feel", "first", "for", "from", "get", "getting", "go", "good",
    "great", "had", "has", "have", "he", "hello", "her", "here", "him", "his", "hot", "how", "i",
    "if", "in", "into", "is", "it", "its", "json", "just", "know", "last", "life", "like",
    "little", "long", "made", "make", "making", "man", "many", "may", "me", "means", "men",
    "message", "might", "mind", "more", "most", "much", "must", "my", "network", "never", "new",
    "no", "not", "nothing", "now", "object", "observe", "of", "off", "old", "on", "one", "only",
    "or", "other", "our", "out", "over", "own", "part", "payload", "people", "plain", "plaintext",
    "protocol", "ran", "recipe", "result", "right", "safe", "said", "same", "see", "she",
    "should", "since", "so", "some", "state", "still", "string", "structure", "such", "take",
    "test", "than", "that", "the", "their", "them", "then", "there", "these", "they", "this",
    "those", "three", "through", "time", "to", "token", "too", "trouble", "two", "under", "up",
    "us", "used", "very", "was", "way", "we", "well", "were", "what", "when", "where", "whether",
    "which", "while", "white", "who", "will", "with", "work", "world", "worth", "would", "year",
    "years", "you", "your",
];

pub const COMMON_VI_WORDS: &[&str] = &[
    "ai", "an", "anh", "ay", "ba", "ban", "bao", "bau", "bay", "bi", "biet", "bo", "boi", "bon",
    "buoi", "ca", "cac", "cach", "cai", "cam", "can", "cao", "cau", "cay", "cha", "chang", "chao",
    "chay", "chi", "chinh", "cho", "chu", "chua", "chuc", "chung", "chuong", "co", "con", "cong",
    "cu", "cua", "cung", "cuoc", "cuoi", "da", "dang", "danh", "dat", "dau", "day", "de", "dem",
    "den", "deu", "di", "diem", "dieu", "do", "doc", "doi", "don", "dong", "du", "dua", "dung",
    "duoc", "duoi", "duong", "em", "gan", "gap", "gi", "gia", "gian", "giao", "gio", "giong",
    "giu", "giua", "giup", "goi", "hai", "han", "hanh", "hay", "het", "hien", "hieu", "hinh", "ho",
    "hoa", "hoac", "hoan", "hoc", "hoi", "hom", "hon", "hop", "ke", "kha", "khac", "khang", "khi",
    "kho", "khoa", "khoang", "khoe", "khong", "khu", "kiem", "kip", "ky", "la", "lai", "lam",
    "lan", "lap", "lay", "len", "li", "lien", "lieu", "lo", "loai", "loc", "loi", "lon", "lop",
    "luon", "luong", "luot", "ly", "ma", "mai", "man", "mang", "mat", "may", "me", "mem", "minh",
    "moi", "mong", "mot", "mua", "muc", "mung", "muoi", "muon", "nam", "nao", "nay", "nen", "neu",
    "ngay", "nghe", "nghi", "nghia", "nghiep", "ngoai", "ngon", "nguoi", "nguon", "nha", "nhan",
    "nhanh", "nhat", "nhau", "nhieu", "nhin", "nho", "nhu", "nhung", "niem", "noi", "non", "nua",
    "nui", "nuoc", "o", "oi", "on", "ong", "phai", "phan", "phat", "phep", "phia", "phien",
    "phong", "phu", "phuc", "phuong", "qua", "quan", "quang", "quay", "que", "quy", "quyet", "ra",
    "rang", "rat", "rieng", "roi", "rong", "sau", "se", "sinh", "so", "som", "son", "song", "su",
    "suot", "sy", "ta", "tai", "tam", "tan", "tao", "tap", "tat", "tay", "te", "ten", "tha",
    "thai", "tham", "thang", "thanh", "thao", "thap", "thay", "the", "them", "theo", "thi",
    "thich", "thien", "thinh", "tho", "thoi", "thong", "thu", "thua", "thuc", "thuoc", "thuong",
    "thuy", "tieng", "tiep", "tim", "tin", "tinh", "to", "toan", "toi", "tot", "tra", "trai",
    "tram", "trang", "tranh", "tren", "tri", "trong", "truoc", "truong", "tu", "tuan", "tung",
    "tuoi", "tuy", "tuyen", "uong", "va", "vai", "van", "vao", "vay", "ve", "vi", "viec", "vien",
    "viet", "vo", "voi", "von", "vua", "vui", "vuong", "vuot", "xa", "xem", "xin", "xong", "xuat",
    "xuong", "y", "yeu",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_word_lists_strictly_sorted_for_binary_search() {
        for w in COMMON_EN_WORDS.windows(2) {
            assert!(
                w[0] < w[1],
                "COMMON_EN_WORDS not strictly sorted: {} >= {}",
                w[0],
                w[1]
            );
        }
        for w in COMMON_VI_WORDS.windows(2) {
            assert!(
                w[0] < w[1],
                "COMMON_VI_WORDS not strictly sorted: {} >= {}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn test_heuristic_ranker_base64() {
        let ranker = HeuristicRanker;
        let snap = FeatureSnapshot::from_bytes(b"SGVsbG8sIHZ5eXhjcnlwdCE=");
        let candidates = ranker.rank(&snap);
        assert!(!candidates.is_empty());
        assert_eq!(candidates[0].0, "base64");
        assert!(candidates[0].1 >= 0.8);
    }

    #[test]
    fn test_heuristic_scorer_plaintext() {
        let scorer = HeuristicScorer;
        let text = b"Hello, this is regular readable English text!";
        let snap = FeatureSnapshot::from_bytes(text);
        let (score, explain) = scorer.score(text, &snap);
        assert!(score >= 0.7, "score={score}");
        assert!(explain.contains(&"valid_utf8".to_string()));
    }

    #[test]
    fn test_vietnamese_phonotactics_and_corruption_detection() {
        let scorer = HeuristicScorer;

        let vi_good = "Một cây làm chẳng nên non, ba".as_bytes();
        let (s_good, _) = scorer.score(vi_good, &FeatureSnapshot::from_bytes(vi_good));
        assert!(s_good >= 0.88, "s_good={s_good}");

        let vi_rot13 = "Zộg pâl yàz puẳat aêa aba, on".as_bytes();
        let (s_bad, tags_bad) = scorer.score(vi_rot13, &FeatureSnapshot::from_bytes(vi_rot13));
        assert!(s_bad < 0.35, "s_bad={s_bad}, tags={tags_bad:?}");

        let vi_unacc = b"cong cha nhu nui thai son nghia me nhu nuoc trong nguon chay ra";
        let (s_unacc, _) = scorer.score(vi_unacc, &FeatureSnapshot::from_bytes(vi_unacc));
        assert!(s_unacc >= 0.85, "s_unacc={s_unacc}");

        let vi_atbash = b"nv msf mflx gilmt mtflm xszb iz";
        let (s_atbash, _) = scorer.score(vi_atbash, &FeatureSnapshot::from_bytes(vi_atbash));
        assert!(s_atbash < 0.30, "s_atbash={s_atbash}");
    }
}
