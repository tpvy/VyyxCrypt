pub const FEATURE_SCHEMA_VERSION: u32 = 1;

pub const FEATURE_VECTOR_DIM: usize = 24;

#[derive(Debug, Clone, PartialEq)]
pub struct FeatureSnapshot {
    pub schema_version: u32,
    pub byte_len: usize,
    pub mod2: bool,
    pub mod4: bool,
    pub mod8: bool,
    pub shannon_entropy: f32,
    pub bigram_entropy: f32,
    pub index_of_coincidence: f32,
    pub printable_ascii_ratio: f32,
    pub whitespace_ratio: f32,
    pub digit_ratio: f32,
    pub alpha_upper_ratio: f32,
    pub alpha_lower_ratio: f32,
    pub hex_char_ratio: f32,
    pub base32_char_ratio: f32,
    pub base64_char_ratio: f32,
    pub percent_escape_ratio: f32,
    pub trailing_equals_count: usize,
    pub dot_count: usize,
    pub is_valid_utf8: bool,
    pub has_vietnamese_diacritics: bool,
    pub magic_hint: Option<String>,
    pub head_bytes: [u8; 256],
    pub head_len: usize,
    pub tail_bytes: [u8; 256],
    pub tail_len: usize,
}

impl FeatureSnapshot {

    pub fn from_bytes(input: &[u8]) -> Self {
        let byte_len = input.len();
        if byte_len == 0 {
            return Self::empty();
        }

        let mod2 = byte_len.is_multiple_of(2);
        let mod4 = byte_len.is_multiple_of(4);
        let mod8 = byte_len.is_multiple_of(8);

        let mut byte_counts = [0usize; 256];
        let mut printable_ascii = 0usize;
        let mut whitespace = 0usize;
        let mut digits = 0usize;
        let mut alpha_upper = 0usize;
        let mut alpha_lower = 0usize;
        let mut hex_chars = 0usize;
        let mut base32_chars = 0usize;
        let mut base64_chars = 0usize;
        let mut percent_escapes = 0usize;
        let mut dot_count = 0usize;

        let mut i = 0;
        while i < byte_len {
            let b = input[i];
            byte_counts[b as usize] += 1;

            if b.is_ascii_graphic() || b == b' ' {
                printable_ascii += 1;
            }
            if b.is_ascii_whitespace() {
                whitespace += 1;
            }
            if b.is_ascii_digit() {
                digits += 1;
            }
            if b.is_ascii_uppercase() {
                alpha_upper += 1;
            }
            if b.is_ascii_lowercase() {
                alpha_lower += 1;
            }
            if b.is_ascii_hexdigit() {
                hex_chars += 1;
            }
            if is_base32_char(b) {
                base32_chars += 1;
            }
            if is_base64_char(b) {
                base64_chars += 1;
            }
            if b == b'.' {
                dot_count += 1;
            }
            if b == b'%'
                && i + 2 < byte_len
                && input[i + 1].is_ascii_hexdigit()
                && input[i + 2].is_ascii_hexdigit()
            {
                percent_escapes += 1;
            }

            i += 1;
        }

        let n_f64 = byte_len as f64;
        let printable_ascii_ratio = (printable_ascii as f64 / n_f64) as f32;
        let whitespace_ratio = (whitespace as f64 / n_f64) as f32;
        let digit_ratio = (digits as f64 / n_f64) as f32;
        let alpha_upper_ratio = (alpha_upper as f64 / n_f64) as f32;
        let alpha_lower_ratio = (alpha_lower as f64 / n_f64) as f32;
        let hex_char_ratio = (hex_chars as f64 / n_f64) as f32;
        let base32_char_ratio = (base32_chars as f64 / n_f64) as f32;
        let base64_char_ratio = (base64_chars as f64 / n_f64) as f32;
        let percent_escape_ratio = ((percent_escapes * 3) as f64 / n_f64) as f32;

        let mut shannon_entropy_f64 = 0.0f64;
        for &c in &byte_counts {
            if c > 0 {
                let p = c as f64 / n_f64;
                shannon_entropy_f64 -= p * p.log2();
            }
        }
        let shannon_entropy = shannon_entropy_f64.clamp(0.0, 8.0) as f32;

        let index_of_coincidence = if byte_len > 1 {
            let sum: f64 = byte_counts
                .iter()
                .map(|&c| {
                    let cf = c as f64;
                    cf * (cf - 1.0)
                })
                .sum();
            (sum / (n_f64 * (n_f64 - 1.0))).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        let bigram_entropy = compute_bigram_entropy(input);

        let trailing_equals_count = input
            .trim_ascii_end()
            .iter()
            .rev()
            .take_while(|&&b| b == b'=')
            .count();

        let utf8_str = std::str::from_utf8(input).ok();
        let is_valid_utf8 = utf8_str.is_some();
        let has_vietnamese_diacritics = utf8_str.is_some_and(detect_vietnamese_str);

        let magic_hint = detect_magic_hint(input, dot_count);

        let mut head_bytes = [0u8; 256];
        let head_len = byte_len.min(256);
        head_bytes[..head_len].copy_from_slice(&input[..head_len]);

        let mut tail_bytes = [0u8; 256];
        let tail_len = byte_len.min(256);
        let tail_start = byte_len - tail_len;
        tail_bytes[..tail_len].copy_from_slice(&input[tail_start..]);

        Self {
            schema_version: FEATURE_SCHEMA_VERSION,
            byte_len,
            mod2,
            mod4,
            mod8,
            shannon_entropy,
            bigram_entropy,
            index_of_coincidence,
            printable_ascii_ratio,
            whitespace_ratio,
            digit_ratio,
            alpha_upper_ratio,
            alpha_lower_ratio,
            hex_char_ratio,
            base32_char_ratio,
            base64_char_ratio,
            percent_escape_ratio,
            trailing_equals_count,
            dot_count,
            is_valid_utf8,
            has_vietnamese_diacritics,
            magic_hint,
            head_bytes,
            head_len,
            tail_bytes,
            tail_len,
        }
    }

    pub fn empty() -> Self {
        Self {
            schema_version: FEATURE_SCHEMA_VERSION,
            byte_len: 0,
            mod2: true,
            mod4: true,
            mod8: true,
            shannon_entropy: 0.0,
            bigram_entropy: 0.0,
            index_of_coincidence: 0.0,
            printable_ascii_ratio: 0.0,
            whitespace_ratio: 0.0,
            digit_ratio: 0.0,
            alpha_upper_ratio: 0.0,
            alpha_lower_ratio: 0.0,
            hex_char_ratio: 0.0,
            base32_char_ratio: 0.0,
            base64_char_ratio: 0.0,
            percent_escape_ratio: 0.0,
            trailing_equals_count: 0,
            dot_count: 0,
            is_valid_utf8: true,
            has_vietnamese_diacritics: false,
            magic_hint: None,
            head_bytes: [0u8; 256],
            head_len: 0,
            tail_bytes: [0u8; 256],
            tail_len: 0,
        }
    }

    pub fn to_feature_vector(&self) -> Vec<f32> {
        let mut v = Vec::with_capacity(FEATURE_VECTOR_DIM);
        v.push(self.byte_len as f32);
        v.push(if self.mod2 { 1.0 } else { 0.0 });
        v.push(if self.mod4 { 1.0 } else { 0.0 });
        v.push(if self.mod8 { 1.0 } else { 0.0 });
        v.push(self.shannon_entropy);
        v.push(self.bigram_entropy);
        v.push(self.index_of_coincidence);
        v.push(self.printable_ascii_ratio);
        v.push(self.whitespace_ratio);
        v.push(self.digit_ratio);
        v.push(self.alpha_upper_ratio);
        v.push(self.alpha_lower_ratio);
        v.push(self.hex_char_ratio);
        v.push(self.base32_char_ratio);
        v.push(self.base64_char_ratio);
        v.push(self.percent_escape_ratio);
        v.push(self.trailing_equals_count as f32);
        v.push(self.dot_count as f32);
        v.push(if self.is_valid_utf8 { 1.0 } else { 0.0 });
        v.push(if self.has_vietnamese_diacritics { 1.0 } else { 0.0 });
        v.push(if self.magic_hint.is_some() { 1.0 } else { 0.0 });
        v.push(self.head_len as f32);
        v.push(self.tail_len as f32);
        v.push(if self.byte_len == 0 { 1.0 } else { 0.0 });
        v
    }
}

#[inline]
fn is_base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' || b == b'-' || b == b'_'
}

#[inline]
fn is_base32_char(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'2'..=b'7' | b'=')
}

fn compute_bigram_entropy(bytes: &[u8]) -> f32 {
    let len = bytes.len();
    if len < 2 {
        return 0.0;
    }
    let total_bigrams = (len - 1) as f64;
    let mut entropy = 0.0f64;

    if len <= 512 {
        let mut bigrams = Vec::with_capacity(len - 1);
        for pair in bytes.windows(2) {
            bigrams.push(((pair[0] as u16) << 8) | (pair[1] as u16));
        }
        bigrams.sort_unstable();

        let mut run_len = 1usize;
        for i in 1..bigrams.len() {
            if bigrams[i] == bigrams[i - 1] {
                run_len += 1;
            } else {
                let p = run_len as f64 / total_bigrams;
                entropy -= p * p.log2();
                run_len = 1;
            }
        }
        let p = run_len as f64 / total_bigrams;
        entropy -= p * p.log2();
    } else {
        let mut counts = vec![0usize; 65_536];
        for pair in bytes.windows(2) {
            let idx = ((pair[0] as usize) << 8) | (pair[1] as usize);
            counts[idx] += 1;
        }
        for &count in &counts {
            if count > 0 {
                let p = count as f64 / total_bigrams;
                entropy -= p * p.log2();
            }
        }
    }

    entropy.clamp(0.0, 16.0) as f32
}

#[inline]
pub(crate) fn is_vietnamese_nfc_char(c: char) -> bool {
    match c {

        '\u{1EA0}'..='\u{1EF9}' => true,

        '\u{00C0}'..='\u{024F}' => matches!(
            c,
            'À' | 'Á' | 'Â' | 'Ã' | 'È' | 'É' | 'Ê' | 'Ì' | 'Í' | 'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ù' | 'Ú' | 'Ý'
            | 'à' | 'á' | 'â' | 'ã' | 'è' | 'é' | 'ê' | 'ì' | 'í' | 'ò' | 'ó' | 'ô' | 'õ' | 'ù' | 'ú' | 'ý'
            | 'Ă' | 'ă' | 'Đ' | 'đ' | 'Ĩ' | 'ĩ' | 'Ũ' | 'ũ' | 'Ơ' | 'ơ' | 'Ư' | 'ư'
        ),
        _ => false,
    }
}

#[inline]
fn is_vietnamese_nfd_combining(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'
            | '\u{0301}'
            | '\u{0302}'
            | '\u{0303}'
            | '\u{0306}'
            | '\u{0309}'
            | '\u{031B}'
            | '\u{0323}'
    )
}

fn detect_vietnamese_str(s: &str) -> bool {
    let mut prev_was_vowel = false;
    for c in s.chars() {
        if matches!(
            c,
            'a' | 'e' | 'i' | 'o' | 'u' | 'y' | 'A' | 'E' | 'I' | 'O' | 'U' | 'Y'
        ) {
            prev_was_vowel = true;
            continue;
        }
        if is_vietnamese_nfd_combining(c) {
            if prev_was_vowel {
                return true;
            }
            continue;
        }
        if is_vietnamese_nfc_char(c) {
            return true;
        }
        prev_was_vowel = false;
    }
    false
}

fn is_likely_jwt(bytes: &[u8], dot_count: usize) -> bool {
    if dot_count != 2 {
        return false;
    }
    let trimmed = bytes.trim_ascii();
    let mut parts = trimmed.split(|&b| b == b'.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header.len() < 4 || payload.is_empty() || !header.starts_with(b"eyJ") {
        return false;
    }
    let is_b64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    header.iter().all(|&b| is_b64url(b))
        && payload.iter().all(|&b| is_b64url(b))
        && sig.iter().all(|&b| is_b64url(b))
}

fn detect_magic_hint(bytes: &[u8], dot_count: usize) -> Option<String> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png".to_string())
    } else if bytes.starts_with(b"\x1f\x8b") {
        Some("gzip".to_string())
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        Some("zip".to_string())
    } else if bytes.starts_with(b"%PDF") {
        Some("pdf".to_string())
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("jpeg".to_string())
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("gif".to_string())
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("webp".to_string())
    } else if bytes.starts_with(b"\x7fELF") {
        Some("elf".to_string())
    } else if bytes.starts_with(b"SQLite format 3\x00") {
        Some("sqlite".to_string())
    } else if bytes.len() >= 4
        && matches!(
            &bytes[0..4],
            b"\xfe\xed\xfa\xce"
                | b"\xce\xfa\xed\xfe"
                | b"\xfe\xed\xfa\xcf"
                | b"\xcf\xfa\xed\xfe"
        )
    {
        Some("macho".to_string())
    } else if bytes.starts_with(b"eyJ") && is_likely_jwt(bytes, dot_count) {
        Some("jwt".to_string())
    } else if bytes.starts_with(b"-----BEGIN ") {
        Some("pem".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_feature_vector_dimension_lock() {
        let snap = FeatureSnapshot::from_bytes(b"SGVsbG8sIHZ5eXhjcnlwdCE=");
        let vec = snap.to_feature_vector();
        assert_eq!(
            vec.len(),
            FEATURE_VECTOR_DIM,
            "FEATURE_VECTOR_DIM must strictly match locked constant 24"
        );
        assert_eq!(snap.schema_version, FEATURE_SCHEMA_VERSION);
    }

    #[test]
    fn test_base64_features() {
        let snap = FeatureSnapshot::from_bytes(b"SGVsbG8sIHZ5eXhjcnlwdCE=");
        assert!(snap.mod4);
        assert_eq!(snap.trailing_equals_count, 1);
        assert!(snap.base64_char_ratio > 0.95);
        assert!(snap.is_valid_utf8);
    }

    #[test]
    fn test_vietnamese_detection() {
        let snap = FeatureSnapshot::from_bytes("Xin chào Việt Nam".as_bytes());
        assert!(snap.has_vietnamese_diacritics);
    }

    #[test]
    fn test_vietnamese_uppercase_and_nfd_ios() {

        assert!(FeatureSnapshot::from_bytes("VIỆT NAM".as_bytes()).has_vietnamese_diacritics);
        assert!(FeatureSnapshot::from_bytes("HÀ NỘI".as_bytes()).has_vietnamese_diacritics);
        assert!(FeatureSnapshot::from_bytes("Áo".as_bytes()).has_vietnamese_diacritics);
        assert!(FeatureSnapshot::from_bytes("ĐÀ NẴNG".as_bytes()).has_vietnamese_diacritics);
        assert!(FeatureSnapshot::from_bytes("ƯƠ".as_bytes()).has_vietnamese_diacritics);

        assert!(
            FeatureSnapshot::from_bytes("Vie\u{0323}\u{0302}t Nam".as_bytes())
                .has_vietnamese_diacritics
        );
        assert!(
            FeatureSnapshot::from_bytes("HA\u{0300} NO\u{0323}\u{0302}I".as_bytes())
                .has_vietnamese_diacritics
        );
        assert!(
            FeatureSnapshot::from_bytes("U\u{031B}\u{0301}c".as_bytes()).has_vietnamese_diacritics
        );

        assert!(!FeatureSnapshot::from_bytes(b"Hello World 123").has_vietnamese_diacritics);
        assert!(!FeatureSnapshot::from_bytes("\u{0301}".as_bytes()).has_vietnamese_diacritics);
    }

    #[test]
    fn test_ioc_large_repeated_input_and_edge_cases() {

        let empty = FeatureSnapshot::from_bytes(b"");
        assert_eq!(empty.shannon_entropy, 0.0);
        assert_eq!(empty.bigram_entropy, 0.0);
        assert_eq!(empty.index_of_coincidence, 0.0);

        let one = FeatureSnapshot::from_bytes(b"X");
        assert_eq!(one.shannon_entropy, 0.0);
        assert_eq!(one.bigram_entropy, 0.0);
        assert_eq!(one.index_of_coincidence, 0.0);

        let large_repeat = vec![b'A'; 70_000];
        let snap = FeatureSnapshot::from_bytes(&large_repeat);
        assert!(snap.index_of_coincidence.is_finite());
        assert!((snap.index_of_coincidence - 1.0).abs() < 1e-6);
        assert_eq!(snap.shannon_entropy, 0.0);
        assert_eq!(snap.bigram_entropy, 0.0);
    }

    #[test]
    fn test_bigram_entropy_short_and_long_paths() {

        let short_pat: Vec<u8> = b"ab".iter().copied().cycle().take(201).collect();
        let long_pat: Vec<u8> = b"ab".iter().copied().cycle().take(1001).collect();
        let h_short = compute_bigram_entropy(&short_pat);
        let h_long = compute_bigram_entropy(&long_pat);
        assert!((h_short - 1.0).abs() < 1e-5, "short={h_short}");
        assert!((h_long - 1.0).abs() < 1e-5, "long={h_long}");
    }

    #[test]
    fn test_trailing_equals_ignores_inner_equals() {
        assert_eq!(
            FeatureSnapshot::from_bytes(b"SGVsbG8==  \n").trailing_equals_count,
            2
        );
        assert_eq!(
            FeatureSnapshot::from_bytes(b"abc= =").trailing_equals_count,
            1
        );
        assert_eq!(
            FeatureSnapshot::from_bytes(b"abc= \n ").trailing_equals_count,
            1
        );
    }

    #[test]
    fn test_magic_hint_detection() {
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let snap = FeatureSnapshot::from_bytes(png);
        assert_eq!(snap.magic_hint.as_deref(), Some("png"));

        let b64_json = b"eyJhIjoxfQ==";
        assert_eq!(FeatureSnapshot::from_bytes(b64_json).magic_hint, None);

        let jwt = b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(
            FeatureSnapshot::from_bytes(jwt).magic_hint.as_deref(),
            Some("jwt")
        );
    }
}

