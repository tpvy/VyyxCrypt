#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgebraicClass {

    Deterministic,

    Radix,

    Bijective,

    Keyed,
}

pub fn classify_codec(op: &str) -> AlgebraicClass {
    match op {

        "base64"
        | "base64_url"
        | "base64_nopad"
        | "base64_mime"
        | "base32"
        | "base32_hex"
        | "base32_crockford"
        | "base58_btc"
        | "hex"
        | "base85"
        | "base85_ascii85"
        | "base85_z85"
        | "base62"
        | "base45"
        | "binary_str"
        | "octal_str"
        | "decimal_ascii" => AlgebraicClass::Radix,

        "reverse_bytes"
        | "reverse_chars"
        | "rot13"
        | "rot47"
        | "rot5"
        | "rot18"
        | "atbash"
        | "bit_not" => AlgebraicClass::Bijective,

        "caesar"
        | "caesar_auto"
        | "vigenere"
        | "rail_fence"
        | "affine"
        | "xor_key"
        | "xor_1byte"
        | "xor_single_byte_auto"
        | "xor_repeating_auto"
        | "mock_caesar" => AlgebraicClass::Keyed,

        "gzip"
        | "zlib"
        | "raw_deflate"
        | "jwt_unpack"
        | "json_string_unescape"
        | "json_pretty"
        | "pem_extract_der"
        | "uuencode"
        | "hex_dump_parse"
        | "data_uri_unpack"
        | "url_percent"
        | "url_form"
        | "html_entity"
        | "unicode_escape"
        | "hex_escape"
        | "octal_escape"
        | "quoted_printable"
        | "punycode"
        | "morse"
        | "nato_phonetic"
        | "a1z26"
        | "plain"
        | "unicode_tags"
        | "variation_selectors"
        | "zero_width"
        | "bacon"
        | "polybius"
        | "extract_embedded" => AlgebraicClass::Deterministic,

        _ => AlgebraicClass::Deterministic,
    }
}

#[inline]
pub fn is_self_inverse(op: &str) -> bool {
    matches!(
        op,
        "rot13"
            | "rot47"
            | "rot5"
            | "rot18"
            | "atbash"
            | "reverse_bytes"
            | "reverse_chars"
            | "bit_not"
    )
}

#[inline]
pub fn is_reversal_op(op: &str) -> bool {
    matches!(op, "reverse_bytes" | "reverse_chars")
}

#[inline]
fn is_caesar_op(op: &str) -> bool {
    matches!(op, "caesar" | "caesar_auto")
}

#[inline]
fn is_xor_1byte_op(op: &str) -> bool {
    matches!(op, "xor_1byte" | "xor_single_byte_auto")
}

#[inline]
fn is_alpha_rotation_op(op: &str) -> bool {
    matches!(op, "rot13" | "caesar" | "caesar_auto")
}

#[inline]
fn is_commuting_bijective_segment_member(op: &str) -> bool {
    matches!(classify_codec(op), AlgebraicClass::Bijective)
        || is_caesar_op(op)
        || is_xor_1byte_op(op)
}

pub fn is_canonical_transition(history: &[&str], next_op: &str) -> bool {
    if next_op == "plain" {
        return history.is_empty();
    }

    if let Some(&prev) = history.last() {

        if prev == next_op && is_self_inverse(next_op) {
            return false;
        }
        if is_reversal_op(prev) && is_reversal_op(next_op) {
            return false;
        }

        if (is_caesar_op(prev) && (is_caesar_op(next_op) || next_op == "rot13"))
            || (prev == "rot13" && is_caesar_op(next_op))
        {
            return false;
        }
        if (prev == "rot18" && matches!(next_op, "rot13" | "rot5"))
            || (matches!(prev, "rot13" | "rot5") && next_op == "rot18")
        {
            return false;
        }
        if (is_xor_1byte_op(prev) && (is_xor_1byte_op(next_op) || next_op == "bit_not"))
            || (prev == "bit_not" && is_xor_1byte_op(next_op))
        {
            return false;
        }
        if prev == "xor_repeating_auto"
            && (next_op == "xor_repeating_auto" || is_xor_1byte_op(next_op) || next_op == "bit_not")
        {
            return false;
        }
    }

    if !is_commuting_bijective_segment_member(next_op) {
        return true;
    }

    let seg_start = history
        .iter()
        .rposition(|&op| !is_commuting_bijective_segment_member(op))
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let seg = &history[seg_start..];
    if seg.is_empty() {
        return true;
    }

    if is_reversal_op(next_op) {
        return false;
    }

    let non_rev_ops: Vec<&str> = seg.iter().copied().filter(|&op| !is_reversal_op(op)).collect();

    if next_op == "bit_not" && non_rev_ops.contains(&"bit_not") {
        return false;
    }

    if non_rev_ops.len() >= 3 {
        return false;
    }

    let alpha_digit_start = non_rev_ops
        .iter()
        .rposition(|&op| matches!(op, "rot47" | "bit_not") || is_xor_1byte_op(op))
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let alpha_seg = &non_rev_ops[alpha_digit_start..];

    if !alpha_seg.is_empty() {
        let has_alpha_rot = alpha_seg.iter().any(|&op| is_alpha_rotation_op(op));
        let has_atbash = alpha_seg.contains(&"atbash");
        let has_rot5 = alpha_seg.contains(&"rot5");

        if next_op == "rot5" && has_rot5 {
            return false;
        }
        if (is_alpha_rotation_op(next_op) || next_op == "atbash") && has_rot5 {
            return false;
        }

        if next_op == "rot13" && (has_alpha_rot || has_atbash) {
            return false;
        }
        if is_caesar_op(next_op) && has_alpha_rot {
            return false;
        }
        if next_op == "atbash" && has_atbash {
            return false;
        }
        if next_op == "rot18" && (has_alpha_rot || has_atbash || has_rot5) {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::CodecRegistry;

    #[test]
    fn test_all_60_builtin_codecs_explicitly_classified() {
        let reg = CodecRegistry::global();
        let ids = reg.all_ids();
        assert_eq!(ids.len(), 60, "expected exactly 60 built-in codecs");

        let mut counts = [0usize; 4];
        for id in ids {
            match classify_codec(id) {
                AlgebraicClass::Deterministic => counts[0] += 1,
                AlgebraicClass::Radix => counts[1] += 1,
                AlgebraicClass::Bijective => counts[2] += 1,
                AlgebraicClass::Keyed => counts[3] += 1,
            }
        }
        assert_eq!(counts[0], 27, "Deterministic count");
        assert_eq!(counts[1], 17, "Radix count");
        assert_eq!(counts[2], 8, "Bijective count");
        assert_eq!(counts[3], 8, "Keyed count");
        assert_eq!(counts.iter().sum::<usize>(), 60);
    }

    #[test]
    fn test_self_inverses_and_group_closures_rejected() {
        for inv in ["rot13", "rot47", "rot5", "rot18", "atbash", "reverse_bytes", "bit_not"] {
            assert!(
                !is_canonical_transition(&[inv], inv),
                "consecutive self-inverse {inv} -> {inv} must be rejected"
            );
        }
        assert!(!is_canonical_transition(&["caesar"], "caesar"));
        assert!(!is_canonical_transition(&["caesar"], "rot13"));
        assert!(!is_canonical_transition(&["rot13"], "caesar"));
        assert!(!is_canonical_transition(&["xor_1byte"], "xor_1byte"));
        assert!(!is_canonical_transition(&["xor_1byte"], "bit_not"));
        assert!(!is_canonical_transition(&["bit_not"], "xor_1byte"));
    }

    #[test]
    fn test_bijective_segment_symmetry_breaking_and_reset() {

        assert!(is_canonical_transition(&[], "reverse_bytes"));
        assert!(is_canonical_transition(&["reverse_bytes"], "rot13"));
        assert!(is_canonical_transition(&["reverse_bytes"], "atbash"));
        assert!(is_canonical_transition(&["reverse_bytes"], "rot47"));

        assert!(!is_canonical_transition(&["rot13"], "reverse_bytes"));
        assert!(!is_canonical_transition(&["atbash"], "reverse_bytes"));
        assert!(!is_canonical_transition(&["rot47"], "reverse_bytes"));
        assert!(!is_canonical_transition(&["caesar"], "reverse_bytes"));
        assert!(!is_canonical_transition(&["bit_not"], "reverse_bytes"));
        assert!(!is_canonical_transition(
            &["reverse_bytes", "rot13"],
            "reverse_bytes"
        ));

        assert!(is_canonical_transition(&["rot13"], "atbash"));
        assert!(!is_canonical_transition(&["atbash"], "rot13"));
        assert!(is_canonical_transition(&["caesar"], "atbash"));
        assert!(is_canonical_transition(&["atbash"], "caesar"));
        assert!(!is_canonical_transition(&["atbash", "caesar"], "caesar"));
        assert!(!is_canonical_transition(&["rot13", "atbash"], "rot13"));

        assert!(is_canonical_transition(
            &["rot13", "base64"],
            "reverse_bytes"
        ));
        assert!(is_canonical_transition(
            &["reverse_bytes", "zlib"],
            "reverse_bytes"
        ));
        assert!(is_canonical_transition(&["atbash", "hex"], "rot13"));
    }
}
