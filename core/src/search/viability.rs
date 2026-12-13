use crate::codecs::classic::{has_periodic_xor_highbit_signature, is_ascii_xor_binary};
use crate::codecs::text::scan_invisible_in_bytes;
use crate::scoring::{has_reversed_compression_magic, has_reversed_utf8_signature};
use crate::validators::has_disallowed_control_bytes;

const MAX_VIABILITY_SAMPLE: usize = 4096;
const MAX_PERIODIC_IOC_K: usize = 12;

#[derive(Debug, Clone, PartialEq)]
pub struct ViabilityReport {
    pub viable: bool,
    pub byte_len: usize,
    pub shannon_entropy: f32,

    pub has_bidirectional_magic: bool,

    pub has_radix_alphabet: bool,

    pub max_periodic_ioc: f32,

    pub best_period: Option<usize>,

    pub short_xor_periods: Vec<usize>,

    pub has_escape_or_invisible: bool,

    pub has_printable_utf8: bool,
}

pub fn periodic_ioc(bytes: &[u8], period: usize) -> f32 {
    let sample = &bytes[..bytes.len().min(MAX_VIABILITY_SAMPLE)];
    if period == 0 || sample.len() < period.saturating_mul(2) {
        return 0.0;
    }

    let mut ioc_sum = 0.0f64;
    let mut valid_cols = 0usize;

    for col in 0..period {
        let mut counts = [0u32; 256];
        let mut n = 0u32;
        let mut idx = col;
        while idx < sample.len() {
            counts[sample[idx] as usize] += 1;
            n += 1;
            idx += period;
        }
        if n >= 2 {
            let mut num = 0u64;
            for &c in &counts {
                if c > 1 {
                    let c64 = u64::from(c);
                    num += c64 * (c64 - 1);
                }
            }
            let denom = u64::from(n) * u64::from(n - 1);
            ioc_sum += (num as f64) / (denom as f64);
            valid_cols += 1;
        }
    }

    if valid_cols > 0 {
        (ioc_sum / (valid_cols as f64)).clamp(0.0, 1.0) as f32
    } else {
        0.0
    }
}

fn compute_shannon_entropy_and_high_ratio(bytes: &[u8]) -> (f32, f32) {
    if bytes.is_empty() {
        return (0.0, 0.0);
    }
    let mut counts = [0usize; 256];
    let mut high = 0usize;
    for &b in bytes {
        counts[b as usize] += 1;
        if b >= 0x80 {
            high += 1;
        }
    }
    let n = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            ent -= p * p.log2();
        }
    }
    (ent.clamp(0.0, 8.0) as f32, (high as f64 / n) as f32)
}

fn detect_bidirectional_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }

    if bytes.starts_with(b"\x1f\x8b")
        || (bytes[0] == 0x78
            && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda)
            && ((u16::from(bytes[0]) << 8) | u16::from(bytes[1])).is_multiple_of(31))
        || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"%PDF")
        || bytes.starts_with(b"\xff\xd8\xff")
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
        || bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"SQLite format 3\x00")
        || bytes.starts_with(b"-----BEGIN ")
        || bytes.starts_with(b"eyJ")
        || (bytes.len() >= 4
            && matches!(
                &bytes[0..4],
                b"\xfe\xed\xfa\xce"
                    | b"\xce\xfa\xed\xfe"
                    | b"\xfe\xed\xfa\xcf"
                    | b"\xcf\xfa\xed\xfe"
            ))
    {
        return true;
    }

    let tail = &bytes[bytes.len().saturating_sub(256)..];
    if has_reversed_compression_magic(tail) {
        return true;
    }
    if bytes.ends_with(b"\n\x1a\n\rGNP\x89")
        || bytes.ends_with(b"FDP%")
        || bytes.ends_with(b"\x04\x03KP")
        || bytes.ends_with(b"\x06\x05KP")
        || bytes.ends_with(b"\xff\xd8\xff")
        || bytes.ends_with(b"a78FIG")
        || bytes.ends_with(b"a98FIG")
        || bytes.ends_with(b"FLE\x7f")
        || bytes.ends_with(b"\x003 tamrof etiLQS")
        || (bytes.len() >= 4
            && matches!(
                &bytes[bytes.len() - 4..],
                b"\xce\xfa\xed\xfe"
                    | b"\xfe\xed\xfa\xce"
                    | b"\xcf\xfa\xed\xfe"
                    | b"\xfe\xed\xfa\xcf"
            ))
    {
        return true;
    }

    false
}

fn detect_radix_alphabet(bytes: &[u8]) -> bool {
    let trimmed = bytes.trim_ascii();
    if trimmed.len() < 4 {
        return false;
    }
    if (trimmed.starts_with(b"<~") && trimmed.ends_with(b"~>"))
        || (trimmed.starts_with(b"~>") && trimmed.ends_with(b"<~"))
    {
        return true;
    }

    let sample = &trimmed[..trimmed.len().min(512)];
    if sample.iter().any(|&b| b >= 0x80 || has_disallowed_ctrl_byte(b)) {
        return false;
    }

    if sample
        .iter()
        .all(|&b| matches!(b, b'.' | b'-' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
        && sample.iter().any(|&b| b == b'.' || b == b'-')
    {
        return true;
    }

    if sample
        .iter()
        .all(|&b| b.is_ascii_hexdigit() || b.is_ascii_whitespace() || matches!(b, b':' | b'x' | b'X'))
    {
        return true;
    }

    let non_ws_only_crlf = sample
        .iter()
        .all(|&b| !b.is_ascii_whitespace() || b == b'\r' || b == b'\n');
    if !non_ws_only_crlf {
        return false;
    }

    let all_b64_or_url = sample.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_' | b'\r' | b'\n')
    });
    if all_b64_or_url {
        return true;
    }

    let has_ws = sample.iter().any(|b| b.is_ascii_whitespace());
    if !has_ws {
        let all_rfc1924 = sample
            .iter()
            .all(|&b| crate::scoring::is_rfc1924_base85_byte(b));
        if all_rfc1924 {
            return true;
        }
        let all_z85 = sample.iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'-'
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
        });
        if all_z85 {
            return true;
        }
    }

    false
}

#[inline]
fn has_disallowed_ctrl_byte(b: u8) -> bool {
    b == 0x00 || b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
}

fn detect_escape_or_invisible(bytes: &[u8], is_valid_utf8: bool, no_ctrl: bool) -> bool {
    if !is_valid_utf8 || !no_ctrl {
        return false;
    }
    let sample = &bytes[..bytes.len().min(MAX_VIABILITY_SAMPLE)];

    let mut i = 0usize;
    while i < sample.len() {
        let b = sample[i];
        if b == b'%'
            && i + 2 < sample.len()
            && sample[i + 1].is_ascii_hexdigit()
            && sample[i + 2].is_ascii_hexdigit()
        {
            return true;
        }
        if b == b'\\' && i + 3 < sample.len() {
            let nxt = sample[i + 1];
            if nxt == b'x'
                && sample[i + 2].is_ascii_hexdigit()
                && sample[i + 3].is_ascii_hexdigit()
            {
                return true;
            }
            if nxt == b'u' && (sample[i + 2] == b'{' || sample[i + 2].is_ascii_hexdigit()) {
                return true;
            }
        }
        if b == b'&' && i + 2 < sample.len() {
            let max_ent_end = (i + 12).min(sample.len());
            if let Some(rel_semi) = sample[i + 1..max_ent_end].iter().position(|&c| c == b';') {
                let ent = &sample[i + 1..i + 1 + rel_semi];
                let valid_ent = if let Some(rest) = ent.strip_prefix(b"#x").or_else(|| ent.strip_prefix(b"#X")) {
                    !rest.is_empty() && rest.len() <= 6 && rest.iter().all(|c| c.is_ascii_hexdigit())
                } else if let Some(rest) = ent.strip_prefix(b"#") {
                    !rest.is_empty() && rest.len() <= 7 && rest.iter().all(|c| c.is_ascii_digit())
                } else {
                    (2..=10).contains(&ent.len())
                        && ent[0].is_ascii_alphabetic()
                        && ent.iter().all(|c| c.is_ascii_alphanumeric())
                };
                if valid_ent {
                    return true;
                }
            }
        }
        i += 1;
    }

    if bytes.iter().any(|&b| b >= 0x80) {
        if let Ok((tags, vs, zw)) = scan_invisible_in_bytes(sample, None) {
            if tags || vs || zw {
                return true;
            }
        }
    }

    false
}

fn has_column_const_msb(sample: &[u8], period: usize) -> bool {
    if sample.len() < period * 4 {
        return false;
    }
    for col in 0..period {
        let first = sample[col] & 0x80;
        let mut idx = col + period;
        while idx < sample.len() {
            if (sample[idx] & 0x80) != first {
                return false;
            }
            idx += period;
        }
    }
    true
}

pub fn assess_viability(bytes: &[u8]) -> ViabilityReport {
    let byte_len = bytes.len();
    if byte_len == 0 {
        return ViabilityReport {
            viable: false,
            byte_len: 0,
            shannon_entropy: 0.0,
            has_bidirectional_magic: false,
            has_radix_alphabet: false,
            max_periodic_ioc: 0.0,
            best_period: None,
            short_xor_periods: Vec::new(),
            has_escape_or_invisible: false,
            has_printable_utf8: false,
        };
    }

    let (shannon_entropy, high_bit_ratio) = compute_shannon_entropy_and_high_ratio(bytes);
    let is_valid_utf8 = std::str::from_utf8(bytes).is_ok();
    let no_ctrl = !has_disallowed_control_bytes(bytes);

    let head = &bytes[..byte_len.min(256)];
    let tail = &bytes[byte_len.saturating_sub(256)..];
    let has_printable_utf8 =
        (is_valid_utf8 && no_ctrl) || (!is_valid_utf8 && no_ctrl && has_reversed_utf8_signature(head, tail));

    let has_bidirectional_magic = detect_bidirectional_magic(bytes);
    let has_radix_alphabet = detect_radix_alphabet(bytes);
    let has_escape_or_invisible = detect_escape_or_invisible(bytes, is_valid_utf8, no_ctrl);

    let max_k = MAX_PERIODIC_IOC_K.min(byte_len / 5);
    let mut ioc_by_k = [0.0f32; MAX_PERIODIC_IOC_K + 1];
    let mut max_periodic_ioc = 0.0f32;

    for (k, slot) in ioc_by_k.iter_mut().enumerate().take(max_k + 1).skip(1) {
        let v = periodic_ioc(bytes, k);
        *slot = v;
        if v > max_periodic_ioc {
            max_periodic_ioc = v;
        }
    }

    let best_period = if max_periodic_ioc >= 0.012 && max_k >= 1 {
        let threshold = max_periodic_ioc * 0.85;
        let raw_k = (1..=max_k).find(|&k| ioc_by_k[k] >= threshold).unwrap_or(1);
        let fund_k = (1..raw_k)
            .find(|&d| {
                raw_k.is_multiple_of(d)
                    && ioc_by_k[d] >= 0.045
                    && ioc_by_k[d] >= max_periodic_ioc * 0.72
            })
            .unwrap_or(raw_k);
        Some(fund_k)
    } else {
        None
    };

    let mut short_scored: Vec<(f32, usize)> = Vec::with_capacity(3);
    if byte_len >= 16 {
        let msb_sample = &bytes[..byte_len.min(256)];
        for (k, &cached_ioc) in ioc_by_k.iter().enumerate().take(5).skip(2) {
            if byte_len >= k * 4 {
                let p_ioc = if k <= max_k {
                    cached_ioc
                } else {
                    periodic_ioc(bytes, k)
                };
                let msb_bonus = if has_column_const_msb(msb_sample, k) {
                    0.025
                } else {
                    0.0
                };
                let fund_bonus = if best_period == Some(k) { 0.030 } else { 0.0 };
                short_scored.push((p_ioc + msb_bonus + fund_bonus, k));
            }
        }
        short_scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    }
    let short_xor_periods: Vec<usize> = short_scored.into_iter().map(|(_, k)| k).collect();

    let mut viable = true;
    if byte_len >= 24
        && !has_bidirectional_magic
        && !has_radix_alphabet
        && !has_printable_utf8
        && !has_escape_or_invisible
        && max_periodic_ioc < 0.012
    {
        let max_possible_ent = (byte_len.min(256) as f32).log2();
        let scaled_ent = if max_possible_ent > 0.0 {
            shannon_entropy * (8.0 / max_possible_ent)
        } else {
            0.0
        };
        let high_entropy_noise = shannon_entropy > 7.2
            || (byte_len < 256
                && scaled_ent > 7.45
                && (0.15..=0.85).contains(&high_bit_ratio)
                && !is_ascii_xor_binary(bytes)
                && !has_periodic_xor_highbit_signature(bytes));
        if high_entropy_noise {
            viable = false;
        }
    }

    ViabilityReport {
        viable,
        byte_len,
        shannon_entropy,
        has_bidirectional_magic,
        has_radix_alphabet,
        max_periodic_ioc,
        best_period,
        short_xor_periods,
        has_escape_or_invisible,
        has_printable_utf8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::CodecRegistry;

    #[test]
    fn test_viability_detects_short_xor_periods_2_3_4_and_rejects_high_entropy_prng() {
        let reg = CodecRegistry::global();
        let prose = b"The observatory records every hidden signal across the mountain valley before dawn arrives.";

        for (expected_p, key) in [(2usize, "K2"), (3usize, "VXC"), (4usize, "KEY4")] {
            let xored = reg
                .get("xor_key")
                .unwrap()
                .encode(prose, Some(&serde_json::json!({ "key": key })))
                .unwrap();
            let rep = assess_viability(&xored);
            assert!(rep.viable, "XOR period {expected_p} must remain viable");
            assert!(
                rep.max_periodic_ioc >= 0.050,
                "expected high periodic IoC for period {expected_p}, got {}",
                rep.max_periodic_ioc
            );
            assert_eq!(
                rep.best_period,
                Some(expected_p),
                "expected fundamental best_period={expected_p}, got {:?}",
                rep.best_period
            );
            assert_eq!(rep.short_xor_periods.first().copied(), Some(expected_p));
        }

        let mut state: u64 = 0xD1B5_4A32_D192_ED03;
        let mut prng_noise = Vec::with_capacity(512);
        for _ in 0..512 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            prng_noise.push((val >> 56) as u8);
        }
        let noise_rep = assess_viability(&prng_noise);
        assert!(
            noise_rep.shannon_entropy > 7.2,
            "expected entropy > 7.2, got {}",
            noise_rep.shannon_entropy
        );
        assert!(
            noise_rep.max_periodic_ioc < 0.012,
            "expected max_periodic_ioc < 0.012, got {}",
            noise_rep.max_periodic_ioc
        );
        assert!(!noise_rep.has_bidirectional_magic);
        assert!(!noise_rep.has_radix_alphabet);
        assert!(!noise_rep.has_printable_utf8);
        assert!(!noise_rep.has_escape_or_invisible);
        assert!(
            !noise_rep.viable,
            "high-entropy PRNG noise must return viable = false"
        );

        let z = reg.get("zlib").unwrap().encode(prose, None).unwrap();
        let rev_z = reg.get("reverse_bytes").unwrap().encode(&z, None).unwrap();
        let rev_rep = assess_viability(&rev_z);
        assert!(rev_rep.has_bidirectional_magic);
        assert!(rev_rep.viable);
    }
}
