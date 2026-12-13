use base64::Engine;

use crate::budget::Budget;
use crate::codecs::{Codec, DecodeOutput};
use crate::features::FeatureSnapshot;

const INVALID: u8 = 0xFF;

const BASE32_STD_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const BASE32_CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const BASE58_BTC_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE62_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE45_ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

const BASE85_RFC1924_ALPHABET: &[u8; 85] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
const BASE85_Z85_ALPHABET: &[u8; 85] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";

const fn make_ascii_table<const N: usize>(alphabet: &[u8; N]) -> [u8; 128] {
    let mut table = [INVALID; 128];
    let mut i = 0;
    while i < N {
        table[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    table
}

const BASE58_BTC_TABLE: [u8; 128] = make_ascii_table(BASE58_BTC_ALPHABET);
const BASE62_TABLE: [u8; 128] = make_ascii_table(BASE62_ALPHABET);
const BASE45_TABLE: [u8; 128] = make_ascii_table(BASE45_ALPHABET);
const BASE85_RFC1924_TABLE: [u8; 128] = make_ascii_table(BASE85_RFC1924_ALPHABET);
const BASE85_Z85_TABLE: [u8; 128] = make_ascii_table(BASE85_Z85_ALPHABET);

#[inline]
fn lookup_ascii(table: &[u8; 128], b: u8) -> Option<u8> {
    if b < 128 {
        let v = table[b as usize];
        if v != INVALID {
            return Some(v);
        }
    }
    None
}

#[inline]
fn param_bool(params: Option<&serde_json::Value>, key: &str) -> bool {
    params
        .and_then(|p| p.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

#[inline]
fn param_str<'a>(params: Option<&'a serde_json::Value>, key: &str) -> Option<&'a str> {
    params.and_then(|p| p.get(key)).and_then(|v| v.as_str())
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn base32_std_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a'),
        b'2'..=b'7' => Some(b - b'2' + 26),
        _ => None,
    }
}

#[inline]
fn base32_hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'V' => Some(b - b'A' + 10),
        b'a'..=b'v' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[inline]
fn base32_crockford_val(b: u8) -> Option<u8> {
    match b {
        b'0' | b'O' | b'o' => Some(0),
        b'1' | b'I' | b'i' | b'L' | b'l' => Some(1),
        b'2'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(b - b'A' + 10),
        b'a'..=b'h' => Some(b - b'a' + 10),
        b'J' | b'j' => Some(18),
        b'K' | b'k' => Some(19),
        b'M' | b'm' => Some(20),
        b'N' | b'n' => Some(21),
        b'P'..=b'T' => Some(b - b'P' + 22),
        b'p'..=b't' => Some(b - b'p' + 22),
        b'V'..=b'Z' => Some(b - b'V' + 27),
        b'v'..=b'z' => Some(b - b'v' + 27),
        _ => None,
    }
}

pub fn all_codecs() -> Vec<Box<dyn Codec>> {
    vec![
        Box::new(Base64Codec),
        Box::new(Base64UrlCodec),
        Box::new(Base64NoPadCodec),
        Box::new(Base64MimeCodec),
        Box::new(Base32Codec),
        Box::new(Base32HexCodec),
        Box::new(Base32CrockfordCodec),
        Box::new(Base58BtcCodec),
        Box::new(HexCodec),
        Box::new(Base85Codec),
        Box::new(Base85Ascii85Codec),
        Box::new(Base85Z85Codec),
        Box::new(Base62Codec),
        Box::new(Base45Codec),
        Box::new(BinaryStrCodec),
        Box::new(OctalStrCodec),
        Box::new(DecimalAsciiCodec),
    ]
}

fn encode_base32_alphabet(input: &[u8], alphabet: &[u8; 32], padded: bool) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let full_blocks = input.len() / 5;
    let rem = input.len() % 5;
    let cap = if padded {
        input.len().div_ceil(5).saturating_mul(8)
    } else {
        let rem_chars = match rem {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 0,
        };
        full_blocks.saturating_mul(8).saturating_add(rem_chars)
    };
    let mut out = Vec::with_capacity(cap);

    for chunk in input.chunks(5) {
        let mut val: u64 = 0;
        for (i, &b) in chunk.iter().enumerate() {
            val |= (b as u64) << (32 - 8 * i);
        }
        let data_chars = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for k in 0..data_chars {
            let idx = ((val >> (35 - 5 * k)) & 0x1F) as usize;
            out.push(alphabet[idx]);
        }
        if padded {
            out.extend(std::iter::repeat_n(b'=', 8 - data_chars));
        }
    }
    out
}

fn base32_rem_info(rem: usize) -> Option<(usize, u8)> {

    match rem {
        0 => Some((0, 0x00)),
        2 => Some((1, 0x03)),
        4 => Some((2, 0x0F)),
        5 => Some((3, 0x01)),
        7 => Some((4, 0x07)),
        _ => None,
    }
}

#[inline]
fn max_b64_clean_len(budget: &Budget) -> usize {
    budget
        .max_output_bytes
        .div_ceil(3)
        .saturating_mul(4)
        .saturating_add(4)
}

#[inline]
fn max_b32_clean_len(budget: &Budget) -> usize {
    budget
        .max_output_bytes
        .div_ceil(5)
        .saturating_mul(8)
        .saturating_add(8)
}

fn strip_mime_linebreaks<'a>(
    trimmed: &'a [u8],
    max_cleaned_len: usize,
    budget: &Budget,
) -> Result<std::borrow::Cow<'a, [u8]>, String> {
    if !trimmed.contains(&b'\r') && !trimmed.contains(&b'\n') {
        return Ok(std::borrow::Cow::Borrowed(trimmed));
    }

    let mut clean_len = 0usize;
    for (i, &b) in trimmed.iter().enumerate() {
        if i & 4095 == 0 {
            budget.check_timeout()?;
        }
        if b != b'\r' && b != b'\n' {
            clean_len += 1;
        }
    }
    if clean_len > max_cleaned_len {
        return Err(format!(
            "Budget output limit exceeded: cleaned length {clean_len} > {max_cleaned_len}"
        ));
    }

    let mut out = Vec::with_capacity(clean_len);
    for (i, &b) in trimmed.iter().enumerate() {
        if i & 4095 == 0 {
            budget.check_timeout()?;
        }
        if b != b'\r' && b != b'\n' {
            out.push(b);
        }
    }
    Ok(std::borrow::Cow::Owned(out))
}

fn decode_base32_rfc4648(
    input: &[u8],
    lookup: fn(u8) -> Option<u8>,
    label: &str,
    budget: &Budget,
) -> Result<DecodeOutput, String> {
    budget.check_timeout()?;
    if input.is_empty() {
        return Ok(DecodeOutput::plain(Vec::new()));
    }
    let trimmed = input.trim_ascii();
    if trimmed.is_empty() {
        return Err(format!("{label}: input contains only whitespace"));
    }
    let cleaned_cow = strip_mime_linebreaks(trimmed, max_b32_clean_len(budget), budget)?;
    let cleaned = cleaned_cow.as_ref();

    let data = if cleaned.contains(&b'=') {
        if !cleaned.len().is_multiple_of(8) {
            return Err(format!(
                "{label}: padded length {} is not a multiple of 8",
                cleaned.len()
            ));
        }
        let pad_count = cleaned.iter().rev().take_while(|&&b| b == b'=').count();
        if !matches!(pad_count, 1 | 3 | 4 | 6) {
            return Err(format!("{label}: invalid padding count {pad_count}"));
        }
        &cleaned[..cleaned.len() - pad_count]
    } else {
        cleaned
    };

    let full = data.len() / 8;
    let rem = data.len() % 8;
    let (rem_bytes, unused_mask) = base32_rem_info(rem)
        .ok_or_else(|| format!("{label}: invalid data length {} (rem {rem})", data.len()))?;

    let exact_len = full.saturating_mul(5).saturating_add(rem_bytes);
    budget.check_output_limit(exact_len)?;

    let mut out = Vec::with_capacity(exact_len);
    for (block_idx, chunk) in data[..full * 8].chunks_exact(8).enumerate() {
        if block_idx & 511 == 0 {
            budget.check_timeout()?;
        }
        let mut val: u64 = 0;
        for &b in chunk {
            let v = lookup(b).ok_or_else(|| format!("{label}: invalid character 0x{b:02x}"))?;
            val = (val << 5) | (v as u64);
        }
        out.push((val >> 32) as u8);
        out.push((val >> 24) as u8);
        out.push((val >> 16) as u8);
        out.push((val >> 8) as u8);
        out.push(val as u8);
    }

    if rem > 0 {
        let tail = &data[full * 8..];
        let mut val: u64 = 0;
        let mut last_v: u8 = 0;
        for (k, &b) in tail.iter().enumerate() {
            let v = lookup(b).ok_or_else(|| format!("{label}: invalid character 0x{b:02x}"))?;
            val |= (v as u64) << (35 - 5 * k);
            last_v = v;
        }
        if (last_v & unused_mask) != 0 {
            return Err(format!("{label}: non-zero trailing unused bits"));
        }
        for i in 0..rem_bytes {
            out.push(((val >> (32 - 8 * i)) & 0xFF) as u8);
        }
    }

    budget.check_output_limit(out.len())?;
    Ok(DecodeOutput::plain(out))
}

fn encode_big_base(input: &[u8], alphabet: &[u8], zero_char: u8, ratio_per_100: usize) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let base = alphabet.len() as u32;
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    let rest = &input[leading_zeros..];
    let mut digits = Vec::with_capacity((rest.len().saturating_mul(ratio_per_100) / 100) + 1);

    for &byte in rest {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % base) as u8;
            carry /= base;
        }
        while carry > 0 {
            digits.push((carry % base) as u8);
            carry /= base;
        }
    }

    let mut out = Vec::with_capacity(leading_zeros.saturating_add(digits.len()));
    out.resize(leading_zeros, zero_char);
    for &d in digits.iter().rev() {
        out.push(alphabet[d as usize]);
    }
    out
}

struct BigBaseSpec {
    table: &'static [u8; 128],
    base: u32,
    zero_char: u8,
    min_ratio_per_1000: usize,
    est_ratio_per_1000: usize,
    label: &'static str,
}

const BASE58_BTC_SPEC: BigBaseSpec = BigBaseSpec {
    table: &BASE58_BTC_TABLE,
    base: 58,
    zero_char: b'1',
    min_ratio_per_1000: 732,
    est_ratio_per_1000: 733,
    label: "Base58",
};

const BASE62_SPEC: BigBaseSpec = BigBaseSpec {
    table: &BASE62_TABLE,
    base: 62,
    zero_char: b'0',
    min_ratio_per_1000: 744,
    est_ratio_per_1000: 745,
    label: "Base62",
};

fn decode_big_base(
    input: &[u8],
    spec: &BigBaseSpec,
    budget: &Budget,
) -> Result<DecodeOutput, String> {
    budget.check_timeout()?;
    if input.is_empty() {
        return Ok(DecodeOutput::plain(Vec::new()));
    }
    let trimmed = input.trim_ascii();
    if trimmed.is_empty() {
        return Err(format!("{}: input contains only whitespace", spec.label));
    }

    let leading_zeros = trimmed.iter().take_while(|&&b| b == spec.zero_char).count();
    budget.check_output_limit(leading_zeros)?;

    let rest = &trimmed[leading_zeros..];

    let min_rest_bytes = rest
        .len()
        .saturating_sub(1)
        .saturating_mul(spec.min_ratio_per_1000)
        / 1000;
    if leading_zeros.saturating_add(min_rest_bytes) > budget.max_output_bytes {
        return Err(format!(
            "Budget output limit exceeded: estimated > {} bytes",
            budget.max_output_bytes
        ));
    }

    let est_rest = (rest.len().saturating_mul(spec.est_ratio_per_1000) / 1000).saturating_add(1);
    let cap = est_rest.min(
        budget
            .max_output_bytes
            .saturating_sub(leading_zeros)
            .saturating_add(1),
    );
    let mut bytes = Vec::with_capacity(cap);

    for (i, &ch) in rest.iter().enumerate() {
        if i & 63 == 0 || bytes.len() > 1024 {
            budget.check_timeout()?;
        }
        let val = lookup_ascii(spec.table, ch)
            .ok_or_else(|| format!("{}: invalid character 0x{ch:02x}", spec.label))?;
        let mut carry = val as u32;
        for b in &mut bytes {
            carry += (*b as u32) * spec.base;
            *b = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xFF) as u8);
            carry >>= 8;
            budget.check_output_limit(leading_zeros.saturating_add(bytes.len()))?;
        }
    }

    let total_len = leading_zeros.saturating_add(bytes.len());
    budget.check_output_limit(total_len)?;

    let mut out = Vec::with_capacity(total_len);
    out.resize(leading_zeros, 0u8);
    out.extend(bytes.iter().rev().copied());
    Ok(DecodeOutput::plain(out))
}

fn encode_base85_table(input: &[u8], alphabet: &[u8; 85]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let full = input.len() / 4;
    let rem = input.len() % 4;
    let out_len = full
        .saturating_mul(5)
        .saturating_add(if rem > 0 { rem + 1 } else { 0 });
    let mut out = Vec::with_capacity(out_len);

    for chunk in input.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        let mut val = u32::from_be_bytes(buf);
        let mut digits = [0u8; 5];
        for d in digits.iter_mut().rev() {
            *d = alphabet[(val % 85) as usize];
            val /= 85;
        }
        out.extend_from_slice(&digits[..chunk.len() + 1]);
    }
    out
}

fn decode_base85_table(
    input: &[u8],
    table: &[u8; 128],
    label: &str,
    budget: &Budget,
) -> Result<DecodeOutput, String> {
    budget.check_timeout()?;
    if input.is_empty() {
        return Ok(DecodeOutput::plain(Vec::new()));
    }
    let trimmed = input.trim_ascii();
    if trimmed.is_empty() {
        return Err(format!("{label}: input contains only whitespace"));
    }

    let rem = trimmed.len() % 5;
    if rem == 1 {
        return Err(format!(
            "{label}: invalid length {} (len % 5 == 1)",
            trimmed.len()
        ));
    }

    let full = trimmed.len() / 5;
    let exact_len = full
        .saturating_mul(4)
        .saturating_add(if rem > 0 { rem - 1 } else { 0 });
    budget.check_output_limit(exact_len)?;

    let mut out = Vec::with_capacity(exact_len);
    for (idx, chunk) in trimmed[..full * 5].chunks_exact(5).enumerate() {
        if idx & 1023 == 0 {
            budget.check_timeout()?;
        }
        let mut val: u64 = 0;
        for &b in chunk {
            let d = lookup_ascii(table, b)
                .ok_or_else(|| format!("{label}: invalid character 0x{b:02x}"))?;
            val = val * 85 + d as u64;
        }
        if val > u32::MAX as u64 {
            return Err(format!("{label}: 5-char block overflows u32 ({val})"));
        }
        out.extend_from_slice(&(val as u32).to_be_bytes());
    }

    if rem > 0 {
        let tail = &trimmed[full * 5..];
        let mut val: u64 = 0;
        for &b in tail {
            let d = lookup_ascii(table, b)
                .ok_or_else(|| format!("{label}: invalid character 0x{b:02x}"))?;
            val = val * 85 + d as u64;
        }
        for _ in rem..5 {
            val = val * 85 + 84;
        }
        if val > u32::MAX as u64 {
            return Err(format!("{label}: trailing block overflows u32 ({val})"));
        }
        let bytes = (val as u32).to_be_bytes();
        out.extend_from_slice(&bytes[..rem - 1]);
    }

    budget.check_output_limit(out.len())?;
    Ok(DecodeOutput::plain(out))
}

pub struct Base64Codec;

impl Codec for Base64Codec {
    fn id(&self) -> &'static str {
        "base64"
    }

    fn name(&self) -> &'static str {
        "Standard Base64"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        if v.trimmed_len == 0 || v.trailing_equals_count > 2 {
            return false;
        }
        if v.inner_ws_count == 0 {
            v.mod4 && v.base64_char_ratio >= 0.90
        } else {
            v.is_mime_multiline_ws
                && v.non_ws_len >= 4
                && v.non_ws_len.is_multiple_of(4)
                && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.98
        }
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("Base64 input contains only whitespace".to_string());
        }
        let cleaned_cow = strip_mime_linebreaks(trimmed, max_b64_clean_len(budget), budget)?;
        let cleaned = cleaned_cow.as_ref();
        if !cleaned.len().is_multiple_of(4) {
            return Err(format!(
                "Base64 length {} is not a multiple of 4",
                cleaned.len()
            ));
        }

        let pad = if cleaned.ends_with(b"==") {
            2
        } else if cleaned.ends_with(b"=") {
            1
        } else {
            0
        };
        let exact_len = (cleaned.len() / 4).saturating_mul(3).saturating_sub(pad);
        budget.check_output_limit(exact_len)?;

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .map_err(|e| format!("Base64 decode error: {e}"))?;

        budget.check_output_limit(decoded.len())?;
        Ok(DecodeOutput::plain(decoded))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(base64::engine::general_purpose::STANDARD
            .encode(input)
            .into_bytes())
    }
}

pub struct Base64UrlCodec;

impl Codec for Base64UrlCodec {
    fn id(&self) -> &'static str {
        "base64_url"
    }

    fn name(&self) -> &'static str {
        "URL-Safe Base64"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        if v.trimmed_len < 2
            || v.trailing_equals_count > 2
            || v.head.iter().any(|&b| b == b'+' || b == b'/')
        {
            return false;
        }
        if v.inner_ws_count == 0 {
            v.trimmed_len % 4 != 1 && v.base64_char_ratio >= 0.90
        } else {
            v.is_mime_multiline_ws
                && v.non_ws_len >= 2
                && v.non_ws_len % 4 != 1
                && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.98
        }
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("Base64URL input contains only whitespace".to_string());
        }
        let cleaned_cow = strip_mime_linebreaks(trimmed, max_b64_clean_len(budget), budget)?;
        let cleaned = cleaned_cow.as_ref();

        let has_pad = cleaned.contains(&b'=');
        let exact_len = if has_pad {
            if !cleaned.len().is_multiple_of(4) {
                return Err(format!(
                    "Padded Base64URL length {} is not a multiple of 4",
                    cleaned.len()
                ));
            }
            let pad = if cleaned.ends_with(b"==") {
                2
            } else if cleaned.ends_with(b"=") {
                1
            } else {
                0
            };
            (cleaned.len() / 4).saturating_mul(3).saturating_sub(pad)
        } else {
            let rem = cleaned.len() % 4;
            if rem == 1 {
                return Err(format!(
                    "Invalid Base64URL length {} (len % 4 == 1)",
                    cleaned.len()
                ));
            }
            let extra = match rem {
                2 => 1,
                3 => 2,
                _ => 0,
            };
            (cleaned.len() / 4).saturating_mul(3).saturating_add(extra)
        };
        budget.check_output_limit(exact_len)?;

        let decoded = if has_pad {
            base64::engine::general_purpose::URL_SAFE.decode(cleaned)
        } else {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned)
        }
        .map_err(|e| format!("Base64URL decode error: {e}"))?;

        budget.check_output_limit(decoded.len())?;
        Ok(DecodeOutput::plain(decoded))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let encoded = if param_bool(params, "nopad") {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(input)
        } else {
            base64::engine::general_purpose::URL_SAFE.encode(input)
        };
        Ok(encoded.into_bytes())
    }
}

pub struct Base64NoPadCodec;

impl Codec for Base64NoPadCodec {
    fn id(&self) -> &'static str {
        "base64_nopad"
    }

    fn name(&self) -> &'static str {
        "Base64 (No Padding)"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        if v.trimmed_len < 2
            || v.trailing_equals_count != 0
            || v.head.iter().any(|&b| matches!(b, b'=' | b'-' | b'_'))
        {
            return false;
        }
        if v.inner_ws_count == 0 {
            v.trimmed_len % 4 != 1 && v.base64_char_ratio >= 0.90
        } else {
            v.is_mime_multiline_ws
                && v.non_ws_len >= 2
                && v.non_ws_len % 4 != 1
                && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.98
        }
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("Base64 (no-pad) input contains only whitespace".to_string());
        }
        let cleaned_cow = strip_mime_linebreaks(trimmed, max_b64_clean_len(budget), budget)?;
        let cleaned = cleaned_cow.as_ref();
        if cleaned.contains(&b'=') {
            return Err("Base64 (no-pad) does not allow '=' padding".to_string());
        }

        let rem = cleaned.len() % 4;
        if rem == 1 {
            return Err(format!(
                "Invalid Base64 (no-pad) length {} (len % 4 == 1)",
                cleaned.len()
            ));
        }
        let extra = match rem {
            2 => 1,
            3 => 2,
            _ => 0,
        };
        let exact_len = (cleaned.len() / 4).saturating_mul(3).saturating_add(extra);
        budget.check_output_limit(exact_len)?;

        let decoded = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(cleaned)
            .map_err(|e| format!("Base64 (no-pad) decode error: {e}"))?;

        budget.check_output_limit(decoded.len())?;
        Ok(DecodeOutput::plain(decoded))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(base64::engine::general_purpose::STANDARD_NO_PAD
            .encode(input)
            .into_bytes())
    }
}

pub struct Base64MimeCodec;

impl Codec for Base64MimeCodec {
    fn id(&self) -> &'static str {
        "base64_mime"
    }

    fn name(&self) -> &'static str {
        "MIME Base64"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 4
            && features.base64_char_ratio >= 0.70
            && (features.base64_char_ratio + features.whitespace_ratio) >= 0.99
            && features.trailing_equals_count <= 2
            && !features.head_bytes[..features.head_len]
                .iter()
                .any(|&b| b == b'-' || b == b'_')
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let mut clean_len = 0usize;
        let mut last2 = 0u8;
        let mut last1 = 0u8;
        for (i, &b) in input.iter().enumerate() {
            if i & 4095 == 0 {
                budget.check_timeout()?;
            }
            if !b.is_ascii_whitespace() {
                clean_len += 1;
                last2 = last1;
                last1 = b;
            }
        }
        if clean_len == 0 {
            return Err("MIME Base64 input contains only whitespace".to_string());
        }
        if !clean_len.is_multiple_of(4) {
            return Err(format!(
                "MIME Base64 cleaned length {clean_len} is not a multiple of 4"
            ));
        }

        let pad = if last1 == b'=' && last2 == b'=' {
            2
        } else if last1 == b'=' {
            1
        } else {
            0
        };
        let exact_len = (clean_len / 4).saturating_mul(3).saturating_sub(pad);
        budget.check_output_limit(exact_len)?;

        let mut cleaned = Vec::with_capacity(clean_len);
        for (i, &b) in input.iter().enumerate() {
            if i & 4095 == 0 {
                budget.check_timeout()?;
            }
            if !b.is_ascii_whitespace() {
                cleaned.push(b);
            }
        }

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .map_err(|e| format!("MIME Base64 decode error: {e}"))?;

        budget.check_output_limit(decoded.len())?;
        Ok(DecodeOutput::plain(decoded))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let raw = base64::engine::general_purpose::STANDARD.encode(input);
        let raw_bytes = raw.as_bytes();
        let line_breaks = raw_bytes.len().saturating_sub(1) / 76;
        let mut out = Vec::with_capacity(raw_bytes.len().saturating_add(line_breaks * 2));
        for (idx, chunk) in raw_bytes.chunks(76).enumerate() {
            if idx > 0 {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }
}

pub struct Base32Codec;

impl Codec for Base32Codec {
    fn id(&self) -> &'static str {
        "base32"
    }

    fn name(&self) -> &'static str {
        "Standard Base32"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        if v.trimmed_len < 2 || !matches!(v.trailing_equals_count, 0 | 1 | 3 | 4 | 6) {
            return false;
        }
        if v.inner_ws_count == 0 {
            matches!(v.trimmed_len % 8, 0 | 2 | 4 | 5 | 7)
                && v.base32_char_ratio >= 0.90
                && (v.trailing_equals_count == 0 || v.mod8)
        } else {
            v.is_mime_multiline_ws
                && matches!(v.non_ws_len % 8, 0 | 2 | 4 | 5 | 7)
                && (v.base32_char_ratio + v.inner_ws_ratio) >= 0.98
                && (v.trailing_equals_count == 0 || v.non_ws_len.is_multiple_of(8))
        }
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        decode_base32_rfc4648(input, base32_std_val, "Base32", budget)
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(encode_base32_alphabet(input, BASE32_STD_ALPHABET, true))
    }
}

pub struct Base32HexCodec;

impl Codec for Base32HexCodec {
    fn id(&self) -> &'static str {
        "base32_hex"
    }

    fn name(&self) -> &'static str {
        "Base32 Extended Hex"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {

        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        if v.trimmed_len < 2
            || !matches!(v.trailing_equals_count, 0 | 1 | 3 | 4 | 6)
            || v.head.iter().any(|&b| {
                matches!(
                    b,
                    b'W'..=b'Z' | b'w'..=b'z' | b'+' | b'/' | b'-' | b'_'
                )
            })
        {
            return false;
        }
        if v.inner_ws_count == 0 {
            matches!(v.trimmed_len % 8, 0 | 2 | 4 | 5 | 7)
                && v.base64_char_ratio >= 0.90
                && (v.trailing_equals_count == 0 || v.mod8)
        } else {
            v.is_mime_multiline_ws
                && matches!(v.non_ws_len % 8, 0 | 2 | 4 | 5 | 7)
                && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.98
                && (v.trailing_equals_count == 0 || v.non_ws_len.is_multiple_of(8))
        }
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        decode_base32_rfc4648(input, base32_hex_val, "Base32Hex", budget)
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(encode_base32_alphabet(input, BASE32_HEX_ALPHABET, true))
    }
}

pub struct Base32CrockfordCodec;

impl Codec for Base32CrockfordCodec {
    fn id(&self) -> &'static str {
        "base32_crockford"
    }

    fn name(&self) -> &'static str {
        "Crockford Base32"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        v.trimmed_len >= 2
            && v.base64_char_ratio >= 0.70
            && (v.base64_char_ratio + v.inner_ws_ratio) >= 0.99
            && v.trailing_equals_count == 0
            && !v.head
                .iter()
                .any(|&b| matches!(b, b'U' | b'u' | b'=' | b'+' | b'/' | b'_'))
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let mut data_count = 0usize;
        for (i, &b) in input.iter().enumerate() {
            if i & 4095 == 0 {
                budget.check_timeout()?;
            }
            if !b.is_ascii_whitespace() && b != b'-' {
                data_count += 1;
            }
        }
        if data_count == 0 {
            return Err("Crockford Base32: input contains no data characters".to_string());
        }

        let full = data_count / 8;
        let rem = data_count % 8;
        let (rem_bytes, unused_mask) = base32_rem_info(rem).ok_or_else(|| {
            format!("Crockford Base32: invalid data length {data_count} (rem {rem})")
        })?;
        let exact_len = full.saturating_mul(5).saturating_add(rem_bytes);
        budget.check_output_limit(exact_len)?;

        let mut out = Vec::with_capacity(exact_len);
        let mut buf = [0u8; 8];
        let mut buf_len = 0usize;

        for (i, &b) in input.iter().enumerate() {
            if i & 4095 == 0 {
                budget.check_timeout()?;
            }
            if b.is_ascii_whitespace() || b == b'-' {
                continue;
            }
            let v = base32_crockford_val(b)
                .ok_or_else(|| format!("Crockford Base32: invalid character 0x{b:02x}"))?;
            buf[buf_len] = v;
            buf_len += 1;

            if buf_len == 8 {
                let mut val: u64 = 0;
                for &sym in &buf {
                    val = (val << 5) | (sym as u64);
                }
                out.push((val >> 32) as u8);
                out.push((val >> 24) as u8);
                out.push((val >> 16) as u8);
                out.push((val >> 8) as u8);
                out.push(val as u8);
                buf_len = 0;
            }
        }

        if buf_len > 0 {
            if (buf[buf_len - 1] & unused_mask) != 0 {
                return Err("Crockford Base32: non-zero trailing unused bits".to_string());
            }
            let mut val: u64 = 0;
            for (k, &sym) in buf[..buf_len].iter().enumerate() {
                val |= (sym as u64) << (35 - 5 * k);
            }
            for i in 0..rem_bytes {
                out.push(((val >> (32 - 8 * i)) & 0xFF) as u8);
            }
        }

        budget.check_output_limit(out.len())?;
        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(encode_base32_alphabet(
            input,
            BASE32_CROCKFORD_ALPHABET,
            false,
        ))
    }
}

pub struct Base58BtcCodec;

impl Codec for Base58BtcCodec {
    fn id(&self) -> &'static str {
        "base58_btc"
    }

    fn name(&self) -> &'static str {
        "Bitcoin Base58"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        v.trimmed_len > 0
            && v.base64_char_ratio >= 0.90
            && v.trailing_equals_count == 0
            && !v.head.iter().any(|&b| {
                matches!(
                    b,
                    b'0' | b'O' | b'I' | b'l' | b'+' | b'/' | b'-' | b'_' | b'='
                )
            })
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        decode_big_base(input, &BASE58_BTC_SPEC, budget)
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(encode_big_base(input, BASE58_BTC_ALPHABET, b'1', 138))
    }
}

pub struct HexCodec;

impl HexCodec {
    fn decode_hex_pair(token: &[u8]) -> Result<u8, String> {
        let body = token
            .strip_prefix(b"0x")
            .or_else(|| token.strip_prefix(b"0X"))
            .unwrap_or(token);
        if body.len() != 2 {
            return Err(format!(
                "Hex token must be 2 hex digits (got length {})",
                body.len()
            ));
        }
        let hi = hex_nibble(body[0])
            .ok_or_else(|| format!("Invalid hex character 0x{:02x}", body[0]))?;
        let lo = hex_nibble(body[1])
            .ok_or_else(|| format!("Invalid hex character 0x{:02x}", body[1]))?;
        Ok((hi << 4) | lo)
    }
}

impl Codec for HexCodec {
    fn id(&self) -> &'static str {
        "hex"
    }

    fn name(&self) -> &'static str {
        "Hexadecimal"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len < 2 || !features.is_valid_utf8 {
            return false;
        }
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        if v.trimmed_len < 2 {
            return false;
        }
        let contiguous_or_spaced =
            v.hex_char_ratio >= 0.65 && (v.hex_char_ratio + v.inner_ws_ratio) >= 0.99;
        let colon_sep = v.hex_char_ratio >= 0.65
            && v.printable_ascii_ratio >= 0.95
            && v.head.len() >= 5
            && v.head[2] == b':';
        let has_0x = v.head.len() >= 4
            && v.head[0] == b'0'
            && (v.head[1] == b'x' || v.head[1] == b'X')
            && v.hex_char_ratio >= 0.40
            && (v.printable_ascii_ratio + v.inner_ws_ratio) >= 0.99;
        contiguous_or_spaced || colon_sep || has_0x
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("Hex input contains only whitespace".to_string());
        }

        let has_colon = trimmed.contains(&b':');
        let has_ws = trimmed.iter().any(|b| b.is_ascii_whitespace());

        if has_colon && has_ws {
            return Err("Hex input mixes ':' and whitespace separators".to_string());
        }

        if has_colon {
            let cap = (trimmed.len() / 3)
                .saturating_add(1)
                .min(budget.max_output_bytes);
            let mut out = Vec::with_capacity(cap);
            for (i, token) in trimmed.split(|&b| b == b':').enumerate() {
                if i & 1023 == 0 {
                    budget.check_timeout()?;
                }
                let byte = Self::decode_hex_pair(token)?;
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(byte);
            }
            return Ok(DecodeOutput::plain(out));
        }

        if has_ws {
            let cap = (trimmed.len() / 3)
                .saturating_add(1)
                .min(budget.max_output_bytes);
            let mut out = Vec::with_capacity(cap);
            for (i, token) in trimmed
                .split(|b| b.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .enumerate()
            {
                if i & 1023 == 0 {
                    budget.check_timeout()?;
                }
                let byte = Self::decode_hex_pair(token)?;
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(byte);
            }
            return Ok(DecodeOutput::plain(out));
        }

        let body = trimmed
            .strip_prefix(b"0x")
            .or_else(|| trimmed.strip_prefix(b"0X"))
            .unwrap_or(trimmed);
        if body.is_empty() {
            return Err("Hex input is empty after 0x prefix".to_string());
        }
        if !body.len().is_multiple_of(2) {
            return Err(format!("Odd-length hex string ({})", body.len()));
        }

        let exact_len = body.len() / 2;
        budget.check_output_limit(exact_len)?;

        let mut out = Vec::with_capacity(exact_len);
        for (i, pair) in body.chunks_exact(2).enumerate() {
            if i & 2047 == 0 {
                budget.check_timeout()?;
            }
            let hi = hex_nibble(pair[0])
                .ok_or_else(|| format!("Invalid hex character 0x{:02x}", pair[0]))?;
            let lo = hex_nibble(pair[1])
                .ok_or_else(|| format!("Invalid hex character 0x{:02x}", pair[1]))?;
            out.push((hi << 4) | lo);
        }

        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let upper = param_bool(params, "upper");
        let sep: &[u8] = if let Some(s) = param_str(params, "sep") {
            s.as_bytes()
        } else if param_bool(params, "spaced") {
            b" "
        } else {
            b""
        };
        let table = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };

        let cap = input
            .len()
            .saturating_mul(2)
            .saturating_add(input.len().saturating_sub(1).saturating_mul(sep.len()));
        let mut out = Vec::with_capacity(cap);
        for (i, &b) in input.iter().enumerate() {
            if i > 0 && !sep.is_empty() {
                out.extend_from_slice(sep);
            }
            out.push(table[(b >> 4) as usize]);
            out.push(table[(b & 0x0F) as usize]);
        }
        Ok(out)
    }
}

pub struct Base85Codec;

impl Codec for Base85Codec {
    fn id(&self) -> &'static str {
        "base85"
    }

    fn name(&self) -> &'static str {
        "Base85 (RFC 1924)"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        v.trimmed_len >= 2
            && v.trimmed_len % 5 != 1
            && v.printable_ascii_ratio >= 0.95
            && v.inner_ws_ratio <= 0.05
            && !v.head.iter().any(|&b| {
                b == b' '
                    || matches!(
                        b,
                        b'"' | b'\'' | b',' | b'.' | b'/' | b':' | b'[' | b'\\' | b']'
                    )
            })
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        decode_base85_table(input, &BASE85_RFC1924_TABLE, "Base85", budget)
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(encode_base85_table(input, BASE85_RFC1924_ALPHABET))
    }
}

pub struct Base85Ascii85Codec;

impl Codec for Base85Ascii85Codec {
    fn id(&self) -> &'static str {
        "base85_ascii85"
    }

    fn name(&self) -> &'static str {
        "ASCII85 (Adobe)"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && features.printable_ascii_ratio > 0.0
            && features.whitespace_ratio < 1.0
            && (features.printable_ascii_ratio + features.whitespace_ratio) >= 0.99
            && features.head_bytes[..features.head_len].iter().all(|&b| {
                (b'!'..=b'u').contains(&b)
                    || b == b'z'
                    || b == b'~'
                    || b.is_ascii_whitespace()
            })
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("ASCII85 input contains only whitespace".to_string());
        }

        let starts_delim = trimmed.starts_with(b"<~");
        let ends_delim = trimmed.ends_with(b"~>");
        let body = if starts_delim && ends_delim && trimmed.len() >= 4 {
            &trimmed[2..trimmed.len() - 2]
        } else if starts_delim || ends_delim {
            return Err("Mismatched ASCII85 delimiters (<~ / ~>)".to_string());
        } else {
            trimmed
        };

        let est_cap = ((body.len() / 5).saturating_mul(4))
            .saturating_add(4)
            .min(budget.max_output_bytes);
        let mut out = Vec::with_capacity(est_cap);
        let mut group = [0u8; 5];
        let mut group_len = 0usize;

        for (i, &b) in body.iter().enumerate() {
            if i & 4095 == 0 {
                budget.check_timeout()?;
            }
            if b.is_ascii_whitespace() {
                continue;
            }
            if b == b'z' {
                if group_len != 0 {
                    return Err("ASCII85 'z' shortcut is only valid at group start".to_string());
                }
                budget.check_output_limit(out.len().saturating_add(4))?;
                out.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            if !(b'!'..=b'u').contains(&b) {
                return Err(format!("Invalid ASCII85 character: 0x{b:02x}"));
            }
            group[group_len] = b - b'!';
            group_len += 1;

            if group_len == 5 {
                let mut val: u64 = 0;
                for &d in &group {
                    val = val * 85 + d as u64;
                }
                if val > u32::MAX as u64 {
                    return Err(format!("ASCII85 5-char block overflows u32 ({val})"));
                }
                budget.check_output_limit(out.len().saturating_add(4))?;
                out.extend_from_slice(&(val as u32).to_be_bytes());
                group_len = 0;
            }
        }

        if group_len == 1 {
            return Err("Invalid ASCII85 trailing group length (1)".to_string());
        }
        if group_len > 1 {
            let mut val: u64 = 0;
            for &d in &group[..group_len] {
                val = val * 85 + d as u64;
            }
            for _ in group_len..5 {
                val = val * 85 + 84;
            }
            if val > u32::MAX as u64 {
                return Err(format!("ASCII85 trailing block overflows u32 ({val})"));
            }
            let emit = group_len - 1;
            budget.check_output_limit(out.len().saturating_add(emit))?;
            let bytes = (val as u32).to_be_bytes();
            out.extend_from_slice(&bytes[..emit]);
        }

        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let delimiters = param_bool(params, "delimiters");
        if input.is_empty() {
            return Ok(if delimiters {
                b"<~~>".to_vec()
            } else {
                Vec::new()
            });
        }

        let full = input.len() / 4;
        let rem = input.len() % 4;
        let cap = full
            .saturating_mul(5)
            .saturating_add(if rem > 0 { rem + 1 } else { 0 })
            .saturating_add(if delimiters { 4 } else { 0 });
        let mut out = Vec::with_capacity(cap);

        if delimiters {
            out.extend_from_slice(b"<~");
        }

        for chunk in input.chunks(4) {
            if chunk.len() == 4 && chunk == [0, 0, 0, 0] {
                out.push(b'z');
                continue;
            }
            let mut buf = [0u8; 4];
            buf[..chunk.len()].copy_from_slice(chunk);
            let mut val = u32::from_be_bytes(buf);
            let mut digits = [0u8; 5];
            for d in digits.iter_mut().rev() {
                *d = b'!' + (val % 85) as u8;
                val /= 85;
            }
            out.extend_from_slice(&digits[..chunk.len() + 1]);
        }

        if delimiters {
            out.extend_from_slice(b"~>");
        }
        Ok(out)
    }
}

pub struct Base85Z85Codec;

impl Codec for Base85Z85Codec {
    fn id(&self) -> &'static str {
        "base85_z85"
    }

    fn name(&self) -> &'static str {
        "Z85 (ZeroMQ)"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let v = crate::scoring::TrimmedFeatureView::from_snapshot(features);
        v.trimmed_len >= 2
            && v.trimmed_len % 5 != 1
            && v.printable_ascii_ratio >= 0.95
            && v.inner_ws_ratio <= 0.05
            && !v.head.iter().any(|&b| {
                b == b' '
                    || matches!(
                        b,
                        b'"' | b'\'' | b',' | b';' | b'\\' | b'_' | b'`' | b'|' | b'~'
                    )
            })
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        decode_base85_table(input, &BASE85_Z85_TABLE, "Z85", budget)
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(encode_base85_table(input, BASE85_Z85_ALPHABET))
    }
}

pub struct Base62Codec;

impl Codec for Base62Codec {
    fn id(&self) -> &'static str {
        "base62"
    }

    fn name(&self) -> &'static str {
        "Base62"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && (features.digit_ratio + features.alpha_upper_ratio + features.alpha_lower_ratio)
                >= 0.95
            && features.trailing_equals_count == 0
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        decode_big_base(input, &BASE62_SPEC, budget)
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(encode_big_base(input, BASE62_ALPHABET, b'0', 135))
    }
}

pub struct Base45Codec;

impl Codec for Base45Codec {
    fn id(&self) -> &'static str {
        "base45"
    }

    fn name(&self) -> &'static str {
        "Base45 (RFC 9285)"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 2
            && features.byte_len % 3 != 1
            && features.printable_ascii_ratio >= 0.99
            && features.alpha_lower_ratio == 0.0
            && features.head_bytes[..features.head_len]
                .iter()
                .all(|&b| lookup_ascii(&BASE45_TABLE, b).is_some())
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let rem = input.len() % 3;
        if rem == 1 {
            return Err(format!(
                "Base45: invalid length {} (len % 3 == 1)",
                input.len()
            ));
        }

        let full = input.len() / 3;
        let exact_len = full
            .saturating_mul(2)
            .saturating_add(if rem == 2 { 1 } else { 0 });
        budget.check_output_limit(exact_len)?;

        let mut out = Vec::with_capacity(exact_len);
        for (i, chunk) in input[..full * 3].chunks_exact(3).enumerate() {
            if i & 1023 == 0 {
                budget.check_timeout()?;
            }
            let c = lookup_ascii(&BASE45_TABLE, chunk[0])
                .ok_or_else(|| format!("Base45: invalid character 0x{:02x}", chunk[0]))?;
            let d = lookup_ascii(&BASE45_TABLE, chunk[1])
                .ok_or_else(|| format!("Base45: invalid character 0x{:02x}", chunk[1]))?;
            let e = lookup_ascii(&BASE45_TABLE, chunk[2])
                .ok_or_else(|| format!("Base45: invalid character 0x{:02x}", chunk[2]))?;
            let n = (c as u32) + (d as u32) * 45 + (e as u32) * 2025;
            if n > 65535 {
                return Err(format!("Base45: 3-char value {n} exceeds 65535"));
            }
            out.push((n >> 8) as u8);
            out.push((n & 0xFF) as u8);
        }

        if rem == 2 {
            let tail = &input[full * 3..];
            let c = lookup_ascii(&BASE45_TABLE, tail[0])
                .ok_or_else(|| format!("Base45: invalid character 0x{:02x}", tail[0]))?;
            let d = lookup_ascii(&BASE45_TABLE, tail[1])
                .ok_or_else(|| format!("Base45: invalid character 0x{:02x}", tail[1]))?;
            let n = (c as u32) + (d as u32) * 45;
            if n > 255 {
                return Err(format!("Base45: 2-char value {n} exceeds 255"));
            }
            out.push(n as u8);
        }

        budget.check_output_limit(out.len())?;
        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let full = input.len() / 2;
        let rem = input.len() % 2;
        let mut out = Vec::with_capacity(
            full.saturating_mul(3)
                .saturating_add(if rem == 1 { 2 } else { 0 }),
        );

        for chunk in input.chunks(2) {
            if chunk.len() == 2 {
                let n = ((chunk[0] as usize) << 8) | (chunk[1] as usize);
                let c = n % 45;
                let q = n / 45;
                let d = q % 45;
                let e = q / 45;
                out.push(BASE45_ALPHABET[c]);
                out.push(BASE45_ALPHABET[d]);
                out.push(BASE45_ALPHABET[e]);
            } else {
                let n = chunk[0] as usize;
                let c = n % 45;
                let d = n / 45;
                out.push(BASE45_ALPHABET[c]);
                out.push(BASE45_ALPHABET[d]);
            }
        }
        Ok(out)
    }
}

pub struct BinaryStrCodec;

impl BinaryStrCodec {
    fn parse_byte_bits(bits: &[u8]) -> Result<u8, String> {
        if bits.len() != 8 {
            return Err(format!(
                "Binary token must be 8 bits (got length {})",
                bits.len()
            ));
        }
        let mut byte = 0u8;
        for &ch in bits {
            let bit = match ch {
                b'0' => 0u8,
                b'1' => 1u8,
                _ => return Err(format!("Invalid binary character: 0x{ch:02x}")),
            };
            byte = (byte << 1) | bit;
        }
        Ok(byte)
    }
}

impl Codec for BinaryStrCodec {
    fn id(&self) -> &'static str {
        "binary_str"
    }

    fn name(&self) -> &'static str {
        "Binary (8-bit)"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 8
            && features.digit_ratio >= 0.70
            && (features.digit_ratio + features.whitespace_ratio) >= 0.99
            && features.head_bytes[..features.head_len]
                .iter()
                .all(|&b| b == b'0' || b == b'1' || b.is_ascii_whitespace())
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("Binary string contains only whitespace".to_string());
        }

        if trimmed.iter().any(|b| b.is_ascii_whitespace()) {
            let cap = (trimmed.len() / 8)
                .saturating_add(1)
                .min(budget.max_output_bytes);
            let mut out = Vec::with_capacity(cap);
            for (i, token) in trimmed
                .split(|b| b.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .enumerate()
            {
                if i & 1023 == 0 {
                    budget.check_timeout()?;
                }
                let byte = Self::parse_byte_bits(token)?;
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(byte);
            }
            return Ok(DecodeOutput::plain(out));
        }

        if !trimmed.len().is_multiple_of(8) {
            return Err(format!(
                "Contiguous binary length {} is not a multiple of 8",
                trimmed.len()
            ));
        }
        let exact_len = trimmed.len() / 8;
        budget.check_output_limit(exact_len)?;

        let mut out = Vec::with_capacity(exact_len);
        for (i, chunk) in trimmed.chunks_exact(8).enumerate() {
            if i & 1023 == 0 {
                budget.check_timeout()?;
            }
            out.push(Self::parse_byte_bits(chunk)?);
        }
        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(input.len().saturating_mul(9).saturating_sub(1));
        for (i, &b) in input.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            for shift in (0..8).rev() {
                out.push(if (b >> shift) & 1 == 1 { b'1' } else { b'0' });
            }
        }
        Ok(out)
    }
}

pub struct OctalStrCodec;

impl Codec for OctalStrCodec {
    fn id(&self) -> &'static str {
        "octal_str"
    }

    fn name(&self) -> &'static str {
        "Octal"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.digit_ratio >= 0.45
            && (features.digit_ratio + features.whitespace_ratio) >= 0.99
            && features.head_bytes[..features.head_len]
                .iter()
                .all(|&b| (b'0'..=b'7').contains(&b) || b.is_ascii_whitespace())
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("Octal string contains only whitespace".to_string());
        }

        let cap = (trimmed.len() / 2)
            .saturating_add(1)
            .min(budget.max_output_bytes);
        let mut out = Vec::with_capacity(cap);

        for (i, token) in trimmed
            .split(|b| b.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .enumerate()
        {
            if i & 1023 == 0 {
                budget.check_timeout()?;
            }
            if token.is_empty() || token.len() > 3 {
                return Err(format!(
                    "Octal token must be 1..=3 digits (got length {})",
                    token.len()
                ));
            }
            let mut val: u16 = 0;
            for &ch in token {
                if !(b'0'..=b'7').contains(&ch) {
                    return Err(format!("Invalid octal character: 0x{ch:02x}"));
                }
                val = val * 8 + (ch - b'0') as u16;
            }
            if val > 255 {
                return Err(format!("Octal value {val} exceeds 255"));
            }
            budget.check_output_limit(out.len().saturating_add(1))?;
            out.push(val as u8);
        }

        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(input.len().saturating_mul(4).saturating_sub(1));
        for (i, &b) in input.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            out.push(b'0' + (b >> 6));
            out.push(b'0' + ((b >> 3) & 7));
            out.push(b'0' + (b & 7));
        }
        Ok(out)
    }
}

pub struct DecimalAsciiCodec;

impl DecimalAsciiCodec {
    fn parse_decimal_byte(token: &[u8]) -> Result<u8, String> {
        if token.is_empty() || token.len() > 3 {
            return Err(format!(
                "Decimal token must be 1..=3 ASCII digits (got length {})",
                token.len()
            ));
        }
        let mut val: u16 = 0;
        for &ch in token {
            if !ch.is_ascii_digit() {
                return Err(format!("Invalid decimal character: 0x{ch:02x}"));
            }
            val = val * 10 + (ch - b'0') as u16;
        }
        if val > 255 {
            return Err(format!("Decimal value {val} exceeds 255"));
        }
        Ok(val as u8)
    }
}

impl Codec for DecimalAsciiCodec {
    fn id(&self) -> &'static str {
        "decimal_ascii"
    }

    fn name(&self) -> &'static str {
        "Decimal ASCII"
    }

    fn category(&self) -> &'static str {
        "base"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.digit_ratio >= 0.30
            && (features.printable_ascii_ratio + features.whitespace_ratio) >= 0.99
            && features.head_bytes[..features.head_len]
                .iter()
                .all(|&b| b.is_ascii_digit() || b == b',' || b.is_ascii_whitespace())
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Ok(DecodeOutput::plain(Vec::new()));
        }
        let trimmed = input.trim_ascii();
        if trimmed.is_empty() {
            return Err("Decimal ASCII input contains only whitespace".to_string());
        }

        let cap = (trimmed.len() / 2)
            .saturating_add(1)
            .min(budget.max_output_bytes);
        let mut out = Vec::with_capacity(cap);

        if trimmed.contains(&b',') {
            for (i, seg) in trimmed.split(|&b| b == b',').enumerate() {
                if i & 1023 == 0 {
                    budget.check_timeout()?;
                }
                let tok = seg.trim_ascii();
                let byte = Self::parse_decimal_byte(tok)?;
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(byte);
            }
        } else {
            for (i, tok) in trimmed
                .split(|b| b.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .enumerate()
            {
                if i & 1023 == 0 {
                    budget.check_timeout()?;
                }
                let byte = Self::parse_decimal_byte(tok)?;
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(byte);
            }
        }

        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(input.len().saturating_mul(4));
        for (i, &b) in input.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            if b >= 100 {
                out.push(b'0' + b / 100);
                out.push(b'0' + (b / 10) % 10);
                out.push(b'0' + b % 10);
            } else if b >= 10 {
                out.push(b'0' + b / 10);
                out.push(b'0' + b % 10);
            } else {
                out.push(b'0' + b);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn test_all_codecs_metadata_and_uniqueness() {
        let codecs = all_codecs();
        assert_eq!(codecs.len(), 17);
        let mut ids = HashSet::new();
        for c in &codecs {
            assert_eq!(c.category(), "base");
            assert!(c.supports_encode());
            assert!(c.supports_decode());
            assert!(ids.insert(c.id()), "Duplicate codec id: {}", c.id());
        }
    }

    #[test]
    fn test_all_17_codecs_roundtrip_and_fast_accept() {
        let codecs = all_codecs();
        let budget = Budget::default();

        let binary_all: Vec<u8> = (0u8..=255u8).collect();
        let payloads: Vec<(&str, &[u8])> = vec![
            ("empty", b""),
            ("single_zero", b"\x00"),
            ("single_byte", b"A"),
            ("single_ff", b"\xff"),
            ("two_bytes", b"AB"),
            ("three_bytes", b"xyz"),
            ("four_zeros", b"\x00\x00\x00\x00"),
            ("five_bytes", b"hello"),
            ("leading_zeros", b"\x00\x00\x00\x01\x02\x03"),
            ("all_ff_7", b"\xff\xff\xff\xff\xff\xff\xff"),
            ("ascii", b"Hello, vyyxcrypt! 123"),
            (
                "vietnamese_utf8",
                "Xin chào Việt Nam! Mã hóa dữ liệu — 2026".as_bytes(),
            ),
            ("full_binary_0_255", &binary_all),
        ];

        let empty_snap = FeatureSnapshot::from_bytes(b"");

        for codec in &codecs {
            assert!(
                !codec.can_accept_fast(&empty_snap),
                "{}: can_accept_fast must return false on empty input",
                codec.id()
            );

            for &(label, payload) in &payloads {
                let encoded = codec
                    .encode(payload, None)
                    .unwrap_or_else(|e| panic!("{} encode({label}) failed: {e}", codec.id()));

                if payload.is_empty() {
                    assert!(
                        encoded.is_empty(),
                        "{}: empty input must encode to empty output",
                        codec.id()
                    );
                } else {
                    let snap = FeatureSnapshot::from_bytes(&encoded);
                    assert!(
                        codec.can_accept_fast(&snap),
                        "{}: can_accept_fast returned FALSE on valid encoded output for {label}: {:?}",
                        codec.id(),
                        String::from_utf8_lossy(&encoded)
                    );
                }

                let decoded = codec
                    .decode(&encoded, None, &budget)
                    .unwrap_or_else(|e| panic!("{} decode({label}) failed: {e}", codec.id()));
                assert_eq!(
                    decoded.bytes, payload,
                    "{}: round-trip mismatch on {label}",
                    codec.id()
                );
            }
        }
    }

    #[test]
    fn test_can_accept_fast_rejects_clearly_invalid_inputs() {
        let codecs = all_codecs();
        let raw_binary = FeatureSnapshot::from_bytes(&[0x00, 0xFF, 0xFE, 0x80, 0x81, 0x01, 0x02]);
        let emoji_utf8 = FeatureSnapshot::from_bytes("🚀🔥 Xin chào Việt Nam! 🎉".as_bytes());
        let whitespace_only = FeatureSnapshot::from_bytes(b"     \r\n\t   ");

        for codec in &codecs {
            assert!(
                !codec.can_accept_fast(&raw_binary),
                "{}: should reject raw non-UTF8 binary",
                codec.id()
            );
            assert!(
                !codec.can_accept_fast(&emoji_utf8),
                "{}: should reject non-ASCII emoji/Vietnamese plaintext",
                codec.id()
            );
            assert!(
                !codec.can_accept_fast(&whitespace_only),
                "{}: should reject whitespace-only input",
                codec.id()
            );
        }
    }

    #[test]
    fn test_base64_variants_specifics_and_negatives() {
        let budget = Budget::default();

        let b64 = Base64Codec;
        assert_eq!(
            b64.decode(b"  SGVsbG8= \r\n", None, &budget).unwrap().bytes,
            b"Hello"
        );
        assert!(b64.decode(b"SGVsbG8", None, &budget).is_err());
        assert!(b64.decode(b"SGVsbG8===", None, &budget).is_err());
        assert!(b64.decode(b"SGVs-G8=", None, &budget).is_err());
        assert!(b64.decode(b"   ", None, &budget).is_err());

        let b64u = Base64UrlCodec;
        let data = b"\xfb\xff\xfe\x00\x3f";
        let enc_pad = b64u.encode(data, None).unwrap();
        assert!(enc_pad.contains(&b'-') || enc_pad.contains(&b'_'));
        assert!(!enc_pad.contains(&b'+') && !enc_pad.contains(&b'/'));
        assert!(enc_pad.contains(&b'='));
        assert!(b64u.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_pad)));
        assert_eq!(b64u.decode(&enc_pad, None, &budget).unwrap().bytes, data);

        let nopad_param = serde_json::json!({ "nopad": true });
        let enc_nopad = b64u.encode(data, Some(&nopad_param)).unwrap();
        assert!(!enc_nopad.contains(&b'='));
        assert!(b64u.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_nopad)));
        assert_eq!(b64u.decode(&enc_nopad, None, &budget).unwrap().bytes, data);

        let std_enc = b64.encode(data, None).unwrap();
        assert!(b64u.decode(&std_enc, None, &budget).is_err());
        assert!(b64u.decode(b"A", None, &budget).is_err());
        assert!(b64u.decode(b"AB=", None, &budget).is_err());

        let b64np = Base64NoPadCodec;
        let np = b64np.encode(b"Hello", None).unwrap();
        assert_eq!(np, b"SGVsbG8");
        assert_eq!(b64np.decode(b" SGVsbG8 \n", None, &budget).unwrap().bytes, b"Hello");
        assert!(b64np.decode(b"SGVsbG8=", None, &budget).is_err());
        assert!(b64np.decode(b"A", None, &budget).is_err());
        assert!(b64np.decode(b"AB-D", None, &budget).is_err());

        let b64m = Base64MimeCodec;
        let long_input = vec![b'X'; 120];
        let mime_enc = b64m.encode(&long_input, None).unwrap();
        let mime_str = std::str::from_utf8(&mime_enc).unwrap();
        let lines: Vec<&str> = mime_str.split("\r\n").collect();
        assert!(lines.len() >= 2);
        assert_eq!(lines[0].len(), 76);
        assert!(b64m.can_accept_fast(&FeatureSnapshot::from_bytes(&mime_enc)));
        assert_eq!(b64m.decode(&mime_enc, None, &budget).unwrap().bytes, long_input);
        assert!(b64m.decode(b"SGVs\nbG8", None, &budget).is_err());
        assert!(b64m.decode(b"SGVs!G8=", None, &budget).is_err());
    }

    #[test]
    fn test_base32_variants_rfc4648_and_crockford() {
        let budget = Budget::default();

        let b32 = Base32Codec;
        let vectors = [
            (&b""[..], &b""[..]),
            (b"f", b"MY======"),
            (b"fo", b"MZXQ===="),
            (b"foo", b"MZXW6==="),
            (b"foob", b"MZXW6YQ="),
            (b"fooba", b"MZXW6YTB"),
            (b"foobar", b"MZXW6YTBOI======"),
        ];
        for (plain, expected) in vectors {
            assert_eq!(b32.encode(plain, None).unwrap(), expected);
            assert_eq!(b32.decode(expected, None, &budget).unwrap().bytes, plain);

            let lower: Vec<u8> = expected.iter().map(|b| b.to_ascii_lowercase()).collect();
            if !lower.is_empty() {
                let padded_ws = [b"  ", lower.as_slice(), b"\n"].concat();
                assert_eq!(b32.decode(&padded_ws, None, &budget).unwrap().bytes, plain);

                let unpadded: Vec<u8> = expected.iter().copied().filter(|&b| b != b'=').collect();
                assert!(b32.can_accept_fast(&FeatureSnapshot::from_bytes(&unpadded)));
                assert_eq!(b32.decode(&unpadded, None, &budget).unwrap().bytes, plain);
            }
        }

        assert!(b32.decode(b"MZ======", None, &budget).is_err());
        assert!(b32.decode(b"M=======", None, &budget).is_err());
        assert!(b32.decode(b"MZXW6Y==", None, &budget).is_err());
        assert!(b32.decode(b"========", None, &budget).is_err());
        assert!(b32.decode(b"MY==", None, &budget).is_err());
        assert!(b32.decode(b"M", None, &budget).is_err());
        assert!(b32.decode(b"MZX", None, &budget).is_err());
        assert!(b32.decode(b"MZXW6Y", None, &budget).is_err());
        assert!(b32.decode(b"MZXW6018", None, &budget).is_err());

        let b32h = Base32HexCodec;
        let hex_vectors = [
            (&b"f"[..], &b"CO======"[..]),
            (b"fo", b"CPNG===="),
            (b"foo", b"CPNMU==="),
            (b"foob", b"CPNMUOG="),
            (b"fooba", b"CPNMUOJ1"),
            (b"foobar", b"CPNMUOJ1E8======"),
        ];
        for (plain, expected) in hex_vectors {
            assert_eq!(b32h.encode(plain, None).unwrap(), expected);
            assert!(b32h.can_accept_fast(&FeatureSnapshot::from_bytes(expected)));
            assert_eq!(b32h.decode(expected, None, &budget).unwrap().bytes, plain);
        }

        let zero_enc = b32h.encode(&[0, 0, 0, 0, 0], None).unwrap();
        assert_eq!(zero_enc, b"00000000");
        assert!(b32h.can_accept_fast(&FeatureSnapshot::from_bytes(&zero_enc)));

        assert!(b32h.decode(b"WXYZ====", None, &budget).is_err());
        assert!(b32h.decode(b"CP======", None, &budget).is_err());

        let crock = Base32CrockfordCodec;
        assert_eq!(crock.encode(b"foobar", None).unwrap(), b"CSQPYRK1E8");
        assert_eq!(
            crock.decode(b"csqp-yrk1-e8", None, &budget).unwrap().bytes,
            b"foobar"
        );

        assert_eq!(crock.encode(b"\x08", None).unwrap(), b"10");
        assert_eq!(crock.decode(b"I-O", None, &budget).unwrap().bytes, b"\x08");
        assert_eq!(crock.decode(b"l o", None, &budget).unwrap().bytes, b"\x08");
        assert!(crock.can_accept_fast(&FeatureSnapshot::from_bytes(b"CSQP-YRK1-E8")));

        assert!(crock.decode(b"CU", None, &budget).is_err());
        assert!(crock.decode(b"CR======", None, &budget).is_err());
        assert!(crock.decode(b"CS", None, &budget).is_err());
        assert!(crock.decode(b"---", None, &budget).is_err());
        assert!(crock.decode(b"C", None, &budget).is_err());
    }

    #[test]
    fn test_base58_and_base62_vectors_and_negatives() {
        let budget = Budget::default();

        let b58 = Base58BtcCodec;
        assert_eq!(b58.encode(b"Hello World!", None).unwrap(), b"2NEpo7TZRRrLZSi2U");
        assert_eq!(
            b58.decode(b"2NEpo7TZRRrLZSi2U", None, &budget).unwrap().bytes,
            b"Hello World!"
        );
        assert_eq!(b58.encode(b"\x00\x00\x01", None).unwrap(), b"112");
        assert_eq!(b58.decode(b"112", None, &budget).unwrap().bytes, b"\x00\x00\x01");

        assert!(b58.decode(b"0abc", None, &budget).is_err());
        assert!(b58.decode(b"Oabc", None, &budget).is_err());
        assert!(b58.decode(b"Iabc", None, &budget).is_err());
        assert!(b58.decode(b"labc", None, &budget).is_err());
        assert!(b58.decode(b"abc+def", None, &budget).is_err());

        let b62 = Base62Codec;
        assert_eq!(b62.encode(b"\x00\x00\xff", None).unwrap(), b"0047");
        assert_eq!(b62.decode(b"0047", None, &budget).unwrap().bytes, b"\x00\x00\xff");

        assert!(b62.decode(b"abc-def", None, &budget).is_err());
        assert!(b62.decode(b"abc=", None, &budget).is_err());
        assert!(b62.decode(b"   ", None, &budget).is_err());
    }

    #[test]
    fn test_hex_params_and_negatives() {
        let budget = Budget::default();
        let hex = HexCodec;

        assert_eq!(hex.encode(b"Hi\xab", None).unwrap(), b"4869ab");

        let p_upper = serde_json::json!({ "upper": true });
        let enc_upper = hex.encode(b"Hi\xab", Some(&p_upper)).unwrap();
        assert_eq!(enc_upper, b"4869AB");
        assert!(hex.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_upper)));
        assert_eq!(hex.decode(&enc_upper, None, &budget).unwrap().bytes, b"Hi\xab");

        let p_spaced = serde_json::json!({ "spaced": true });
        let enc_spaced = hex.encode(b"Hi\xab", Some(&p_spaced)).unwrap();
        assert_eq!(enc_spaced, b"48 69 ab");
        assert!(hex.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_spaced)));
        assert_eq!(hex.decode(&enc_spaced, None, &budget).unwrap().bytes, b"Hi\xab");

        let p_colon = serde_json::json!({ "upper": true, "sep": ":" });
        let enc_colon = hex.encode(b"Hi\xab", Some(&p_colon)).unwrap();
        assert_eq!(enc_colon, b"48:69:AB");
        assert!(hex.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_colon)));
        assert_eq!(hex.decode(&enc_colon, None, &budget).unwrap().bytes, b"Hi\xab");

        assert!(hex.can_accept_fast(&FeatureSnapshot::from_bytes(b"0x4869ab")));
        assert_eq!(hex.decode(b"0x4869ab", None, &budget).unwrap().bytes, b"Hi\xab");
        assert_eq!(hex.decode(b"0X4869AB", None, &budget).unwrap().bytes, b"Hi\xab");
        assert_eq!(
            hex.decode(b"0x48 0x69 0Xab", None, &budget).unwrap().bytes,
            b"Hi\xab"
        );
        assert_eq!(
            hex.decode(b"0x48:0x69:0XAB", None, &budget).unwrap().bytes,
            b"Hi\xab"
        );

        assert!(hex.decode(b"486", None, &budget).is_err());
        assert!(hex.decode(b"0x", None, &budget).is_err());
        assert!(hex.decode(b"0x486", None, &budget).is_err());
        assert!(hex.decode(b"48 6", None, &budget).is_err());
        assert!(hex.decode(b"48 69ab", None, &budget).is_err());
        assert!(hex.decode(b"48::69", None, &budget).is_err());
        assert!(hex.decode(b"48:69 ab", None, &budget).is_err());
        assert!(hex.decode(b"48zz", None, &budget).is_err());
    }

    #[test]
    fn test_base85_rfc1924_ascii85_and_z85() {
        let budget = Budget::default();

        let b85 = Base85Codec;
        assert_eq!(
            b85.encode(b"Hello, world", None).unwrap(),
            b"NM&qnZ!92pZ*pv8"
        );
        assert_eq!(
            b85.decode(b"NM&qnZ!92pZ*pv8", None, &budget).unwrap().bytes,
            b"Hello, world"
        );
        assert_eq!(
            b85.encode(b"Hello, World!", None).unwrap(),
            b"NM&qnZ!92JZ*pv8Ap"
        );
        assert_eq!(
            b85.decode(b"NM&qnZ!92JZ*pv8Ap", None, &budget).unwrap().bytes,
            b"Hello, World!"
        );

        assert_eq!(b85.encode(b"a", None).unwrap(), b"VE");
        assert_eq!(b85.encode(b"ab", None).unwrap(), b"VPX");
        assert_eq!(b85.encode(b"abc", None).unwrap(), b"VPaz");
        assert_eq!(b85.encode(b"\xff\xff\xff\xff", None).unwrap(), b"|NsC0");
        assert_eq!(
            b85.decode(b"|NsC0", None, &budget).unwrap().bytes,
            b"\xff\xff\xff\xff"
        );

        assert!(b85.decode(b"A", None, &budget).is_err());
        assert!(b85.decode(b"|NsC1", None, &budget).is_err());
        assert!(b85.decode(b"~~~~~", None, &budget).is_err());
        assert!(b85.decode(b"~~", None, &budget).is_err());
        assert!(b85.decode(b"ab,cd", None, &budget).is_err());

        let a85 = Base85Ascii85Codec;
        assert_eq!(a85.encode(b"\x00\x00\x00\x00", None).unwrap(), b"z");
        assert!(a85.can_accept_fast(&FeatureSnapshot::from_bytes(b"z")));
        assert_eq!(
            a85.decode(b"z", None, &budget).unwrap().bytes,
            b"\x00\x00\x00\x00"
        );
        assert_eq!(a85.encode(b"\x00\x00\x00", None).unwrap(), b"!!!!");
        assert_eq!(a85.encode(b"\xff\xff\xff\xff", None).unwrap(), b"s8W-!");
        assert_eq!(
            a85.decode(b"s8W-!", None, &budget).unwrap().bytes,
            b"\xff\xff\xff\xff"
        );
        let p_delim = serde_json::json!({ "delimiters": true });
        let enc_delim = a85.encode(b"Man ", Some(&p_delim)).unwrap();
        assert_eq!(enc_delim, b"<~9jqo^~>");
        assert!(a85.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_delim)));
        assert_eq!(
            a85.decode(b" <~ 9j\nqo^ ~> ", None, &budget).unwrap().bytes,
            b"Man "
        );
        assert_eq!(a85.decode(b"<~~>", None, &budget).unwrap().bytes, b"");

        assert!(a85.decode(b"<~9jqo^", None, &budget).is_err());
        assert!(a85.decode(b"9jqo^~>", None, &budget).is_err());
        assert!(a85.decode(b"<~>", None, &budget).is_err());
        assert!(a85.decode(b"!z!!!", None, &budget).is_err());
        assert!(a85.decode(b"!", None, &budget).is_err());
        assert!(a85.decode(b"s8W-\"", None, &budget).is_err());
        assert!(a85.decode(b"vwxyz", None, &budget).is_err());

        let z85 = Base85Z85Codec;
        let z85_raw = [0x86, 0x4F, 0xD2, 0x6F, 0xB5, 0x59, 0xF7, 0x5B];
        assert_eq!(z85.encode(&z85_raw, None).unwrap(), b"HelloWorld");
        assert_eq!(
            z85.decode(b"HelloWorld", None, &budget).unwrap().bytes,
            z85_raw
        );
        assert_eq!(z85.encode(b"\xff\xff\xff\xff", None).unwrap(), b"%nSc0");

        assert!(z85.decode(b"A", None, &budget).is_err());
        assert!(z85.decode(b"%nSc1", None, &budget).is_err());
        assert!(z85.decode(b"#####", None, &budget).is_err());
        assert!(z85.decode(b"Hello~orld", None, &budget).is_err());
    }

    #[test]
    fn test_base45_rfc9285_and_negatives() {
        let budget = Budget::default();
        let b45 = Base45Codec;

        assert_eq!(b45.encode(b"AB", None).unwrap(), b"BB8");
        assert_eq!(b45.encode(b"Hello!!", None).unwrap(), b"%69 VD92EX0");
        assert_eq!(b45.encode(b"base-45", None).unwrap(), b"UJCLQE7W581");
        assert_eq!(b45.encode(b"ietf!", None).unwrap(), b"QED8WEX0");

        assert_eq!(b45.decode(b"BB8", None, &budget).unwrap().bytes, b"AB");
        assert_eq!(
            b45.decode(b"%69 VD92EX0", None, &budget).unwrap().bytes,
            b"Hello!!"
        );
        assert_eq!(
            b45.decode(b"QED8WEX0", None, &budget).unwrap().bytes,
            b"ietf!"
        );

        let enc_dollar = b45.encode(b"$", None).unwrap();
        assert_eq!(enc_dollar, b" 0");
        assert!(b45.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_dollar)));
        assert_eq!(b45.decode(&enc_dollar, None, &budget).unwrap().bytes, b"$");

        assert!(b45.decode(b"A", None, &budget).is_err());
        assert!(b45.decode(b"ABCD", None, &budget).is_err());
        assert!(b45.decode(b":::", None, &budget).is_err());
        assert!(b45.decode(b"::", None, &budget).is_err());
        assert!(b45.decode(b"  ", None, &budget).is_err());
        assert!(b45.decode(b"bb8", None, &budget).is_err());
    }

    #[test]
    fn test_binary_octal_decimal_specifics_and_negatives() {
        let budget = Budget::default();

        let bin = BinaryStrCodec;
        assert_eq!(bin.encode(b"Hi", None).unwrap(), b"01001000 01101001");
        assert_eq!(
            bin.decode(b"0100100001101001", None, &budget)
                .unwrap()
                .bytes,
            b"Hi"
        );
        assert!(bin.can_accept_fast(&FeatureSnapshot::from_bytes(b"0100100001101001")));
        assert!(bin.decode(b"0100100", None, &budget).is_err());
        assert!(bin.decode(b"01001000 01101", None, &budget).is_err());
        assert!(bin.decode(b"01001002", None, &budget).is_err());

        let oct = OctalStrCodec;
        assert_eq!(oct.encode(b"Hi", None).unwrap(), b"110 151");
        assert_eq!(oct.decode(b"0 7 377", None, &budget).unwrap().bytes, [0, 7, 255]);
        assert!(oct.decode(b"400", None, &budget).is_err());
        assert!(oct.decode(b"088", None, &budget).is_err());
        assert!(oct.decode(b"00110", None, &budget).is_err());
        assert!(oct.decode(b"   ", None, &budget).is_err());

        let dec = DecimalAsciiCodec;
        assert_eq!(dec.encode(b"Hi", None).unwrap(), b"72 105");
        assert_eq!(
            dec.decode(b"72, 105, 33", None, &budget).unwrap().bytes,
            b"Hi!"
        );
        assert!(dec.can_accept_fast(&FeatureSnapshot::from_bytes(b"72, 105, 33")));
        assert!(dec.decode(b"256", None, &budget).is_err());
        assert!(dec.decode(b"-1", None, &budget).is_err());
        assert!(dec.decode(b"+72", None, &budget).is_err());
        assert!(dec.decode(b"72,,105", None, &budget).is_err());
        assert!(dec.decode(b"72a", None, &budget).is_err());
        assert!(dec.decode(b"0000", None, &budget).is_err());
    }

    #[test]
    fn test_all_17_codecs_enforce_budget_output_limit() {
        let codecs = all_codecs();
        let payload = b"0123456789ABCDEF";
        let tight_budget = Budget::new(1000, 4, 5);

        for codec in &codecs {
            let encoded = codec.encode(payload, None).unwrap();
            let err = codec.decode(&encoded, None, &tight_budget);
            assert!(
                err.is_err(),
                "{}: decode must fail when output (16B) exceeds max_output_bytes (4B)",
                codec.id()
            );
        }
    }

    #[test]
    fn test_radix_edge_ascii_whitespace_and_mime_multiline() {
        let budget = Budget::default();
        let payload = b"VyyxCrypt radix edge whitespace and MIME multiline resilience test payload 2026!";

        let radix_codecs: Vec<Box<dyn Codec>> = vec![
            Box::new(Base64Codec),
            Box::new(Base64NoPadCodec),
            Box::new(Base64UrlCodec),
            Box::new(Base32Codec),
            Box::new(Base32HexCodec),
            Box::new(Base32CrockfordCodec),
            Box::new(Base58BtcCodec),
            Box::new(Base85Codec),
            Box::new(Base85Ascii85Codec),
            Box::new(Base85Z85Codec),
            Box::new(HexCodec),
        ];

        for codec in &radix_codecs {
            let enc = codec.encode(payload, None).unwrap();
            for variant in [
                [enc.as_slice(), b"\n"].concat(),
                [enc.as_slice(), b"\r\n"].concat(),
                [b" ", enc.as_slice(), b" "].concat(),
                [b"\t", enc.as_slice(), b" \r\n"].concat(),
            ] {
                let snap = FeatureSnapshot::from_bytes(&variant);
                assert!(
                    codec.can_accept_fast(&snap),
                    "{}: can_accept_fast rejected edge-whitespace input",
                    codec.id()
                );
                let dec = codec
                    .decode(&variant, None, &budget)
                    .unwrap_or_else(|e| panic!("{}: decode failed on edge whitespace: {e}", codec.id()));
                assert_eq!(dec.bytes, payload, "{}: payload mismatch", codec.id());
            }
        }

        let b64_enc = Base64Codec.encode(payload, None).unwrap();
        let b64_wrapped: Vec<u8> = b64_enc
            .chunks(64)
            .collect::<Vec<_>>()
            .join(b"\r\n".as_slice());
        let b64_wrapped_nl = [b64_wrapped.as_slice(), b"\n"].concat();
        assert!(Base64Codec.can_accept_fast(&FeatureSnapshot::from_bytes(&b64_wrapped_nl)));
        assert_eq!(
            Base64Codec.decode(&b64_wrapped_nl, None, &budget).unwrap().bytes,
            payload
        );

        let b32_enc = Base32Codec.encode(payload, None).unwrap();
        let b32_wrapped: Vec<u8> = b32_enc
            .chunks(64)
            .collect::<Vec<_>>()
            .join(b"\n".as_slice());
        let b32_wrapped_nl = [b32_wrapped.as_slice(), b"\r\n"].concat();
        assert!(Base32Codec.can_accept_fast(&FeatureSnapshot::from_bytes(&b32_wrapped_nl)));
        assert_eq!(
            Base32Codec.decode(&b32_wrapped_nl, None, &budget).unwrap().bytes,
            payload
        );

        assert!(Base64Codec.decode(b"SGVs bG8=", None, &budget).is_err());
        assert!(Base64NoPadCodec.decode(b"SGVs bG8", None, &budget).is_err());
        assert!(Base64UrlCodec.decode(b"SGVs bG8=", None, &budget).is_err());
        assert!(Base32Codec.decode(b"MZXW 6YTB", None, &budget).is_err());
        assert!(Base32HexCodec.decode(b"CPNM UOJ1", None, &budget).is_err());
    }
}
