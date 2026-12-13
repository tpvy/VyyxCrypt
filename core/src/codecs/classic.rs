use crate::budget::Budget;
use crate::codecs::{Codec, DecodeOutput};
use crate::features::FeatureSnapshot;

const MAX_RAIL_FENCE_RAILS: usize = 64;
const MAX_XOR_CANDIDATES: usize = 16;
const MIN_PLAUSIBLE_XOR_SCORE: f64 = 0.45;
const TIMEOUT_CHECK_INTERVAL: usize = 4096;

const ENGLISH_LETTER_FREQ: [f64; 26] = [
    0.08167,
    0.01492,
    0.02782,
    0.04253,
    0.12702,
    0.02228,
    0.02015,
    0.06094,
    0.06966,
    0.00153,
    0.00772,
    0.04025,
    0.02406,
    0.06749,
    0.07507,
    0.01929,
    0.00095,
    0.05987,
    0.06327,
    0.09056,
    0.02758,
    0.00978,
    0.02360,
    0.00150,
    0.01974,
    0.00074,
];

const BACON_24_ALPHABET: &[u8; 24] = b"ABCDEFGHIKLMNOPQRSTUWXYZ";

const POLYBIUS_5X5_ALPHABET: &[u8; 25] = b"ABCDEFGHIKLMNOPQRSTUVWXYZ";

const POLYBIUS_6X6_ALPHABET: &[u8; 36] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

#[inline]
fn rot13_byte(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b'A' + (b - b'A' + 13) % 26,
        b'a'..=b'z' => b'a' + (b - b'a' + 13) % 26,
        _ => b,
    }
}

#[inline]
fn rot47_byte(b: u8) -> u8 {
    if (33..=126).contains(&b) {
        33 + (b - 33 + 47) % 94
    } else {
        b
    }
}

#[inline]
fn rot5_byte(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b'0' + (b - b'0' + 5) % 10,
        _ => b,
    }
}

#[inline]
fn rot18_byte(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b'A' + (b - b'A' + 13) % 26,
        b'a'..=b'z' => b'a' + (b - b'a' + 13) % 26,
        b'0'..=b'9' => b'0' + (b - b'0' + 5) % 10,
        _ => b,
    }
}

#[inline]
fn atbash_byte(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b'Z' - (b - b'A'),
        b'a'..=b'z' => b'z' - (b - b'a'),
        _ => b,
    }
}

#[inline]
fn caesar_shift_byte(b: u8, shift: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b'A' + (b - b'A' + shift) % 26,
        b'a'..=b'z' => b'a' + (b - b'a' + shift) % 26,
        _ => b,
    }
}

fn caesar_shift_bytes(input: &[u8], shift: u8) -> Vec<u8> {
    let shift_mod = shift % 26;
    input
        .iter()
        .map(|&b| caesar_shift_byte(b, shift_mod))
        .collect()
}

#[inline]
fn is_common_latin_bigram(a: u8, b: u8) -> bool {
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
    )
}

fn score_caesar_plaintext(bytes: &[u8]) -> f64 {
    let mut letter_count = 0usize;
    let mut log_prob_sum = 0.0f64;
    let mut prev_letter: Option<u8> = None;
    let mut bigram_total = 0usize;
    let mut bigram_hits = 0usize;

    for &b in bytes {
        if b.is_ascii_alphabetic() {
            let lower = b.to_ascii_lowercase();
            let idx = (lower - b'a') as usize;
            log_prob_sum += ENGLISH_LETTER_FREQ[idx].ln();
            letter_count += 1;
            if let Some(prev) = prev_letter {
                bigram_total += 1;
                if is_common_latin_bigram(prev, lower) {
                    bigram_hits += 1;
                }
            }
            prev_letter = Some(lower);
        } else {
            prev_letter = None;
        }
    }

    if letter_count == 0 {
        return 0.0;
    }

    let unigram_avg = log_prob_sum / (letter_count as f64);
    let bigram_bonus = if bigram_total > 0 {
        0.40 * (bigram_hits as f64 / bigram_total as f64)
    } else {
        0.0
    };
    unigram_avg + bigram_bonus
}

fn caesar_ranked_candidates(input: &[u8], budget: &Budget) -> Result<Vec<DecodeOutput>, String> {
    budget.check_timeout()?;
    if input.is_empty() {
        return Err("Cannot auto-decode empty input with Caesar cipher".to_string());
    }
    budget.check_output_limit(input.len())?;

    let mut scored: Vec<(f64, u8, Vec<u8>)> = Vec::with_capacity(25);
    for shift in 1u8..=25 {
        budget.check_timeout()?;
        let inv_shift = 26 - shift;
        let candidate = caesar_shift_bytes(input, inv_shift);
        let score = score_caesar_plaintext(&candidate);
        scored.push((score, shift, candidate));
    }

    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    Ok(scored
        .into_iter()
        .map(|(_, shift, bytes)| {
            DecodeOutput::with_params(bytes, serde_json::json!({ "shift": shift }))
        })
        .collect())
}

fn parse_caesar_shift(params: Option<&serde_json::Value>) -> Result<u8, String> {
    let obj = params
        .and_then(|p| p.as_object())
        .ok_or_else(|| "Caesar codec requires params object with integer 'shift'".to_string())?;
    let raw = obj
        .get("shift")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "Missing or invalid integer 'shift' parameter for Caesar".to_string())?;
    Ok(raw.rem_euclid(26) as u8)
}

fn parse_vigenere_key(params: Option<&serde_json::Value>) -> Result<&str, String> {
    let obj = params
        .and_then(|p| p.as_object())
        .ok_or_else(|| "Vigenere codec requires params object with 'key'".to_string())?;
    let key = obj
        .get("key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing or invalid string 'key' parameter for Vigenere".to_string())?;
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(
            "Vigenere 'key' must be a non-empty string containing only ASCII letters (A-Za-z)"
                .to_string(),
        );
    }
    Ok(key)
}

fn vigenere_transform(input: &[u8], key: &str, decode: bool) -> Vec<u8> {
    let key_bytes = key.as_bytes();
    let key_len = key_bytes.len();
    let mut key_idx = 0usize;
    let mut out = Vec::with_capacity(input.len());

    for &b in input {
        if b.is_ascii_alphabetic() {
            let k = key_bytes[key_idx % key_len].to_ascii_lowercase() - b'a';
            let shift = if decode { (26 - k) % 26 } else { k };
            out.push(caesar_shift_byte(b, shift));
            key_idx += 1;
        } else {
            out.push(b);
        }
    }

    out
}

fn parse_rail_fence_params(params: Option<&serde_json::Value>) -> Result<(usize, usize), String> {
    let obj = params
        .and_then(|p| p.as_object())
        .ok_or_else(|| "Rail Fence codec requires params object with integer 'rails'".to_string())?;
    let raw_rails = obj
        .get("rails")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "Missing or invalid integer 'rails' parameter for Rail Fence".to_string())?;
    let rails = usize::try_from(raw_rails)
        .map_err(|_| "Rail Fence 'rails' parameter out of range".to_string())?;
    if !(2..=MAX_RAIL_FENCE_RAILS).contains(&rails) {
        return Err(format!(
            "Rail Fence 'rails' must be between 2 and {MAX_RAIL_FENCE_RAILS}, got {rails}"
        ));
    }

    let cycle = 2 * (rails - 1);
    let offset = match obj.get("offset") {
        None => 0usize,
        Some(v) => {
            let raw_offset = v.as_u64().ok_or_else(|| {
                "Rail Fence 'offset' must be a non-negative integer".to_string()
            })?;
            let off = usize::try_from(raw_offset)
                .map_err(|_| "Rail Fence 'offset' parameter out of range".to_string())?;
            if off >= cycle {
                return Err(format!(
                    "Rail Fence 'offset' ({off}) must be less than cycle length {cycle}"
                ));
            }
            off
        }
    };

    Ok((rails, offset))
}

#[inline]
fn rail_fence_rail_at(index: usize, rails: usize, offset: usize) -> usize {
    let cycle = 2 * (rails - 1);
    let pos = (index % cycle + offset) % cycle;
    if pos < rails {
        pos
    } else {
        cycle - pos
    }
}

fn rail_fence_encode_raw(input: &[u8], rails: usize, offset: usize) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut fence: Vec<Vec<u8>> = vec![Vec::new(); rails];
    for (i, &b) in input.iter().enumerate() {
        let r = rail_fence_rail_at(i, rails, offset);
        fence[r].push(b);
    }
    let mut out = Vec::with_capacity(input.len());
    for rail in fence {
        out.extend_from_slice(&rail);
    }
    out
}

fn rail_fence_decode_raw(
    input: &[u8],
    rails: usize,
    offset: usize,
    budget: &Budget,
) -> Result<Vec<u8>, String> {
    budget.check_timeout()?;
    budget.check_output_limit(input.len())?;
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let mut counts = vec![0usize; rails];
    for i in 0..input.len() {
        if i.is_multiple_of(TIMEOUT_CHECK_INTERVAL) {
            budget.check_timeout()?;
        }
        let r = rail_fence_rail_at(i, rails, offset);
        counts[r] += 1;
    }

    let mut cursors = vec![0usize; rails];
    let mut acc = 0usize;
    for r in 0..rails {
        cursors[r] = acc;
        acc += counts[r];
    }

    let mut out = Vec::with_capacity(input.len());
    for i in 0..input.len() {
        if i.is_multiple_of(TIMEOUT_CHECK_INTERVAL) {
            budget.check_timeout()?;
        }
        let r = rail_fence_rail_at(i, rails, offset);
        let pos = cursors[r];
        let byte = *input
            .get(pos)
            .ok_or_else(|| "Rail Fence internal index out of bounds".to_string())?;
        out.push(byte);
        cursors[r] = pos + 1;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaconVariant {
    Distinct26,
    Classic24,
}

fn parse_bacon_variant(params: Option<&serde_json::Value>) -> Result<BaconVariant, String> {
    let Some(p) = params else {
        return Ok(BaconVariant::Distinct26);
    };
    let obj = p
        .as_object()
        .ok_or_else(|| "Bacon params must be a JSON object".to_string())?;
    match obj.get("variant") {
        None => Ok(BaconVariant::Distinct26),
        Some(v) => match v.as_str() {
            Some("26") => Ok(BaconVariant::Distinct26),
            Some("24") => Ok(BaconVariant::Classic24),
            _ => Err("Bacon 'variant' parameter must be \"26\" or \"24\"".to_string()),
        },
    }
}

#[inline]
fn is_bacon_valid_byte(b: u8) -> bool {
    matches!(
        b,
        b'A' | b'B' | b'a' | b'b' | b'0' | b'1' | b'/' | b' ' | b'\t' | b'\r' | b'\n'
    )
}

#[inline]
fn is_bacon_symbol_byte(b: u8) -> bool {
    matches!(b, b'A' | b'B' | b'a' | b'b' | b'0' | b'1')
}

fn parse_polybius_size(params: Option<&serde_json::Value>) -> Result<usize, String> {
    let Some(p) = params else {
        return Ok(5);
    };
    let obj = p
        .as_object()
        .ok_or_else(|| "Polybius params must be a JSON object".to_string())?;
    match obj.get("size") {
        None => Ok(5),
        Some(v) => match v.as_u64() {
            Some(5) => Ok(5),
            Some(6) => Ok(6),
            _ => Err("Polybius 'size' parameter must be integer 5 or 6".to_string()),
        },
    }
}

#[inline]
fn is_polybius_fast_byte(b: u8) -> bool {
    matches!(b, b'1'..=b'6' | b' ' | b'\t' | b'\r' | b'\n')
}

fn mod_inverse_26(a: u8) -> Option<u8> {
    (1u8..26).find(|&x| ((a as u16 * x as u16) % 26) == 1)
}

fn parse_affine_params(params: Option<&serde_json::Value>) -> Result<(u8, u8, u8), String> {
    let obj = params
        .and_then(|p| p.as_object())
        .ok_or_else(|| "Affine codec requires params object with integers 'a' and 'b'".to_string())?;
    let a_raw = obj
        .get("a")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "Missing or invalid integer 'a' parameter for Affine".to_string())?;
    let b_raw = obj
        .get("b")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "Missing or invalid integer 'b' parameter for Affine".to_string())?;
    let a_mod = a_raw.rem_euclid(26) as u8;
    let b_mod = b_raw.rem_euclid(26) as u8;
    let a_inv = mod_inverse_26(a_mod).ok_or_else(|| {
        format!("Affine parameter 'a' ({a_raw} ≡ {a_mod} mod 26) is not coprime to 26")
    })?;
    Ok((a_mod, b_mod, a_inv))
}

fn decode_hex_string(raw: &str) -> Result<Vec<u8>, String> {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if stripped.is_empty() || !stripped.len().is_multiple_of(2) {
        return Err("Hex key must be a non-empty even-length hexadecimal string".to_string());
    }
    let bytes = stripped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| format!("Invalid hex character '{}' in key_hex", pair[0] as char))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| format!("Invalid hex character '{}' in key_hex", pair[1] as char))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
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

fn parse_xor_key(params: Option<&serde_json::Value>) -> Result<(Vec<u8>, serde_json::Value), String> {
    let obj = params.and_then(|p| p.as_object()).ok_or_else(|| {
        "XOR key codec requires params object with 'key', 'key_hex', or 'key_bytes'".to_string()
    })?;

    let has_key = obj.contains_key("key");
    let has_hex = obj.contains_key("key_hex");
    let has_bytes = obj.contains_key("key_bytes");
    let provided = usize::from(has_key) + usize::from(has_hex) + usize::from(has_bytes);

    if provided == 0 {
        return Err("Missing required XOR key parameter ('key', 'key_hex', or 'key_bytes')".to_string());
    }
    if provided > 1 {
        return Err("Specify only one of 'key', 'key_hex', or 'key_bytes'".to_string());
    }

    if let Some(v) = obj.get("key") {
        let s = v
            .as_str()
            .ok_or_else(|| "XOR 'key' parameter must be a UTF-8 string".to_string())?;
        if s.is_empty() {
            return Err("XOR 'key' parameter must be non-empty".to_string());
        }
        return Ok((s.as_bytes().to_vec(), serde_json::json!({ "key": s })));
    }

    if let Some(v) = obj.get("key_hex") {
        let s = v
            .as_str()
            .ok_or_else(|| "XOR 'key_hex' parameter must be a hex string".to_string())?;
        let key_bytes = decode_hex_string(s)?;
        return Ok((key_bytes, serde_json::json!({ "key_hex": s })));
    }

    if let Some(v) = obj.get("key_bytes") {
        let arr = v
            .as_array()
            .ok_or_else(|| "XOR 'key_bytes' parameter must be an array of bytes (0..=255)".to_string())?;
        if arr.is_empty() {
            return Err("XOR 'key_bytes' array must be non-empty".to_string());
        }
        let mut key_bytes = Vec::with_capacity(arr.len());
        for elem in arr {
            let n = elem.as_u64().ok_or_else(|| {
                "Each element in 'key_bytes' must be an integer in 0..=255".to_string()
            })?;
            let b = u8::try_from(n).map_err(|_| {
                format!("Byte value {n} in 'key_bytes' is out of range 0..=255")
            })?;
            key_bytes.push(b);
        }
        let json_bytes: Vec<u8> = key_bytes.clone();
        return Ok((key_bytes, serde_json::json!({ "key_bytes": json_bytes })));
    }

    Err("Missing required XOR key parameter".to_string())
}

fn parse_xor_1byte_key(params: Option<&serde_json::Value>) -> Result<u8, String> {
    let obj = params
        .and_then(|p| p.as_object())
        .ok_or_else(|| "XOR 1-byte codec requires params object with 'key'".to_string())?;
    let val = obj
        .get("key")
        .ok_or_else(|| "Missing required 'key' parameter for xor_1byte".to_string())?;

    if let Some(n) = val.as_u64() {
        return u8::try_from(n)
            .map_err(|_| format!("XOR 1-byte 'key' integer {n} out of range 0..=255"));
    }

    if let Some(s) = val.as_str() {
        let hex = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        if hex.is_empty() || hex.len() > 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "Invalid XOR 1-byte hex 'key' string '{s}'; expected '0xNN' or 'NN'"
            ));
        }
        return u8::from_str_radix(hex, 16)
            .map_err(|_| format!("Failed to parse XOR 1-byte hex key '{s}'"));
    }

    Err("XOR 1-byte 'key' must be an integer (0..=255) or hex string ('0xNN' / 'NN')".to_string())
}

fn score_xor_plaintext(bytes: &[u8]) -> Option<f64> {
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }

    let s = std::str::from_utf8(bytes).ok()?;

    let mut total_chars = 0usize;
    let mut text_like_chars = 0usize;
    let mut control_chars = 0usize;
    let mut score_sum = 0.0f64;

    let mut prev_ascii_letter: Option<u8> = None;
    let mut prev_was_lower = false;
    let mut case_flip_count = 0usize;
    let mut bigram_total = 0usize;
    let mut bigram_hits = 0usize;

    for c in s.chars() {
        total_chars += 1;
        if c.is_ascii_lowercase() {
            let b = c as u8;
            let idx = (b - b'a') as usize;
            score_sum += 0.90 + ENGLISH_LETTER_FREQ[idx] * 14.0;
            text_like_chars += 1;
            if let Some(prev) = prev_ascii_letter {
                bigram_total += 1;
                if is_common_latin_bigram(prev, b) {
                    bigram_hits += 1;
                }
            }
            prev_ascii_letter = Some(b);
            prev_was_lower = true;
        } else if c.is_ascii_uppercase() {
            let lower = c.to_ascii_lowercase() as u8;
            let idx = (lower - b'a') as usize;
            score_sum += 0.72 + ENGLISH_LETTER_FREQ[idx] * 12.0;
            text_like_chars += 1;
            if prev_was_lower {
                case_flip_count += 1;
            }
            if let Some(prev) = prev_ascii_letter {
                bigram_total += 1;
                if is_common_latin_bigram(prev, lower) {
                    bigram_hits += 1;
                }
            }
            prev_ascii_letter = Some(lower);
            prev_was_lower = false;
        } else if c == ' ' {
            score_sum += 1.65;
            text_like_chars += 1;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else if matches!(c, '\n' | '\r' | '\t') {
            score_sum += 0.85;
            text_like_chars += 1;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else if c.is_ascii_digit() {
            score_sum += 0.65;
            text_like_chars += 1;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else if matches!(
            c,
            '.' | ','
                | '!'
                | '?'
                | ':'
                | ';'
                | '-'
                | '_'
                | '\''
                | '"'
                | '('
                | ')'
                | '/'
                | '@'
                | '='
                | '['
                | ']'
                | '{'
                | '}'
        ) {
            score_sum += 0.55;
            text_like_chars += 1;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else if matches!(c, '#' | '$' | '%' | '&' | '+' | '*' | '<' | '>') {
            score_sum += 0.10;
            text_like_chars += 1;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else if c.is_ascii_graphic() {

            score_sum -= 1.20;
            text_like_chars += 1;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else if c.is_control() {
            control_chars += 1;
            score_sum -= 5.0;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else if c.is_alphabetic() {

            score_sum += 1.15;
            text_like_chars += 1;
            prev_ascii_letter = None;
            prev_was_lower = false;
        } else {
            score_sum -= 0.60;
            prev_ascii_letter = None;
            prev_was_lower = false;
        }
    }

    if total_chars == 0 {
        return None;
    }

    let total_f64 = total_chars as f64;
    let control_ratio = control_chars as f64 / total_f64;
    if control_chars > 0 && (total_chars <= 32 || control_ratio > 0.02) {
        return None;
    }

    let text_ratio = text_like_chars as f64 / total_f64;
    if text_ratio < 0.85 {
        return None;
    }

    let avg_char_score = score_sum / total_f64;
    let bigram_bonus = if bigram_total > 0 {
        0.80 * (bigram_hits as f64 / bigram_total as f64)
    } else {
        0.0
    };
    let case_flip_penalty = 0.45 * (case_flip_count as f64 / total_f64);
    let trimmed = s.trim();
    let t_bytes = trimmed.as_bytes();
    let json_bonus = if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        if serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
            0.60
        } else {
            0.0
        }
    } else if (trimmed.starts_with('}') && trimmed.ends_with('{'))
        || (trimmed.starts_with(']') && trimmed.ends_with('['))
    {

        0.55
    } else {
        0.0
    };

    let intermediate_bonus = if t_bytes.len() >= 8
        && t_bytes.len().is_multiple_of(2)
        && t_bytes.iter().all(|b| b.is_ascii_hexdigit())
    {
        0.80
    } else if t_bytes.len() >= 12
        && !t_bytes.iter().any(|b| b.is_ascii_whitespace())
        && t_bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        0.35
    } else if s
        .chars()
        .filter(|&c| crate::features::is_vietnamese_nfc_char(c))
        .count()
        >= 2
    {
        0.65
    } else {
        0.0
    };

    let final_score =
        avg_char_score + bigram_bonus + json_bonus + intermediate_bonus - case_flip_penalty;

    if final_score < MIN_PLAUSIBLE_XOR_SCORE {
        return None;
    }
    Some(final_score)
}

fn xor_1byte_ranked_candidates(input: &[u8], budget: &Budget) -> Result<Vec<DecodeOutput>, String> {
    budget.check_timeout()?;
    if input.is_empty() {
        return Err("Cannot auto-decode empty input with single-byte XOR".to_string());
    }
    budget.check_output_limit(input.len())?;

    let mut scored: Vec<(f64, u8, Vec<u8>)> = Vec::new();
    for key in 1u8..=255 {
        budget.check_timeout()?;
        let candidate: Vec<u8> = input.iter().map(|&b| b ^ key).collect();
        if let Some(score) = score_xor_plaintext(&candidate) {
            scored.push((score, key, candidate));
        }
    }

    if scored.is_empty() {
        return Err("No plausible single-byte XOR key found".to_string());
    }

    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(MAX_XOR_CANDIDATES);

    Ok(scored
        .into_iter()
        .map(|(_, key, bytes)| {
            DecodeOutput::with_params(
                bytes,
                serde_json::json!({
                    "key": key,
                    "key_hex": format!("0x{:02x}", key),
                }),
            )
        })
        .collect())
}

pub struct Rot13Codec;

impl Codec for Rot13Codec {
    fn id(&self) -> &'static str {
        "rot13"
    }

    fn name(&self) -> &'static str {
        "ROT13"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && (features.alpha_upper_ratio + features.alpha_lower_ratio) > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        Ok(DecodeOutput::plain(
            input.iter().map(|&b| rot13_byte(b)).collect(),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(input.iter().map(|&b| rot13_byte(b)).collect())
    }
}

pub struct Rot47Codec;

impl Codec for Rot47Codec {
    fn id(&self) -> &'static str {
        "rot47"
    }

    fn name(&self) -> &'static str {
        "ROT47"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0 && features.is_valid_utf8 && features.printable_ascii_ratio > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        Ok(DecodeOutput::plain(
            input.iter().map(|&b| rot47_byte(b)).collect(),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(input.iter().map(|&b| rot47_byte(b)).collect())
    }
}

pub struct Rot5Codec;

impl Codec for Rot5Codec {
    fn id(&self) -> &'static str {
        "rot5"
    }

    fn name(&self) -> &'static str {
        "ROT5"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0 && features.digit_ratio > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        Ok(DecodeOutput::plain(
            input.iter().map(|&b| rot5_byte(b)).collect(),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(input.iter().map(|&b| rot5_byte(b)).collect())
    }
}

pub struct Rot18Codec;

impl Codec for Rot18Codec {
    fn id(&self) -> &'static str {
        "rot18"
    }

    fn name(&self) -> &'static str {
        "ROT18"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && (features.alpha_upper_ratio + features.alpha_lower_ratio + features.digit_ratio)
                > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        Ok(DecodeOutput::plain(
            input.iter().map(|&b| rot18_byte(b)).collect(),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(input.iter().map(|&b| rot18_byte(b)).collect())
    }
}

pub struct AtbashCodec;

impl Codec for AtbashCodec {
    fn id(&self) -> &'static str {
        "atbash"
    }

    fn name(&self) -> &'static str {
        "Atbash Cipher"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && (features.alpha_upper_ratio + features.alpha_lower_ratio) > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        Ok(DecodeOutput::plain(
            input.iter().map(|&b| atbash_byte(b)).collect(),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(input.iter().map(|&b| atbash_byte(b)).collect())
    }
}

pub struct CaesarCodec;

impl Codec for CaesarCodec {
    fn id(&self) -> &'static str {
        "caesar"
    }

    fn name(&self) -> &'static str {
        "Caesar Cipher"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && (features.alpha_upper_ratio + features.alpha_lower_ratio) > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        let shift_mod = parse_caesar_shift(params)?;
        let inv_shift = (26 - shift_mod) % 26;
        Ok(DecodeOutput::with_params(
            caesar_shift_bytes(input, inv_shift),
            serde_json::json!({ "shift": shift_mod }),
        ))
    }

    fn decode_candidates(
        &self,
        input: &[u8],
        budget: &Budget,
    ) -> Result<Vec<DecodeOutput>, String> {
        caesar_ranked_candidates(input, budget)
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let shift_mod = parse_caesar_shift(params)?;
        Ok(caesar_shift_bytes(input, shift_mod))
    }
}

pub struct CaesarAutoCodec;

impl Codec for CaesarAutoCodec {
    fn id(&self) -> &'static str {
        "caesar_auto"
    }

    fn name(&self) -> &'static str {
        "Caesar Cipher (Auto)"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn supports_encode(&self) -> bool {
        false
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && (features.alpha_upper_ratio + features.alpha_lower_ratio) > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if let Some(p) = params {
            if p.as_object().is_some_and(|o| o.contains_key("shift")) {
                return CaesarCodec.decode(input, Some(p), budget);
            }
            if !p.is_object() {
                return Err("Caesar auto params must be a JSON object".to_string());
            }
        }
        let candidates = self.decode_candidates(input, budget)?;
        candidates
            .into_iter()
            .next()
            .ok_or_else(|| "No Caesar candidate produced".to_string())
    }

    fn decode_candidates(
        &self,
        input: &[u8],
        budget: &Budget,
    ) -> Result<Vec<DecodeOutput>, String> {
        caesar_ranked_candidates(input, budget)
    }

    fn encode(
        &self,
        _input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Err("Codec 'caesar_auto' does not support encoding; use 'caesar' with 'shift'".to_string())
    }
}

pub struct VigenereCodec;

impl Codec for VigenereCodec {
    fn id(&self) -> &'static str {
        "vigenere"
    }

    fn name(&self) -> &'static str {
        "Vigenere Cipher"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && (features.alpha_upper_ratio + features.alpha_lower_ratio) > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        let key = parse_vigenere_key(params)?;
        let out = vigenere_transform(input, key, true);
        Ok(DecodeOutput::with_params(
            out,
            serde_json::json!({ "key": key }),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let key = parse_vigenere_key(params)?;
        Ok(vigenere_transform(input, key, false))
    }
}

pub struct RailFenceCodec;

impl Codec for RailFenceCodec {
    fn id(&self) -> &'static str {
        "rail_fence"
    }

    fn name(&self) -> &'static str {
        "Rail Fence Cipher"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 2
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let (rails, offset) = parse_rail_fence_params(params)?;
        let out = rail_fence_decode_raw(input, rails, offset, budget)?;
        let out_params = if offset == 0 {
            serde_json::json!({ "rails": rails })
        } else {
            serde_json::json!({ "rails": rails, "offset": offset })
        };
        Ok(DecodeOutput::with_params(out, out_params))
    }

    fn decode_candidates(
        &self,
        input: &[u8],
        budget: &Budget,
    ) -> Result<Vec<DecodeOutput>, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Err("Cannot auto-decode empty input with Rail Fence cipher".to_string());
        }
        budget.check_output_limit(input.len())?;

        let mut out = Vec::with_capacity(5);
        for rails in 2usize..=6 {
            budget.check_timeout()?;
            let decoded = rail_fence_decode_raw(input, rails, 0, budget)?;
            out.push(DecodeOutput::with_params(
                decoded,
                serde_json::json!({ "rails": rails }),
            ));
        }
        Ok(out)
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let (rails, offset) = parse_rail_fence_params(params)?;
        Ok(rail_fence_encode_raw(input, rails, offset))
    }
}

pub struct BaconCodec;

impl Codec for BaconCodec {
    fn id(&self) -> &'static str {
        "bacon"
    }

    fn name(&self) -> &'static str {
        "Bacon Cipher"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len < 5 || !features.is_valid_utf8 {
            return false;
        }
        let head = &features.head_bytes[..features.head_len];
        let tail = &features.tail_bytes[..features.tail_len];
        head.iter().all(|&b| is_bacon_valid_byte(b))
            && tail.iter().all(|&b| is_bacon_valid_byte(b))
            && (head.iter().any(|&b| is_bacon_symbol_byte(b))
                || tail.iter().any(|&b| is_bacon_symbol_byte(b)))
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let variant = parse_bacon_variant(params)?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Bacon input must be valid UTF-8: {e}"))?;
        if s.is_empty() {
            return Ok(match variant {
                BaconVariant::Distinct26 => DecodeOutput::plain(Vec::new()),
                BaconVariant::Classic24 => {
                    DecodeOutput::with_params(Vec::new(), serde_json::json!({ "variant": "24" }))
                }
            });
        }

        let mut out = Vec::with_capacity(s.len() / 5 + 1);
        let mut bit_buf = 0u8;
        let mut bit_count = 0u8;

        for (idx, b) in s.bytes().enumerate() {
            if idx.is_multiple_of(TIMEOUT_CHECK_INTERVAL) {
                budget.check_timeout()?;
            }
            match b {
                b'A' | b'a' | b'0' => {
                    bit_buf <<= 1;
                    bit_count += 1;
                }
                b'B' | b'b' | b'1' => {
                    bit_buf = (bit_buf << 1) | 1;
                    bit_count += 1;
                }
                b' ' | b'\t' | b'\r' | b'\n' => {
                    if bit_count != 0 {
                        return Err(format!(
                            "Incomplete Bacon 5-bit group ({bit_count} symbols) before whitespace"
                        ));
                    }
                    continue;
                }
                b'/' => {
                    if bit_count != 0 {
                        return Err(format!(
                            "Incomplete Bacon 5-bit group ({bit_count} symbols) before '/'"
                        ));
                    }
                    budget.check_output_limit(out.len().saturating_add(1))?;
                    out.push(b' ');
                    continue;
                }
                other => {
                    return Err(format!(
                        "Invalid character 0x{other:02x} in Bacon ciphertext"
                    ));
                }
            }

            if bit_count == 5 {
                let decoded_byte = match variant {
                    BaconVariant::Distinct26 => {
                        if bit_buf >= 26 {
                            return Err(format!(
                                "Bacon code {bit_buf} out of range for 26-letter alphabet"
                            ));
                        }
                        b'A' + bit_buf
                    }
                    BaconVariant::Classic24 => *BACON_24_ALPHABET.get(bit_buf as usize).ok_or_else(
                        || {
                            format!(
                                "Bacon code {bit_buf} out of range for 24-letter alphabet"
                            )
                        },
                    )?,
                };
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(decoded_byte);
                bit_buf = 0;
                bit_count = 0;
            }
        }

        if bit_count != 0 {
            return Err(format!(
                "Incomplete trailing Bacon group ({bit_count} symbols, expected 5)"
            ));
        }

        if out.is_empty() {
            return Err("Bacon input contains no valid symbols".to_string());
        }

        budget.check_output_limit(out.len())?;
        Ok(match variant {
            BaconVariant::Distinct26 => DecodeOutput::plain(out),
            BaconVariant::Classic24 => {
                DecodeOutput::with_params(out, serde_json::json!({ "variant": "24" }))
            }
        })
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let variant = parse_bacon_variant(params)?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Bacon encode input must be valid UTF-8: {e}"))?;
        if s.is_empty() {
            return Ok(Vec::new());
        }

        let mut out = Vec::with_capacity(s.len().saturating_mul(6));
        for (idx, c) in s.chars().enumerate() {
            if idx > 0 {
                out.push(b' ');
            }
            if c == ' ' {
                out.push(b'/');
                continue;
            }
            if !c.is_ascii_alphabetic() {
                return Err(format!("Bacon encode does not support character {c:?}"));
            }
            let upper = c.to_ascii_uppercase() as u8;
            let code = match variant {
                BaconVariant::Distinct26 => upper - b'A',
                BaconVariant::Classic24 => {
                    let normalized = match upper {
                        b'J' => b'I',
                        b'V' => b'U',
                        other => other,
                    };
                    BACON_24_ALPHABET
                        .iter()
                        .position(|&ch| ch == normalized)
                        .ok_or_else(|| format!("Unsupported Bacon letter {c:?}"))?
                        as u8
                }
            };
            for shift in (0u8..5).rev() {
                out.push(if (code >> shift) & 1 == 1 { b'B' } else { b'A' });
            }
        }
        Ok(out)
    }
}

pub struct PolybiusCodec;

impl Codec for PolybiusCodec {
    fn id(&self) -> &'static str {
        "polybius"
    }

    fn name(&self) -> &'static str {
        "Polybius Square"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len < 2 || !features.is_valid_utf8 || features.digit_ratio <= 0.0 {
            return false;
        }
        let head = &features.head_bytes[..features.head_len];
        let tail = &features.tail_bytes[..features.tail_len];
        head.iter().all(|&b| is_polybius_fast_byte(b))
            && tail.iter().all(|&b| is_polybius_fast_byte(b))
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let size = parse_polybius_size(params)?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Polybius input must be valid UTF-8: {e}"))?;
        if s.is_empty() {
            return Ok(if size == 6 {
                DecodeOutput::with_params(Vec::new(), serde_json::json!({ "size": 6 }))
            } else {
                DecodeOutput::plain(Vec::new())
            });
        }

        let max_digit = b'0' + (size as u8);
        let alphabet: &[u8] = if size == 6 {
            POLYBIUS_6X6_ALPHABET
        } else {
            POLYBIUS_5X5_ALPHABET
        };

        let mut out = Vec::with_capacity(s.len() / 2 + 1);
        let mut word_count = 0usize;

        for word in s.split_whitespace() {
            if word_count.is_multiple_of(TIMEOUT_CHECK_INTERVAL) {
                budget.check_timeout()?;
            }
            let wbytes = word.as_bytes();
            if !wbytes.len().is_multiple_of(2) {
                return Err(format!(
                    "Polybius chunk '{word}' has odd length ({})",
                    wbytes.len()
                ));
            }
            if word_count > 0 {
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(b' ');
            }
            for pair in wbytes.chunks_exact(2) {
                let r = pair[0];
                let c = pair[1];
                if !(b'1'..=max_digit).contains(&r) || !(b'1'..=max_digit).contains(&c) {
                    return Err(format!(
                        "Polybius pair '{}{}' outside valid range 1..={size}",
                        r as char, c as char
                    ));
                }
                let idx = ((r - b'1') as usize) * size + ((c - b'1') as usize);
                let decoded = *alphabet
                    .get(idx)
                    .ok_or_else(|| "Polybius coordinate out of bounds".to_string())?;
                budget.check_output_limit(out.len().saturating_add(1))?;
                out.push(decoded);
            }
            word_count += 1;
        }

        if word_count == 0 {
            return Err("Polybius input contains no digit pairs".to_string());
        }

        budget.check_output_limit(out.len())?;
        Ok(if size == 6 {
            DecodeOutput::with_params(out, serde_json::json!({ "size": 6 }))
        } else {
            DecodeOutput::plain(out)
        })
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let size = parse_polybius_size(params)?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Polybius encode input must be valid UTF-8: {e}"))?;
        if s.is_empty() {
            return Ok(Vec::new());
        }

        let alphabet: &[u8] = if size == 6 {
            POLYBIUS_6X6_ALPHABET
        } else {
            POLYBIUS_5X5_ALPHABET
        };

        let mut out = Vec::with_capacity(s.len().saturating_mul(2));
        for c in s.chars() {
            if c == ' ' {
                out.push(b' ');
                continue;
            }
            if !c.is_ascii() {
                return Err(format!("Polybius encode does not support character {c:?}"));
            }
            let mut target = (c as u8).to_ascii_uppercase();
            if size == 5 && target == b'J' {
                target = b'I';
            }
            let pos = alphabet.iter().position(|&ch| ch == target).ok_or_else(|| {
                format!("Polybius {size}x{size} encode does not support character {c:?}")
            })?;
            let row = (pos / size) as u8 + b'1';
            let col = (pos % size) as u8 + b'1';
            out.push(row);
            out.push(col);
        }
        Ok(out)
    }
}

pub struct AffineCodec;

impl Codec for AffineCodec {
    fn id(&self) -> &'static str {
        "affine"
    }

    fn name(&self) -> &'static str {
        "Affine Cipher"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.is_valid_utf8
            && (features.alpha_upper_ratio + features.alpha_lower_ratio) > 0.0
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        let (a_mod, b_mod, a_inv) = parse_affine_params(params)?;

        let out: Vec<u8> = input
            .iter()
            .map(|&byte| match byte {
                b'A'..=b'Z' => {
                    let y = byte - b'A';
                    let diff = (y + 26 - b_mod) % 26;
                    let x = ((a_inv as u16 * diff as u16) % 26) as u8;
                    b'A' + x
                }
                b'a'..=b'z' => {
                    let y = byte - b'a';
                    let diff = (y + 26 - b_mod) % 26;
                    let x = ((a_inv as u16 * diff as u16) % 26) as u8;
                    b'a' + x
                }
                _ => byte,
            })
            .collect();

        Ok(DecodeOutput::with_params(
            out,
            serde_json::json!({ "a": a_mod, "b": b_mod }),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let (a_mod, b_mod, _) = parse_affine_params(params)?;
        Ok(input
            .iter()
            .map(|&byte| match byte {
                b'A'..=b'Z' => {
                    let x = byte - b'A';
                    let y = ((a_mod as u16 * x as u16 + b_mod as u16) % 26) as u8;
                    b'A' + y
                }
                b'a'..=b'z' => {
                    let x = byte - b'a';
                    let y = ((a_mod as u16 * x as u16 + b_mod as u16) % 26) as u8;
                    b'a' + y
                }
                _ => byte,
            })
            .collect())
    }
}

pub struct XorKeyCodec;

impl Codec for XorKeyCodec {
    fn id(&self) -> &'static str {
        "xor_key"
    }

    fn name(&self) -> &'static str {
        "Repeating-Key XOR"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        let (key, normalized_params) = parse_xor_key(params)?;
        let out: Vec<u8> = input
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        Ok(DecodeOutput::with_params(out, normalized_params))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let (key, _) = parse_xor_key(params)?;
        Ok(input
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect())
    }
}

pub struct Xor1ByteCodec;

impl Codec for Xor1ByteCodec {
    fn id(&self) -> &'static str {
        "xor_1byte"
    }

    fn name(&self) -> &'static str {
        "Single-Byte XOR"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        let key = parse_xor_1byte_key(params)?;
        let out: Vec<u8> = input.iter().map(|&b| b ^ key).collect();
        Ok(DecodeOutput::with_params(
            out,
            serde_json::json!({
                "key": key,
                "key_hex": format!("0x{:02x}", key),
            }),
        ))
    }

    fn decode_candidates(
        &self,
        input: &[u8],
        budget: &Budget,
    ) -> Result<Vec<DecodeOutput>, String> {
        xor_1byte_ranked_candidates(input, budget)
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let key = parse_xor_1byte_key(params)?;
        Ok(input.iter().map(|&b| b ^ key).collect())
    }
}

pub struct XorSingleByteAutoCodec;

impl Codec for XorSingleByteAutoCodec {
    fn id(&self) -> &'static str {
        "xor_single_byte_auto"
    }

    fn name(&self) -> &'static str {
        "Single-Byte XOR (Auto)"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn supports_encode(&self) -> bool {
        false
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if let Some(p) = params {
            if p.as_object().is_some_and(|o| o.contains_key("key")) {
                return Xor1ByteCodec.decode(input, Some(p), budget);
            }
            if !p.is_object() {
                return Err("XOR single-byte auto params must be a JSON object".to_string());
            }
        }
        let candidates = self.decode_candidates(input, budget)?;
        candidates
            .into_iter()
            .next()
            .ok_or_else(|| "No plausible single-byte XOR key found".to_string())
    }

    fn decode_candidates(
        &self,
        input: &[u8],
        budget: &Budget,
    ) -> Result<Vec<DecodeOutput>, String> {
        xor_1byte_ranked_candidates(input, budget)
    }

    fn encode(
        &self,
        _input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Err("Codec 'xor_single_byte_auto' does not support encoding; use 'xor_1byte'".to_string())
    }
}

pub struct BitNotCodec;

impl Codec for BitNotCodec {
    fn id(&self) -> &'static str {
        "bit_not"
    }

    fn name(&self) -> &'static str {
        "Bitwise NOT"
    }

    fn category(&self) -> &'static str {
        "classic"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        Ok(DecodeOutput::plain(input.iter().map(|&b| !b).collect()))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(input.iter().map(|&b| !b).collect())
    }
}

const MIN_REPEATING_XOR_KEY_LEN: usize = 2;
const MAX_REPEATING_XOR_KEY_LEN: usize = 16;
const MIN_STATISTICAL_XOR_INPUT_LEN: usize = 24;
const MAX_XOR_ANALYSIS_SAMPLE: usize = 2048;

pub fn is_ascii_xor_binary(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let mut has_ctrl = false;
    for &b in bytes {
        if b >= 0x80 {
            return false;
        }
        if b == 0x00 || b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) {
            has_ctrl = true;
        }
    }
    has_ctrl
}

pub fn has_periodic_xor_highbit_signature(bytes: &[u8]) -> bool {
    if bytes.len() < 16 {
        return false;
    }
    let sample = &bytes[..bytes.len().min(256)];
    if !sample
        .iter()
        .any(|&b| b >= 0x80 || is_disallowed_xor_ctrl(b))
    {
        return false;
    }
    for key_len in 2usize..=4 {
        let mut all_cols_const_msb = true;
        for col in 0..key_len {
            let first_msb = sample[col] & 0x80;
            let mut idx = col + key_len;
            while idx < sample.len() {
                if (sample[idx] & 0x80) != first_msb {
                    all_cols_const_msb = false;
                    break;
                }
                idx += key_len;
            }
            if !all_cols_const_msb {
                break;
            }
        }
        if all_cols_const_msb {
            return true;
        }
    }
    false
}

pub fn is_likely_xor_binary(bytes: &[u8]) -> bool {
    if is_ascii_xor_binary(bytes) {
        return true;
    }
    if bytes.len() < 8 {
        return false;
    }
    let high_bit_count = bytes.iter().filter(|&&b| b >= 0x80).count();
    if high_bit_count.saturating_mul(100) >= bytes.len().saturating_mul(90) {
        return true;
    }
    if has_periodic_xor_highbit_signature(bytes) {
        return true;
    }

    if bytes.len() <= 1024 {
        'key_loop: for k in 1u8..=255 {
            for &b in bytes {
                if is_disallowed_xor_ctrl(b ^ k) {
                    continue 'key_loop;
                }
            }
            let xored: Vec<u8> = bytes.iter().map(|&b| b ^ k).collect();
            if std::str::from_utf8(&xored).is_ok() {
                return true;
            }
        }
    }
    false
}

#[inline]
fn is_disallowed_xor_ctrl(b: u8) -> bool {
    b == 0x00 || b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
}

#[inline]
pub fn is_clean_xor_key_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

#[inline]
pub fn is_junk_xor_key_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'-' | b' ' | b'!' | b'@' | b'#' | b'$' | b'.' | b':'
        ))
}

pub fn has_chaotic_symbol_cluster(bytes: &[u8]) -> bool {
    let check_run = |slice: &[u8]| -> bool {
        if slice.len() < 3 {
            return false;
        }
        if slice.iter().all(|&b| b == slice[0]) {
            return false;
        }
        if slice == b"://" {
            return false;
        }
        if slice
            .iter()
            .all(|&b| matches!(b, b'"' | b':' | b',' | b'{' | b'}' | b'[' | b']'))
        {
            return false;
        }
        true
    };

    let mut run_start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_punctuation() && !matches!(b, b'_' | b'-') {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s) = run_start.take() {
            if check_run(&bytes[s..i]) {
                return true;
            }
        }
    }
    if let Some(s) = run_start {
        if check_run(&bytes[s..]) {
            return true;
        }
    }
    false
}

pub fn is_clean_anchored_flag_bytes(bytes: &[u8]) -> bool {
    let trimmed = bytes.trim_ascii();
    let Some(open) = trimmed.iter().position(|&b| b == b'{') else {
        return false;
    };
    let Some(close) = trimmed.iter().rposition(|&b| b == b'}') else {
        return false;
    };
    if !(2..=12).contains(&open) || close + 1 != trimmed.len() || close < open + 4 {
        return false;
    }
    trimmed[..open].iter().all(|b| b.is_ascii_alphabetic())
        && trimmed[open + 1..close].iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'!')
        })
}

fn minimal_key_period(key: &[u8]) -> usize {
    let n = key.len();
    for p in 1..=(n / 2) {
        if n.is_multiple_of(p) && (0..n).all(|i| key[i] == key[i % p]) {
            return p;
        }
    }
    n
}

fn format_repeating_xor_params(key: &[u8], method: &str) -> serde_json::Value {
    let all_printable_ascii = key.iter().all(|&b| (0x20..=0x7e).contains(&b));
    if all_printable_ascii {
        if let Ok(key_str) = std::str::from_utf8(key) {
            return serde_json::json!({
                "key": key_str,
                "key_len": key.len(),
                "method": method,
            });
        }
    }
    let mut hex = String::with_capacity(key.len() * 2);
    for &b in key {
        use std::fmt::Write;
        let _ = write!(hex, "{:02x}", b);
    }
    serde_json::json!({
        "key_hex": hex,
        "key_len": key.len(),
        "method": method,
    })
}

fn extract_crib_prefix_suffix(pattern: &str) -> (String, String) {
    let trimmed = pattern.trim().trim_matches('*');
    if trimmed.is_empty() {
        return (String::new(), String::new());
    }
    let first_wc = trimmed.find(['*', '?']);
    let last_wc = trimmed.rfind(['*', '?']);
    match (first_wc, last_wc) {
        (Some(f), Some(l)) => (trimmed[..f].to_string(), trimmed[l + 1..].to_string()),
        _ => (trimmed.to_string(), String::new()),
    }
}

#[inline]
fn key_byte_prior(b: u8, known_upper: bool, known_lower: bool, known_ident: bool) -> f64 {
    if b.is_ascii_uppercase() {
        let freq = ENGLISH_LETTER_FREQ[(b - b'A') as usize];
        0.35 + if known_upper { 0.14 } else { 0.0 } + 0.10 * freq
    } else if b.is_ascii_lowercase() {
        let freq = ENGLISH_LETTER_FREQ[(b - b'a') as usize];
        0.35 + if known_lower { 0.14 } else { 0.0 } + 0.10 * freq
    } else if b.is_ascii_digit() {
        0.32 + if known_ident { 0.06 } else { 0.0 }
    } else if matches!(b, b'_' | b'-') {
        0.30 + if known_ident { 0.06 } else { 0.0 }
    } else if b == b' ' {
        0.20
    } else if b.is_ascii_graphic() {
        0.08
    } else {
        -1.50
    }
}

#[inline]
fn score_xor_column_byte(plain_b: u8, ascii_only: bool) -> f64 {
    if is_disallowed_xor_ctrl(plain_b) {
        return -20.0;
    }
    if plain_b >= 0x80 {
        return if ascii_only { -20.0 } else { -0.20 };
    }
    if plain_b.is_ascii_lowercase() {
        1.00 + ENGLISH_LETTER_FREQ[(plain_b - b'a') as usize] * 14.0
    } else if plain_b.is_ascii_uppercase() {
        0.78 + ENGLISH_LETTER_FREQ[(plain_b - b'A') as usize] * 11.0
    } else if plain_b == b' ' {
        1.55
    } else if plain_b.is_ascii_digit() {
        0.72
    } else if matches!(plain_b, b'_' | b'-') {
        0.68
    } else if matches!(plain_b, b'\n' | b'\r' | b'\t') {
        0.70
    } else if matches!(
        plain_b,
        b'{' | b'}'
            | b'.'
            | b','
            | b':'
            | b';'
            | b'!'
            | b'?'
            | b'/'
            | b'@'
            | b'='
            | b'('
            | b')'
            | b'['
            | b']'
            | b'\''
            | b'"'
    ) {
        0.45
    } else if matches!(plain_b, b'#' | b'$' | b'%' | b'&' | b'+' | b'*' | b'<' | b'>') {
        0.05
    } else {

        -1.40
    }
}

#[inline]
fn is_extended_common_bigram(a: u8, b: u8) -> bool {
    is_common_latin_bigram(a, b)
        || matches!(
            (a, b),
            (b's', b'u')
                | (b'u', b'r')
                | (b'p', b'r')
                | (b'c', b'r')
                | (b'b', b'r')
                | (b'g', b'r')
                | (b'f', b'r')
                | (b'd', b'r')
                | (b's', b'p')
                | (b's', b'h')
                | (b'w', b'h')
                | (b'u', b's')
                | (b'u', b'n')
                | (b'u', b'l')
                | (b'u', b'm')
                | (b'e', b'l')
                | (b'e', b'm')
                | (b'e', b't')
                | (b'l', b'a')
                | (b'l', b'i')
                | (b'l', b'o')
                | (b'l', b'y')
                | (b'm', b'a')
                | (b'm', b'i')
                | (b'm', b'o')
                | (b'n', b'a')
                | (b'n', b'i')
                | (b'n', b'o')
                | (b'o', b'l')
                | (b'o', b'm')
                | (b'o', b'p')
                | (b'o', b's')
                | (b'o', b't')
                | (b'o', b'w')
                | (b'p', b'a')
                | (b'p', b'e')
                | (b'p', b'i')
                | (b'p', b'o')
                | (b'r', b's')
                | (b'r', b't')
                | (b's', b'a')
                | (b's', b'i')
                | (b's', b'o')
                | (b't', b'a')
                | (b't', b'u')
                | (b't', b'y')
                | (b'a', b'c')
                | (b'a', b'd')
                | (b'a', b'g')
                | (b'a', b'i')
                | (b'a', b'm')
                | (b'a', b'p')
                | (b'a', b'v')
                | (b'a', b'y')
                | (b'b', b'a')
                | (b'b', b'e')
                | (b'b', b'i')
                | (b'b', b'l')
                | (b'b', b'o')
                | (b'b', b'u')
                | (b'c', b'a')
                | (b'c', b'i')
                | (b'c', b'l')
                | (b'c', b'u')
                | (b'd', b'a')
                | (b'd', b'i')
                | (b'd', b'o')
                | (b'd', b'u')
                | (b'e', b'c')
                | (b'e', b'e')
                | (b'e', b'f')
                | (b'e', b'g')
                | (b'f', b'i')
                | (b'f', b'l')
                | (b'f', b'o')
                | (b'g', b'a')
                | (b'g', b'e')
                | (b'g', b'o')
                | (b'h', b'o')
                | (b'i', b'd')
                | (b'i', b'e')
                | (b'i', b'l')
                | (b'i', b'm')
                | (b'i', b'r')
                | (b'i', b'v')
                | (b'k', b'e')
                | (b'k', b'i')
                | (b'l', b'l')
                | (b'l', b'd')
                | (b'm', b'p')
                | (b'n', b'c')
                | (b'n', b's')
                | (b'o', b'o')
                | (b'p', b'l')
                | (b's', b's')
                | (b't', b't')
                | (b'w', b'a')
                | (b'w', b'e')
                | (b'w', b'i')
                | (b'w', b'o')
                | (b'v', b'a')
                | (b'v', b'i')
                | (b'e', b'y')
        )
}

#[inline]
fn is_bad_word_onset(a: u8, b: u8) -> bool {
    (a == b && !matches!(a, b'a' | b'e' | b'i' | b'o' | b'u'))
        || matches!(
            (a, b),
            (b's', b'r')
                | (b'v', b'r')
                | (b'q', b'r')
                | (b'z', b'r')
                | (b'n', b'r')
                | (b'm', b'r')
                | (b'l', b'r')
                | (b'j', b'r')
                | (b'x', b'r')
                | (b'v', b'l')
                | (b'z', b'l')
                | (b'q', b'l')
                | (b't', b'l')
                | (b'd', b'l')
                | (b'b', b'n')
                | (b'd', b'n')
                | (b'f', b'n')
                | (b'v', b'n')
        )
}

#[inline]
fn is_bad_internal_bigram(a: u8, b: u8) -> bool {
    matches!(
        (a, b),
        (b'u', b'q')
            | (b'u', b'v')
            | (b'u', b'u')
            | (b'j', b'q')
            | (b'q', b'j')
            | (b'q', b'x')
            | (b'x', b'q')
            | (b'v', b'x')
            | (b'x', b'v')
            | (b'z', b'x')
            | (b'x', b'z')
            | (b'q', b'z')
            | (b'z', b'q')
            | (b'w', b'v')
            | (b'v', b'w')
            | (b'k', b'j')
            | (b'f', b'q')
            | (b'q', b'f')
            | (b'v', b'q')
            | (b'q', b'v')
            | (b'j', b'x')
            | (b'x', b'j')
            | (b'q', b'k')
            | (b'j', b'z')
            | (b'z', b'j')
    )
}

fn score_full_repeating_xor_plaintext(
    bytes: &[u8],
    key: &[u8],
    unknown_cols: usize,
    known_upper: bool,
    known_lower: bool,
    known_ident: bool,
) -> Option<f64> {
    if bytes.is_empty() || bytes.iter().any(|&b| is_disallowed_xor_ctrl(b)) {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;

    let mut char_score_sum = 0.0f64;
    let mut total_chars = 0usize;
    let mut bigram_total = 0usize;
    let mut bigram_hits = 0usize;
    let mut bad_bigrams = 0usize;
    let mut bad_onsets = 0usize;
    let mut case_flips = 0usize;

    let mut word_buf: Vec<u8> = Vec::with_capacity(32);
    let mut prev_was_lower = false;

    let flush_word = |buf: &mut Vec<u8>,
                      b_tot: &mut usize,
                      b_hit: &mut usize,
                      b_bad: &mut usize,
                      b_onset: &mut usize| {
        if buf.len() >= 2 {
            if buf.len() >= 4 && is_bad_word_onset(buf[0], buf[1]) {
                *b_onset += 1;
            }
            for w in buf.windows(2) {
                *b_tot += 1;
                if is_extended_common_bigram(w[0], w[1]) {
                    *b_hit += 1;
                }
                if is_bad_internal_bigram(w[0], w[1]) {
                    *b_bad += 1;
                }
            }
        }
        buf.clear();
    };

    for c in s.chars() {
        total_chars += 1;
        if c.is_ascii() {
            let b = c as u8;
            char_score_sum += score_xor_column_byte(b, false);
            if b.is_ascii_lowercase() {
                word_buf.push(b);
                prev_was_lower = true;
            } else if b.is_ascii_uppercase() {
                if prev_was_lower {
                    case_flips += 1;
                }
                word_buf.push(b.to_ascii_lowercase());
                prev_was_lower = false;
            } else {
                flush_word(
                    &mut word_buf,
                    &mut bigram_total,
                    &mut bigram_hits,
                    &mut bad_bigrams,
                    &mut bad_onsets,
                );
                prev_was_lower = false;
            }
        } else {
            flush_word(
                &mut word_buf,
                &mut bigram_total,
                &mut bigram_hits,
                &mut bad_bigrams,
                &mut bad_onsets,
            );
            prev_was_lower = false;
            if c.is_alphabetic() {
                char_score_sum += 1.10;
            } else {
                char_score_sum -= 0.80;
            }
        }
    }
    flush_word(
        &mut word_buf,
        &mut bigram_total,
        &mut bigram_hits,
        &mut bad_bigrams,
        &mut bad_onsets,
    );

    if total_chars == 0 {
        return None;
    }

    let n_f = total_chars as f64;
    let avg_char = char_score_sum / n_f;
    let bigram_bonus = if bigram_total > 0 {
        0.90 * (bigram_hits as f64 / bigram_total as f64)
    } else {
        0.0
    };
    let bad_bigram_penalty = 0.35 * (bad_bigrams as f64);
    let bad_onset_penalty = 0.45 * (bad_onsets as f64);
    let case_flip_penalty = 0.35 * (case_flips as f64 / n_f);

    let key_avg_prior = key
        .iter()
        .map(|&kb| key_byte_prior(kb, known_upper, known_lower, known_ident))
        .sum::<f64>()
        / (key.len().max(1) as f64);

    let uniform_key_bonus = if known_upper
        && key
            .iter()
            .all(|&kb| kb.is_ascii_uppercase() || kb.is_ascii_digit())
    {
        0.30
    } else if known_upper
        && key
            .iter()
            .all(|&kb| kb.is_ascii_uppercase() || kb.is_ascii_digit() || kb == b'_')
    {
        0.22
    } else if known_lower
        && key
            .iter()
            .all(|&kb| kb.is_ascii_lowercase() || kb.is_ascii_digit())
    {
        0.30
    } else if key
        .iter()
        .all(|&kb| kb.is_ascii_alphanumeric() || kb == b'_')
    {
        0.15
    } else {
        -0.25
    };

    let trimmed_s = s.trim_ascii_end();
    let brace_bonus = if let (Some(open), Some(close)) = (trimmed_s.find('{'), trimmed_s.rfind('}'))
    {
        let is_anchored_flag = (2..=12).contains(&open)
            && close + 1 == trimmed_s.len()
            && trimmed_s[..open].bytes().all(|b| b.is_ascii_alphabetic());
        if open < close && is_anchored_flag {
            let inner = &trimmed_s[open + 1..close];
            if inner.contains('{') || inner.contains('}') {
                -0.80
            } else {
                let bad_inner = inner
                    .bytes()
                    .filter(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
                    .count();
                if bad_inner == 0 {
                    let mut dict_hits = 0usize;
                    let mut vowel_segs = 0usize;
                    let mut total_segs = 0usize;
                    for seg in inner.split(['_', '-']).filter(|w| !w.is_empty()) {
                        let lower: String = seg
                            .bytes()
                            .filter(|b| b.is_ascii_alphabetic())
                            .map(|b| b.to_ascii_lowercase() as char)
                            .collect();
                        if lower.len() >= 2 {
                            total_segs += 1;
                            if lower
                                .bytes()
                                .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y'))
                            {
                                vowel_segs += 1;
                            }
                            if crate::scoring::COMMON_EN_WORDS
                                .binary_search(&lower.as_str())
                                .is_ok()
                                || crate::scoring::COMMON_VI_WORDS
                                    .binary_search(&lower.as_str())
                                    .is_ok()
                            {
                                dict_hits += 1;
                            }
                        }
                    }
                    let seg_fit = if total_segs > 0 {
                        0.25 * (vowel_segs as f64 / total_segs as f64)
                            + 0.10 * (dict_hits.min(5) as f64)
                    } else {
                        0.0
                    };
                    0.45 + seg_fit
                } else {

                    -2.20 * (bad_inner as f64 / n_f) - 0.35
                }
            }
        } else {
            -0.45
        }
    } else {
        0.0
    };

    let mdl_penalty = 1.10 * (unknown_cols as f64 / n_f) + 0.035 * (key.len() as f64);

    Some(
        avg_char
            + bigram_bonus
            + 0.35 * key_avg_prior
            + uniform_key_bonus
            + brace_bonus
            - bad_bigram_penalty
            - bad_onset_penalty
            - case_flip_penalty
            - mdl_penalty,
    )
}

#[allow(clippy::too_many_arguments)]
fn solve_unknown_column_top_k(
    sample: &[u8],
    key_len: usize,
    col: usize,
    ascii_only: bool,
    known_upper: bool,
    known_lower: bool,
    known_ident: bool,
    top_k: usize,
    budget: &Budget,
) -> Result<Vec<(f64, u8)>, String> {
    let mut scored: Vec<(f64, u8)> = Vec::with_capacity(64);
    for k in 0u8..=255 {
        if (k & 31) == 0 {
            budget.check_timeout()?;
        }
        let mut sum = 0.0f64;
        let mut count = 0usize;
        let mut valid = true;
        let mut idx = col;
        while idx < sample.len() {
            let plain_b = sample[idx] ^ k;
            if is_disallowed_xor_ctrl(plain_b) || (ascii_only && plain_b >= 0x80) {
                valid = false;
                break;
            }
            sum += score_xor_column_byte(plain_b, ascii_only);
            count += 1;
            idx += key_len;
        }
        if !valid || count == 0 {
            continue;
        }
        let col_score =
            (sum / count as f64) + 0.35 * key_byte_prior(k, known_upper, known_lower, known_ident);
        scored.push((col_score, k));
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(top_k);
    Ok(scored)
}

#[allow(clippy::too_many_arguments)]
fn refine_repeating_key_candidates(
    sample: &[u8],
    base_key: &mut [u8],
    unknown_cols: &[usize],
    col_candidates: &[Vec<(f64, u8)>],
    known_upper: bool,
    known_lower: bool,
    known_ident: bool,
    budget: &Budget,
) -> Result<(), String> {
    if unknown_cols.is_empty() {
        return Ok(());
    }
    let key_len = base_key.len();
    let mut buf = vec![0u8; sample.len()];

    let eval_key = |k: &[u8], out_buf: &mut [u8]| -> Option<f64> {
        for (i, &b) in sample.iter().enumerate() {
            out_buf[i] = b ^ k[i % key_len];
        }
        score_full_repeating_xor_plaintext(
            out_buf,
            k,
            unknown_cols.len(),
            known_upper,
            known_lower,
            known_ident,
        )
    };

    if unknown_cols.len() == 1 {
        let col = unknown_cols[0];
        let mut best_score = f64::NEG_INFINITY;
        let mut best_k = base_key[col];
        for &(_, cand_k) in &col_candidates[0] {
            budget.check_timeout()?;
            base_key[col] = cand_k;
            if let Some(sc) = eval_key(base_key, &mut buf) {
                if sc > best_score {
                    best_score = sc;
                    best_k = cand_k;
                }
            }
        }
        base_key[col] = best_k;
        return Ok(());
    }

    if unknown_cols.len() == 2 {
        let c0 = unknown_cols[0];
        let c1 = unknown_cols[1];
        let mut best_score = f64::NEG_INFINITY;
        let mut best_pair = (base_key[c0], base_key[c1]);
        for &(_, k0) in col_candidates[0].iter().take(8) {
            base_key[c0] = k0;
            for &(_, k1) in col_candidates[1].iter().take(8) {
                budget.check_timeout()?;
                base_key[c1] = k1;
                if let Some(sc) = eval_key(base_key, &mut buf) {
                    if sc > best_score {
                        best_score = sc;
                        best_pair = (k0, k1);
                    }
                }
            }
        }
        base_key[c0] = best_pair.0;
        base_key[c1] = best_pair.1;
        return Ok(());
    }

    let mut best_score = eval_key(base_key, &mut buf).unwrap_or(f64::NEG_INFINITY);
    for _pass in 0..2 {
        let mut improved = false;
        for (u_idx, &col) in unknown_cols.iter().enumerate() {
            let orig = base_key[col];
            let mut best_k = orig;
            for &(_, cand_k) in col_candidates[u_idx].iter().take(10) {
                budget.check_timeout()?;
                base_key[col] = cand_k;
                if let Some(sc) = eval_key(base_key, &mut buf) {
                    if sc > best_score {
                        best_score = sc;
                        best_k = cand_k;
                        improved = true;
                    }
                }
            }
            base_key[col] = best_k;
        }
        if !improved {
            break;
        }
    }
    Ok(())
}

pub fn crack_xor_1byte_with_crib(
    input: &[u8],
    patterns: &[&str],
    case_sensitive: bool,
    budget: &Budget,
) -> Result<Vec<DecodeOutput>, String> {
    budget.check_timeout()?;
    if input.len() < 2 || patterns.is_empty() {
        return Ok(Vec::new());
    }
    budget.check_output_limit(input.len())?;

    let mut candidate_keys = [false; 256];

    for &pat in patterns {
        budget.check_timeout()?;
        let (raw_prefix, raw_suffix) = extract_crib_prefix_suffix(pat);
        if raw_prefix.len() + raw_suffix.len() < 2 {
            continue;
        }

        let mut variants: Vec<(Vec<u8>, Vec<u8>)> =
            vec![(raw_prefix.as_bytes().to_vec(), raw_suffix.as_bytes().to_vec())];
        if !case_sensitive {
            let up = (
                raw_prefix.to_ascii_uppercase().into_bytes(),
                raw_suffix.to_ascii_uppercase().into_bytes(),
            );
            if !variants.contains(&up) {
                variants.push(up);
            }
            let lo = (
                raw_prefix.to_ascii_lowercase().into_bytes(),
                raw_suffix.to_ascii_lowercase().into_bytes(),
            );
            if !variants.contains(&lo) {
                variants.push(lo);
            }
        }

        for (prefix, suffix) in &variants {

            if !prefix.is_empty() && prefix.len() + suffix.len() <= input.len() {
                let k = input[0] ^ prefix[0];
                if k != 0
                    && prefix.iter().enumerate().all(|(i, &b)| (input[i] ^ k) == b)
                    && (suffix.is_empty()
                        || suffix
                            .iter()
                            .enumerate()
                            .all(|(j, &b)| (input[input.len() - suffix.len() + j] ^ k) == b)
                        || (input.len() > prefix.len() + suffix.len()
                            && suffix.iter().enumerate().all(|(j, &b)| {
                                (input[input.len() - 1 - suffix.len() + j] ^ k) == b
                            })))
                {
                    candidate_keys[k as usize] = true;
                }
            }

            if prefix.len() >= 2 && prefix.len() <= input.len() && input.len() <= 512 {
                for start in 0..=(input.len() - prefix.len()) {
                    if (start & 63) == 0 {
                        budget.check_timeout()?;
                    }
                    let k = input[start] ^ prefix[0];
                    if k == 0 || candidate_keys[k as usize] {
                        continue;
                    }
                    if prefix
                        .iter()
                        .enumerate()
                        .all(|(i, &b)| (input[start + i] ^ k) == b)
                    {
                        candidate_keys[k as usize] = true;
                    }
                }
            }

            if prefix.len() < 2 && suffix.len() >= 2 && suffix.len() <= input.len() && input.len() <= 512 {
                for start in 0..=(input.len() - suffix.len()) {
                    if (start & 63) == 0 {
                        budget.check_timeout()?;
                    }
                    let k = input[start] ^ suffix[0];
                    if k == 0 || candidate_keys[k as usize] {
                        continue;
                    }
                    if suffix
                        .iter()
                        .enumerate()
                        .all(|(i, &b)| (input[start + i] ^ k) == b)
                    {
                        candidate_keys[k as usize] = true;
                    }
                }
            }
        }
    }

    let mut scored: Vec<(f64, u8, Vec<u8>)> = Vec::new();
    for key in 1u8..=255 {
        if !candidate_keys[key as usize] {
            continue;
        }
        budget.check_timeout()?;
        let plain: Vec<u8> = input.iter().map(|&b| b ^ key).collect();
        if plain.iter().any(|&b| is_disallowed_xor_ctrl(b)) {
            continue;
        }
        let Ok(plain_str) = std::str::from_utf8(&plain) else {
            continue;
        };
        if !patterns
            .iter()
            .any(|pat| crate::search::glob_matches_substring(plain_str, pat, case_sensitive))
        {
            continue;
        }
        let sc = score_xor_plaintext(&plain).unwrap_or(0.0);
        scored.push((sc, key, plain));
    }

    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(4);

    Ok(scored
        .into_iter()
        .map(|(_, key, bytes)| {
            DecodeOutput::with_params(
                bytes,
                serde_json::json!({
                    "key": key,
                    "key_hex": format!("0x{:02x}", key),
                }),
            )
        })
        .collect())
}

fn crack_repeating_xor_with_single_crib(
    input: &[u8],
    pattern: &str,
    case_sensitive: bool,
    budget: &Budget,
    out_found: &mut Vec<(f64, Vec<u8>, Vec<u8>)>,
) -> Result<(), String> {
    let (raw_prefix, raw_suffix) = extract_crib_prefix_suffix(pattern);
    if raw_prefix.len() + raw_suffix.len() < 2 {
        return Ok(());
    }

    let mut variants: Vec<(Vec<u8>, Vec<u8>)> =
        vec![(raw_prefix.as_bytes().to_vec(), raw_suffix.as_bytes().to_vec())];
    if !case_sensitive {
        let up = (
            raw_prefix.to_ascii_uppercase().into_bytes(),
            raw_suffix.to_ascii_uppercase().into_bytes(),
        );
        if !variants.contains(&up) {
            variants.push(up);
        }
        let lo = (
            raw_prefix.to_ascii_lowercase().into_bytes(),
            raw_suffix.to_ascii_lowercase().into_bytes(),
        );
        if !variants.contains(&lo) {
            variants.push(lo);
        }
    }

    let ascii_only = input.iter().all(|&b| b < 0x80);
    let sample = &input[..input.len().min(MAX_XOR_ANALYSIS_SAMPLE)];
    let max_l = MAX_REPEATING_XOR_KEY_LEN.min(input.len().saturating_sub(1));
    if max_l < MIN_REPEATING_XOR_KEY_LEN {
        return Ok(());
    }

    let mut pat_found: Vec<(f64, Vec<u8>, Vec<u8>)> = Vec::new();

    let try_placement = |prefix: &[u8],
                         suffix: &[u8],
                         start: usize,
                         end: usize,
                         require_printable_known_key: bool,
                         found_acc: &mut Vec<(f64, Vec<u8>, Vec<u8>)>|
     -> Result<(), String> {
        if start + prefix.len() > end || end > input.len() || end - start < prefix.len() + suffix.len() {
            return Ok(());
        }

        let crib_len = prefix.len() + suffix.len();

        for key_len in MIN_REPEATING_XOR_KEY_LEN..=max_l {
            budget.check_timeout()?;
            let mut known: [Option<u8>; MAX_REPEATING_XOR_KEY_LEN] = [None; MAX_REPEATING_XOR_KEY_LEN];
            let mut consistent = true;

            for (i, &pb) in prefix.iter().enumerate() {
                let pos = start + i;
                let k = input[pos] ^ pb;
                let slot = pos % key_len;
                if let Some(prev) = known[slot] {
                    if prev != k {
                        consistent = false;
                        break;
                    }
                } else {
                    known[slot] = Some(k);
                }
            }
            if !consistent {
                continue;
            }

            if !suffix.is_empty() {
                let suf_start = end - suffix.len();
                for (j, &sb) in suffix.iter().enumerate() {
                    let pos = suf_start + j;
                    let k = input[pos] ^ sb;
                    let slot = pos % key_len;
                    if let Some(prev) = known[slot] {
                        if prev != k {
                            consistent = false;
                            break;
                        }
                    } else {
                        known[slot] = Some(k);
                    }
                }
            }
            if !consistent {
                continue;
            }

            let underdetermined_len = key_len >= crib_len;

            let mut known_upper = false;
            let mut known_lower = false;
            let mut known_ident = false;
            let mut known_valid = true;
            let mut known_count = 0usize;
            let mut known_non_ident = 0usize;
            for (slot, &kb_opt) in known[..key_len].iter().enumerate() {
                if let Some(kb) = kb_opt {
                    known_count += 1;

                    if !(0x20..=0x7e).contains(&kb)
                        || (require_printable_known_key && !kb.is_ascii_graphic())
                    {
                        known_valid = false;
                        break;
                    }
                    if underdetermined_len && is_junk_xor_key_byte(kb) {
                        known_valid = false;
                        break;
                    }
                    if !is_clean_xor_key_ident_byte(kb) {
                        known_non_ident += 1;
                        if underdetermined_len
                            && (known_non_ident > 1 || known_non_ident * 3 > key_len)
                        {
                            known_valid = false;
                            break;
                        }
                    }
                    if kb.is_ascii_uppercase() {
                        known_upper = true;
                    } else if kb.is_ascii_lowercase() {
                        known_lower = true;
                    }
                    if is_clean_xor_key_ident_byte(kb) {
                        known_ident = true;
                    }
                    let mut idx = slot;
                    while idx < sample.len() {
                        let dec = sample[idx] ^ kb;
                        if is_disallowed_xor_ctrl(dec) || (ascii_only && dec >= 0x80) {
                            known_valid = false;
                            break;
                        }
                        idx += key_len;
                    }
                    if !known_valid {
                        break;
                    }
                }
            }
            if !known_valid {
                continue;
            }

            let unknown_expected = key_len.saturating_sub(known_count);
            if unknown_expected > 0
                && sample.len() < key_len * 2
                && (underdetermined_len || unknown_expected * 2 > key_len)
            {
                continue;
            }

            let mut key = vec![0u8; key_len];
            let mut unknown_cols: Vec<usize> = Vec::new();
            let mut col_candidates: Vec<Vec<(f64, u8)>> = Vec::new();
            let mut solvable = true;

            for (slot, &kb_opt) in known[..key_len].iter().enumerate() {
                if let Some(kb) = kb_opt {
                    key[slot] = kb;
                } else {
                    let top_k = if key_len <= 8 { 16 } else { 8 };
                    let cands: Vec<(f64, u8)> = solve_unknown_column_top_k(
                        sample,
                        key_len,
                        slot,
                        ascii_only,
                        known_upper,
                        known_lower,
                        known_ident,
                        top_k,
                        budget,
                    )?
                    .into_iter()
                    .filter(|&(_, kb)| {
                        (0x20..=0x7e).contains(&kb)
                            && (!underdetermined_len || !is_junk_xor_key_byte(kb))
                    })
                    .collect();
                    if cands.is_empty() {
                        solvable = false;
                        break;
                    }
                    key[slot] = cands[0].1;
                    unknown_cols.push(slot);
                    col_candidates.push(cands);
                }
            }
            if !solvable {
                continue;
            }

            refine_repeating_key_candidates(
                sample,
                &mut key,
                &unknown_cols,
                &col_candidates,
                known_upper,
                known_lower,
                known_ident,
                budget,
            )?;

            let period = minimal_key_period(&key);
            if period < MIN_REPEATING_XOR_KEY_LEN {
                continue;
            }
            let min_key = key[..period].to_vec();

            if period >= 3 {
                let max_freq = min_key
                    .iter()
                    .map(|&kb| min_key.iter().filter(|&&other| other == kb).count())
                    .max()
                    .unwrap_or(0);
                if max_freq * 2 > period {
                    continue;
                }
            }

            let underdetermined = period >= crib_len;
            let redundancy = crib_len.saturating_sub(period);
            if require_printable_known_key && underdetermined && period > crib_len.saturating_mul(2)
            {
                continue;
            }

            if underdetermined && period >= 4 {
                let mut is_near_periodic = false;
                for p in 2..=(period / 2) {
                    if period.is_multiple_of(p) {
                        let extra = period - p;
                        let same = (p..period)
                            .filter(|&i| min_key[i] == min_key[i % p])
                            .count();
                        if same * 5 >= extra * 2 {
                            is_near_periodic = true;
                            break;
                        }
                    }
                }
                if is_near_periodic {
                    continue;
                }
            }
            let junk_key_chars = min_key
                .iter()
                .filter(|&&kb| is_junk_xor_key_byte(kb))
                .count();
            let non_ident_key_chars = min_key
                .iter()
                .filter(|&&kb| !is_clean_xor_key_ident_byte(kb))
                .count();
            let non_ident_non_space_key_chars = min_key
                .iter()
                .filter(|&&kb| !is_clean_xor_key_ident_byte(kb) && kb != b' ')
                .count();
            let has_consecutive_non_ident_key_run = min_key
                .windows(3)
                .any(|w| w.iter().all(|&kb| !is_clean_xor_key_ident_byte(kb)));

            if has_consecutive_non_ident_key_run || non_ident_non_space_key_chars >= 3 {
                continue;
            }
            if underdetermined {
                if junk_key_chars > 0
                    || non_ident_key_chars > 1
                    || non_ident_key_chars * 3 > period
                {
                    continue;
                }
            } else if junk_key_chars * 2 >= period {
                continue;
            }

            let plain: Vec<u8> = input
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ min_key[i % min_key.len()])
                .collect();
            if plain.iter().any(|&b| is_disallowed_xor_ctrl(b)) {
                continue;
            }
            let Ok(plain_str) = std::str::from_utf8(&plain) else {
                continue;
            };
            if !crate::search::glob_matches_substring(plain_str, pattern, case_sensitive) {
                continue;
            }

            let clean_text_count = plain_str
                .chars()
                .filter(|c| {
                    c.is_alphanumeric()
                        || matches!(
                            c,
                            ' ' | '\t' | '\n' | '\r' | '_' | '-' | '{' | '}' | '.' | ',' | ':' | '/'
                        )
                })
                .count();
            let total_ch = plain_str.chars().count().max(1);
            if (clean_text_count as f64 / total_ch as f64) < 0.85 {
                continue;
            }

            let plain_feat = FeatureSnapshot::from_bytes(&plain);
            let plain_rep = crate::validators::ValidationReport::analyze(&plain, &plain_feat);
            let (whole_score, _) =
                crate::scoring::score_baseline_with_report(&plain, &plain_feat, &plain_rep);
            let is_clean_flag = is_clean_anchored_flag_bytes(&plain);

            let prefix_end = start + prefix.len();
            let suffix_start = end - suffix.len();

            if underdetermined && !plain_rep.is_terminal_structure() {

                let has_mid_word_junk = plain.windows(3).any(|w| {
                    w[0].is_ascii_alphabetic()
                        && w[2].is_ascii_alphabetic()
                        && w[1].is_ascii_punctuation()
                        && !matches!(
                            w[1],
                            b'_' | b'-' | b'\'' | b'.' | b'/' | b':' | b'@' | b'{' | b'}'
                        )
                });
                if has_mid_word_junk {
                    continue;
                }

                if require_printable_known_key
                    && !prefix.is_empty()
                    && prefix.iter().all(|&b| b.is_ascii_alphabetic() || b == b' ')
                {
                    let left_ok = start == 0 || !plain[start - 1].is_ascii_alphanumeric();
                    let right_ok =
                        prefix_end >= plain.len() || !plain[prefix_end].is_ascii_alphanumeric();
                    if !left_ok || !right_ok {
                        continue;
                    }
                }
            }

            let mut outside_bytes: Vec<u8> =
                Vec::with_capacity(plain.len().saturating_sub(crib_len));
            for (idx, &b) in plain.iter().enumerate() {
                let in_prefix = idx >= start && idx < prefix_end;
                let in_suffix = !suffix.is_empty() && idx >= suffix_start && idx < end;
                if !in_prefix && !in_suffix {
                    outside_bytes.push(b);
                }
            }

            let mut remainder_fitness = whole_score;
            if outside_bytes.len() >= 4 {
                let rem_feat = FeatureSnapshot::from_bytes(&outside_bytes);
                let rem_rep =
                    crate::validators::ValidationReport::analyze(&outside_bytes, &rem_feat);
                remainder_fitness = crate::scoring::score_baseline_with_report(
                    &outside_bytes,
                    &rem_feat,
                    &rem_rep,
                )
                .0;

                let outside_str = String::from_utf8_lossy(&outside_bytes);
                let outside_chars = outside_str.chars().count().max(1);
                let outside_clean = outside_str
                    .chars()
                    .filter(|c| {
                        c.is_alphanumeric()
                            || matches!(
                                c,
                                ' ' | '\t'
                                    | '\n'
                                    | '\r'
                                    | '_'
                                    | '-'
                                    | '{'
                                    | '}'
                                    | '.'
                                    | ','
                                    | ':'
                                    | '/'
                                    | '\''
                                    | '"'
                                    | '!'
                                    | '?'
                            )
                    })
                    .count();
                let outside_alnum = outside_str.chars().filter(|c| c.is_alphanumeric()).count();
                let outside_weird = outside_bytes
                    .iter()
                    .filter(|&&b| {
                        b.is_ascii_punctuation()
                            && !matches!(
                                b,
                                b'_' | b'-'
                                    | b'{'
                                    | b'}'
                                    | b'.'
                                    | b','
                                    | b':'
                                    | b'/'
                                    | b'\''
                                    | b'"'
                                    | b'!'
                                    | b'?'
                            )
                    })
                    .count();
                let outside_clean_ratio = outside_clean as f64 / outside_chars as f64;
                let outside_alnum_ratio = outside_alnum as f64 / outside_chars as f64;
                let outside_has_cluster =
                    !plain_rep.is_terminal_structure() && has_chaotic_symbol_cluster(&outside_bytes);

                if underdetermined {
                    if outside_has_cluster
                        || outside_clean_ratio < 0.90
                        || outside_alnum_ratio < 0.55
                    {
                        continue;
                    }
                    if outside_weird > 0
                        && (require_printable_known_key
                            || outside_chars < 14
                            || (outside_weird as f64 / outside_chars as f64) > 0.06)
                    {
                        continue;
                    }
                    if input.len() < period * 3 {
                        if non_ident_key_chars > 0
                            || !(remainder_fitness >= 0.58
                                || (is_clean_flag
                                    && remainder_fitness >= 0.45
                                    && whole_score >= 0.55))
                        {
                            continue;
                        }
                    } else if !(remainder_fitness >= 0.48
                        || (whole_score >= 0.55 && remainder_fitness >= 0.40)
                        || (is_clean_flag
                            && outside_weird == 0
                            && remainder_fitness >= 0.22
                            && whole_score >= 0.25
                            && outside_alnum_ratio >= 0.80))
                    {
                        continue;
                    }
                } else if (outside_has_cluster && whole_score < 0.55)
                    || (outside_clean_ratio < 0.82 && whole_score < 0.65)
                {
                    continue;
                }
            } else if underdetermined && input.len() < period * 3 {
                continue;
            }

            if let Some(base_score) = score_full_repeating_xor_plaintext(
                &plain,
                &min_key,
                unknown_cols.len(),
                known_upper,
                known_lower,
                known_ident,
            ) {
                let redundancy_adj = if redundancy >= 1 {
                    0.58 + 0.14 * (redundancy.min(4) as f64)
                } else {
                    -0.24 - 0.05 * (period.saturating_sub(crib_len) as f64)
                        + 0.45 * f64::from(remainder_fitness)
                };
                let score = base_score + redundancy_adj;
                if score >= 0.75 {
                    found_acc.push((score, min_key, plain));
                }
            }
        }
        Ok(())
    };

    for (prefix, suffix) in &variants {
        try_placement(prefix, suffix, 0, input.len(), false, &mut pat_found)?;
        if pat_found.is_empty() && input.len() > prefix.len() + suffix.len() {
            try_placement(prefix, suffix, 0, input.len() - 1, false, &mut pat_found)?;
        }
    }

    if pat_found.is_empty() && raw_prefix.len() >= 4 && input.len() <= 128 {
        for (prefix, _) in &variants {
            if prefix.len() < 4 || prefix.len() >= input.len() {
                continue;
            }
            for start in 1..=(input.len() - prefix.len()) {
                budget.check_timeout()?;
                try_placement(prefix, &[], start, input.len(), true, &mut pat_found)?;
            }
        }
    }

    out_found.extend(pat_found);
    Ok(())
}

pub fn crack_repeating_xor_with_crib(
    input: &[u8],
    pattern: &str,
    case_sensitive: bool,
    budget: &Budget,
) -> Result<Vec<DecodeOutput>, String> {
    budget.check_timeout()?;
    if input.len() < 4 {
        return Ok(Vec::new());
    }
    budget.check_output_limit(input.len())?;

    let patterns = crate::search::split_target_patterns(pattern);
    if patterns.is_empty() {
        return Ok(Vec::new());
    }

    let mut found: Vec<(f64, Vec<u8>, Vec<u8>)> = Vec::new();
    for pat in patterns {
        if budget.is_expired() {
            break;
        }
        crack_repeating_xor_with_single_crib(input, pat, case_sensitive, budget, &mut found)?;
    }

    if found.is_empty() {
        return Ok(Vec::new());
    }

    found.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.len().cmp(&b.1.len()))
            .then_with(|| a.1.cmp(&b.1))
    });

    let best_score = found[0].0;
    let mut results: Vec<DecodeOutput> = Vec::new();
    let mut seen_plain: Vec<Vec<u8>> = Vec::new();
    for (score, key, plain) in found {
        if !results.is_empty() && score < best_score - 0.45 {
            break;
        }
        if seen_plain.iter().any(|p| p == &plain) {
            continue;
        }
        seen_plain.push(plain.clone());
        let params = format_repeating_xor_params(&key, "crib_attack");
        results.push(DecodeOutput::with_params(plain, params));
        if results.len() >= 2 {
            break;
        }
    }

    Ok(results)
}

fn estimate_top_xor_key_lengths(sample: &[u8], budget: &Budget) -> Result<Vec<usize>, String> {
    let max_l = MAX_REPEATING_XOR_KEY_LEN.min(sample.len() / 5);
    if max_l < MIN_REPEATING_XOR_KEY_LEN {
        return Ok(Vec::new());
    }

    let mut scored: Vec<(f64, usize)> = Vec::with_capacity(max_l);
    for key_len in MIN_REPEATING_XOR_KEY_LEN..=max_l {
        budget.check_timeout()?;

        let num_blocks = (sample.len() / key_len).min(9);
        let mut hamming_sum = 0.0f64;
        let mut hamming_pairs = 0usize;
        if num_blocks >= 2 {
            for b in 0..(num_blocks - 1) {
                let off1 = b * key_len;
                let off2 = (b + 1) * key_len;
                let mut dist = 0u32;
                for i in 0..key_len {
                    dist += (sample[off1 + i] ^ sample[off2 + i]).count_ones();
                }
                hamming_sum += (dist as f64) / (key_len as f64);
                hamming_pairs += 1;
            }
        }
        let avg_hamming = if hamming_pairs > 0 {
            hamming_sum / (hamming_pairs as f64)
        } else {
            4.0
        };

        let mut ioc_sum = 0.0f64;
        let mut valid_cols = 0usize;
        for col in 0..key_len {
            let mut counts = [0u32; 256];
            let mut n = 0u32;
            let mut idx = col;
            while idx < sample.len() {
                counts[sample[idx] as usize] += 1;
                n += 1;
                idx += key_len;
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
        let avg_ioc = if valid_cols > 0 {
            ioc_sum / (valid_cols as f64)
        } else {
            0.0
        };

        let sparsity_pen = if sample.len() < key_len * 3 { 0.35 } else { 0.0 };
        let combined = 15.0 * avg_ioc - avg_hamming - sparsity_pen;
        scored.push((combined, key_len));
    }

    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(3);
    Ok(scored.into_iter().map(|(_, l)| l).collect())
}

pub fn crack_repeating_xor_statistical(
    input: &[u8],
    budget: &Budget,
) -> Result<Vec<DecodeOutput>, String> {
    budget.check_timeout()?;
    if input.len() < MIN_STATISTICAL_XOR_INPUT_LEN {
        return Ok(Vec::new());
    }
    budget.check_output_limit(input.len())?;

    let sample = &input[..input.len().min(MAX_XOR_ANALYSIS_SAMPLE)];
    let ascii_only = input.iter().all(|&b| b < 0x80);
    let top_lengths = estimate_top_xor_key_lengths(sample, budget)?;

    let mut candidates: Vec<(f64, Vec<u8>, Vec<u8>)> = Vec::new();

    for key_len in top_lengths {
        budget.check_timeout()?;
        let mut key = vec![0u8; key_len];
        let mut unknown_cols: Vec<usize> = Vec::with_capacity(key_len);
        let mut col_candidates: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
        let mut solvable = true;

        for (col, key_slot) in key.iter_mut().enumerate() {
            let cands = solve_unknown_column_top_k(
                sample, key_len, col, ascii_only, false, false, false, 6, budget,
            )?;
            if cands.is_empty() {
                solvable = false;
                break;
            }
            *key_slot = cands[0].1;
            unknown_cols.push(col);
            col_candidates.push(cands);
        }
        if !solvable {
            continue;
        }

        refine_repeating_key_candidates(
            sample,
            &mut key,
            &unknown_cols,
            &col_candidates,
            false,
            false,
            false,
            budget,
        )?;

        let period = minimal_key_period(&key);
        if period < MIN_REPEATING_XOR_KEY_LEN {
            continue;
        }
        let min_key = key[..period].to_vec();

        let plain: Vec<u8> = input
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ min_key[i % min_key.len()])
            .collect();

        if score_xor_plaintext(&plain).is_some() {
            if let Some(full_score) = score_full_repeating_xor_plaintext(
                &plain,
                &min_key,
                min_key.len(),
                false,
                false,
                false,
            ) {
                candidates.push((full_score, min_key, plain));
            }
        }
    }

    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    candidates.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.len().cmp(&b.1.len()))
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut results: Vec<DecodeOutput> = Vec::new();
    let mut seen_plain: Vec<Vec<u8>> = Vec::new();
    for (_, key, plain) in candidates {
        if seen_plain.iter().any(|p| p == &plain) {
            continue;
        }
        seen_plain.push(plain.clone());
        let params = format_repeating_xor_params(&key, "statistical");
        results.push(DecodeOutput::with_params(plain, params));
        if results.len() >= 2 {
            break;
        }
    }

    Ok(results)
}

const MIN_NEXT_LAYER_XOR_INPUT_LEN: usize = 16;
const MAX_SHORT_NEXT_LAYER_KEY_LEN: usize = 4;

fn is_plausible_next_layer_inner(inner: &[u8]) -> Option<f64> {
    if inner.len() < 4 {
        return None;
    }
    let feat = FeatureSnapshot::from_bytes(inner);
    let rep = crate::validators::ValidationReport::analyze(inner, &feat);
    if rep.is_compression_magic() || rep.is_terminal_binary_magic() {
        return Some(3.0);
    }
    if rep.is_clean_utf8 {
        let (base_sc, _) = crate::scoring::score_baseline_with_report(inner, &feat, &rep);
        if base_sc >= 0.65 {
            return Some(2.6 + f64::from(base_sc));
        }
        let all_printable_ascii = inner
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'));
        if all_printable_ascii {
            if inner.len() >= 8 || !has_chaotic_symbol_cluster(inner) {
                return Some(2.0 + 0.5 * f64::from(base_sc));
            }
            return None;
        }
        if let Ok(s) = std::str::from_utf8(inner) {
            let total = s.chars().count().max(1);
            let good = s
                .chars()
                .filter(|c| c.is_alphanumeric() || c.is_whitespace() || c.is_ascii_punctuation())
                .count();
            let alpha = s.chars().filter(|c| c.is_alphabetic()).count();
            if good * 4 >= total * 3 && alpha * 5 >= total * 2 {
                return Some(2.1 + 0.5 * f64::from(base_sc));
            }
        }
    }
    None
}

fn short_xor_key_prior(key: &[u8]) -> f64 {
    if key.is_empty() {
        return 0.0;
    }
    let sum: f64 = key
        .iter()
        .map(|&b| {
            if b.is_ascii_alphanumeric() {
                0.60
            } else if matches!(b, b'_' | b'-') {
                0.45
            } else if (0x20..=0x7e).contains(&b) {
                0.15
            } else {
                -0.25
            }
        })
        .sum();
    let uniform = if key.iter().all(|&b| is_clean_xor_key_ident_byte(b)) {
        0.25
    } else {
        0.0
    };
    (sum / key.len() as f64) + uniform
}

fn enumerate_short_key_combos(col_cands: &[Vec<(f64, u8)>], key_len: usize) -> Vec<Vec<u8>> {
    let per_col = match key_len {
        2 => 4usize,
        3 => 3usize,
        _ => 2usize,
    };
    let mut combos: Vec<(f64, Vec<u8>)> = vec![(0.0, Vec::with_capacity(key_len))];
    for col in col_cands.iter().take(key_len) {
        let mut next: Vec<(f64, Vec<u8>)> = Vec::with_capacity(combos.len() * per_col);
        for &(sc, kb) in col.iter().take(per_col) {
            for (acc_sc, prefix) in &combos {
                let mut v = prefix.clone();
                v.push(kb);
                next.push((acc_sc + sc, v));
            }
        }
        combos = next;
    }
    combos.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    combos.into_iter().map(|(_, k)| k).collect()
}

fn refine_short_key_with_transform(
    sample: &[u8],
    key: &mut [u8],
    col_cands: &[Vec<(f64, u8)>],
    transform: fn(u8) -> u8,
    budget: &Budget,
) -> Result<(), String> {
    let key_len = key.len();
    let mut buf = vec![0u8; sample.len()];
    let eval = |k: &[u8], out_buf: &mut [u8]| -> Option<f64> {
        for (i, &b) in sample.iter().enumerate() {
            out_buf[i] = transform(b ^ k[i % key_len]);
        }
        score_full_repeating_xor_plaintext(out_buf, k, key_len, false, false, false)
    };

    if key_len == 2 {
        let mut best_sc = f64::NEG_INFINITY;
        let mut best = (key[0], key[1]);
        for &(_, k0) in col_cands[0].iter().take(3) {
            key[0] = k0;
            for &(_, k1) in col_cands[1].iter().take(3) {
                budget.check_timeout()?;
                key[1] = k1;
                if let Some(sc) = eval(key, &mut buf) {
                    if sc > best_sc {
                        best_sc = sc;
                        best = (k0, k1);
                    }
                }
            }
        }
        key[0] = best.0;
        key[1] = best.1;
        return Ok(());
    }

    let mut best_sc = eval(key, &mut buf).unwrap_or(f64::NEG_INFINITY);
    for (col, cands) in col_cands.iter().enumerate().take(key_len) {
        let mut best_k = key[col];
        for &(_, cand_k) in cands.iter().take(4) {
            budget.check_timeout()?;
            key[col] = cand_k;
            if let Some(sc) = eval(key, &mut buf) {
                if sc > best_sc {
                    best_sc = sc;
                    best_k = cand_k;
                }
            }
        }
        key[col] = best_k;
    }
    Ok(())
}

fn compute_casefold_ioc(bytes: &[u8]) -> f32 {
    if bytes.len() < 2 {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b.to_ascii_lowercase() as usize] += 1;
    }
    let mut num = 0u64;
    for &c in &counts {
        if c > 1 {
            let c64 = u64::from(c);
            num += c64 * (c64 - 1);
        }
    }
    let n = bytes.len() as u64;
    ((num as f64) / ((n * (n - 1)) as f64)) as f32
}

fn compute_avg_column_casefold_ioc(bytes: &[u8], key: &[u8]) -> f32 {
    let key_len = key.len();
    if key_len == 0 || bytes.len() < key_len * 2 {
        return 0.0;
    }
    let mut sum = 0.0f64;
    let mut valid_cols = 0usize;
    for (col, &kb) in key.iter().enumerate() {
        let mut counts = [0u32; 256];
        let mut n = 0u32;
        let mut idx = col;
        while idx < bytes.len() {
            let dec = (bytes[idx] ^ kb).to_ascii_lowercase();
            counts[dec as usize] += 1;
            n += 1;
            idx += key_len;
        }
        if n >= 2 {
            let mut num = 0u64;
            for &c in &counts {
                if c > 1 {
                    let c64 = u64::from(c);
                    num += c64 * (c64 - 1);
                }
            }
            sum += (num as f64) / (u64::from(n) * u64::from(n - 1)) as f64;
            valid_cols += 1;
        }
    }
    if valid_cols > 0 {
        (sum / (valid_cols as f64)) as f32
    } else {
        0.0
    }
}

pub fn crack_repeating_xor_next_layer(
    input: &[u8],
    budget: &Budget,
) -> Result<Vec<DecodeOutput>, String> {
    let viab = crate::search::viability::assess_viability(input);
    crack_repeating_xor_next_layer_with_hints(input, &viab.short_xor_periods, budget)
}

pub fn crack_repeating_xor_next_layer_with_hints(
    input: &[u8],
    period_hints: &[usize],
    budget: &Budget,
) -> Result<Vec<DecodeOutput>, String> {
    use base64::Engine;

    budget.check_timeout()?;
    if input.len() < MIN_NEXT_LAYER_XOR_INPUT_LEN {
        return Ok(Vec::new());
    }
    budget.check_output_limit(input.len())?;

    let full_check = &input[..input.len().min(4096)];
    let sample = &input[..input.len().min(192)];
    let ascii_only = full_check.iter().all(|&b| b < 0x80);

    let mut ordered_key_lens: Vec<usize> = Vec::with_capacity(3);
    for &h in period_hints {
        if (MIN_REPEATING_XOR_KEY_LEN..=MAX_SHORT_NEXT_LAYER_KEY_LEN).contains(&h)
            && !ordered_key_lens.contains(&h)
        {
            ordered_key_lens.push(h);
        }
    }
    for k in MIN_REPEATING_XOR_KEY_LEN..=MAX_SHORT_NEXT_LAYER_KEY_LEN {
        if !ordered_key_lens.contains(&k) {
            ordered_key_lens.push(k);
        }
    }

    let mut found: Vec<(f64, Vec<u8>, Vec<u8>, &'static str)> = Vec::new();

    for key_len in ordered_key_lens {
        budget.check_timeout()?;
        if sample.len() < key_len * 4 {
            continue;
        }

        {
            let mut text_key = vec![0u8; key_len];
            let mut unknown_cols: Vec<usize> = Vec::with_capacity(key_len);
            let mut text_col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
            let mut text_solvable = true;
            for (col, slot) in text_key.iter_mut().enumerate() {
                let cands = solve_unknown_column_top_k(
                    sample, key_len, col, ascii_only, false, false, false, 6, budget,
                )?;
                if cands.is_empty() {
                    text_solvable = false;
                    break;
                }
                *slot = cands[0].1;
                unknown_cols.push(col);
                text_col_cands.push(cands);
            }
            if text_solvable {
                refine_repeating_key_candidates(
                    sample,
                    &mut text_key,
                    &unknown_cols,
                    &text_col_cands,
                    false,
                    false,
                    false,
                    budget,
                )?;
                let period = minimal_key_period(&text_key);
                if period >= MIN_REPEATING_XOR_KEY_LEN {
                    let min_key = text_key[..period].to_vec();
                    let plain: Vec<u8> = input
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| b ^ min_key[i % period])
                        .collect();
                    if !plain.iter().any(|&b| is_disallowed_xor_ctrl(b))
                        && std::str::from_utf8(&plain).is_ok()
                    {
                        let feat = FeatureSnapshot::from_bytes(&plain);
                        let rep = crate::validators::ValidationReport::analyze(&plain, &feat);
                        let (text_sc, _) =
                            crate::scoring::score_baseline_with_report(&plain, &feat, &rep);
                        if text_sc >= 0.74
                            && (rep.is_terminal_structure()
                                || (feat.whitespace_ratio >= 0.06
                                    && !has_chaotic_symbol_cluster(&plain)))
                        {
                            let total_sc = 2.4
                                + f64::from(text_sc)
                                + 0.55 * short_xor_key_prior(&min_key)
                                - 0.12 * (period as f64);
                            found.push((total_sc, min_key, plain, "next_layer_text"));
                        }
                    }
                }
            }
        }

        let mut col_msb = [0u8; MAX_SHORT_NEXT_LAYER_KEY_LEN];
        let mut all_const_msb = true;
        for (col, msb_slot) in col_msb.iter_mut().enumerate().take(key_len) {
            let first = full_check[col] & 0x80;
            let mut idx = col + key_len;
            while idx < full_check.len() {
                if (full_check[idx] & 0x80) != first {
                    all_const_msb = false;
                    break;
                }
                idx += key_len;
            }
            if !all_const_msb {
                break;
            }
            *msb_slot = first;
        }
        if !all_const_msb {
            continue;
        }

        if input.len() % 4 != 1 {
            let allow_pad = input.len().is_multiple_of(4);
            let pad_start = input.len().saturating_sub(2);
            for url_safe in [false, true] {
                let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
                let mut possible = true;
                for &msb in col_msb.iter().take(key_len) {
                    let col = col_cands.len();
                    let mut cands: Vec<(f64, u8)> = Vec::new();
                    for raw_k in 0u8..=127 {
                        let k = raw_k | msb;
                        let mut ok = true;
                        let mut idx = col;
                        while idx < full_check.len() {
                            let b = full_check[idx] ^ k;
                            let valid = b.is_ascii_alphanumeric()
                                || if url_safe {
                                    b == b'-' || b == b'_'
                                } else {
                                    b == b'+' || b == b'/'
                                }
                                || (allow_pad && b == b'=' && idx >= pad_start);
                            if !valid {
                                ok = false;
                                break;
                            }
                            idx += key_len;
                        }
                        if ok {
                            let sc = key_byte_prior(k, false, false, true)
                                + if k.is_ascii_alphanumeric() { 0.45 } else { 0.0 };
                            cands.push((sc, k));
                        }
                    }
                    if cands.is_empty() {
                        possible = false;
                        break;
                    }
                    cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    col_cands.push(cands);
                }
                if possible {
                    for key in enumerate_short_key_combos(&col_cands, key_len) {
                        budget.check_timeout()?;
                        let period = minimal_key_period(&key);
                        if period < MIN_REPEATING_XOR_KEY_LEN {
                            continue;
                        }
                        let min_key = key[..period].to_vec();
                        let plain: Vec<u8> = input
                            .iter()
                            .enumerate()
                            .map(|(i, &b)| b ^ min_key[i % period])
                            .collect();
                        let has_pad = plain.ends_with(b"=");
                        let dec_res = match (url_safe, has_pad) {
                            (false, true) => {
                                base64::engine::general_purpose::STANDARD.decode(&plain)
                            }
                            (false, false) => {
                                base64::engine::general_purpose::STANDARD_NO_PAD.decode(&plain)
                            }
                            (true, true) => {
                                base64::engine::general_purpose::URL_SAFE.decode(&plain)
                            }
                            (true, false) => {
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&plain)
                            }
                        };
                        if let Ok(inner) = dec_res {
                            if let Some(inner_sc) = is_plausible_next_layer_inner(&inner) {
                                let total_sc = inner_sc + 0.65 * short_xor_key_prior(&min_key)
                                    - 0.12 * (period as f64);
                                let method = if url_safe {
                                    "next_layer_base64_url"
                                } else {
                                    "next_layer_base64"
                                };
                                found.push((total_sc, min_key, plain, method));
                                break;
                            }
                        }
                    }
                }
            }
        }

        if input.len().is_multiple_of(2) {
            for upper_hex in [false, true] {
                let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
                let mut possible = true;
                for &msb in col_msb.iter().take(key_len) {
                    let col = col_cands.len();
                    let mut cands: Vec<(f64, u8)> = Vec::new();
                    for raw_k in 0u8..=127 {
                        let k = raw_k | msb;
                        let mut ok = true;
                        let mut idx = col;
                        while idx < full_check.len() {
                            let b = full_check[idx] ^ k;
                            let valid = b.is_ascii_digit()
                                || if upper_hex {
                                    (b'A'..=b'F').contains(&b)
                                } else {
                                    (b'a'..=b'f').contains(&b)
                                };
                            if !valid {
                                ok = false;
                                break;
                            }
                            idx += key_len;
                        }
                        if ok {
                            let sc = key_byte_prior(k, false, false, true)
                                + if k.is_ascii_alphanumeric() { 0.45 } else { 0.0 };
                            cands.push((sc, k));
                        }
                    }
                    if cands.is_empty() {
                        possible = false;
                        break;
                    }
                    cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    col_cands.push(cands);
                }
                if possible {
                    for key in enumerate_short_key_combos(&col_cands, key_len) {
                        budget.check_timeout()?;
                        let period = minimal_key_period(&key);
                        if period < MIN_REPEATING_XOR_KEY_LEN {
                            continue;
                        }
                        let min_key = key[..period].to_vec();
                        let plain: Vec<u8> = input
                            .iter()
                            .enumerate()
                            .map(|(i, &b)| b ^ min_key[i % period])
                            .collect();
                        if let Ok(hex_out) =
                            crate::codecs::base::HexCodec.decode(&plain, None, budget)
                        {
                            if let Some(inner_sc) = is_plausible_next_layer_inner(&hex_out.bytes) {
                                let total_sc = inner_sc + 0.65 * short_xor_key_prior(&min_key)
                                    - 0.12 * (period as f64);
                                found.push((total_sc, min_key, plain, "next_layer_hex"));
                                break;
                            }
                        }
                    }
                }
            }
        }

        if matches!(input.len() % 8, 0 | 2 | 4 | 5 | 7) {
            let allow_pad = input.len().is_multiple_of(8);
            let pad_start = input.len().saturating_sub(6);
            let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
            let mut possible = true;
            for &msb in col_msb.iter().take(key_len) {
                let col = col_cands.len();
                let mut cands: Vec<(f64, u8)> = Vec::new();
                for raw_k in 0u8..=127 {
                    let k = raw_k | msb;
                    let mut ok = true;
                    let mut idx = col;
                    while idx < full_check.len() {
                        let b = full_check[idx] ^ k;
                        let valid = b.is_ascii_uppercase()
                            || (b'2'..=b'7').contains(&b)
                            || (allow_pad && b == b'=' && idx >= pad_start);
                        if !valid {
                            ok = false;
                            break;
                        }
                        idx += key_len;
                    }
                    if ok {
                        let sc = key_byte_prior(k, false, false, true)
                            + if k.is_ascii_alphanumeric() { 0.45 } else { 0.0 };
                        cands.push((sc, k));
                    }
                }
                if cands.is_empty() {
                    possible = false;
                    break;
                }
                cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                col_cands.push(cands);
            }
            if possible {
                for key in enumerate_short_key_combos(&col_cands, key_len) {
                    budget.check_timeout()?;
                    let period = minimal_key_period(&key);
                    if period < MIN_REPEATING_XOR_KEY_LEN {
                        continue;
                    }
                    let min_key = key[..period].to_vec();
                    let plain: Vec<u8> = input
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| b ^ min_key[i % period])
                        .collect();
                    if let Ok(b32_out) =
                        crate::codecs::base::Base32Codec.decode(&plain, None, budget)
                    {
                        if let Some(inner_sc) = is_plausible_next_layer_inner(&b32_out.bytes) {
                            let total_sc = inner_sc + 0.65 * short_xor_key_prior(&min_key)
                                - 0.12 * (period as f64);
                            found.push((total_sc, min_key, plain, "next_layer_base32"));
                            break;
                        }
                    }
                }
            }
        }

        if found
            .iter()
            .any(|(_, k, _, m)| k.len() == key_len && *m != "next_layer_text")
        {
            continue;
        }

        let is_clean_sub_byte = |b: u8| -> bool {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'_'
                        | b'-'
                        | b'.'
                        | b','
                        | b'!'
                        | b'?'
                        | b':'
                        | b';'
                        | b'\''
                        | b'"'
                        | b'{'
                        | b'}'
                        | b'('
                        | b')'
                        | b'\t'
                        | b'\r'
                        | b'\n'
                )
        };

        let mut sub_col_keys: Vec<Vec<u8>> = Vec::with_capacity(key_len);
        let mut sub_possible = true;
        for (col, &msb) in col_msb.iter().enumerate().take(key_len) {
            let mut valid_ks: Vec<(f64, u8)> = Vec::new();
            for raw_k in 0u8..=127 {
                let k = raw_k | msb;
                let mut ok = true;
                let mut alpha_cnt = 0usize;
                let mut col_cnt = 0usize;
                let mut idx = col;
                while idx < full_check.len() {
                    let b = full_check[idx] ^ k;
                    if !is_clean_sub_byte(b) {
                        ok = false;
                        break;
                    }
                    if b.is_ascii_alphabetic() {
                        alpha_cnt += 1;
                    }
                    col_cnt += 1;
                    idx += key_len;
                }
                if ok && col_cnt > 0 && alpha_cnt * 2 >= col_cnt {
                    valid_ks.push((key_byte_prior(k, false, false, true), k));
                }
            }
            if valid_ks.is_empty() {
                sub_possible = false;
                break;
            }
            valid_ks.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            valid_ks.truncate(16);
            sub_col_keys.push(valid_ks.into_iter().map(|(_, k)| k).collect());
        }

        if !sub_possible {
            continue;
        }

        type ByteTransform = fn(u8) -> u8;
        let sub_modes: [(&'static str, ByteTransform); 2] = [
            ("next_layer_atbash", atbash_byte),
            ("next_layer_rot13", rot13_byte),
        ];
        for (method_name, transform) in sub_modes {
            let mut key = vec![0u8; key_len];
            let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
            let mut best_col_sum = 0.0f64;
            for (col, ks) in sub_col_keys.iter().enumerate().take(key_len) {
                let mut cands: Vec<(f64, u8)> = Vec::with_capacity(ks.len());
                for &k in ks {
                    let mut sum = 0.0f64;
                    let mut count = 0usize;
                    let mut idx = col;
                    while idx < sample.len() {
                        let trans = transform(sample[idx] ^ k);
                        sum += score_xor_column_byte(trans, true);
                        count += 1;
                        idx += key_len;
                    }
                    let sc =
                        (sum / count.max(1) as f64) + 0.45 * key_byte_prior(k, false, false, true);
                    cands.push((sc, k));
                }
                cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                cands.truncate(4);
                best_col_sum += cands[0].0;
                key[col] = cands[0].1;
                col_cands.push(cands);
            }
            if (best_col_sum / key_len as f64) < 0.75 {
                continue;
            }
            refine_short_key_with_transform(sample, &mut key, &col_cands, transform, budget)?;
            let period = minimal_key_period(&key);
            if period < MIN_REPEATING_XOR_KEY_LEN {
                continue;
            }
            let min_key = key[..period].to_vec();
            let avg_col_ioc = compute_avg_column_casefold_ioc(full_check, &min_key);
            if full_check.len() >= period * 6 && avg_col_ioc < 0.052 {
                continue;
            }
            let plain: Vec<u8> = input
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ min_key[i % period])
                .collect();
            if plain.iter().any(|&b| is_disallowed_xor_ctrl(b))
                || compute_casefold_ioc(&plain) < 0.052
            {
                continue;
            }
            let trans_plain: Vec<u8> = plain.iter().map(|&b| transform(b)).collect();
            let trans_feat = FeatureSnapshot::from_bytes(&trans_plain);
            let trans_rep = crate::validators::ValidationReport::analyze(&trans_plain, &trans_feat);
            let (trans_score, _) =
                crate::scoring::score_baseline_with_report(&trans_plain, &trans_feat, &trans_rep);
            if trans_score < 0.65
                || (!trans_rep.is_terminal_structure() && has_chaotic_symbol_cluster(&trans_plain))
            {
                continue;
            }
            let plain_feat = FeatureSnapshot::from_bytes(&plain);
            let plain_rep = crate::validators::ValidationReport::analyze(&plain, &plain_feat);
            let (plain_score, _) =
                crate::scoring::score_baseline_with_report(&plain, &plain_feat, &plain_rep);
            if trans_score <= plain_score + 0.12 {
                continue;
            }
            let total_sc = 2.0 + f64::from(trans_score) + 0.55 * short_xor_key_prior(&min_key)
                - 0.12 * (period as f64);
            found.push((total_sc, min_key, plain, method_name));
        }

        let mut best_caesar: Option<(f64, u8, Vec<u8>)> = None;
        let mut sample_buf = vec![0u8; sample.len()];
        for shift in 1u8..=25 {
            if shift == 13 {
                continue;
            }
            budget.check_timeout()?;
            let inv_shift = 26 - shift;
            let mut cand_key = vec![0u8; key_len];
            for (col, ks) in sub_col_keys.iter().enumerate().take(key_len) {
                let mut best_col_sc = f64::NEG_INFINITY;
                let mut best_col_k = ks[0];
                for &k in ks {
                    let mut sum = 0.0f64;
                    let mut cnt = 0usize;
                    let mut idx = col;
                    while idx < sample.len() {
                        let dec = caesar_shift_byte(sample[idx] ^ k, inv_shift);
                        sum += score_xor_column_byte(dec, true);
                        cnt += 1;
                        idx += key_len;
                    }
                    let sc =
                        (sum / cnt.max(1) as f64) + 0.45 * key_byte_prior(k, false, false, true);
                    if sc > best_col_sc {
                        best_col_sc = sc;
                        best_col_k = k;
                    }
                }
                cand_key[col] = best_col_k;
            }
            for (i, &b) in sample.iter().enumerate() {
                sample_buf[i] = caesar_shift_byte(b ^ cand_key[i % key_len], inv_shift);
            }
            if let Some(sc) = score_full_repeating_xor_plaintext(
                &sample_buf,
                &cand_key,
                key_len,
                false,
                false,
                false,
            ) {
                if best_caesar
                    .as_ref()
                    .is_none_or(|(prev_sc, _, _)| sc > *prev_sc)
                {
                    best_caesar = Some((sc, shift, cand_key));
                }
            }
        }

        if let Some((_, shift, key)) = best_caesar {
            let period = minimal_key_period(&key);
            if period >= MIN_REPEATING_XOR_KEY_LEN {
                let min_key = key[..period].to_vec();
                let avg_col_ioc = compute_avg_column_casefold_ioc(full_check, &min_key);
                if full_check.len() < period * 6 || avg_col_ioc >= 0.052 {
                    let plain: Vec<u8> = input
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| b ^ min_key[i % period])
                        .collect();
                    if !plain.iter().any(|&b| is_disallowed_xor_ctrl(b))
                        && compute_casefold_ioc(&plain) >= 0.052
                    {
                        let inv_shift = 26 - shift;
                        let trans_plain = caesar_shift_bytes(&plain, inv_shift);
                        let trans_feat = FeatureSnapshot::from_bytes(&trans_plain);
                        let trans_rep = crate::validators::ValidationReport::analyze(
                            &trans_plain,
                            &trans_feat,
                        );
                        let (trans_score, _) = crate::scoring::score_baseline_with_report(
                            &trans_plain,
                            &trans_feat,
                            &trans_rep,
                        );
                        let plain_feat = FeatureSnapshot::from_bytes(&plain);
                        let plain_rep =
                            crate::validators::ValidationReport::analyze(&plain, &plain_feat);
                        let (plain_score, _) = crate::scoring::score_baseline_with_report(
                            &plain,
                            &plain_feat,
                            &plain_rep,
                        );
                        if trans_score >= 0.68
                            && trans_score > plain_score + 0.15
                            && (trans_rep.is_terminal_structure()
                                || !has_chaotic_symbol_cluster(&trans_plain))
                        {
                            let total_sc = 2.0
                                + f64::from(trans_score)
                                + 0.55 * short_xor_key_prior(&min_key)
                                - 0.12 * (period as f64);
                            found.push((total_sc, min_key, plain, "next_layer_caesar"));
                        }
                    }
                }
            }
        }
    }

    if found.is_empty() {
        return Ok(Vec::new());
    }

    found.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.len().cmp(&b.1.len()))
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut results: Vec<DecodeOutput> = Vec::new();
    let mut seen_plain: Vec<Vec<u8>> = Vec::new();
    for (_, key, plain, method) in found {
        if seen_plain.iter().any(|p| p == &plain) {
            continue;
        }
        seen_plain.push(plain.clone());
        let params = format_repeating_xor_params(&key, method);
        results.push(DecodeOutput::with_params(plain, params));
        if results.len() >= 2 {
            break;
        }
    }

    Ok(results)
}

fn verify_compressed_stream(bytes: &[u8], budget: &Budget) -> bool {
    if bytes.len() >= 18 && bytes.starts_with(b"\x1f\x8b") {
        if let Ok(out) = crate::codecs::compress::GzipCodec.decode(bytes, None, budget) {
            return !out.bytes.is_empty()
                && crate::search::viability::assess_viability(&out.bytes).viable;
        }
    }
    if bytes.len() >= 6
        && bytes[0] == 0x78
        && matches!(bytes[1], 0x01 | 0x5e | 0x9c | 0xda)
        && ((u16::from(bytes[0]) << 8) | u16::from(bytes[1])).is_multiple_of(31)
    {
        if let Ok(out) = crate::codecs::compress::ZlibCodec.decode(bytes, None, budget) {
            return !out.bytes.is_empty()
                && crate::search::viability::assess_viability(&out.bytes).viable;
        }
    }
    false
}

fn has_unambiguous_binary_header(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
        || bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"SQLite format 3\x00")
}

fn try_recover_2byte_xor_compressed(
    input: &[u8],
    budget: &Budget,
) -> Option<([u8; 2], Vec<u8>)> {
    if input.len() < 8 {
        return None;
    }
    let headers: [(u8, u8); 5] = [
        (0x1f, 0x8b),
        (0x78, 0x9c),
        (0x78, 0xda),
        (0x78, 0x5e),
        (0x78, 0x01),
    ];
    for (h0, h1) in headers {
        if budget.is_expired() {
            return None;
        }
        let k0 = input[0] ^ h0;
        let k1 = input[1] ^ h1;
        if k0 == k1 {

            continue;
        }
        let cand: Vec<u8> = input
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ if i % 2 == 0 { k0 } else { k1 })
            .collect();
        if verify_compressed_stream(&cand, budget) {
            return Some(([k0, k1], cand));
        }
    }
    None
}

pub fn has_2byte_xor_compression_magic(input: &[u8], budget: &Budget) -> bool {
    try_recover_2byte_xor_compressed(input, budget).is_some()
}

fn unlocks_radix_forward_or_reversed(ascii_cand: &[u8], budget: &Budget) -> Option<f64> {
    let trimmed = ascii_cand.trim_ascii();
    if trimmed.len() < 4 || budget.is_expired() {
        return None;
    }
    let reg = crate::codecs::CodecRegistry::global();
    let probe_ops: &[&str] = &[
        "base64",
        "base64_url",
        "base64_nopad",
        "base32",
        "base32_hex",
        "base32_crockford",
        "base58_btc",
        "base85",
        "base85_ascii85",
        "base85_z85",
        "hex",
    ];

    let check_slice = |slice: &[u8]| -> Option<f64> {
        let feat = FeatureSnapshot::from_bytes(slice);
        let mut best: Option<f64> = None;
        for &op in probe_ops {
            if budget.is_expired() {
                return best;
            }
            if let Some(codec) = reg.get(op) {
                if !codec.can_accept_fast(&feat) {
                    continue;
                }
                if let Ok(out) = codec.decode(slice, None, budget) {
                    if out.bytes.is_empty() || out.bytes == slice {
                        continue;
                    }
                    let out_f = FeatureSnapshot::from_bytes(&out.bytes);
                    let out_rep = crate::validators::ValidationReport::analyze(&out.bytes, &out_f);
                    if out_rep.is_compression_magic() || out_rep.is_terminal_binary_magic() {
                        best = Some(best.unwrap_or(0.0).max(3.35));
                    } else if out_rep.is_clean_utf8 {
                        let (sc, _) =
                            crate::scoring::score_baseline_with_report(&out.bytes, &out_f, &out_rep);
                        best = Some(best.unwrap_or(0.0).max(2.40 + f64::from(sc)));
                    } else {
                        let out_viab = crate::search::viability::assess_viability(&out.bytes);
                        if out_viab.viable
                            && (out_viab.has_bidirectional_magic || out_viab.max_periodic_ioc >= 0.025)
                        {
                            best = Some(best.unwrap_or(0.0).max(2.85));
                        }
                    }
                }
            }
        }
        best
    };

    let fwd = check_slice(trimmed);
    let mut rev = trimmed.to_vec();
    rev.reverse();
    let rev_sc = check_slice(&rev);
    match (fwd, rev_sc) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub fn crack_xor_1byte_deep(
    input: &[u8],
    patterns: &[&str],
    case_sensitive: bool,
    max_keep: usize,
    budget: &Budget,
) -> Result<Vec<DecodeOutput>, String> {
    budget.check_timeout()?;
    if input.is_empty() {
        return Ok(Vec::new());
    }
    budget.check_output_limit(input.len())?;

    let mut scored: Vec<(f64, u8, Vec<u8>)> = Vec::new();
    let mut seen_keys = [false; 256];

    if !patterns.is_empty() {
        if let Ok(crib_outs) = crack_xor_1byte_with_crib(input, patterns, case_sensitive, budget) {
            for out in crib_outs {
                if let Some(k) = out
                    .params
                    .as_ref()
                    .and_then(|p| p.get("key"))
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u8::try_from(n).ok())
                {
                    seen_keys[k as usize] = true;
                    let base = score_xor_plaintext(&out.bytes).unwrap_or(1.50);
                    scored.push((base + 1.20, k, out.bytes));
                }
            }
        }
    }

    let len = input.len();
    for key in 1u8..=255 {
        if seen_keys[key as usize] {
            continue;
        }
        if (key & 31) == 1 {
            budget.check_timeout()?;
        }

        let b0 = input[0] ^ key;
        let b1 = if len >= 2 { input[1] ^ key } else { 0 };
        let maybe_fwd_magic = (b0 == 0x1f && b1 == 0x8b && len >= 18)
            || (b0 == 0x78 && matches!(b1, 0x01 | 0x5e | 0x9c | 0xda) && len >= 6)
            || matches!(b0, 0x89 | b'%' | b'P' | b'G' | b'R' | 0x7f | b'S');
        let maybe_rev_magic = len >= 6 && {
            let t0 = input[len - 2] ^ key;
            let t1 = input[len - 1] ^ key;
            (t0 == 0x8b && t1 == 0x1f && len >= 18)
                || (t1 == 0x78 && matches!(t0, 0x01 | 0x5e | 0x9c | 0xda))
        };

        if !maybe_fwd_magic && !maybe_rev_magic {
            let mut nul = false;
            let mut ctrl = 0usize;
            let max_ctrl = if len <= 32 { 0 } else { len / 50 };
            for &raw_b in input {
                let d = raw_b ^ key;
                if d == 0 {
                    nul = true;
                    break;
                }
                if (d < 0x20 && !matches!(d, b'\t' | b'\n' | b'\r')) || d == 0x7f {
                    ctrl += 1;
                    if ctrl > max_ctrl {
                        break;
                    }
                }
            }
            if nul || ctrl > max_ctrl {
                continue;
            }
        }

        let candidate: Vec<u8> = input.iter().map(|&b| b ^ key).collect();

        if maybe_fwd_magic
            && (verify_compressed_stream(&candidate, budget)
                || has_unambiguous_binary_header(&candidate))
        {
            scored.push((3.50, key, candidate));
            continue;
        }
        if maybe_rev_magic {
            let tail = &candidate[candidate.len().saturating_sub(16)..];
            if crate::scoring::has_reversed_compression_magic(tail) {
                let mut rev = candidate.clone();
                rev.reverse();
                if verify_compressed_stream(&rev, budget) {
                    scored.push((3.45, key, candidate));
                    continue;
                }
            }
        }

        let mut best_sc = score_xor_plaintext(&candidate).unwrap_or(0.0);

        let all_clean_ascii = candidate
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'));

        if all_clean_ascii {
            let k_prior = if (0x20..=0x7e).contains(&key) {
                0.15
            } else {
                0.0
            };

            if best_sc < 3.30 && !candidate.contains(&b' ') {
                if let Some(rad_sc) = unlocks_radix_forward_or_reversed(&candidate, budget) {
                    best_sc = best_sc.max(rad_sc + k_prior);
                }
            }

            if best_sc == 0.0 {
                let alpha_cnt = candidate.iter().filter(|b| b.is_ascii_alphabetic()).count();
                if candidate.len() >= 8
                    && alpha_cnt * 2 >= candidate.len()
                    && compute_casefold_ioc(&candidate) >= 0.048
                {
                    best_sc = 2.20 + k_prior;
                } else {
                    let rot47_cand: Vec<u8> = candidate.iter().map(|&b| rot47_byte(b)).collect();
                    if let Some(r47_sc) = score_xor_plaintext(&rot47_cand) {
                        best_sc = r47_sc + 0.25;
                    }
                }
            }
        }

        if best_sc > 0.0 {
            scored.push((best_sc, key, candidate));
        }
    }

    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(max_keep.max(2));

    Ok(scored
        .into_iter()
        .map(|(_, key, bytes)| {
            DecodeOutput::with_params(
                bytes,
                serde_json::json!({
                    "key": key,
                    "key_hex": format!("0x{:02x}", key),
                }),
            )
        })
        .collect())
}

fn is_forged_near_constant_key(key: &[u8]) -> bool {
    let p = minimal_key_period(key);
    if p < 2 {
        return true;
    }
    let min_key = &key[..p];
    if p == 3
        && min_key.iter().any(|&kb| {
            !kb.is_ascii_alphanumeric() && min_key.iter().filter(|&&o| o == kb).count() >= 2
        })
    {
        return true;
    }
    if p >= 4 {
        let max_freq = min_key
            .iter()
            .map(|&kb| min_key.iter().filter(|&&other| other == kb).count())
            .max()
            .unwrap_or(0);
        if max_freq >= p - 1 || (p >= 6 && max_freq * 3 >= p * 2) {
            return true;
        }

        for d in 2..=(p / 2) {
            if p.is_multiple_of(d) {
                let extra = p - d;
                let same = (d..p).filter(|&i| min_key[i] == min_key[i % d]).count();
                if same * 2 >= extra && same >= extra.saturating_sub(1) {
                    return true;
                }
            }
        }
    }
    false
}

fn enumerate_deep_key_combos(col_cands: &[Vec<(f64, u8)>], key_len: usize) -> Vec<Vec<u8>> {
    let per_col = match key_len {
        2 => 4usize,
        3 => 3usize,
        _ => 2usize,
    };
    let mut combos: Vec<(f64, Vec<u8>)> = vec![(0.0, Vec::with_capacity(key_len))];
    for col in col_cands.iter().take(key_len) {
        let mut next: Vec<(f64, Vec<u8>)> = Vec::with_capacity(combos.len() * per_col);
        for &(sc, kb) in col.iter().take(per_col) {
            for (acc_sc, prefix) in &combos {
                let mut v = prefix.clone();
                v.push(kb);
                next.push((acc_sc + sc, v));
            }
        }
        next.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        next.truncate(64);
        combos = next;
    }
    combos
        .into_iter()
        .map(|(_, k)| k)
        .filter(|k| !is_forged_near_constant_key(k))
        .collect()
}

fn is_plausible_deep_next_layer_inner(inner: &[u8]) -> Option<f64> {
    if let Some(sc) = is_plausible_next_layer_inner(inner) {
        return Some(sc);
    }
    if inner.len() >= 6 {
        let viab = crate::search::viability::assess_viability(inner);
        if viab.has_bidirectional_magic {
            return Some(2.90);
        }
    }
    None
}

pub fn crack_repeating_xor_deep(
    input: &[u8],
    max_key_len: usize,
    period_hints: &[usize],
    target_pattern: Option<&str>,
    target_case_sensitive: bool,
    budget: &Budget,
) -> Result<Vec<DecodeOutput>, String> {
    use base64::Engine;

    budget.check_timeout()?;
    if input.len() < 4 {
        return Ok(Vec::new());
    }
    budget.check_output_limit(input.len())?;

    let max_k = max_key_len.clamp(2, 8);
    let mut results: Vec<DecodeOutput> = Vec::new();
    let mut seen_plain: Vec<Vec<u8>> = Vec::new();

    if let Some(pat) = target_pattern {
        if let Ok(crib_outs) =
            crack_repeating_xor_with_crib(input, pat, target_case_sensitive, budget)
        {
            for out in crib_outs {
                let klen = out
                    .params
                    .as_ref()
                    .and_then(|p| p.get("key_len"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                if (2..=max_k).contains(&klen) && !seen_plain.contains(&out.bytes) {
                    seen_plain.push(out.bytes.clone());
                    results.push(out);
                }
            }
        }
    }

    if max_k >= 2 && input.len() >= 8 {
        if let Some((key2, plain)) = try_recover_2byte_xor_compressed(input, budget) {
            if !seen_plain.contains(&plain) {
                seen_plain.push(plain.clone());
                let params = format_repeating_xor_params(&key2, "next_layer_compress");
                results.push(DecodeOutput::with_params(plain, params));
            }
        }
    }

    if input.len() < MIN_NEXT_LAYER_XOR_INPUT_LEN {
        return Ok(results);
    }

    let full_check = &input[..input.len().min(4096)];
    let sample = &input[..input.len().min(256)];
    let ascii_only = full_check.iter().all(|&b| b < 0x80);

    let eff_max_k = max_k.min(input.len() / 4);
    if eff_max_k < 2 {
        return Ok(results);
    }

    let mut ioc_by_k = [0.0f32; 9];
    let mut max_ioc = 0.0f32;
    for (k, slot) in ioc_by_k.iter_mut().enumerate().take(eff_max_k + 1).skip(2) {
        let v = crate::search::viability::periodic_ioc(input, k);
        *slot = v;
        if v > max_ioc {
            max_ioc = v;
        }
    }

    let mut period_rank: Vec<(f32, usize)> = Vec::with_capacity(eff_max_k);
    for k in 2..=eff_max_k {
        let mut prio = ioc_by_k[k];
        if let Some(pos) = period_hints.iter().position(|&h| h == k) {
            prio += 0.030 / ((pos + 1) as f32);
        }

        let is_harmonic_multiple = (2..k).any(|d| {
            k.is_multiple_of(d) && ioc_by_k[d] >= 0.042 && ioc_by_k[d] >= ioc_by_k[k] * 0.78
        });
        if is_harmonic_multiple {
            prio -= 0.025;
        } else if max_ioc >= 0.015 && ioc_by_k[k] >= max_ioc * 0.85 {
            prio += 0.020;
        }
        period_rank.push((prio, k));
    }
    period_rank.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let ordered_key_lens: Vec<usize> = period_rank.into_iter().map(|(_, k)| k).collect();

    let mut found: Vec<(f64, Vec<u8>, Vec<u8>, &'static str)> = Vec::new();

    for key_len in ordered_key_lens {
        budget.check_timeout()?;
        if sample.len() < key_len * 4 {
            continue;
        }

        {
            let mut text_key = vec![0u8; key_len];
            let mut unknown_cols: Vec<usize> = Vec::with_capacity(key_len);
            let mut text_col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
            let mut text_solvable = true;
            for (col, slot) in text_key.iter_mut().enumerate() {
                let cands = solve_unknown_column_top_k(
                    sample, key_len, col, ascii_only, false, false, false, 6, budget,
                )?;
                if cands.is_empty() {
                    text_solvable = false;
                    break;
                }
                *slot = cands[0].1;
                unknown_cols.push(col);
                text_col_cands.push(cands);
            }
            if text_solvable {
                refine_repeating_key_candidates(
                    sample,
                    &mut text_key,
                    &unknown_cols,
                    &text_col_cands,
                    false,
                    false,
                    false,
                    budget,
                )?;
                let period = minimal_key_period(&text_key);
                if (2..=max_k).contains(&period) {
                    let min_key = text_key[..period].to_vec();
                    let plain: Vec<u8> = input
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| b ^ min_key[i % period])
                        .collect();
                    if !plain.iter().any(|&b| is_disallowed_xor_ctrl(b))
                        && std::str::from_utf8(&plain).is_ok()
                    {
                        let feat = FeatureSnapshot::from_bytes(&plain);
                        let rep = crate::validators::ValidationReport::analyze(&plain, &feat);
                        let (text_sc, _) =
                            crate::scoring::score_baseline_with_report(&plain, &feat, &rep);
                        if text_sc >= 0.74
                            && (rep.is_terminal_structure()
                                || (feat.whitespace_ratio >= 0.06
                                    && !has_chaotic_symbol_cluster(&plain)))
                        {
                            let total_sc = 2.4
                                + f64::from(text_sc)
                                + 0.55 * short_xor_key_prior(&min_key)
                                - 0.12 * (period as f64);
                            found.push((total_sc, min_key, plain, "next_layer_text"));
                        }
                    }
                }
            }
        }

        let mut col_msb = [0u8; 8];
        let mut all_const_msb = true;
        for (col, msb_slot) in col_msb.iter_mut().enumerate().take(key_len) {
            let first = full_check[col] & 0x80;
            let mut idx = col + key_len;
            while idx < full_check.len() {
                if (full_check[idx] & 0x80) != first {
                    all_const_msb = false;
                    break;
                }
                idx += key_len;
            }
            if !all_const_msb {
                break;
            }
            *msb_slot = first;
        }
        if !all_const_msb {
            continue;
        }

        if input.len() % 4 != 1 {
            let allow_pad = input.len().is_multiple_of(4);
            let pad_start = input.len().saturating_sub(2);
            for url_safe in [false, true] {
                let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
                let mut possible = true;
                for &msb in col_msb.iter().take(key_len) {
                    let col = col_cands.len();
                    let mut cands: Vec<(f64, u8)> = Vec::new();
                    for raw_k in 0u8..=127 {
                        let k = raw_k | msb;
                        let mut ok = true;
                        let mut idx = col;
                        while idx < full_check.len() {
                            let b = full_check[idx] ^ k;
                            let valid = b.is_ascii_alphanumeric()
                                || if url_safe {
                                    b == b'-' || b == b'_'
                                } else {
                                    b == b'+' || b == b'/'
                                }
                                || (allow_pad && b == b'=' && idx >= pad_start);
                            if !valid {
                                ok = false;
                                break;
                            }
                            idx += key_len;
                        }
                        if ok {
                            let sc = key_byte_prior(k, false, false, true)
                                + if k.is_ascii_alphanumeric() { 0.45 } else { 0.0 };
                            cands.push((sc, k));
                        }
                    }
                    if cands.is_empty() {
                        possible = false;
                        break;
                    }
                    cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    col_cands.push(cands);
                }
                if possible {
                    for key in enumerate_deep_key_combos(&col_cands, key_len) {
                        budget.check_timeout()?;
                        let period = minimal_key_period(&key);
                        if !(2..=max_k).contains(&period) {
                            continue;
                        }
                        let min_key = key[..period].to_vec();
                        let plain: Vec<u8> = input
                            .iter()
                            .enumerate()
                            .map(|(i, &b)| b ^ min_key[i % period])
                            .collect();
                        let has_pad = plain.ends_with(b"=");
                        let dec_res = match (url_safe, has_pad) {
                            (false, true) => {
                                base64::engine::general_purpose::STANDARD.decode(&plain)
                            }
                            (false, false) => {
                                base64::engine::general_purpose::STANDARD_NO_PAD.decode(&plain)
                            }
                            (true, true) => {
                                base64::engine::general_purpose::URL_SAFE.decode(&plain)
                            }
                            (true, false) => {
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&plain)
                            }
                        };
                        if let Ok(inner) = dec_res {
                            if let Some(inner_sc) = is_plausible_deep_next_layer_inner(&inner) {
                                let total_sc = inner_sc + 0.65 * short_xor_key_prior(&min_key)
                                    - 0.12 * (period as f64);
                                let method = if url_safe {
                                    "next_layer_base64_url"
                                } else {
                                    "next_layer_base64"
                                };
                                found.push((total_sc, min_key, plain, method));
                                break;
                            }
                        }
                    }
                }
            }
        }

        if input.len().is_multiple_of(2) {
            for upper_hex in [false, true] {
                let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
                let mut possible = true;
                for &msb in col_msb.iter().take(key_len) {
                    let col = col_cands.len();
                    let mut cands: Vec<(f64, u8)> = Vec::new();
                    for raw_k in 0u8..=127 {
                        let k = raw_k | msb;
                        let mut ok = true;
                        let mut idx = col;
                        while idx < full_check.len() {
                            let b = full_check[idx] ^ k;
                            let valid = b.is_ascii_digit()
                                || if upper_hex {
                                    (b'A'..=b'F').contains(&b)
                                } else {
                                    (b'a'..=b'f').contains(&b)
                                };
                            if !valid {
                                ok = false;
                                break;
                            }
                            idx += key_len;
                        }
                        if ok {
                            let sc = key_byte_prior(k, false, false, true)
                                + if k.is_ascii_alphanumeric() { 0.45 } else { 0.0 };
                            cands.push((sc, k));
                        }
                    }
                    if cands.is_empty() {
                        possible = false;
                        break;
                    }
                    cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    col_cands.push(cands);
                }
                if possible {
                    for key in enumerate_deep_key_combos(&col_cands, key_len) {
                        budget.check_timeout()?;
                        let period = minimal_key_period(&key);
                        if !(2..=max_k).contains(&period) {
                            continue;
                        }
                        let min_key = key[..period].to_vec();
                        let plain: Vec<u8> = input
                            .iter()
                            .enumerate()
                            .map(|(i, &b)| b ^ min_key[i % period])
                            .collect();
                        if let Ok(hex_out) =
                            crate::codecs::base::HexCodec.decode(&plain, None, budget)
                        {
                            if let Some(inner_sc) =
                                is_plausible_deep_next_layer_inner(&hex_out.bytes)
                            {
                                let total_sc = inner_sc + 0.65 * short_xor_key_prior(&min_key)
                                    - 0.12 * (period as f64);
                                found.push((total_sc, min_key, plain, "next_layer_hex"));
                                break;
                            }
                        }
                    }
                }
            }
        }

        if matches!(input.len() % 8, 0 | 2 | 4 | 5 | 7) {
            let allow_pad = input.len().is_multiple_of(8);
            let pad_start = input.len().saturating_sub(6);
            let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
            let mut possible = true;
            for &msb in col_msb.iter().take(key_len) {
                let col = col_cands.len();
                let mut cands: Vec<(f64, u8)> = Vec::new();
                for raw_k in 0u8..=127 {
                    let k = raw_k | msb;
                    let mut ok = true;
                    let mut idx = col;
                    while idx < full_check.len() {
                        let b = full_check[idx] ^ k;
                        let valid = b.is_ascii_uppercase()
                            || (b'2'..=b'7').contains(&b)
                            || (allow_pad && b == b'=' && idx >= pad_start);
                        if !valid {
                            ok = false;
                            break;
                        }
                        idx += key_len;
                    }
                    if ok {
                        let sc = key_byte_prior(k, false, false, true)
                            + if k.is_ascii_alphanumeric() { 0.45 } else { 0.0 };
                        cands.push((sc, k));
                    }
                }
                if cands.is_empty() {
                    possible = false;
                    break;
                }
                cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                col_cands.push(cands);
            }
            if possible {
                for key in enumerate_deep_key_combos(&col_cands, key_len) {
                    budget.check_timeout()?;
                    let period = minimal_key_period(&key);
                    if !(2..=max_k).contains(&period) {
                        continue;
                    }
                    let min_key = key[..period].to_vec();
                    let plain: Vec<u8> = input
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| b ^ min_key[i % period])
                        .collect();
                    if let Ok(b32_out) =
                        crate::codecs::base::Base32Codec.decode(&plain, None, budget)
                    {
                        if let Some(inner_sc) =
                            is_plausible_deep_next_layer_inner(&b32_out.bytes)
                        {
                            let total_sc = inner_sc + 0.65 * short_xor_key_prior(&min_key)
                                - 0.12 * (period as f64);
                            found.push((total_sc, min_key, plain, "next_layer_base32"));
                            break;
                        }
                    }
                }
            }
        }

        if found
            .iter()
            .any(|(_, k, _, m)| k.len() == key_len && *m != "next_layer_text")
        {
            continue;
        }

        if full_check.len() >= key_len * 6 && ioc_by_k[key_len] < 0.024 {
            continue;
        }
        let is_clean_sub_byte = |b: u8| -> bool {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'_'
                        | b'-'
                        | b'.'
                        | b','
                        | b'!'
                        | b'?'
                        | b':'
                        | b';'
                        | b'\''
                        | b'"'
                        | b'{'
                        | b'}'
                        | b'('
                        | b')'
                        | b'\t'
                        | b'\r'
                        | b'\n'
                )
        };

        let mut sub_col_keys: Vec<Vec<u8>> = Vec::with_capacity(key_len);
        let mut sub_possible = true;
        for (col, &msb) in col_msb.iter().enumerate().take(key_len) {
            let mut valid_ks: Vec<(f64, u8)> = Vec::new();
            for raw_k in 0u8..=127 {
                let k = raw_k | msb;
                let mut ok = true;
                let mut alpha_cnt = 0usize;
                let mut col_cnt = 0usize;
                let mut idx = col;
                while idx < full_check.len() {
                    let b = full_check[idx] ^ k;
                    if !is_clean_sub_byte(b) {
                        ok = false;
                        break;
                    }
                    if b.is_ascii_alphabetic() {
                        alpha_cnt += 1;
                    }
                    col_cnt += 1;
                    idx += key_len;
                }
                if ok && col_cnt > 0 && alpha_cnt * 2 >= col_cnt {
                    valid_ks.push((key_byte_prior(k, false, false, true), k));
                }
            }
            if valid_ks.is_empty() {
                sub_possible = false;
                break;
            }
            valid_ks.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            valid_ks.truncate(16);
            sub_col_keys.push(valid_ks.into_iter().map(|(_, k)| k).collect());
        }

        if !sub_possible {
            continue;
        }

        type ByteTransform = fn(u8) -> u8;
        let sub_modes: [(&'static str, ByteTransform); 2] = [
            ("next_layer_atbash", atbash_byte),
            ("next_layer_rot13", rot13_byte),
        ];
        for (method_name, transform) in sub_modes {
            let mut key = vec![0u8; key_len];
            let mut col_cands: Vec<Vec<(f64, u8)>> = Vec::with_capacity(key_len);
            let mut best_col_sum = 0.0f64;
            for (col, ks) in sub_col_keys.iter().enumerate().take(key_len) {
                let mut cands: Vec<(f64, u8)> = Vec::with_capacity(ks.len());
                for &k in ks {
                    let mut sum = 0.0f64;
                    let mut count = 0usize;
                    let mut idx = col;
                    while idx < sample.len() {
                        let trans = transform(sample[idx] ^ k);
                        sum += score_xor_column_byte(trans, true);
                        count += 1;
                        idx += key_len;
                    }
                    let sc =
                        (sum / count.max(1) as f64) + 0.45 * key_byte_prior(k, false, false, true);
                    cands.push((sc, k));
                }
                cands.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                cands.truncate(4);
                best_col_sum += cands[0].0;
                key[col] = cands[0].1;
                col_cands.push(cands);
            }
            if (best_col_sum / key_len as f64) < 0.75 {
                continue;
            }
            refine_short_key_with_transform(sample, &mut key, &col_cands, transform, budget)?;
            let period = minimal_key_period(&key);
            if !(2..=max_k).contains(&period) {
                continue;
            }
            let min_key = key[..period].to_vec();
            let avg_col_ioc = compute_avg_column_casefold_ioc(full_check, &min_key);
            if full_check.len() >= period * 6 && avg_col_ioc < 0.050 {
                continue;
            }
            let plain: Vec<u8> = input
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ min_key[i % period])
                .collect();
            if plain.iter().any(|&b| is_disallowed_xor_ctrl(b))
                || compute_casefold_ioc(&plain) < 0.050
            {
                continue;
            }
            let trans_plain: Vec<u8> = plain.iter().map(|&b| transform(b)).collect();
            let trans_feat = FeatureSnapshot::from_bytes(&trans_plain);
            let trans_rep = crate::validators::ValidationReport::analyze(&trans_plain, &trans_feat);
            let (trans_score, _) =
                crate::scoring::score_baseline_with_report(&trans_plain, &trans_feat, &trans_rep);
            if trans_score < 0.65
                || (!trans_rep.is_terminal_structure() && has_chaotic_symbol_cluster(&trans_plain))
            {
                continue;
            }
            let plain_feat = FeatureSnapshot::from_bytes(&plain);
            let plain_rep = crate::validators::ValidationReport::analyze(&plain, &plain_feat);
            let (plain_score, _) =
                crate::scoring::score_baseline_with_report(&plain, &plain_feat, &plain_rep);
            if trans_score <= plain_score + 0.12 {
                continue;
            }
            let total_sc = 2.0 + f64::from(trans_score) + 0.55 * short_xor_key_prior(&min_key)
                - 0.12 * (period as f64);
            found.push((total_sc, min_key, plain, method_name));
        }

        let mut best_caesar: Option<(f64, u8, Vec<u8>)> = None;
        let mut sample_buf = vec![0u8; sample.len()];
        for shift in 1u8..=25 {
            if shift == 13 {
                continue;
            }
            budget.check_timeout()?;
            let inv_shift = 26 - shift;
            let mut cand_key = vec![0u8; key_len];
            for (col, ks) in sub_col_keys.iter().enumerate().take(key_len) {
                let mut best_col_sc = f64::NEG_INFINITY;
                let mut best_col_k = ks[0];
                for &k in ks {
                    let mut sum = 0.0f64;
                    let mut cnt = 0usize;
                    let mut idx = col;
                    while idx < sample.len() {
                        let dec = caesar_shift_byte(sample[idx] ^ k, inv_shift);
                        sum += score_xor_column_byte(dec, true);
                        cnt += 1;
                        idx += key_len;
                    }
                    let sc =
                        (sum / cnt.max(1) as f64) + 0.45 * key_byte_prior(k, false, false, true);
                    if sc > best_col_sc {
                        best_col_sc = sc;
                        best_col_k = k;
                    }
                }
                cand_key[col] = best_col_k;
            }
            for (i, &b) in sample.iter().enumerate() {
                sample_buf[i] = caesar_shift_byte(b ^ cand_key[i % key_len], inv_shift);
            }
            if let Some(sc) = score_full_repeating_xor_plaintext(
                &sample_buf,
                &cand_key,
                key_len,
                false,
                false,
                false,
            ) {
                if best_caesar
                    .as_ref()
                    .is_none_or(|(prev_sc, _, _)| sc > *prev_sc)
                {
                    best_caesar = Some((sc, shift, cand_key));
                }
            }
        }

        if let Some((_, shift, key)) = best_caesar {
            let period = minimal_key_period(&key);
            if (2..=max_k).contains(&period) {
                let min_key = key[..period].to_vec();
                let avg_col_ioc = compute_avg_column_casefold_ioc(full_check, &min_key);
                if full_check.len() < period * 6 || avg_col_ioc >= 0.050 {
                    let plain: Vec<u8> = input
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| b ^ min_key[i % period])
                        .collect();
                    if !plain.iter().any(|&b| is_disallowed_xor_ctrl(b))
                        && compute_casefold_ioc(&plain) >= 0.050
                    {
                        let inv_shift = 26 - shift;
                        let trans_plain = caesar_shift_bytes(&plain, inv_shift);
                        let trans_feat = FeatureSnapshot::from_bytes(&trans_plain);
                        let trans_rep = crate::validators::ValidationReport::analyze(
                            &trans_plain,
                            &trans_feat,
                        );
                        let (trans_score, _) = crate::scoring::score_baseline_with_report(
                            &trans_plain,
                            &trans_feat,
                            &trans_rep,
                        );
                        let plain_feat = FeatureSnapshot::from_bytes(&plain);
                        let plain_rep =
                            crate::validators::ValidationReport::analyze(&plain, &plain_feat);
                        let (plain_score, _) = crate::scoring::score_baseline_with_report(
                            &plain,
                            &plain_feat,
                            &plain_rep,
                        );
                        if trans_score >= 0.68
                            && trans_score > plain_score + 0.15
                            && (trans_rep.is_terminal_structure()
                                || !has_chaotic_symbol_cluster(&trans_plain))
                        {
                            let total_sc = 2.0
                                + f64::from(trans_score)
                                + 0.55 * short_xor_key_prior(&min_key)
                                - 0.12 * (period as f64);
                            found.push((total_sc, min_key, plain, "next_layer_caesar"));
                        }
                    }
                }
            }
        }
    }

    found.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.len().cmp(&b.1.len()))
            .then_with(|| a.1.cmp(&b.1))
    });

    for (_, key, plain, method) in found {
        if is_forged_near_constant_key(&key) || seen_plain.iter().any(|p| p == &plain) {
            continue;
        }
        seen_plain.push(plain.clone());
        let params = format_repeating_xor_params(&key, method);
        results.push(DecodeOutput::with_params(plain, params));
        if results.len() >= 4 {
            break;
        }
    }

    Ok(results)
}

pub fn all_codecs() -> Vec<Box<dyn Codec>> {
    vec![
        Box::new(Rot13Codec),
        Box::new(Rot47Codec),
        Box::new(Rot5Codec),
        Box::new(Rot18Codec),
        Box::new(AtbashCodec),
        Box::new(CaesarCodec),
        Box::new(CaesarAutoCodec),
        Box::new(VigenereCodec),
        Box::new(RailFenceCodec),
        Box::new(BaconCodec),
        Box::new(PolybiusCodec),
        Box::new(AffineCodec),
        Box::new(XorKeyCodec),
        Box::new(Xor1ByteCodec),
        Box::new(XorSingleByteAutoCodec),
        Box::new(BitNotCodec),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_bytes() -> Vec<u8> {
        (0u8..=255).collect()
    }

    fn assert_byte_transparent_roundtrip(
        codec: &dyn Codec,
        params: Option<&serde_json::Value>,
    ) {
        let budget = Budget::default();
        let all = all_bytes();
        let samples: [&[u8]; 5] = [
            b"",
            b"X",
            b"Hello, vyyxcrypt! 0123456789 ~!@#$%^&*()",
            "Xin chào Việt Nam! Hệ thống mã hóa 2026.".as_bytes(),
            &all,
        ];

        for sample in samples {
            let encoded = codec
                .encode(sample, params)
                .unwrap_or_else(|e| panic!("{} encode failed: {e}", codec.id()));
            let decoded = codec
                .decode(&encoded, params, &budget)
                .unwrap_or_else(|e| panic!("{} decode failed: {e}", codec.id()));
            assert_eq!(
                decoded.bytes,
                sample,
                "round-trip mismatch for codec {}",
                codec.id()
            );
        }
    }

    #[test]
    fn test_all_codecs_metadata_and_empty_fast_filter() {
        let codecs = all_codecs();
        assert_eq!(codecs.len(), 16);

        let empty_snap = FeatureSnapshot::from_bytes(b"");
        let mut ids: Vec<&'static str> = Vec::with_capacity(16);
        for c in &codecs {
            assert_eq!(c.category(), "classic");
            assert!(c.supports_decode());
            assert!(
                !c.can_accept_fast(&empty_snap),
                "{} must return false for empty input",
                c.id()
            );
            ids.push(c.id());
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 16, "all 16 codec IDs must be unique");
    }

    #[test]
    fn test_self_inverse_rot_atbash_bitnot_roundtrips_and_vectors() {
        let budget = Budget::default();

        assert_byte_transparent_roundtrip(&Rot13Codec, None);
        assert_eq!(
            Rot13Codec.encode(b"Hello, World! 123", None).unwrap(),
            b"Uryyb, Jbeyq! 123"
        );
        assert_eq!(
            Rot13Codec.decode(b"Uryyb, Jbeyq! 123", None, &budget).unwrap().bytes,
            b"Hello, World! 123"
        );

        assert_byte_transparent_roundtrip(&Rot47Codec, None);
        assert_eq!(
            Rot47Codec.encode(b"Hello, World! 123", None).unwrap(),
            b"w6==@[ (@C=5P `ab"
        );
        assert_eq!(Rot47Codec.encode(b"!~ ", None).unwrap(), b"PO ");

        assert_byte_transparent_roundtrip(&Rot5Codec, None);
        assert_eq!(
            Rot5Codec.encode(b"Pin 0123456789!", None).unwrap(),
            b"Pin 5678901234!"
        );

        assert_byte_transparent_roundtrip(&Rot18Codec, None);
        assert_eq!(
            Rot18Codec.encode(b"Hello 2026!", None).unwrap(),
            b"Uryyb 7571!"
        );

        assert_byte_transparent_roundtrip(&AtbashCodec, None);
        assert_eq!(
            AtbashCodec.encode(b"AbCz 123", None).unwrap(),
            b"ZyXa 123"
        );

        assert_byte_transparent_roundtrip(&BitNotCodec, None);
        assert_eq!(
            BitNotCodec.encode(&[0x00, 0xFF, 0xAA, 0x55], None).unwrap(),
            vec![0xFF, 0x00, 0x55, 0xAA]
        );
    }

    #[test]
    fn test_caesar_roundtrip_and_negative_shifts() {
        let budget = Budget::default();
        for shift in [-55i64, -3, 0, 3, 7, 25, 29] {
            let p = serde_json::json!({ "shift": shift });
            assert_byte_transparent_roundtrip(&CaesarCodec, Some(&p));
        }

        let p3 = serde_json::json!({ "shift": 3 });
        let enc = CaesarCodec.encode(b"Hello, World!", Some(&p3)).unwrap();
        assert_eq!(enc, b"Khoor, Zruog!");
        let dec = CaesarCodec.decode(&enc, Some(&p3), &budget).unwrap();
        assert_eq!(dec.bytes, b"Hello, World!");
        assert_eq!(dec.params, Some(serde_json::json!({ "shift": 3 })));

        let pm3 = serde_json::json!({ "shift": -3 });
        let enc_neg = CaesarCodec.encode(b"Hello", Some(&pm3)).unwrap();
        assert_eq!(enc_neg, b"Ebiil");
        let dec_neg = CaesarCodec.decode(&enc_neg, Some(&pm3), &budget).unwrap();
        assert_eq!(dec_neg.bytes, b"Hello");
        assert_eq!(dec_neg.params, Some(serde_json::json!({ "shift": 23 })));
    }

    #[test]
    fn test_caesar_and_caesar_auto_candidates_rank_english_first() {
        let budget = Budget::default();
        let plaintext = b"The quick brown fox jumps over the lazy dog in the quiet morning.";

        for shift in [1u8, 7, 13, 19, 25] {
            let enc = CaesarCodec
                .encode(plaintext, Some(&serde_json::json!({ "shift": shift })))
                .unwrap();

            let cands = CaesarCodec.decode_candidates(&enc, &budget).unwrap();
            assert_eq!(cands.len(), 25);
            assert_eq!(cands[0].bytes, plaintext);
            assert_eq!(cands[0].params, Some(serde_json::json!({ "shift": shift })));

            let auto_cands = CaesarAutoCodec.decode_candidates(&enc, &budget).unwrap();
            assert_eq!(auto_cands.len(), 25);
            assert_eq!(auto_cands[0].bytes, plaintext);
            assert_eq!(
                auto_cands[0].params,
                Some(serde_json::json!({ "shift": shift }))
            );

            let best = CaesarAutoCodec.decode(&enc, None, &budget).unwrap();
            assert_eq!(best.bytes, plaintext);
            assert_eq!(best.params, Some(serde_json::json!({ "shift": shift })));

            let explicit = CaesarAutoCodec
                .decode(&enc, Some(&serde_json::json!({ "shift": shift })), &budget)
                .unwrap();
            assert_eq!(explicit.bytes, plaintext);
        }
    }

    #[test]
    fn test_vigenere_roundtrip_and_vector() {
        let budget = Budget::default();
        let params = serde_json::json!({ "key": "LEMON" });
        assert_byte_transparent_roundtrip(&VigenereCodec, Some(&params));

        let enc = VigenereCodec
            .encode(b"Attack at dawn! 123", Some(&params))
            .unwrap();
        assert_eq!(enc, b"Lxfopv ef rnhr! 123");
        let dec = VigenereCodec.decode(&enc, Some(&params), &budget).unwrap();
        assert_eq!(dec.bytes, b"Attack at dawn! 123");
        assert_eq!(dec.params, Some(serde_json::json!({ "key": "LEMON" })));
    }

    #[test]
    fn test_rail_fence_roundtrip_offset_and_candidates() {
        let budget = Budget::default();

        for rails in [2usize, 3, 4, 5, 6, 17, 64] {
            let p = serde_json::json!({ "rails": rails });
            assert_byte_transparent_roundtrip(&RailFenceCodec, Some(&p));
        }

        for offset in 0..4 {
            let p = serde_json::json!({ "rails": 3, "offset": offset });
            assert_byte_transparent_roundtrip(&RailFenceCodec, Some(&p));
        }

        let p3 = serde_json::json!({ "rails": 3 });
        let enc = RailFenceCodec
            .encode(b"WEAREDISCOVEREDFLEEATONCE", Some(&p3))
            .unwrap();
        assert_eq!(enc, b"WECRLTEERDSOEEFEAOCAIVDEN");
        let dec = RailFenceCodec.decode(&enc, Some(&p3), &budget).unwrap();
        assert_eq!(dec.bytes, b"WEAREDISCOVEREDFLEEATONCE");
        assert_eq!(dec.params, Some(serde_json::json!({ "rails": 3 })));

        let msg = b"VyyxCrypt deterministic rail fence recovery test!";
        for rails in 2usize..=6 {
            let ct = RailFenceCodec
                .encode(msg, Some(&serde_json::json!({ "rails": rails })))
                .unwrap();
            let cands = RailFenceCodec.decode_candidates(&ct, &budget).unwrap();
            assert_eq!(cands.len(), 5);
            assert!(
                cands.iter().any(|c| {
                    c.bytes == msg && c.params == Some(serde_json::json!({ "rails": rails }))
                }),
                "rail_fence::decode_candidates failed to recover rails={rails}"
            );
        }
    }

    #[test]
    fn test_bacon_26_and_24_roundtrip_and_flexible_decode() {
        let budget = Budget::default();

        assert_eq!(BaconCodec.encode(b"", None).unwrap(), b"");
        assert_eq!(BaconCodec.decode(b"", None, &budget).unwrap().bytes, b"");

        let full_az = b"THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG";
        let enc = BaconCodec.encode(full_az, None).unwrap();
        let dec = BaconCodec.decode(&enc, None, &budget).unwrap();
        assert_eq!(dec.bytes, full_az);

        assert_eq!(BaconCodec.encode(b"AZ", None).unwrap(), b"AAAAA BBAAB");
        assert_eq!(
            BaconCodec.encode(b"a z", None).unwrap(),
            b"AAAAA / BBAAB"
        );

        assert_eq!(
            BaconCodec
                .decode(b"aaaaa / 11001\n00001abaaa", None, &budget)
                .unwrap()
                .bytes,
            b"A ZBI"
        );

        let p24 = serde_json::json!({ "variant": "24" });
        let enc24 = BaconCodec.encode(b"IJ UV Z", Some(&p24)).unwrap();
        assert_eq!(enc24, b"ABAAA ABAAA / BAABB BAABB / BABBB");
        let dec24 = BaconCodec.decode(&enc24, Some(&p24), &budget).unwrap();
        assert_eq!(dec24.bytes, b"II UU Z");
        assert_eq!(dec24.params, Some(p24));

        assert!(BaconCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc)));
        assert!(!BaconCodec.can_accept_fast(&FeatureSnapshot::from_bytes(b"Hello World")));
    }

    #[test]
    fn test_polybius_5x5_and_6x6_roundtrip() {
        let budget = Budget::default();

        assert_eq!(PolybiusCodec.encode(b"", None).unwrap(), b"");
        assert_eq!(PolybiusCodec.decode(b"", None, &budget).unwrap().bytes, b"");

        let enc5 = PolybiusCodec.encode(b"HELLO WORLD", None).unwrap();
        assert_eq!(enc5, b"2315313134 5234423114");
        let dec5 = PolybiusCodec.decode(&enc5, None, &budget).unwrap();
        assert_eq!(dec5.bytes, b"HELLO WORLD");

        let enc_ij = PolybiusCodec.encode(b"IJ", None).unwrap();
        assert_eq!(enc_ij, b"2424");
        assert_eq!(PolybiusCodec.decode(&enc_ij, None, &budget).unwrap().bytes, b"II");

        let p6 = serde_json::json!({ "size": 6 });
        let msg6 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789";
        let enc6 = PolybiusCodec.encode(msg6, Some(&p6)).unwrap();
        let dec6 = PolybiusCodec.decode(&enc6, Some(&p6), &budget).unwrap();
        assert_eq!(dec6.bytes, msg6);
        assert_eq!(dec6.params, Some(p6));

        assert!(PolybiusCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc5)));
        assert!(PolybiusCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc6)));
        assert!(!PolybiusCodec.can_accept_fast(&FeatureSnapshot::from_bytes(b"Hello World")));
        assert!(!PolybiusCodec.can_accept_fast(&FeatureSnapshot::from_bytes(b"7890")));
    }

    #[test]
    fn test_affine_roundtrip_and_vector() {
        let budget = Budget::default();
        for (a, b) in [(1i64, 0i64), (5, 8), (7, 3), (17, 20), (25, 25), (-5, -8)] {
            let p = serde_json::json!({ "a": a, "b": b });
            assert_byte_transparent_roundtrip(&AffineCodec, Some(&p));
        }

        let p = serde_json::json!({ "a": 5, "b": 8 });
        let enc = AffineCodec.encode(b"AFFINE CIPHER", Some(&p)).unwrap();
        assert_eq!(enc, b"IHHWVC SWFRCP");
        let dec = AffineCodec.decode(&enc, Some(&p), &budget).unwrap();
        assert_eq!(dec.bytes, b"AFFINE CIPHER");
        assert_eq!(dec.params, Some(serde_json::json!({ "a": 5, "b": 8 })));
    }

    #[test]
    fn test_xor_key_all_key_formats_roundtrip() {
        let p_str = serde_json::json!({ "key": "secret_key!" });
        assert_byte_transparent_roundtrip(&XorKeyCodec, Some(&p_str));

        let p_hex = serde_json::json!({ "key_hex": "0xDEADBEEF" });
        assert_byte_transparent_roundtrip(&XorKeyCodec, Some(&p_hex));

        let p_hex_no_prefix = serde_json::json!({ "key_hex": "cafe01" });
        assert_byte_transparent_roundtrip(&XorKeyCodec, Some(&p_hex_no_prefix));

        let p_bytes = serde_json::json!({ "key_bytes": [0, 42, 127, 255] });
        assert_byte_transparent_roundtrip(&XorKeyCodec, Some(&p_bytes));
    }

    #[test]
    fn test_xor_1byte_and_auto_recovery() {
        let budget = Budget::default();

        assert_byte_transparent_roundtrip(&Xor1ByteCodec, Some(&serde_json::json!({ "key": 0 })));
        assert_byte_transparent_roundtrip(&Xor1ByteCodec, Some(&serde_json::json!({ "key": 42 })));
        assert_byte_transparent_roundtrip(
            &Xor1ByteCodec,
            Some(&serde_json::json!({ "key": "0x2a" })),
        );
        assert_byte_transparent_roundtrip(&Xor1ByteCodec, Some(&serde_json::json!({ "key": "FF" })));

        let samples: [&[u8]; 3] = [
            b"The quick brown fox jumps over the lazy dog and hides the key!",
            "Xin chào Việt Nam! Đây là bài kiểm tra giải mã XOR tự động.".as_bytes(),
            b"{\"status\":\"ok\",\"service\":\"vyyxcrypt\",\"version\":2}",
        ];

        for plaintext in samples {
            for key in [0x13u8, 0x2a, 0x55, 0xa7, 0xff] {
                let budget = Budget::default();
                let ct = Xor1ByteCodec
                    .encode(plaintext, Some(&serde_json::json!({ "key": key })))
                    .unwrap();
                let expected_params = Some(serde_json::json!({
                    "key": key,
                    "key_hex": format!("0x{:02x}", key),
                }));

                let cands = Xor1ByteCodec.decode_candidates(&ct, &budget).unwrap();
                assert!(!cands.is_empty() && cands.len() <= 16);
                assert_eq!(cands[0].bytes, plaintext);
                assert_eq!(cands[0].params, expected_params);

                let auto_cands = XorSingleByteAutoCodec
                    .decode_candidates(&ct, &budget)
                    .unwrap();
                assert!(!auto_cands.is_empty() && auto_cands.len() <= 16);
                assert_eq!(auto_cands[0].bytes, plaintext);
                assert_eq!(auto_cands[0].params, expected_params);

                let best = XorSingleByteAutoCodec.decode(&ct, None, &budget).unwrap();
                assert_eq!(best.bytes, plaintext);
                assert_eq!(best.params, expected_params);
            }
        }

        let garbage: Vec<u8> = (0u8..=255).collect();
        assert!(XorSingleByteAutoCodec
            .decode_candidates(&garbage, &budget)
            .is_err());
        assert!(Xor1ByteCodec.decode_candidates(&garbage, &budget).is_err());
    }

    #[test]
    fn test_negative_invalid_params_malformed_and_auto_encode_rejected() {
        let budget = Budget::default();

        assert!(!CaesarAutoCodec.supports_encode());
        assert!(CaesarAutoCodec.encode(b"Hello", None).is_err());
        assert!(!XorSingleByteAutoCodec.supports_encode());
        assert!(XorSingleByteAutoCodec.encode(b"Hello", None).is_err());

        assert!(CaesarAutoCodec.decode_candidates(b"", &budget).is_err());
        assert!(CaesarCodec.decode_candidates(b"", &budget).is_err());
        assert!(Xor1ByteCodec.decode_candidates(b"", &budget).is_err());
        assert!(XorSingleByteAutoCodec.decode_candidates(b"", &budget).is_err());
        assert!(RailFenceCodec.decode_candidates(b"", &budget).is_err());

        assert!(CaesarCodec.encode(b"abc", None).is_err());
        assert!(CaesarCodec.decode(b"abc", None, &budget).is_err());
        assert!(CaesarCodec
            .encode(b"abc", Some(&serde_json::json!({ "shift": "3" })))
            .is_err());
        assert!(CaesarCodec
            .encode(b"abc", Some(&serde_json::json!({ "shift": 3.5 })))
            .is_err());

        assert!(VigenereCodec.encode(b"abc", None).is_err());
        assert!(VigenereCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": "" })))
            .is_err());
        assert!(VigenereCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": "KEY123" })))
            .is_err());
        assert!(VigenereCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": "A B" })))
            .is_err());
        assert!(VigenereCodec
            .decode(b"abc", Some(&serde_json::json!({ "key": 123 })), &budget)
            .is_err());

        assert!(RailFenceCodec.encode(b"abc", None).is_err());
        assert!(RailFenceCodec
            .encode(b"abc", Some(&serde_json::json!({ "rails": 1 })))
            .is_err());
        assert!(RailFenceCodec
            .encode(b"abc", Some(&serde_json::json!({ "rails": 65 })))
            .is_err());
        assert!(RailFenceCodec
            .encode(b"abc", Some(&serde_json::json!({ "rails": "3" })))
            .is_err());
        assert!(RailFenceCodec
            .decode(
                b"abc",
                Some(&serde_json::json!({ "rails": 3, "offset": 4 })),
                &budget
            )
            .is_err());
        assert!(RailFenceCodec
            .encode(b"abc", Some(&serde_json::json!({ "rails": 3, "offset": -1 })))
            .is_err());

        assert!(AffineCodec.encode(b"abc", None).is_err());
        assert!(AffineCodec
            .encode(b"abc", Some(&serde_json::json!({ "a": 2, "b": 3 })))
            .is_err());
        assert!(AffineCodec
            .encode(b"abc", Some(&serde_json::json!({ "a": 13, "b": 3 })))
            .is_err());
        assert!(AffineCodec
            .decode(b"abc", Some(&serde_json::json!({ "a": 0, "b": 1 })), &budget)
            .is_err());
        assert!(AffineCodec
            .encode(b"abc", Some(&serde_json::json!({ "a": "5", "b": 8 })))
            .is_err());

        assert!(XorKeyCodec.encode(b"abc", None).is_err());
        assert!(XorKeyCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": "" })))
            .is_err());
        assert!(XorKeyCodec
            .encode(b"abc", Some(&serde_json::json!({ "key_hex": "0x" })))
            .is_err());
        assert!(XorKeyCodec
            .encode(b"abc", Some(&serde_json::json!({ "key_hex": "abc" })))
            .is_err());
        assert!(XorKeyCodec
            .encode(b"abc", Some(&serde_json::json!({ "key_hex": "zz" })))
            .is_err());
        assert!(XorKeyCodec
            .encode(b"abc", Some(&serde_json::json!({ "key_bytes": [] })))
            .is_err());
        assert!(XorKeyCodec
            .encode(b"abc", Some(&serde_json::json!({ "key_bytes": [256] })))
            .is_err());
        assert!(XorKeyCodec
            .encode(
                b"abc",
                Some(&serde_json::json!({ "key": "a", "key_hex": "61" }))
            )
            .is_err());

        assert!(Xor1ByteCodec.encode(b"abc", None).is_err());
        assert!(Xor1ByteCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": 256 })))
            .is_err());
        assert!(Xor1ByteCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": -1 })))
            .is_err());
        assert!(Xor1ByteCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": "0x100" })))
            .is_err());
        assert!(Xor1ByteCodec
            .encode(b"abc", Some(&serde_json::json!({ "key": "xyz" })))
            .is_err());
        assert!(Xor1ByteCodec
            .decode(b"abc", Some(&serde_json::json!({ "key": true })), &budget)
            .is_err());

        assert!(BaconCodec.encode(b"HELLO 123", None).is_err());
        assert!(BaconCodec.decode(b"AAAA", None, &budget).is_err());
        assert!(BaconCodec.decode(b"AAA AA", None, &budget).is_err());
        assert!(BaconCodec.decode(b"BBBBB", None, &budget).is_err());
        assert!(BaconCodec.decode(b"BBABA", None, &budget).is_err());
        assert!(BaconCodec
            .decode(b"BBAAA", Some(&serde_json::json!({ "variant": "24" })), &budget)
            .is_err());
        assert!(BaconCodec
            .decode(b"BBAAB", Some(&serde_json::json!({ "variant": "24" })), &budget)
            .is_err());
        assert!(BaconCodec.decode(b"CCCCC", None, &budget).is_err());
        assert!(BaconCodec.decode(b"   ", None, &budget).is_err());
        assert!(BaconCodec
            .encode(b"A", Some(&serde_json::json!({ "variant": "99" })))
            .is_err());

        assert!(PolybiusCodec.encode(b"HELLO 123", None).is_err());
        assert!(PolybiusCodec.encode(b"HELLO!", None).is_err());
        assert!(PolybiusCodec.decode(b"123", None, &budget).is_err());
        assert!(PolybiusCodec.decode(b"16", None, &budget).is_err());
        assert!(PolybiusCodec.decode(b"01", None, &budget).is_err());
        assert!(PolybiusCodec.decode(b"AB", None, &budget).is_err());
        assert!(PolybiusCodec
            .decode(b"17", Some(&serde_json::json!({ "size": 6 })), &budget)
            .is_err());
        assert!(PolybiusCodec
            .encode(b"A", Some(&serde_json::json!({ "size": 7 })))
            .is_err());
        assert!(PolybiusCodec.decode(b"   ", None, &budget).is_err());
    }

    #[test]
    fn test_budget_output_limit_enforced() {
        let tiny_budget = Budget::new(1000, 4, 5);
        assert!(Rot13Codec.decode(b"12345", None, &tiny_budget).is_err());
        assert!(Rot47Codec.decode(b"12345", None, &tiny_budget).is_err());
        assert!(CaesarCodec
            .decode(b"12345", Some(&serde_json::json!({ "shift": 3 })), &tiny_budget)
            .is_err());
        assert!(RailFenceCodec
            .decode(b"12345", Some(&serde_json::json!({ "rails": 3 })), &tiny_budget)
            .is_err());
        assert!(Xor1ByteCodec
            .decode(b"12345", Some(&serde_json::json!({ "key": 42 })), &tiny_budget)
            .is_err());
        assert!(BitNotCodec.decode(b"12345", None, &tiny_budget).is_err());
        assert!(BaconCodec
            .decode(b"AAAAA AAAAA AAAAA AAAAA AAAAA", None, &tiny_budget)
            .is_err());
        assert!(PolybiusCodec
            .decode(b"1111111111", None, &tiny_budget)
            .is_err());
    }
}
