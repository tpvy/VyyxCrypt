use base64::Engine;

use crate::budget::Budget;
use crate::codecs::{Codec, DecodeOutput};
use crate::features::FeatureSnapshot;

pub fn all_codecs() -> Vec<Box<dyn Codec>> {
    vec![
        Box::new(JwtUnpackCodec),
        Box::new(JsonStringUnescapeCodec),
        Box::new(JsonPrettyCodec),
        Box::new(PemExtractDerCodec),
        Box::new(UuencodeCodec),
        Box::new(HexDumpParseCodec),
        Box::new(DataUriUnpackCodec),
    ]
}

#[inline]
fn first_non_ws_byte(bytes: &[u8]) -> Option<u8> {
    bytes.iter().copied().find(|b| !b.is_ascii_whitespace())
}

#[inline]
fn last_non_ws_byte(bytes: &[u8]) -> Option<u8> {
    bytes
        .iter()
        .rev()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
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

pub struct JwtUnpackCodec;

fn decode_jwt_segment(seg: &str, name: &str) -> Result<Vec<u8>, String> {
    if seg.is_empty() {
        return Err(format!("Invalid JWT: empty {name} segment"));
    }
    match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(seg) {
        Ok(bytes) => Ok(bytes),
        Err(url_err) => {
            if seg.contains('+') || seg.contains('/') {
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(seg)
                    .map_err(|e| format!("Invalid JWT {name} base64: {e}"))
            } else {
                Err(format!("Invalid JWT {name} base64url: {url_err}"))
            }
        }
    }
}

fn is_valid_jwt_signature(sig: &str) -> bool {
    if sig.is_empty() {
        return true;
    }
    let bytes = sig.as_bytes();
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 || pad == bytes.len() {
        return false;
    }
    let body = &bytes[..bytes.len() - pad];
    let has_url = body.iter().any(|&b| b == b'-' || b == b'_');
    let has_std = body.iter().any(|&b| b == b'+' || b == b'/');
    if has_url && has_std {
        return false;
    }
    body.iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/'))
}

impl Codec for JwtUnpackCodec {
    fn id(&self) -> &'static str {
        "jwt_unpack"
    }

    fn name(&self) -> &'static str {
        "JWT Unpack"
    }

    fn category(&self) -> &'static str {
        "structured"
    }

    fn supports_encode(&self) -> bool {
        false
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let head_trimmed = features.head_bytes[..features.head_len].trim_ascii_start();
        features.byte_len >= 10
            && features.dot_count == 2
            && (features.magic_hint.as_deref() == Some("jwt") || head_trimmed.starts_with(b"eyJ"))
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;
        let trimmed = s.trim_ascii();

        let mut parts = trimmed.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("Invalid JWT: expected exactly 3 dot-separated segments".to_string());
        };

        if !is_valid_jwt_signature(sig_b64) {
            return Err(
                "Invalid JWT: signature contains invalid base64/base64url characters".to_string(),
            );
        }

        let est_header = (header_b64.len() / 4).saturating_mul(3);
        let est_payload = (payload_b64.len() / 4).saturating_mul(3);
        budget.check_output_limit(
            est_header
                .saturating_add(est_payload)
                .saturating_add(sig_b64.len()),
        )?;

        let header_bytes = decode_jwt_segment(header_b64, "header")?;
        let payload_bytes = decode_jwt_segment(payload_b64, "payload")?;
        budget.check_timeout()?;

        let header_val: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|e| format!("Invalid JWT header JSON: {e}"))?;
        if !header_val.is_object() {
            return Err("Invalid JWT: header must be a JSON object".to_string());
        }

        let payload_val: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("Invalid JWT payload JSON: {e}"))?;
        if !payload_val.is_object() {
            return Err("Invalid JWT: payload must be a JSON object".to_string());
        }

        let alg = header_val
            .get("alg")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let unpacked = serde_json::json!({
            "header": header_val,
            "payload": payload_val,
            "signature": sig_b64,
        });

        budget.check_timeout()?;
        let bytes = serde_json::to_vec_pretty(&unpacked)
            .map_err(|e| format!("JWT JSON serialization error: {e}"))?;
        budget.check_output_limit(bytes.len())?;

        match alg {
            Some(alg_str) => Ok(DecodeOutput::with_params(
                bytes,
                serde_json::json!({ "alg": alg_str }),
            )),
            None => Ok(DecodeOutput::plain(bytes)),
        }
    }

    fn encode(
        &self,
        _input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Err("jwt_unpack does not support encoding".to_string())
    }
}

pub struct JsonStringUnescapeCodec;

impl Codec for JsonStringUnescapeCodec {
    fn id(&self) -> &'static str {
        "json_string_unescape"
    }

    fn name(&self) -> &'static str {
        "JSON String Unescape"
    }

    fn category(&self) -> &'static str {
        "structured"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 2
            && features.is_valid_utf8
            && first_non_ws_byte(&features.head_bytes[..features.head_len]) == Some(b'"')
            && last_non_ws_byte(&features.tail_bytes[..features.tail_len]) == Some(b'"')
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;
        let trimmed = s.trim_ascii();

        if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
            return Err("Invalid JSON string: must start and end with '\"'".to_string());
        }

        budget.check_output_limit(trimmed.len().saturating_sub(2) / 6)?;

        let unescaped: String = serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid JSON string literal: {e}"))?;
        let bytes = unescaped.into_bytes();
        budget.check_output_limit(bytes.len())?;

        Ok(DecodeOutput::plain(bytes))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;
        let escaped =
            serde_json::to_string(s).map_err(|e| format!("JSON string encode error: {e}"))?;
        Ok(escaped.into_bytes())
    }
}

pub struct JsonPrettyCodec;

impl Codec for JsonPrettyCodec {
    fn id(&self) -> &'static str {
        "json_pretty"
    }

    fn name(&self) -> &'static str {
        "JSON Pretty-Print"
    }

    fn category(&self) -> &'static str {
        "structured"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 2
            && features.is_valid_utf8
            && matches!(
                (
                    first_non_ws_byte(&features.head_bytes[..features.head_len]),
                    last_non_ws_byte(&features.tail_bytes[..features.tail_len]),
                ),
                (Some(b'{'), Some(b'}')) | (Some(b'['), Some(b']'))
            )
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let val: serde_json::Value =
            serde_json::from_slice(input).map_err(|e| format!("Invalid JSON: {e}"))?;
        budget.check_timeout()?;

        let out = serde_json::to_vec_pretty(&val)
            .map_err(|e| format!("JSON pretty-print error: {e}"))?;
        budget.check_output_limit(out.len())?;

        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let val: serde_json::Value =
            serde_json::from_slice(input).map_err(|e| format!("Invalid JSON: {e}"))?;
        serde_json::to_vec(&val).map_err(|e| format!("JSON minify error: {e}"))
    }
}

pub struct PemExtractDerCodec;

fn validate_pem_label(label: &str) -> Result<(), String> {
    if label.is_empty() {
        return Err("Invalid PEM label: label must not be empty".to_string());
    }
    if label.trim() != label {
        return Err("Invalid PEM label: leading or trailing whitespace not allowed".to_string());
    }
    if !label
        .bytes()
        .all(|b| (0x20..=0x7E).contains(&b) && b != b'-')
    {
        return Err(
            "Invalid PEM label: must be printable ASCII without '-', '\\r', or '\\n'".to_string(),
        );
    }
    Ok(())
}

impl Codec for PemExtractDerCodec {
    fn id(&self) -> &'static str {
        "pem_extract_der"
    }

    fn name(&self) -> &'static str {
        "PEM Extract DER"
    }

    fn category(&self) -> &'static str {
        "structured"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 30
            && (features.magic_hint.as_deref() == Some("pem")
                || features.head_bytes[..features.head_len]
                    .windows(11)
                    .any(|w| w == b"-----BEGIN "))
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;

        const BEGIN_PREFIX: &str = "-----BEGIN ";
        const END_PREFIX: &str = "-----END ";
        const BOUNDARY_SUFFIX: &str = "-----";

        let mut begin_label: Option<&str> = None;
        let mut found_end = false;
        let mut b64_buf = Vec::new();

        for (line_idx, raw_line) in s.split('\n').enumerate() {
            if line_idx.is_multiple_of(256) {
                budget.check_timeout()?;
            }
            let trimmed = raw_line.trim_ascii();

            let Some(expected_label) = begin_label else {
                if let Some(after_begin) = trimmed.strip_prefix(BEGIN_PREFIX) {
                    if let Some(label) = after_begin.strip_suffix(BOUNDARY_SUFFIX) {
                        validate_pem_label(label)?;
                        begin_label = Some(label);
                    } else {
                        return Err("Invalid PEM: malformed BEGIN header".to_string());
                    }
                }
                continue;
            };

            if let Some(after_end) = trimmed.strip_prefix(END_PREFIX) {
                if let Some(end_label) = after_end.strip_suffix(BOUNDARY_SUFFIX) {
                    if expected_label != end_label {
                        return Err(format!(
                            "Invalid PEM: label mismatch (BEGIN '{expected_label}' vs END '{end_label}')"
                        ));
                    }
                    found_end = true;
                    break;
                }
                return Err("Invalid PEM: malformed END footer".to_string());
            }

            if trimmed.starts_with(BEGIN_PREFIX) {
                return Err("Invalid PEM: nested BEGIN header before END".to_string());
            }
            if trimmed.starts_with("-----END") {
                return Err("Invalid PEM: malformed END footer".to_string());
            }

            for b in raw_line.bytes() {
                if !b.is_ascii_whitespace() {
                    b64_buf.push(b);
                }
            }
            budget.check_output_limit((b64_buf.len() / 4).saturating_mul(3))?;
        }

        let label = begin_label
            .ok_or_else(|| "Invalid PEM: missing -----BEGIN <LABEL>----- header".to_string())?;
        if !found_end {
            return Err(format!(
                "Invalid PEM: missing -----END {label}----- footer"
            ));
        }

        budget.check_timeout()?;
        let der = base64::engine::general_purpose::STANDARD
            .decode(&b64_buf)
            .map_err(|e| format!("Invalid PEM base64 body: {e}"))?;
        budget.check_output_limit(der.len())?;

        Ok(DecodeOutput::with_params(
            der,
            serde_json::json!({ "label": label }),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let label = match params.and_then(|p| p.get("label")) {
            Some(v) => v
                .as_str()
                .ok_or_else(|| "Invalid PEM 'label' parameter: expected string".to_string())?,
            None => "DATA",
        };
        validate_pem_label(label)?;

        let b64 = base64::engine::general_purpose::STANDARD.encode(input);
        let cap = label
            .len()
            .saturating_mul(2)
            .saturating_add(38)
            .saturating_add(b64.len())
            .saturating_add(b64.len() / 64);
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(b"-----BEGIN ");
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(b"-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.extend_from_slice(chunk);
            out.push(b'\n');
        }
        out.extend_from_slice(b"-----END ");
        out.extend_from_slice(label.as_bytes());
        out.extend_from_slice(b"-----\n");
        Ok(out)
    }
}

pub struct UuencodeCodec;

#[inline]
fn uu_encode_char(val: u8) -> u8 {
    let v = val & 0x3F;
    if v == 0 {
        b'`'
    } else {
        v + 32
    }
}

fn validate_uu_mode(mode: &str) -> Result<(), String> {
    if !matches!(mode.len(), 3..=4) || !mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err("Invalid UUencode mode: expected 3 or 4 octal digits".to_string());
    }
    Ok(())
}

fn validate_uu_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty()
        || filename.trim() != filename
        || filename.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(
            "Invalid UUencode filename: must be non-empty without control chars or outer whitespace"
                .to_string(),
        );
    }
    Ok(())
}

impl Codec for UuencodeCodec {
    fn id(&self) -> &'static str {
        "uuencode"
    }

    fn name(&self) -> &'static str {
        "UUencode"
    }

    fn category(&self) -> &'static str {
        "structured"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 12
            && features.is_valid_utf8
            && features.head_bytes[..features.head_len]
                .trim_ascii_start()
                .starts_with(b"begin ")
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;

        let mut lines = s
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .peekable();

        while let Some(&l) = lines.peek() {
            if l.trim_ascii().is_empty() {
                lines.next();
            } else {
                break;
            }
        }

        let header = lines
            .next()
            .ok_or_else(|| "Invalid UUencode: empty input".to_string())?;
        let header_rest = header
            .strip_prefix("begin ")
            .ok_or_else(|| "Invalid UUencode: missing 'begin <mode> <filename>' header".to_string())?;
        let (mode, filename) = header_rest
            .split_once(' ')
            .ok_or_else(|| "Invalid UUencode: header missing filename".to_string())?;
        validate_uu_mode(mode)?;
        validate_uu_filename(filename)?;

        let mut out = Vec::new();
        let mut found_terminator = false;
        let mut line_count = 0usize;

        for line in lines.by_ref() {
            line_count += 1;
            if line_count.is_multiple_of(256) {
                budget.check_timeout()?;
            }

            let bytes = line.as_bytes();
            let Some(&len_ch) = bytes.first() else {
                return Err("Invalid UUencode: unexpected empty line before terminator".to_string());
            };
            if !(0x20..=0x60).contains(&len_ch) {
                return Err("Invalid UUencode: length byte outside 0x20..=0x60".to_string());
            }

            let line_byte_len = ((len_ch - 0x20) & 0x3F) as usize;
            if line_byte_len == 0 {
                if bytes.len() != 1 {
                    return Err(
                        "Invalid UUencode: unexpected trailing characters on terminator line"
                            .to_string(),
                    );
                }
                found_terminator = true;
                break;
            }

            if line_byte_len > 45 {
                return Err(format!(
                    "Invalid UUencode: line byte count {line_byte_len} exceeds maximum 45"
                ));
            }

            let expected_chars = line_byte_len.div_ceil(3) * 4;
            let data = &bytes[1..];
            if data.len() != expected_chars {
                return Err(format!(
                    "Invalid UUencode: expected {expected_chars} encoded chars for {line_byte_len} bytes, got {}",
                    data.len()
                ));
            }

            if !data.iter().all(|&b| (0x20..=0x60).contains(&b)) {
                return Err("Invalid UUencode: data byte outside 0x20..=0x60".to_string());
            }

            budget.check_output_limit(out.len().saturating_add(line_byte_len))?;

            let mut emitted = 0usize;
            for grp in data.chunks_exact(4) {
                let c0 = (grp[0] - 0x20) & 0x3F;
                let c1 = (grp[1] - 0x20) & 0x3F;
                let c2 = (grp[2] - 0x20) & 0x3F;
                let c3 = (grp[3] - 0x20) & 0x3F;

                let b0 = (c0 << 2) | (c1 >> 4);
                let b1 = (c1 << 4) | (c2 >> 2);
                let b2 = (c2 << 6) | c3;

                if emitted < line_byte_len {
                    out.push(b0);
                    emitted += 1;
                }
                if emitted < line_byte_len {
                    out.push(b1);
                    emitted += 1;
                }
                if emitted < line_byte_len {
                    out.push(b2);
                    emitted += 1;
                }
            }
        }

        if !found_terminator {
            return Err("Invalid UUencode: missing zero-length terminator line".to_string());
        }

        match lines.next() {
            Some("end") => {}
            _ => return Err("Invalid UUencode: missing 'end' footer".to_string()),
        }

        for trailing in lines {
            if !trailing.trim_ascii().is_empty() {
                return Err("Invalid UUencode: unexpected trailing data after 'end'".to_string());
            }
        }

        budget.check_output_limit(out.len())?;
        Ok(DecodeOutput::with_params(
            out,
            serde_json::json!({ "mode": mode, "filename": filename }),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let mode = match params.and_then(|p| p.get("mode")) {
            Some(v) => v
                .as_str()
                .ok_or_else(|| "Invalid UUencode 'mode' parameter: expected string".to_string())?,
            None => "644",
        };
        let filename = match params.and_then(|p| p.get("filename")) {
            Some(v) => v.as_str().ok_or_else(|| {
                "Invalid UUencode 'filename' parameter: expected string".to_string()
            })?,
            None => "data.bin",
        };
        validate_uu_mode(mode)?;
        validate_uu_filename(filename)?;

        let est_len =
            16 + mode.len() + filename.len() + (input.len() / 3).saturating_mul(4) + input.len() / 45 * 2 + 16;
        let mut out = Vec::with_capacity(est_len);
        out.extend_from_slice(b"begin ");
        out.extend_from_slice(mode.as_bytes());
        out.push(b' ');
        out.extend_from_slice(filename.as_bytes());
        out.push(b'\n');

        for chunk in input.chunks(45) {
            out.push(uu_encode_char(chunk.len() as u8));
            for grp in chunk.chunks(3) {
                let b0 = grp[0];
                let b1 = if grp.len() > 1 { grp[1] } else { 0 };
                let b2 = if grp.len() > 2 { grp[2] } else { 0 };

                let c0 = b0 >> 2;
                let c1 = ((b0 & 0x03) << 4) | (b1 >> 4);
                let c2 = ((b1 & 0x0F) << 2) | (b2 >> 6);
                let c3 = b2 & 0x3F;

                out.push(uu_encode_char(c0));
                out.push(uu_encode_char(c1));
                out.push(uu_encode_char(c2));
                out.push(uu_encode_char(c3));
            }
            out.push(b'\n');
        }

        out.extend_from_slice(b"`\nend\n");
        Ok(out)
    }
}

pub struct HexDumpParseCodec;

fn parse_hex_tokens(hex_part: &str, out: &mut Vec<u8>, budget: &Budget) -> Result<usize, String> {
    let mut line_bytes = 0usize;
    for token in hex_part.split_ascii_whitespace() {
        let tb = token.as_bytes();
        if tb.len() < 2 || !tb.len().is_multiple_of(2) {
            return Err(format!("Invalid hex dump token '{token}': expected even-length hex"));
        }
        let add_bytes = tb.len() / 2;
        budget.check_output_limit(out.len().saturating_add(add_bytes))?;
        for pair in tb.chunks_exact(2) {
            let hi = hex_nibble(pair[0])
                .ok_or_else(|| format!("Invalid hex digit in token '{token}'"))?;
            let lo = hex_nibble(pair[1])
                .ok_or_else(|| format!("Invalid hex digit in token '{token}'"))?;
            out.push((hi << 4) | lo);
            line_bytes += 1;
        }
    }
    if line_bytes == 0 {
        return Err("Invalid hex dump line: no hex bytes found".to_string());
    }
    Ok(line_bytes)
}

impl Codec for HexDumpParseCodec {
    fn id(&self) -> &'static str {
        "hex_dump_parse"
    }

    fn name(&self) -> &'static str {
        "Hex Dump Parse"
    }

    fn category(&self) -> &'static str {
        "structured"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let head_trimmed = features.head_bytes[..features.head_len].trim_ascii_start();
        features.byte_len >= 10
            && features.is_valid_utf8
            && features.printable_ascii_ratio >= 0.90
            && head_trimmed.len() >= 4
            && head_trimmed[..4].iter().all(|b| b.is_ascii_hexdigit())
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;
        let mut out = Vec::new();
        let mut parsed_lines = 0usize;
        let mut seen_summary_offset = false;

        for (line_idx, raw_line) in s.split('\n').enumerate() {
            if line_idx.is_multiple_of(128) {
                budget.check_timeout()?;
            }
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim_ascii_start();
            if line.is_empty() {
                continue;
            }
            if seen_summary_offset {
                return Err(format!(
                    "Invalid hex dump at line {}: unexpected content after summary offset line",
                    line_idx + 1
                ));
            }

            let bytes = line.as_bytes();
            let offset_len = bytes.iter().take_while(|b| b.is_ascii_hexdigit()).count();
            if offset_len == 0 || offset_len > 16 {
                return Err(format!(
                    "Invalid hex dump at line {}: missing valid hex offset",
                    line_idx + 1
                ));
            }

            let after_offset = &line[offset_len..];

            if after_offset.trim_ascii_end().is_empty() {
                if parsed_lines > 0
                    && offset_len >= 4
                    && usize::from_str_radix(&line[..offset_len], 16) == Ok(out.len())
                {
                    seen_summary_offset = true;
                    continue;
                }
                return Err(format!(
                    "Invalid hex dump at line {}: offset without hex bytes",
                    line_idx + 1
                ));
            }

            let hex_part = if let Some(after_colon) = after_offset.strip_prefix(':') {

                if !after_colon.starts_with(' ') && !after_colon.starts_with('\t') {
                    return Err(format!(
                        "Invalid xxd hex dump at line {}: expected space after offset colon",
                        line_idx + 1
                    ));
                }
                let rest = after_colon.trim_ascii_start();

                rest.split_once("  ").map_or(rest, |(h, _)| h)
            } else {

                if offset_len < 4 {
                    return Err(format!(
                        "Invalid hexdump at line {}: offset without ':' must be at least 4 hex digits",
                        line_idx + 1
                    ));
                }
                if !after_offset.starts_with("  ") && !after_offset.starts_with('\t') {
                    return Err(format!(
                        "Invalid hexdump at line {}: expected double-space after offset",
                        line_idx + 1
                    ));
                }
                let rest = after_offset.trim_ascii_start();
                if let Some((before_pipe, after_pipe)) = rest.split_once('|') {
                    if !after_pipe.trim_ascii_end().ends_with('|') {
                        return Err(format!(
                            "Invalid hexdump at line {}: unclosed '|' ASCII sidebar",
                            line_idx + 1
                        ));
                    }
                    before_pipe
                } else {
                    rest
                }
            };

            parse_hex_tokens(hex_part, &mut out, budget)?;
            parsed_lines += 1;
        }

        if parsed_lines == 0 {
            return Err("Invalid hex dump: no data lines found".to_string());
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

        const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
        let num_lines = input.len().div_ceil(16);
        let mut out = Vec::with_capacity(num_lines.saturating_mul(80));

        for (row, chunk) in input.chunks(16).enumerate() {
            let offset = row * 16;

            for shift in (0..8).rev() {
                let nib = (offset >> (shift * 4)) & 0xF;
                out.push(HEX_LOWER[nib]);
            }
            out.extend_from_slice(b"  ");

            for i in 0..16 {
                if i == 8 {
                    out.push(b' ');
                }
                if let Some(&b) = chunk.get(i) {
                    out.push(HEX_LOWER[(b >> 4) as usize]);
                    out.push(HEX_LOWER[(b & 0x0F) as usize]);
                    out.push(b' ');
                } else {
                    out.extend_from_slice(b"   ");
                }
            }

            out.extend_from_slice(b" |");
            for &b in chunk {
                if (0x20..=0x7E).contains(&b) {
                    out.push(b);
                } else {
                    out.push(b'.');
                }
            }
            out.extend_from_slice(b"|\n");
        }

        Ok(out)
    }
}

pub struct DataUriUnpackCodec;

fn validate_data_uri_media_type(media_type: &str) -> Result<(), String> {
    if media_type
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b',' || !b.is_ascii())
    {
        return Err(
            "Invalid Data URI 'media_type': must be printable ASCII without ','".to_string(),
        );
    }
    if media_type.len() >= 7
        && media_type.as_bytes()[media_type.len() - 7..].eq_ignore_ascii_case(b";base64")
    {
        return Err(
            "Invalid Data URI 'media_type': do not include trailing ';base64' (use 'base64' boolean param)"
                .to_string(),
        );
    }
    Ok(())
}

impl Codec for DataUriUnpackCodec {
    fn id(&self) -> &'static str {
        "data_uri_unpack"
    }

    fn name(&self) -> &'static str {
        "Data URI Unpack"
    }

    fn category(&self) -> &'static str {
        "structured"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        let head_trimmed = features.head_bytes[..features.head_len].trim_ascii_start();
        features.byte_len >= 6
            && features.is_valid_utf8
            && head_trimmed.len() >= 5
            && head_trimmed[..5].eq_ignore_ascii_case(b"data:")
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;
        let trimmed = s.trim_ascii();

        if trimmed
            .as_bytes()
            .get(..5)
            .is_none_or(|prefix| !prefix.eq_ignore_ascii_case(b"data:"))
        {
            return Err("Invalid Data URI: must start with 'data:'".to_string());
        }

        let after_scheme = &trimmed[5..];
        let (meta, payload) = after_scheme
            .split_once(',')
            .ok_or_else(|| "Invalid Data URI: missing ',' separator".to_string())?;

        if meta.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err("Invalid Data URI: control characters in metadata".to_string());
        }

        let (raw_media, is_b64) = if meta.len() >= 7
            && meta.as_bytes()[meta.len() - 7..].eq_ignore_ascii_case(b";base64")
        {
            (&meta[..meta.len() - 7], true)
        } else {
            (meta, false)
        };

        let media_type = if raw_media.is_empty() {
            "text/plain;charset=US-ASCII"
        } else {
            raw_media
        };

        let bytes = if is_b64 {
            let mut cleaned = Vec::with_capacity(payload.len().min(65_536));
            for b in payload.bytes() {
                if !b.is_ascii_whitespace() {
                    cleaned.push(b);
                    if cleaned.len().is_multiple_of(4096) {
                        budget.check_timeout()?;
                        budget.check_output_limit((cleaned.len() / 4).saturating_mul(3))?;
                    }
                }
            }
            budget.check_output_limit((cleaned.len() / 4).saturating_mul(3))?;
            base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .map_err(|e| format!("Invalid Data URI base64 payload: {e}"))?
        } else {
            let raw = payload.as_bytes();
            let mut out = Vec::with_capacity(raw.len().min(65_536));
            let mut i = 0;
            while i < raw.len() {
                if i.is_multiple_of(4096) {
                    budget.check_timeout()?;
                }
                if raw[i] == b'%' {
                    if i + 2 >= raw.len() {
                        return Err(
                            "Invalid Data URI percent-encoding: truncated '%' escape".to_string()
                        );
                    }
                    let hi = hex_nibble(raw[i + 1]).ok_or_else(|| {
                        "Invalid Data URI percent-encoding: invalid hex digit".to_string()
                    })?;
                    let lo = hex_nibble(raw[i + 2]).ok_or_else(|| {
                        "Invalid Data URI percent-encoding: invalid hex digit".to_string()
                    })?;
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(raw[i]);
                    i += 1;
                }
                if out.len() > budget.max_output_bytes {
                    budget.check_output_limit(out.len())?;
                }
            }
            out
        };

        budget.check_output_limit(bytes.len())?;
        Ok(DecodeOutput::with_params(
            bytes,
            serde_json::json!({
                "media_type": media_type,
                "base64": is_b64,
            }),
        ))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let media_type = match params.and_then(|p| p.get("media_type")) {
            Some(v) => v.as_str().ok_or_else(|| {
                "Invalid Data URI 'media_type' parameter: expected string".to_string()
            })?,
            None => "application/octet-stream",
        };
        let use_b64 = match params.and_then(|p| p.get("base64")) {
            Some(v) => v.as_bool().ok_or_else(|| {
                "Invalid Data URI 'base64' parameter: expected boolean".to_string()
            })?,
            None => true,
        };
        validate_data_uri_media_type(media_type)?;

        if use_b64 {
            let b64 = base64::engine::general_purpose::STANDARD.encode(input);
            let mut out = Vec::with_capacity(13 + media_type.len() + b64.len());
            out.extend_from_slice(b"data:");
            out.extend_from_slice(media_type.as_bytes());
            out.extend_from_slice(b";base64,");
            out.extend_from_slice(b64.as_bytes());
            Ok(out)
        } else {
            const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
            let mut out = Vec::with_capacity(6 + media_type.len() + input.len().saturating_mul(3));
            out.extend_from_slice(b"data:");
            out.extend_from_slice(media_type.as_bytes());
            out.push(b',');
            for &b in input {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    out.push(b);
                } else {
                    out.push(b'%');
                    out.push(HEX_UPPER[(b >> 4) as usize]);
                    out.push(HEX_UPPER[(b & 0x0F) as usize]);
                }
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_binary_bytes() -> Vec<u8> {
        (0u8..=255u8).collect()
    }

    #[test]
    fn test_all_codecs_inventory() {
        let codecs = all_codecs();
        assert_eq!(codecs.len(), 7);
        let ids: Vec<&str> = codecs.iter().map(|c| c.id()).collect();
        assert_eq!(
            ids,
            vec![
                "jwt_unpack",
                "json_string_unescape",
                "json_pretty",
                "pem_extract_der",
                "uuencode",
                "hex_dump_parse",
                "data_uri_unpack",
            ]
        );
        for c in &codecs {
            assert_eq!(c.category(), "structured");
            assert!(c.supports_decode());
        }
        assert!(!JwtUnpackCodec.supports_encode());
        assert!(JsonStringUnescapeCodec.supports_encode());
        assert!(JsonPrettyCodec.supports_encode());
        assert!(PemExtractDerCodec.supports_encode());
        assert!(UuencodeCodec.supports_encode());
        assert!(HexDumpParseCodec.supports_encode());
        assert!(DataUriUnpackCodec.supports_encode());
    }

    #[test]
    fn test_jwt_unpack_rfc7519_base64url() {
        let codec = JwtUnpackCodec;
        let budget = Budget::default();

        let jwt = b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let feat = FeatureSnapshot::from_bytes(jwt);
        assert!(codec.can_accept_fast(&feat));

        let out = codec
            .decode(jwt, None, &budget)
            .expect("RFC 7519 JWT should decode");
        assert_eq!(out.params, Some(serde_json::json!({ "alg": "HS256" })));

        let parsed: serde_json::Value =
            serde_json::from_slice(&out.bytes).expect("output must be valid JSON");
        assert_eq!(parsed["header"]["alg"], "HS256");
        assert_eq!(parsed["header"]["typ"], "JWT");
        assert_eq!(parsed["payload"]["iss"], "joe");
        assert_eq!(parsed["payload"]["http://example.com/is_root"], true);
        assert_eq!(
            parsed["signature"],
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
    }

    #[test]
    fn test_jwt_unpack_gate1_benchmark_standard_nopad() {
        let codec = JwtUnpackCodec;
        let budget = Budget::default();

        let header_json = r#"{"alg":"HS256","typ":"JWT"}"#;
        let payload_json = r#"{"sub":"user_test_00001","iss":"https://auth.test.vxc.io","sym":"???>>>"}"#;
        let header_b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(header_json);
        let payload_b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(payload_json);
        assert!(
            payload_b64.contains('+') || payload_b64.contains('/'),
            "test payload must exercise STANDARD_NO_PAD fallback: {payload_b64}"
        );
        let sig_b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode("sig_test_1??");
        let jwt = format!("  {header_b64}.{payload_b64}.{sig_b64}\n");

        let feat = FeatureSnapshot::from_bytes(jwt.as_bytes());
        assert!(codec.can_accept_fast(&feat));

        let out = codec
            .decode(jwt.as_bytes(), None, &budget)
            .expect("standard-nopad JWT should decode");
        assert_eq!(out.params, Some(serde_json::json!({ "alg": "HS256" })));
        let parsed: serde_json::Value = serde_json::from_slice(&out.bytes).unwrap();
        assert_eq!(parsed["payload"]["sym"], "???>>>");
        assert_eq!(parsed["signature"], sig_b64);
    }

    #[test]
    fn test_jwt_unpack_alg_none_and_missing_alg() {
        let codec = JwtUnpackCodec;
        let budget = Budget::default();

        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let p = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"user":"alice"}"#);
        let jwt = format!("{h}.{p}.");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(jwt.as_bytes())));
        let out = codec
            .decode(jwt.as_bytes(), None, &budget)
            .expect("alg:none JWT should decode");
        assert_eq!(out.params, Some(serde_json::json!({ "alg": "none" })));
        let parsed: serde_json::Value = serde_json::from_slice(&out.bytes).unwrap();
        assert_eq!(parsed["signature"], "");

        let h_no_alg =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT"}"#);
        let jwt_no_alg = format!("{h_no_alg}.{p}.sig123");
        let out2 = codec
            .decode(jwt_no_alg.as_bytes(), None, &budget)
            .expect("JWT without alg should decode");
        assert_eq!(out2.params, None);
    }

    #[test]
    fn test_jwt_unpack_negative_cases() {
        let codec = JwtUnpackCodec;
        let budget = Budget::default();

        assert!(codec.encode(b"anything", None).is_err());

        let valid_obj = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"a":1}"#);
        let arr_seg = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"[1,2,3]"#);
        let text_seg = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("not json");

        assert!(codec
            .decode(format!("{valid_obj}.{valid_obj}").as_bytes(), None, &budget)
            .is_err());

        assert!(codec
            .decode(
                format!("{valid_obj}.{valid_obj}.sig.extra").as_bytes(),
                None,
                &budget
            )
            .is_err());

        assert!(codec
            .decode(format!("{arr_seg}.{valid_obj}.sig").as_bytes(), None, &budget)
            .is_err());
        assert!(codec
            .decode(format!("{valid_obj}.{arr_seg}.sig").as_bytes(), None, &budget)
            .is_err());

        assert!(codec
            .decode(format!("{text_seg}.{valid_obj}.sig").as_bytes(), None, &budget)
            .is_err());
        assert!(codec
            .decode(format!("{valid_obj}.{text_seg}.sig").as_bytes(), None, &budget)
            .is_err());

        assert!(codec
            .decode(format!("!!!.{valid_obj}.sig").as_bytes(), None, &budget)
            .is_err());

        assert!(codec
            .decode(
                format!("{valid_obj}.{valid_obj}.bad!sig").as_bytes(),
                None,
                &budget
            )
            .is_err());

        let tiny_budget = Budget::new(1000, 10, 5);
        assert!(codec
            .decode(
                format!("{valid_obj}.{valid_obj}.sig").as_bytes(),
                None,
                &tiny_budget
            )
            .is_err());
    }

    #[test]
    fn test_json_string_unescape_roundtrip() {
        let codec = JsonStringUnescapeCodec;
        let budget = Budget::default();

        let cases = [
            "",
            "Hello, vyyxcrypt!",
            "Xin chào Việt Nam — tiếng Việt có dấu ĂÂĐÊÔƠƯ",
            "Quotes: \"double\" and 'single' and \\backslash\\",
            "Controls:\nline2\tTabbed\rCR\x00NUL\x08BS\x0CFF",
            "Emoji & Unicode: 🔒 café 日本語",
        ];

        for case in cases {
            let encoded = codec
                .encode(case.as_bytes(), None)
                .expect("encode should succeed");
            assert!(encoded.starts_with(b"\"") && encoded.ends_with(b"\""));
            assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

            let decoded = codec
                .decode(&encoded, None, &budget)
                .expect("decode should succeed");
            assert_eq!(decoded.bytes, case.as_bytes());
            assert!(decoded.params.is_none());
        }

        let escaped = b"  \"Xin ch\\u00e0o\\n\\uD83D\\uDD12\"  ";
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(escaped)));
        let decoded = codec.decode(escaped, None, &budget).unwrap();
        assert_eq!(decoded.bytes, "Xin chào\n🔒".as_bytes());
    }

    #[test]
    fn test_json_string_unescape_negative_cases() {
        let codec = JsonStringUnescapeCodec;
        let budget = Budget::default();

        assert!(codec.decode(b"{}", None, &budget).is_err());
        assert!(codec.decode(b"123", None, &budget).is_err());
        assert!(codec.decode(b"true", None, &budget).is_err());
        assert!(codec.decode(b"null", None, &budget).is_err());
        assert!(codec.decode(b"[\"a\"]", None, &budget).is_err());

        assert!(codec.decode(b"\"bad\\qescape\"", None, &budget).is_err());
        assert!(codec.decode(b"\"unterminated", None, &budget).is_err());
        assert!(codec.decode(b"\"a\" \"b\"", None, &budget).is_err());
        assert!(codec.decode(b"\"", None, &budget).is_err());

        assert!(codec.encode(&[0xFF, 0xFE], None).is_err());
        assert!(codec.decode(&[b'"', 0xFF, b'"'], None, &budget).is_err());

        let tiny_budget = Budget::new(1000, 3, 5);
        assert!(codec.decode(b"\"hello world\"", None, &tiny_budget).is_err());
    }

    #[test]
    fn test_json_pretty_roundtrip_and_semantics() {
        let codec = JsonPrettyCodec;
        let budget = Budget::default();

        let raw_obj = r#"{"user":"Nguyễn Văn A","roles":["admin","dev"],"active":true,"n":42}"#;
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(raw_obj.as_bytes())));

        let pretty = codec
            .decode(raw_obj.as_bytes(), None, &budget)
            .expect("pretty-print should succeed");
        let pretty_str = std::str::from_utf8(&pretty.bytes).unwrap();
        assert!(pretty_str.contains('\n'));
        assert!(pretty_str.contains("  \"user\": \"Nguyễn Văn A\""));
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&pretty.bytes)));

        let minified = codec
            .encode(&pretty.bytes, None)
            .expect("minify should succeed");
        assert!(!minified.contains(&b'\n'));

        let orig_val: serde_json::Value = serde_json::from_str(raw_obj).unwrap();
        let pretty_val: serde_json::Value = serde_json::from_slice(&pretty.bytes).unwrap();
        let min_val: serde_json::Value = serde_json::from_slice(&minified).unwrap();
        assert_eq!(orig_val, pretty_val);
        assert_eq!(orig_val, min_val);

        let raw_arr = b"  [1, \"two\", {\"three\": 3}]  ";
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(raw_arr)));
        let pretty_arr = codec.decode(raw_arr, None, &budget).unwrap();
        let min_arr = codec.encode(&pretty_arr.bytes, None).unwrap();
        assert_eq!(min_arr, b"[1,\"two\",{\"three\":3}]");
    }

    #[test]
    fn test_json_pretty_negative_cases() {
        let codec = JsonPrettyCodec;
        let budget = Budget::default();

        assert!(!codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"{\"a\":1]")));
        assert!(!codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"plain text")));
        assert!(codec.decode(b"{invalid json}", None, &budget).is_err());
        assert!(codec.decode(b"", None, &budget).is_err());
        assert!(codec.encode(b"[1, 2,", None).is_err());

        let tiny_budget = Budget::new(1000, 5, 5);
        assert!(codec.decode(b"{\"key\":\"value\"}", None, &tiny_budget).is_err());
    }

    #[test]
    fn test_pem_extract_der_roundtrip() {
        let codec = PemExtractDerCodec;
        let budget = Budget::default();
        let binary = full_binary_bytes();
        let vi = "Xin chào Việt Nam! Kiểm thử PEM.".as_bytes();

        let payloads: &[&[u8]] = &[b"", b"Hello, PEM!", vi, &binary];

        for &payload in payloads {

            let pem = codec.encode(payload, None).expect("PEM encode should succeed");
            assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&pem)));
            let decoded = codec
                .decode(&pem, None, &budget)
                .expect("PEM decode should succeed");
            assert_eq!(decoded.bytes, payload);
            assert_eq!(decoded.params, Some(serde_json::json!({ "label": "DATA" })));

            let params = serde_json::json!({ "label": "RSA PUBLIC KEY" });
            let pem_custom = codec
                .encode(payload, Some(&params))
                .expect("custom PEM encode should succeed");
            let decoded_custom = codec
                .decode(&pem_custom, None, &budget)
                .expect("custom PEM decode should succeed");
            assert_eq!(decoded_custom.bytes, payload);
            assert_eq!(
                decoded_custom.params,
                Some(serde_json::json!({ "label": "RSA PUBLIC KEY" }))
            );
        }

        let pem_bin = codec.encode(&binary, None).unwrap();
        let pem_str = std::str::from_utf8(&pem_bin).unwrap();
        for line in pem_str.lines() {
            if !line.starts_with("-----") {
                assert!(line.len() <= 64);
            }
        }
        let crlf_pem = pem_str.replace('\n', "\r\n");
        let dec_crlf = codec.decode(crlf_pem.as_bytes(), None, &budget).unwrap();
        assert_eq!(dec_crlf.bytes, binary);
    }

    #[test]
    fn test_pem_extract_der_negative_cases() {
        let codec = PemExtractDerCodec;
        let budget = Budget::default();

        let mismatched = b"-----BEGIN CERTIFICATE-----\nSGVsbG8=\n-----END PRIVATE KEY-----\n";
        assert!(codec.decode(mismatched, None, &budget).is_err());

        let no_end = b"-----BEGIN DATA-----\nSGVsbG8=\n";
        assert!(codec.decode(no_end, None, &budget).is_err());

        let no_begin = b"SGVsbG8=\n-----END DATA-----\n";
        assert!(codec.decode(no_begin, None, &budget).is_err());

        let empty_label = b"-----BEGIN -----\nSGVsbG8=\n-----END -----\n";
        assert!(codec.decode(empty_label, None, &budget).is_err());

        let bad_b64 = b"-----BEGIN DATA-----\n@@@invalid@@@\n-----END DATA-----\n";
        assert!(codec.decode(bad_b64, None, &budget).is_err());

        assert!(codec
            .encode(b"hi", Some(&serde_json::json!({ "label": "" })))
            .is_err());
        assert!(codec
            .encode(b"hi", Some(&serde_json::json!({ "label": "BAD-LABEL" })))
            .is_err());
        assert!(codec
            .encode(b"hi", Some(&serde_json::json!({ "label": "BAD\nLABEL" })))
            .is_err());
        assert!(codec
            .encode(b"hi", Some(&serde_json::json!({ "label": 42 })))
            .is_err());

        let pem = codec.encode(&full_binary_bytes(), None).unwrap();
        let tiny_budget = Budget::new(1000, 16, 5);
        assert!(codec.decode(&pem, None, &tiny_budget).is_err());
    }

    #[test]
    fn test_uuencode_roundtrip() {
        let codec = UuencodeCodec;
        let budget = Budget::default();
        let binary = full_binary_bytes();
        let vi = "Tiếng Việt có dấu: Phở bò Hà Nội!".as_bytes();

        let payloads: &[&[u8]] = &[b"", b"Cat", b"Hello, UUencode!", vi, &binary];

        for &payload in payloads {
            let encoded = codec
                .encode(payload, None)
                .expect("UUencode encode should succeed");
            assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

            let decoded = codec
                .decode(&encoded, None, &budget)
                .expect("UUencode decode should succeed");
            assert_eq!(decoded.bytes, payload);
            assert_eq!(
                decoded.params,
                Some(serde_json::json!({ "mode": "644", "filename": "data.bin" }))
            );
        }

        let cat_uu = std::str::from_utf8(&codec.encode(b"Cat", None).unwrap())
            .unwrap()
            .to_string();
        assert!(cat_uu.contains("#0V%T\n"));

        let custom_params = serde_json::json!({ "mode": "0755", "filename": "secret.dat" });
        let custom_uu = codec.encode(b"test123", Some(&custom_params)).unwrap();
        let dec = codec.decode(&custom_uu, None, &budget).unwrap();
        assert_eq!(dec.bytes, b"test123");
        assert_eq!(dec.params, Some(custom_params));

        let space_term = b"begin 644 cat.txt\r\n#0V%T\r\n \r\nend\r\n";
        let dec_space = codec.decode(space_term, None, &budget).unwrap();
        assert_eq!(dec_space.bytes, b"Cat");
        assert_eq!(
            dec_space.params,
            Some(serde_json::json!({ "mode": "644", "filename": "cat.txt" }))
        );

        for len in [1usize, 2, 3, 44, 45, 46, 90, 91] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 37) & 0xFF) as u8).collect();
            let enc = codec.encode(&data, None).unwrap();
            let dec = codec.decode(&enc, None, &budget).unwrap();
            assert_eq!(dec.bytes, data, "uuencode boundary len={len} failed");
        }
    }

    #[test]
    fn test_uuencode_negative_cases() {
        let codec = UuencodeCodec;
        let budget = Budget::default();

        assert!(codec.decode(b"begin 644 a.bin\n#0V%T\n`\n", None, &budget).is_err());

        assert!(codec.decode(b"begin 644 a.bin\n#0V%T\nend\n", None, &budget).is_err());

        assert!(codec.decode(b"begin 644 a.bin\n#0V%\n`\nend\n", None, &budget).is_err());

        assert!(codec.decode(b"begin 644 a.bin\n#0V%a\n`\nend\n", None, &budget).is_err());

        assert!(codec.decode(b"begin 999 a.bin\n`\nend\n", None, &budget).is_err());

        assert!(codec.decode(b"begin 644\n`\nend\n", None, &budget).is_err());

        assert!(codec
            .decode(b"begin 644 a.bin\n#0V%T\n`\nend\nextra\n", None, &budget)
            .is_err());

        assert!(codec
            .encode(b"x", Some(&serde_json::json!({ "mode": "888" })))
            .is_err());
        assert!(codec
            .encode(b"x", Some(&serde_json::json!({ "filename": "" })))
            .is_err());
        assert!(codec
            .encode(b"x", Some(&serde_json::json!({ "filename": "a\nb" })))
            .is_err());

        let enc_bin = codec.encode(&full_binary_bytes(), None).unwrap();
        let tiny_budget = Budget::new(1000, 32, 5);
        assert!(codec.decode(&enc_bin, None, &tiny_budget).is_err());
    }

    #[test]
    fn test_hex_dump_parse_roundtrip_hexdump_c() {
        let codec = HexDumpParseCodec;
        let budget = Budget::default();
        let binary = full_binary_bytes();
        let vi = "Xin chào Việt Nam! |pipe| check".as_bytes();

        let enc_empty = codec.encode(b"", None).unwrap();
        assert!(enc_empty.is_empty());
        let dec_empty = codec.decode(&enc_empty, None, &budget).unwrap();
        assert!(dec_empty.bytes.is_empty());

        for payload in [b"A".as_slice(), b"Hello, World!", vi, &binary] {
            let encoded = codec
                .encode(payload, None)
                .expect("hexdump -C encode should succeed");
            assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

            let decoded = codec
                .decode(&encoded, None, &budget)
                .expect("hexdump -C decode should succeed");
            assert_eq!(decoded.bytes, payload);
            assert!(decoded.params.is_none());
        }

        let real_hexdump = concat!(
            "00000000  48 65 6c 6c 6f 2c 20 57  6f 72 6c 64 21 30 31 32  |Hello, World!012|\n",
            "00000010  61 7c 62                                          |a|b|\n",
            "00000013\n"
        );
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(real_hexdump.as_bytes())));
        let dec_real = codec
            .decode(real_hexdump.as_bytes(), None, &budget)
            .expect("real hexdump -C with trailing summary offset should decode");
        assert_eq!(dec_real.bytes, b"Hello, World!012a|b");
    }

    #[test]
    fn test_hex_dump_parse_xxd_format() {
        let codec = HexDumpParseCodec;
        let budget = Budget::default();

        let xxd_dump = concat!(
            "00000000: 4865 6c6c 6f2c 2078 7864 2120 617c 620a  Hello, xxd! a|b.\n",
            "00000010: dead beef 00ff 7c                        .....|.\n"
        );
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(xxd_dump.as_bytes())));
        let decoded = codec
            .decode(xxd_dump.as_bytes(), None, &budget)
            .expect("xxd decode should succeed");
        let mut expected = b"Hello, xxd! a|b\n".to_vec();
        expected.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x7C]);
        assert_eq!(decoded.bytes, expected);

        let xxd_g1 = "00000000: 56 79 79 78 43 72 79 70 74  VyyxCrypt\n";
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(xxd_g1.as_bytes())));
        let dec_g1 = codec.decode(xxd_g1.as_bytes(), None, &budget).unwrap();
        assert_eq!(dec_g1.bytes, b"VyyxCrypt");
    }

    #[test]
    fn test_hex_dump_parse_negative_cases() {
        let codec = HexDumpParseCodec;
        let budget = Budget::default();

        assert!(codec.decode(b"Hello World 1234", None, &budget).is_err());

        assert!(codec.decode(b"48 65 6c 6c 6f", None, &budget).is_err());

        assert!(codec.decode(b"00000000\n", None, &budget).is_err());
        assert!(codec.decode(b"00000000: \n", None, &budget).is_err());
        assert!(codec.decode(b"00000000  |empty|\n", None, &budget).is_err());

        assert!(codec
            .decode(b"00000000  48 65  |He|\n000000ff\n", None, &budget)
            .is_err());
        assert!(codec
            .decode(
                b"00000000  48 65  |He|\n00000002\n00000002  41 42  |AB|\n",
                None,
                &budget
            )
            .is_err());

        assert!(codec.decode(b"00000000  48 ZZ 6c  |H.l|\n", None, &budget).is_err());
        assert!(codec.decode(b"00000000: 4865 |bad\n", None, &budget).is_err());

        assert!(codec.decode(b"00000000: 486  H\n", None, &budget).is_err());

        assert!(codec.decode(b"00000000  48 65  |He\n", None, &budget).is_err());

        assert!(codec.decode(b"   \n  ", None, &budget).is_err());

        let enc_bin = codec.encode(&full_binary_bytes(), None).unwrap();
        let tiny_budget = Budget::new(1000, 16, 5);
        assert!(codec.decode(&enc_bin, None, &tiny_budget).is_err());
    }

    #[test]
    fn test_data_uri_unpack_roundtrip_base64_and_percent() {
        let codec = DataUriUnpackCodec;
        let budget = Budget::default();
        let binary = full_binary_bytes();
        let vi = "Xin chào Việt Nam! 100% + space".as_bytes();

        let payloads: &[&[u8]] = &[b"", b"Hello, Data URI!", vi, &binary];

        for &payload in payloads {

            let enc_b64 = codec.encode(payload, None).unwrap();
            assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_b64)));
            let dec_b64 = codec.decode(&enc_b64, None, &budget).unwrap();
            assert_eq!(dec_b64.bytes, payload);
            assert_eq!(
                dec_b64.params,
                Some(serde_json::json!({
                    "media_type": "application/octet-stream",
                    "base64": true
                }))
            );

            let pct_params = serde_json::json!({
                "media_type": "text/plain;charset=utf-8",
                "base64": false
            });
            let enc_pct = codec.encode(payload, Some(&pct_params)).unwrap();
            assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_pct)));
            let dec_pct = codec.decode(&enc_pct, None, &budget).unwrap();
            assert_eq!(dec_pct.bytes, payload);
            assert_eq!(dec_pct.params, Some(pct_params));
        }

        let default_pct = b"DATA:,Hello%20World%21";
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(default_pct)));
        let dec1 = codec.decode(default_pct, None, &budget).unwrap();
        assert_eq!(dec1.bytes, b"Hello World!");
        assert_eq!(
            dec1.params,
            Some(serde_json::json!({
                "media_type": "text/plain;charset=US-ASCII",
                "base64": false
            }))
        );

        let default_b64 = b"Data:;BASE64,SGVs bG8=\n";
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(default_b64)));
        let dec2 = codec.decode(default_b64, None, &budget).unwrap();
        assert_eq!(dec2.bytes, b"Hello");
        assert_eq!(
            dec2.params,
            Some(serde_json::json!({
                "media_type": "text/plain;charset=US-ASCII",
                "base64": true
            }))
        );
    }

    #[test]
    fn test_data_uri_unpack_negative_cases() {
        let codec = DataUriUnpackCodec;
        let budget = Budget::default();

        assert!(codec.decode(b"http://example.com", None, &budget).is_err());
        assert!(codec.decode(b"data:text/plain", None, &budget).is_err());

        assert!(codec.decode(b"data:;base64,!!!invalid!!!", None, &budget).is_err());

        assert!(codec.decode(b"data:,abc%2", None, &budget).is_err());
        assert!(codec.decode(b"data:,abc%", None, &budget).is_err());
        assert!(codec.decode(b"data:,abc%ZZ", None, &budget).is_err());

        assert!(codec.decode("éé".as_bytes(), None, &budget).is_err());

        assert!(codec
            .encode(b"x", Some(&serde_json::json!({ "media_type": "text/plain,bad" })))
            .is_err());
        assert!(codec
            .encode(b"x", Some(&serde_json::json!({ "media_type": "text/plain;base64", "base64": false })))
            .is_err());
        assert!(codec
            .encode(b"x", Some(&serde_json::json!({ "base64": "yes" })))
            .is_err());

        let enc_b64 = codec.encode(&full_binary_bytes(), None).unwrap();
        let enc_pct = codec
            .encode(&full_binary_bytes(), Some(&serde_json::json!({ "base64": false })))
            .unwrap();
        let tiny_budget = Budget::new(1000, 16, 5);
        assert!(codec.decode(&enc_b64, None, &tiny_budget).is_err());
        assert!(codec.decode(&enc_pct, None, &tiny_budget).is_err());
    }
}
