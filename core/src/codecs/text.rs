use std::fmt::Write as _;

use crate::budget::Budget;
use crate::codecs::{Codec, DecodeOutput};
use crate::features::FeatureSnapshot;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const TIMEOUT_CHECK_MASK: usize = 0x0FFF;

pub fn all_codecs() -> Vec<Box<dyn Codec>> {
    vec![
        Box::new(UrlPercentCodec),
        Box::new(UrlFormCodec),
        Box::new(HtmlEntityCodec),
        Box::new(UnicodeEscapeCodec),
        Box::new(HexEscapeCodec),
        Box::new(OctalEscapeCodec),
        Box::new(QuotedPrintableCodec),
        Box::new(PunycodeCodec),
        Box::new(MorseCodec),
        Box::new(NatoPhoneticCodec),
        Box::new(A1Z26Codec),
        Box::new(ReverseBytesCodec),
        Box::new(ReverseCharsCodec),
        Box::new(PlainCodec),
        Box::new(UnicodeTagsCodec),
        Box::new(VariationSelectorsCodec),
        Box::new(ZeroWidthCodec),
    ]
}

#[inline]
fn head_slice(features: &FeatureSnapshot) -> &[u8] {
    let len = features.head_len.min(features.head_bytes.len());
    &features.head_bytes[..len]
}

#[inline]
fn tail_slice(features: &FeatureSnapshot) -> &[u8] {
    let len = features.tail_len.min(features.tail_bytes.len());
    &features.tail_bytes[..len]
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn decode_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_val(hi)? << 4) | hex_val(lo)?)
}

#[inline]
fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

#[inline]
fn bounded_capacity(estimated: usize, max_output: usize) -> usize {
    estimated.min(max_output).min(65_536)
}

pub struct UrlPercentCodec;

impl Codec for UrlPercentCodec {
    fn id(&self) -> &'static str {
        "url_percent"
    }

    fn name(&self) -> &'static str {
        "URL Percent Encoding"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.percent_escape_ratio > 0.0
            && features.printable_ascii_ratio >= 0.90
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

        let mut out = Vec::with_capacity(bounded_capacity(input.len(), budget.max_output_bytes));
        let mut i = 0usize;
        while i < input.len() {
            if (i & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if input[i] == b'%' {
                if i + 2 >= input.len() {
                    return Err(format!("Truncated percent escape at byte {i}"));
                }
                let decoded = decode_hex_byte(input[i + 1], input[i + 2])
                    .ok_or_else(|| format!("Invalid hex digits in percent escape at byte {i}"))?;
                out.push(decoded);
                i += 3;
            } else {
                out.push(input[i]);
                i += 1;
            }
            budget.check_output_limit(out.len())?;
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
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            if is_rfc3986_unreserved(b) {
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

pub struct UrlFormCodec;

impl Codec for UrlFormCodec {
    fn id(&self) -> &'static str {
        "url_form"
    }

    fn name(&self) -> &'static str {
        "URL Form Encoding"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0
            && features.printable_ascii_ratio >= 0.90
            && (features.percent_escape_ratio > 0.0
                || head_slice(features).contains(&b'+')
                || tail_slice(features).contains(&b'+'))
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

        let mut out = Vec::with_capacity(bounded_capacity(input.len(), budget.max_output_bytes));
        let mut i = 0usize;
        while i < input.len() {
            if (i & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            match input[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' => {
                    if i + 2 >= input.len() {
                        return Err(format!("Truncated percent escape at byte {i}"));
                    }
                    let decoded = decode_hex_byte(input[i + 1], input[i + 2]).ok_or_else(|| {
                        format!("Invalid hex digits in percent escape at byte {i}")
                    })?;
                    out.push(decoded);
                    i += 3;
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
            budget.check_output_limit(out.len())?;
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
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            if b == b' ' {
                out.push(b'+');
            } else if is_rfc3986_unreserved(b) {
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

pub struct HtmlEntityCodec;

fn lookup_html_named_entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{00A0}'),
        "copy" => Some('\u{00A9}'),
        "reg" => Some('\u{00AE}'),
        "trade" => Some('\u{2122}'),
        "euro" => Some('\u{20AC}'),
        "pound" => Some('\u{00A3}'),
        "yen" => Some('\u{00A5}'),
        "cent" => Some('\u{00A2}'),
        "sect" => Some('\u{00A7}'),
        "deg" => Some('\u{00B0}'),
        "plusmn" => Some('\u{00B1}'),
        "times" => Some('\u{00D7}'),
        "divide" => Some('\u{00F7}'),
        "mdash" => Some('\u{2014}'),
        "ndash" => Some('\u{2013}'),
        "hellip" => Some('\u{2026}'),
        "lsquo" => Some('\u{2018}'),
        "rsquo" => Some('\u{2019}'),
        "ldquo" => Some('\u{201C}'),
        "rdquo" => Some('\u{201D}'),
        "laquo" => Some('\u{00AB}'),
        "raquo" => Some('\u{00BB}'),
        "bull" => Some('\u{2022}'),
        "middot" => Some('\u{00B7}'),
        "para" => Some('\u{00B6}'),
        "frac12" => Some('\u{00BD}'),
        "frac14" => Some('\u{00BC}'),
        "frac34" => Some('\u{00BE}'),
        "iexcl" => Some('\u{00A1}'),
        "iquest" => Some('\u{00BF}'),
        "larr" => Some('\u{2190}'),
        "rarr" => Some('\u{2192}'),
        "uarr" => Some('\u{2191}'),
        "darr" => Some('\u{2193}'),
        "harr" => Some('\u{2194}'),
        "hearts" => Some('\u{2665}'),
        "spades" => Some('\u{2660}'),
        "clubs" => Some('\u{2663}'),
        "diams" => Some('\u{2666}'),
        "alpha" => Some('\u{03B1}'),
        "beta" => Some('\u{03B2}'),
        "gamma" => Some('\u{03B3}'),
        "delta" => Some('\u{03B4}'),
        "pi" => Some('\u{03C0}'),
        "omega" => Some('\u{03C9}'),
        "infin" => Some('\u{221E}'),
        "ne" => Some('\u{2260}'),
        "le" => Some('\u{2264}'),
        "ge" => Some('\u{2265}'),
        "approx" => Some('\u{2248}'),
        "equiv" => Some('\u{2261}'),
        "sum" => Some('\u{2211}'),
        "prod" => Some('\u{220F}'),
        "radic" => Some('\u{221A}'),
        _ => None,
    }
}

fn has_html_entity_pattern(slice: &[u8]) -> bool {
    let len = slice.len();
    let mut i = 0usize;
    while i + 3 < len {
        if slice[i] == b'&' {
            let max_end = (i + 18).min(len);
            if slice[i + 1] == b'#' {
                let mut j = i + 2;
                let is_hex = j < max_end && matches!(slice[j], b'x' | b'X');
                if is_hex {
                    j += 1;
                }
                let digits_start = j;
                while j < max_end
                    && if is_hex {
                        slice[j].is_ascii_hexdigit()
                    } else {
                        slice[j].is_ascii_digit()
                    }
                {
                    j += 1;
                }
                if j > digits_start && j < max_end && slice[j] == b';' {
                    return true;
                }
            } else if slice[i + 1].is_ascii_alphabetic() {
                let mut j = i + 2;
                while j < max_end && slice[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j < max_end && slice[j] == b';' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn decode_html_entity_body(body: &str) -> Result<char, String> {
    if body.is_empty() {
        return Err("Empty HTML entity '&;'".to_string());
    }
    if let Some(num_part) = body.strip_prefix('#') {
        let code = if let Some(hex_part) = num_part
            .strip_prefix('x')
            .or_else(|| num_part.strip_prefix('X'))
        {
            if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("Invalid hex HTML entity: &#{num_part};"));
            }
            u32::from_str_radix(hex_part, 16)
                .map_err(|_| format!("Overflow in hex HTML entity: &#{num_part};"))?
        } else {
            if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("Invalid decimal HTML entity: &#{num_part};"));
            }
            num_part
                .parse::<u32>()
                .map_err(|_| format!("Overflow in decimal HTML entity: &#{num_part};"))?
        };
        char::from_u32(code)
            .ok_or_else(|| format!("Invalid Unicode codepoint in HTML entity: U+{code:X}"))
    } else {
        lookup_html_named_entity(body).ok_or_else(|| format!("Unknown HTML entity: &{body};"))
    }
}

impl Codec for HtmlEntityCodec {
    fn id(&self) -> &'static str {
        "html_entity"
    }

    fn name(&self) -> &'static str {
        "HTML Entities"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 4
            && features.is_valid_utf8
            && (has_html_entity_pattern(head_slice(features))
                || has_html_entity_pattern(tail_slice(features)))
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for html_entity decode: {e}"))?;
        if s.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bounded_capacity(bytes.len(), budget.max_output_bytes));
        let mut i = 0usize;
        let mut char_buf = [0u8; 4];

        while i < bytes.len() {
            if (i & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if bytes[i] == b'&' {
                let search_end = (i + 32).min(bytes.len());
                let mut semi_pos = None;
                for (offset, &b) in bytes[i + 1..search_end].iter().enumerate() {
                    if b == b';' {
                        semi_pos = Some(i + 1 + offset);
                        break;
                    }
                    if b == b'&' || b.is_ascii_whitespace() {
                        break;
                    }
                }
                let end = semi_pos
                    .ok_or_else(|| format!("Unterminated or malformed HTML entity at byte {i}"))?;
                let body = &s[i + 1..end];
                let ch = decode_html_entity_body(body)?;
                let encoded = ch.encode_utf8(&mut char_buf);
                out.extend_from_slice(encoded.as_bytes());
                i = end + 1;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
            budget.check_output_limit(out.len())?;
        }

        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for html_entity encode: {e}"))?;
        if s.is_empty() {
            return Ok(Vec::new());
        }

        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                '\t' | '\n' | '\r' => out.push(ch),
                c if (c as u32) < 0x20 || (c as u32) == 0x7F || (c as u32) > 0x7F => {
                    let _ = write!(out, "&#x{:04X};", c as u32);
                }
                c => out.push(c),
            }
        }
        Ok(out.into_bytes())
    }
}

pub struct UnicodeEscapeCodec;

fn has_unicode_escape_pattern(slice: &[u8]) -> bool {
    let len = slice.len();
    let mut i = 0usize;
    while i + 4 < len {
        if slice[i] == b'\\' && slice[i + 1] == b'u' {
            if slice[i + 2] == b'{' {
                let max_end = (i + 10).min(len);
                let mut j = i + 3;
                while j < max_end && slice[j].is_ascii_hexdigit() {
                    j += 1;
                }
                let digits = j - (i + 3);
                if (1..=6).contains(&digits) && j < max_end && slice[j] == b'}' {
                    return true;
                }
            } else if i + 5 < len
                && slice[i + 2].is_ascii_hexdigit()
                && slice[i + 3].is_ascii_hexdigit()
                && slice[i + 4].is_ascii_hexdigit()
                && slice[i + 5].is_ascii_hexdigit()
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn parse_4_hex_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let h0 = hex_val(bytes[0])? as u16;
    let h1 = hex_val(bytes[1])? as u16;
    let h2 = hex_val(bytes[2])? as u16;
    let h3 = hex_val(bytes[3])? as u16;
    Some((h0 << 12) | (h1 << 8) | (h2 << 4) | h3)
}

impl Codec for UnicodeEscapeCodec {
    fn id(&self) -> &'static str {
        "unicode_escape"
    }

    fn name(&self) -> &'static str {
        "Unicode Escape"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 5
            && features.is_valid_utf8
            && (has_unicode_escape_pattern(head_slice(features))
                || has_unicode_escape_pattern(tail_slice(features)))
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for unicode_escape decode: {e}"))?;
        if s.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bounded_capacity(bytes.len(), budget.max_output_bytes));
        let mut i = 0usize;
        let mut char_buf = [0u8; 4];

        while i < bytes.len() {
            if (i & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if bytes[i] == b'\\' {
                if i + 1 >= bytes.len() {
                    return Err("Trailing backslash in unicode_escape".to_string());
                }
                match bytes[i + 1] {
                    b'\\' => {
                        out.push(b'\\');
                        i += 2;
                    }
                    b'"' => {
                        out.push(b'"');
                        i += 2;
                    }
                    b'\'' => {
                        out.push(b'\'');
                        i += 2;
                    }
                    b'n' => {
                        out.push(b'\n');
                        i += 2;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 2;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 2;
                    }
                    b'0' => {
                        out.push(0x00);
                        i += 2;
                    }
                    b'b' => {
                        out.push(0x08);
                        i += 2;
                    }
                    b'f' => {
                        out.push(0x0C);
                        i += 2;
                    }
                    b'u' => {
                        if i + 2 < bytes.len() && bytes[i + 2] == b'{' {
                            let start = i + 3;
                            let search_end = (start + 8).min(bytes.len());
                            let mut close_pos = None;
                            for (offset, &b) in bytes[start..search_end].iter().enumerate() {
                                if b == b'}' {
                                    close_pos = Some(start + offset);
                                    break;
                                }
                            }
                            let close = close_pos.ok_or_else(|| {
                                format!("Unterminated '\\u{{...}}' escape at byte {i}")
                            })?;
                            let hex_bytes = &bytes[start..close];
                            if hex_bytes.is_empty() || hex_bytes.len() > 6 {
                                return Err(format!(
                                    "Braced unicode escape must have 1..=6 hex digits at byte {i}"
                                ));
                            }
                            let mut code: u32 = 0;
                            for &hb in hex_bytes {
                                let v = hex_val(hb).ok_or_else(|| {
                                    format!("Invalid hex digit in '\\u{{...}}' at byte {i}")
                                })?;
                                code = (code << 4) | (v as u32);
                            }
                            let ch = char::from_u32(code).ok_or_else(|| {
                                format!("Invalid Unicode codepoint U+{code:X} at byte {i}")
                            })?;
                            out.extend_from_slice(ch.encode_utf8(&mut char_buf).as_bytes());
                            i = close + 1;
                        } else {
                            if i + 6 > bytes.len() {
                                return Err(format!("Truncated '\\uXXXX' escape at byte {i}"));
                            }
                            let unit1 = parse_4_hex_u16(&bytes[i + 2..i + 6]).ok_or_else(|| {
                                format!("Invalid hex digits in '\\uXXXX' at byte {i}")
                            })?;
                            if (0xD800..=0xDBFF).contains(&unit1) {

                                if i + 12 > bytes.len()
                                    || bytes[i + 6] != b'\\'
                                    || bytes[i + 7] != b'u'
                                {
                                    return Err(format!(
                                        "Unpaired high UTF-16 surrogate \\u{unit1:04x} at byte {i}"
                                    ));
                                }
                                let unit2 =
                                    parse_4_hex_u16(&bytes[i + 8..i + 12]).ok_or_else(|| {
                                        format!(
                                            "Invalid hex digits in low surrogate at byte {}",
                                            i + 6
                                        )
                                    })?;
                                if !(0xDC00..=0xDFFF).contains(&unit2) {
                                    return Err(format!(
                                        "Expected low UTF-16 surrogate after \\u{unit1:04x}, found \\u{unit2:04x}"
                                    ));
                                }
                                let combined = 0x10000u32
                                    + ((((unit1 as u32) - 0xD800) << 10)
                                        | ((unit2 as u32) - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    format!("Invalid surrogate pair codepoint U+{combined:X}")
                                })?;
                                out.extend_from_slice(ch.encode_utf8(&mut char_buf).as_bytes());
                                i += 12;
                            } else if (0xDC00..=0xDFFF).contains(&unit1) {
                                return Err(format!(
                                    "Unpaired low UTF-16 surrogate \\u{unit1:04x} at byte {i}"
                                ));
                            } else {
                                let ch = char::from_u32(unit1 as u32).ok_or_else(|| {
                                    format!("Invalid BMP codepoint U+{unit1:04X}")
                                })?;
                                out.extend_from_slice(ch.encode_utf8(&mut char_buf).as_bytes());
                                i += 6;
                            }
                        }
                    }
                    other => {
                        return Err(format!(
                            "Unknown escape sequence '\\{}' at byte {i}",
                            other as char
                        ));
                    }
                }
            } else {
                out.push(bytes[i]);
                i += 1;
            }
            budget.check_output_limit(out.len())?;
        }

        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for unicode_escape encode: {e}"))?;
        if s.is_empty() {
            return Ok(Vec::new());
        }

        let braced = params
            .and_then(|p| p.get("braced"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut out = String::with_capacity(s.len());
        let mut utf16_buf = [0u16; 2];

        for ch in s.chars() {
            let cp = ch as u32;
            if ch == '\\' {
                out.push_str("\\\\");
            } else if cp < 0x20 || cp == 0x7F || cp > 0x7F {
                if braced {
                    let _ = write!(out, "\\u{{{cp:x}}}");
                } else if cp <= 0xFFFF {
                    let _ = write!(out, "\\u{cp:04x}");
                } else {
                    for &unit in ch.encode_utf16(&mut utf16_buf).iter() {
                        let _ = write!(out, "\\u{unit:04x}");
                    }
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out.into_bytes())
    }
}

pub struct HexEscapeCodec;

fn has_hex_escape_pattern(slice: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 3 < slice.len() {
        if slice[i] == b'\\'
            && slice[i + 1] == b'x'
            && slice[i + 2].is_ascii_hexdigit()
            && slice[i + 3].is_ascii_hexdigit()
        {
            return true;
        }
        i += 1;
    }
    false
}

impl Codec for HexEscapeCodec {
    fn id(&self) -> &'static str {
        "hex_escape"
    }

    fn name(&self) -> &'static str {
        "Hex Escape"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 4
            && (has_hex_escape_pattern(head_slice(features))
                || has_hex_escape_pattern(tail_slice(features)))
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

        let mut out = Vec::with_capacity(bounded_capacity(input.len(), budget.max_output_bytes));
        let mut i = 0usize;

        while i < input.len() {
            if (i & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if input[i] == b'\\' {
                if i + 1 >= input.len() {
                    return Err("Trailing backslash in hex_escape".to_string());
                }
                match input[i + 1] {
                    b'x' => {
                        if i + 3 >= input.len() {
                            return Err(format!("Truncated '\\xNN' escape at byte {i}"));
                        }
                        let val = decode_hex_byte(input[i + 2], input[i + 3]).ok_or_else(|| {
                            format!("Invalid hex digits in '\\xNN' escape at byte {i}")
                        })?;
                        out.push(val);
                        i += 4;
                    }
                    b'\\' => {
                        out.push(b'\\');
                        i += 2;
                    }
                    b'n' => {
                        out.push(b'\n');
                        i += 2;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 2;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 2;
                    }
                    b'0' => {
                        out.push(0x00);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "Unknown escape sequence '\\{}' in hex_escape at byte {i}",
                            other as char
                        ));
                    }
                }
            } else {
                out.push(input[i]);
                i += 1;
            }
            budget.check_output_limit(out.len())?;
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
        let cap = input.len().saturating_mul(4);
        let mut out = Vec::with_capacity(cap);
        for &b in input {
            out.push(b'\\');
            out.push(b'x');
            out.push(HEX_LOWER[(b >> 4) as usize]);
            out.push(HEX_LOWER[(b & 0x0F) as usize]);
        }
        Ok(out)
    }
}

pub struct OctalEscapeCodec;

fn has_octal_escape_pattern(slice: &[u8]) -> bool {
    let len = slice.len();
    let mut i = 0usize;
    while i + 1 < len {
        if slice[i] == b'\\' && (b'0'..=b'7').contains(&slice[i + 1]) {

            let has_three = i + 3 < len
                && (b'0'..=b'7').contains(&slice[i + 2])
                && (b'0'..=b'7').contains(&slice[i + 3]);
            if !has_three || (b'0'..=b'3').contains(&slice[i + 1]) {
                return true;
            }
        }
        i += 1;
    }
    false
}

impl Codec for OctalEscapeCodec {
    fn id(&self) -> &'static str {
        "octal_escape"
    }

    fn name(&self) -> &'static str {
        "Octal Escape"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 2
            && (has_octal_escape_pattern(head_slice(features))
                || has_octal_escape_pattern(tail_slice(features)))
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

        let mut out = Vec::with_capacity(bounded_capacity(input.len(), budget.max_output_bytes));
        let mut i = 0usize;

        while i < input.len() {
            if (i & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if input[i] == b'\\' {
                if i + 1 >= input.len() {
                    return Err("Trailing backslash in octal_escape".to_string());
                }
                match input[i + 1] {
                    b'\\' => {
                        out.push(b'\\');
                        i += 2;
                    }
                    b'0'..=b'7' => {
                        let mut val: u16 = 0;
                        let mut digits = 0usize;
                        while digits < 3 && i + 1 + digits < input.len() {
                            let d = input[i + 1 + digits];
                            if (b'0'..=b'7').contains(&d) {
                                val = val * 8 + (d - b'0') as u16;
                                digits += 1;
                            } else {
                                break;
                            }
                        }
                        if val > 255 {
                            return Err(format!(
                                "Octal escape value {val} exceeds 255 at byte {i}"
                            ));
                        }
                        out.push(val as u8);
                        i += 1 + digits;
                    }
                    other => {
                        return Err(format!(
                            "Invalid octal escape '\\{}' at byte {i}",
                            other as char
                        ));
                    }
                }
            } else {
                out.push(input[i]);
                i += 1;
            }
            budget.check_output_limit(out.len())?;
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
        let cap = input.len().saturating_mul(4);
        let mut out = Vec::with_capacity(cap);
        for &b in input {
            out.push(b'\\');
            out.push(b'0' + (b >> 6));
            out.push(b'0' + ((b >> 3) & 0x07));
            out.push(b'0' + (b & 0x07));
        }
        Ok(out)
    }
}

pub struct QuotedPrintableCodec;

fn has_qp_escape_pattern(slice: &[u8]) -> bool {
    let len = slice.len();
    let mut i = 0usize;
    while i + 1 < len {
        if slice[i] == b'=' {
            if slice[i + 1] == b'\n' {
                return true;
            }
            if i + 2 < len
                && ((slice[i + 1] == b'\r' && slice[i + 2] == b'\n')
                    || (slice[i + 1].is_ascii_hexdigit() && slice[i + 2].is_ascii_hexdigit()))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

impl Codec for QuotedPrintableCodec {
    fn id(&self) -> &'static str {
        "quoted_printable"
    }

    fn name(&self) -> &'static str {
        "Quoted-Printable"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 2
            && (features.printable_ascii_ratio + features.whitespace_ratio) >= 0.95
            && (has_qp_escape_pattern(head_slice(features))
                || has_qp_escape_pattern(tail_slice(features)))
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

        let mut out = Vec::with_capacity(bounded_capacity(input.len(), budget.max_output_bytes));
        let mut i = 0usize;

        while i < input.len() {
            if (i & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if input[i] == b'=' {
                if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                    i += 3;
                    continue;
                }
                if i + 1 < input.len() && input[i + 1] == b'\n' {
                    i += 2;
                    continue;
                }
                if i + 2 < input.len() {
                    let val = decode_hex_byte(input[i + 1], input[i + 2]).ok_or_else(|| {
                        format!("Invalid quoted-printable escape at byte {i}")
                    })?;
                    out.push(val);
                    i += 3;
                } else {
                    return Err(format!("Malformed or truncated '=' at byte {i}"));
                }
            } else {
                out.push(input[i]);
                i += 1;
            }
            budget.check_output_limit(out.len())?;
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

        const MAX_LINE_LEN: usize = 76;
        let mut out = Vec::with_capacity(input.len());
        let mut line_len = 0usize;

        for (idx, &b) in input.iter().enumerate() {
            let is_last = idx + 1 == input.len();
            let literal_ok = match b {
                33..=60 | 62..=126 => true,
                b' ' | b'\t' => !is_last,
                _ => false,
            };

            let token_len = if literal_ok { 1 } else { 3 };
            let limit = if is_last {
                MAX_LINE_LEN
            } else {
                MAX_LINE_LEN - 1
            };

            if line_len + token_len > limit {
                out.extend_from_slice(b"=\r\n");
                line_len = 0;
            }

            if literal_ok {
                out.push(b);
                line_len += 1;
            } else {
                out.push(b'=');
                out.push(HEX_UPPER[(b >> 4) as usize]);
                out.push(HEX_UPPER[(b & 0x0F) as usize]);
                line_len += 3;
            }
        }

        Ok(out)
    }
}

pub struct PunycodeCodec;

const PUNY_BASE: u32 = 36;
const PUNY_TMIN: u32 = 1;
const PUNY_TMAX: u32 = 26;
const PUNY_SKEW: u32 = 38;
const PUNY_DAMP: u32 = 700;
const PUNY_INITIAL_BIAS: u32 = 72;
const PUNY_INITIAL_N: u32 = 128;

fn punycode_adapt(delta: u32, numpoints: u32, firsttime: bool) -> u32 {
    let mut d: u64 = if firsttime {
        (delta as u64) / (PUNY_DAMP as u64)
    } else {
        (delta as u64) / 2
    };
    d += d / (numpoints as u64);
    let mut k: u64 = 0;
    let base_minus_tmin = (PUNY_BASE - PUNY_TMIN) as u64;
    let threshold = (base_minus_tmin * (PUNY_TMAX as u64)) / 2;
    while d > threshold {
        d /= base_minus_tmin;
        k += PUNY_BASE as u64;
    }
    let result = k + (((base_minus_tmin + 1) * d) / (d + (PUNY_SKEW as u64)));
    result as u32
}

#[inline]
fn punycode_encode_digit(d: u32) -> Result<u8, String> {
    match d {
        0..=25 => Ok(b'a' + (d as u8)),
        26..=35 => Ok(b'0' + ((d - 26) as u8)),
        _ => Err(format!("Punycode digit out of range: {d}")),
    }
}

#[inline]
fn punycode_decode_digit(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a') as u32),
        b'0'..=b'9' => Some((b - b'0' + 26) as u32),
        _ => None,
    }
}

fn punycode_encode_raw(input: &str) -> Result<String, String> {
    if input.is_empty() {
        return Ok(String::new());
    }

    let chars: Vec<char> = input.chars().collect();
    let input_len =
        u32::try_from(chars.len()).map_err(|_| "Punycode input exceeds u32 length".to_string())?;

    let mut out = String::with_capacity(input.len());
    for &c in &chars {
        if (c as u32) < 0x80 {
            out.push(c);
        }
    }

    let b = u32::try_from(out.len()).map_err(|_| "Punycode basic count overflow".to_string())?;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }

    let mut n: u32 = PUNY_INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias: u32 = PUNY_INITIAL_BIAS;

    while h < input_len {
        let m = chars
            .iter()
            .map(|&c| c as u32)
            .filter(|&cp| cp >= n)
            .min()
            .ok_or_else(|| "Punycode encode failed to find next codepoint".to_string())?;

        let h_plus_1 = h
            .checked_add(1)
            .ok_or_else(|| "Punycode encode length overflow".to_string())?;
        let step = (m - n)
            .checked_mul(h_plus_1)
            .ok_or_else(|| "Punycode encode delta multiplication overflow".to_string())?;
        delta = delta
            .checked_add(step)
            .ok_or_else(|| "Punycode encode delta addition overflow".to_string())?;
        n = m;

        for &c in &chars {
            let cp = c as u32;
            if cp < n {
                delta = delta
                    .checked_add(1)
                    .ok_or_else(|| "Punycode encode delta increment overflow".to_string())?;
            }
            if cp == n {
                let mut q = delta;
                let mut k = PUNY_BASE;
                loop {
                    let t = if k <= bias {
                        PUNY_TMIN
                    } else if k >= bias.saturating_add(PUNY_TMAX) {
                        PUNY_TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let base_minus_t = PUNY_BASE - t;
                    let digit = t + ((q - t) % base_minus_t);
                    out.push(punycode_encode_digit(digit)? as char);
                    q = (q - t) / base_minus_t;
                    k = k
                        .checked_add(PUNY_BASE)
                        .ok_or_else(|| "Punycode encode k overflow".to_string())?;
                }
                out.push(punycode_encode_digit(q)? as char);
                let numpoints = h
                    .checked_add(1)
                    .ok_or_else(|| "Punycode encode adapt overflow".to_string())?;
                bias = punycode_adapt(delta, numpoints, h == b);
                delta = 0;
                h = numpoints;
            }
        }

        delta = delta
            .checked_add(1)
            .ok_or_else(|| "Punycode encode delta wrap overflow".to_string())?;
        n = n
            .checked_add(1)
            .ok_or_else(|| "Punycode encode n overflow".to_string())?;
    }

    Ok(out)
}

fn punycode_decode_raw(
    input: &str,
    budget: &Budget,
    base_out_bytes: usize,
) -> Result<String, String> {
    budget.check_timeout()?;
    if input.is_empty() {
        budget.check_output_limit(base_out_bytes)?;
        return Ok(String::new());
    }

    let bytes = input.as_bytes();
    if bytes.iter().any(|&b| b >= 0x80) {
        return Err("Non-ASCII byte in Punycode input".to_string());
    }

    let mut output: Vec<char> = Vec::new();
    let mut out_utf8_bytes = base_out_bytes;

    let mut idx = if let Some(delim) = bytes.iter().rposition(|&b| b == b'-') {
        for &b in &bytes[..delim] {
            output.push(b as char);
            out_utf8_bytes = out_utf8_bytes.saturating_add(1);
            budget.check_output_limit(out_utf8_bytes)?;
        }
        delim + 1
    } else {
        0usize
    };

    let mut n: u32 = PUNY_INITIAL_N;
    let mut i: u32 = 0;
    let mut bias: u32 = PUNY_INITIAL_BIAS;

    while idx < bytes.len() {
        budget.check_timeout()?;
        let oldi = i;
        let mut w: u32 = 1;
        let mut k: u32 = PUNY_BASE;

        loop {
            if idx >= bytes.len() {
                return Err("Truncated Punycode variable-length integer".to_string());
            }
            let digit = punycode_decode_digit(bytes[idx])
                .ok_or_else(|| format!("Invalid Punycode digit '{}' at byte {idx}", bytes[idx] as char))?;
            idx += 1;

            let inc = digit
                .checked_mul(w)
                .ok_or_else(|| "Punycode decode multiplication overflow".to_string())?;
            i = i
                .checked_add(inc)
                .ok_or_else(|| "Punycode decode addition overflow".to_string())?;

            let t = if k <= bias {
                PUNY_TMIN
            } else if k >= bias.saturating_add(PUNY_TMAX) {
                PUNY_TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w
                .checked_mul(PUNY_BASE - t)
                .ok_or_else(|| "Punycode decode weight overflow".to_string())?;
            k = k
                .checked_add(PUNY_BASE)
                .ok_or_else(|| "Punycode decode k overflow".to_string())?;
        }

        let out_len_plus_1 = u32::try_from(output.len())
            .ok()
            .and_then(|l| l.checked_add(1))
            .ok_or_else(|| "Punycode decode output length overflow".to_string())?;

        bias = punycode_adapt(i - oldi, out_len_plus_1, oldi == 0);

        let n_inc = i / out_len_plus_1;
        n = n
            .checked_add(n_inc)
            .ok_or_else(|| "Punycode decode codepoint overflow".to_string())?;
        i %= out_len_plus_1;

        let ch = char::from_u32(n)
            .ok_or_else(|| format!("Invalid Unicode scalar value in Punycode: U+{n:X}"))?;

        out_utf8_bytes = out_utf8_bytes.saturating_add(ch.len_utf8());
        budget.check_output_limit(out_utf8_bytes)?;

        let insert_idx = usize::try_from(i)
            .map_err(|_| "Punycode decode insert index overflow".to_string())?;
        if insert_idx > output.len() {
            return Err("Punycode decode insert index out of bounds".to_string());
        }
        output.insert(insert_idx, ch);

        i = i
            .checked_add(1)
            .ok_or_else(|| "Punycode decode index increment overflow".to_string())?;
    }

    Ok(output.into_iter().collect())
}

fn has_xn_label_prefix(slice: &[u8]) -> bool {
    if slice.len() < 5 {
        return false;
    }
    if slice[..4].eq_ignore_ascii_case(b"xn--") {
        return true;
    }
    let mut i = 0usize;
    while i + 5 < slice.len() {
        if slice[i] == b'.' && slice[i + 1..i + 5].eq_ignore_ascii_case(b"xn--") {
            return true;
        }
        i += 1;
    }
    false
}

impl Codec for PunycodeCodec {
    fn id(&self) -> &'static str {
        "punycode"
    }

    fn name(&self) -> &'static str {
        "Punycode (IDNA)"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 5
            && features.is_valid_utf8
            && (has_xn_label_prefix(head_slice(features))
                || has_xn_label_prefix(tail_slice(features)))
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for punycode decode: {e}"))?;
        if s.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let raw = params
            .and_then(|p| p.get("raw"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if raw {
            let decoded = punycode_decode_raw(s, budget, 0)?;
            budget.check_output_limit(decoded.len())?;
            return Ok(DecodeOutput::plain(decoded.into_bytes()));
        }

        let mut out = String::with_capacity(bounded_capacity(s.len(), budget.max_output_bytes));
        for (idx, label) in s.split('.').enumerate() {
            budget.check_timeout()?;
            if idx > 0 {
                out.push('.');
                budget.check_output_limit(out.len())?;
            }
            if label.len() >= 4 && label.as_bytes()[..4].eq_ignore_ascii_case(b"xn--") {
                let payload = &label[4..];
                if payload.is_empty() {
                    return Err("Empty Punycode payload after 'xn--' prefix".to_string());
                }
                let decoded_label = punycode_decode_raw(payload, budget, out.len())?;
                if decoded_label.is_ascii() {
                    return Err(format!(
                        "Malformed IDNA Punycode label '{label}' decoded to pure ASCII"
                    ));
                }
                out.push_str(&decoded_label);
            } else {
                out.push_str(label);
            }
            budget.check_output_limit(out.len())?;
        }

        Ok(DecodeOutput::plain(out.into_bytes()))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for punycode encode: {e}"))?;
        if s.is_empty() {
            return Ok(Vec::new());
        }

        let raw = params
            .and_then(|p| p.get("raw"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if raw {
            return Ok(punycode_encode_raw(s)?.into_bytes());
        }

        let mut out = String::with_capacity(s.len());
        for (idx, label) in s.split('.').enumerate() {
            if idx > 0 {
                out.push('.');
            }
            if label.is_ascii() {
                out.push_str(label);
            } else {
                out.push_str("xn--");
                out.push_str(&punycode_encode_raw(label)?);
            }
        }
        Ok(out.into_bytes())
    }
}

pub struct MorseCodec;

fn morse_encode_byte(b: u8) -> Option<&'static str> {
    match b.to_ascii_uppercase() {
        b'A' => Some(".-"),
        b'B' => Some("-..."),
        b'C' => Some("-.-."),
        b'D' => Some("-.."),
        b'E' => Some("."),
        b'F' => Some("..-."),
        b'G' => Some("--."),
        b'H' => Some("...."),
        b'I' => Some(".."),
        b'J' => Some(".---"),
        b'K' => Some("-.-"),
        b'L' => Some(".-.."),
        b'M' => Some("--"),
        b'N' => Some("-."),
        b'O' => Some("---"),
        b'P' => Some(".--."),
        b'Q' => Some("--.-"),
        b'R' => Some(".-."),
        b'S' => Some("..."),
        b'T' => Some("-"),
        b'U' => Some("..-"),
        b'V' => Some("...-"),
        b'W' => Some(".--"),
        b'X' => Some("-..-"),
        b'Y' => Some("-.--"),
        b'Z' => Some("--.."),
        b'0' => Some("-----"),
        b'1' => Some(".----"),
        b'2' => Some("..---"),
        b'3' => Some("...--"),
        b'4' => Some("....-"),
        b'5' => Some("....."),
        b'6' => Some("-...."),
        b'7' => Some("--..."),
        b'8' => Some("---.."),
        b'9' => Some("----."),
        b'.' => Some(".-.-.-"),
        b',' => Some("--..--"),
        b'?' => Some("..--.."),
        b'\'' => Some(".----."),
        b'!' => Some("-.-.--"),
        b'/' => Some("-..-."),
        b'(' => Some("-.--."),
        b')' => Some("-.--.-"),
        b'&' => Some(".-..."),
        b':' => Some("---..."),
        b';' => Some("-.-.-."),
        b'=' => Some("-...-"),
        b'+' => Some(".-.-."),
        b'-' => Some("-....-"),
        b'_' => Some("..--.-"),
        b'"' => Some(".-..-."),
        b'$' => Some("...-..-"),
        b'@' => Some(".--.-."),
        b' ' => Some("/"),
        _ => None,
    }
}

fn morse_decode_token(token: &str) -> Option<u8> {
    match token {
        ".-" => Some(b'A'),
        "-..." => Some(b'B'),
        "-.-." => Some(b'C'),
        "-.." => Some(b'D'),
        "." => Some(b'E'),
        "..-." => Some(b'F'),
        "--." => Some(b'G'),
        "...." => Some(b'H'),
        ".." => Some(b'I'),
        ".---" => Some(b'J'),
        "-.-" => Some(b'K'),
        ".-.." => Some(b'L'),
        "--" => Some(b'M'),
        "-." => Some(b'N'),
        "---" => Some(b'O'),
        ".--." => Some(b'P'),
        "--.-" => Some(b'Q'),
        ".-." => Some(b'R'),
        "..." => Some(b'S'),
        "-" => Some(b'T'),
        "..-" => Some(b'U'),
        "...-" => Some(b'V'),
        ".--" => Some(b'W'),
        "-..-" => Some(b'X'),
        "-.--" => Some(b'Y'),
        "--.." => Some(b'Z'),
        "-----" => Some(b'0'),
        ".----" => Some(b'1'),
        "..---" => Some(b'2'),
        "...--" => Some(b'3'),
        "....-" => Some(b'4'),
        "....." => Some(b'5'),
        "-...." => Some(b'6'),
        "--..." => Some(b'7'),
        "---.." => Some(b'8'),
        "----." => Some(b'9'),
        ".-.-.-" => Some(b'.'),
        "--..--" => Some(b','),
        "..--.." => Some(b'?'),
        ".----." => Some(b'\''),
        "-.-.--" => Some(b'!'),
        "-..-." => Some(b'/'),
        "-.--." => Some(b'('),
        "-.--.-" => Some(b')'),
        ".-..." => Some(b'&'),
        "---..." => Some(b':'),
        "-.-.-." => Some(b';'),
        "-...-" => Some(b'='),
        ".-.-." => Some(b'+'),
        "-....-" => Some(b'-'),
        "..--.-" => Some(b'_'),
        ".-..-." => Some(b'"'),
        "...-..-" => Some(b'$'),
        ".--.-." => Some(b'@'),
        "/" => Some(b' '),
        _ => None,
    }
}

#[inline]
fn is_morse_charset(b: u8) -> bool {
    matches!(b, b'.' | b'-' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
}

impl Codec for MorseCodec {
    fn id(&self) -> &'static str {
        "morse"
    }

    fn name(&self) -> &'static str {
        "International Morse Code"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len == 0
            || !features.is_valid_utf8
            || features.alpha_upper_ratio > 0.0
            || features.alpha_lower_ratio > 0.0
            || features.digit_ratio > 0.0
        {
            return false;
        }
        let head = head_slice(features);
        let tail = tail_slice(features);
        let all_valid = head.iter().all(|&b| is_morse_charset(b))
            && tail.iter().all(|&b| is_morse_charset(b));
        let has_signal = head.iter().any(|&b| b == b'.' || b == b'-')
            || tail.iter().any(|&b| b == b'.' || b == b'-');
        all_valid && has_signal
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for Morse decode: {e}"))?;
        if s.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let mut out =
            Vec::with_capacity(bounded_capacity(s.len() / 2 + 1, budget.max_output_bytes));
        let mut count = 0usize;

        for token in s.split_whitespace() {
            if (count & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            let ch = morse_decode_token(token)
                .ok_or_else(|| format!("Unknown Morse token: '{token}'"))?;
            out.push(ch);
            count += 1;
            budget.check_output_limit(out.len())?;
        }

        if count == 0 {
            return Err("No Morse tokens found in non-empty input".to_string());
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
        let mut out = String::with_capacity(input.len().saturating_mul(4));
        for (idx, &b) in input.iter().enumerate() {
            let code = morse_encode_byte(b)
                .ok_or_else(|| format!("Unsupported character for Morse encode: 0x{b:02x}"))?;
            if idx > 0 {
                out.push(' ');
            }
            out.push_str(code);
        }
        Ok(out.into_bytes())
    }
}

pub struct NatoPhoneticCodec;

fn nato_encode_byte(b: u8) -> Option<&'static str> {
    match b.to_ascii_uppercase() {
        b'A' => Some("Alfa"),
        b'B' => Some("Bravo"),
        b'C' => Some("Charlie"),
        b'D' => Some("Delta"),
        b'E' => Some("Echo"),
        b'F' => Some("Foxtrot"),
        b'G' => Some("Golf"),
        b'H' => Some("Hotel"),
        b'I' => Some("India"),
        b'J' => Some("Juliett"),
        b'K' => Some("Kilo"),
        b'L' => Some("Lima"),
        b'M' => Some("Mike"),
        b'N' => Some("November"),
        b'O' => Some("Oscar"),
        b'P' => Some("Papa"),
        b'Q' => Some("Quebec"),
        b'R' => Some("Romeo"),
        b'S' => Some("Sierra"),
        b'T' => Some("Tango"),
        b'U' => Some("Uniform"),
        b'V' => Some("Victor"),
        b'W' => Some("Whiskey"),
        b'X' => Some("X-ray"),
        b'Y' => Some("Yankee"),
        b'Z' => Some("Zulu"),
        b'0' => Some("Zero"),
        b'1' => Some("One"),
        b'2' => Some("Two"),
        b'3' => Some("Three"),
        b'4' => Some("Four"),
        b'5' => Some("Five"),
        b'6' => Some("Six"),
        b'7' => Some("Seven"),
        b'8' => Some("Eight"),
        b'9' => Some("Niner"),
        b' ' => Some("/"),
        _ => None,
    }
}

fn nato_decode_token(token: &str) -> Option<u8> {
    let bytes = token.as_bytes();
    if bytes == b"/" {
        return Some(b' ');
    }
    if bytes.is_empty() || bytes.len() > 8 || !bytes.is_ascii() {
        return None;
    }
    let mut lower = [0u8; 8];
    for (dst, &src) in lower.iter_mut().zip(bytes.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    match &lower[..bytes.len()] {
        b"alfa" | b"alpha" => Some(b'A'),
        b"bravo" => Some(b'B'),
        b"charlie" => Some(b'C'),
        b"delta" => Some(b'D'),
        b"echo" => Some(b'E'),
        b"foxtrot" => Some(b'F'),
        b"golf" => Some(b'G'),
        b"hotel" => Some(b'H'),
        b"india" => Some(b'I'),
        b"juliett" | b"juliet" => Some(b'J'),
        b"kilo" => Some(b'K'),
        b"lima" => Some(b'L'),
        b"mike" => Some(b'M'),
        b"november" => Some(b'N'),
        b"oscar" => Some(b'O'),
        b"papa" => Some(b'P'),
        b"quebec" => Some(b'Q'),
        b"romeo" => Some(b'R'),
        b"sierra" => Some(b'S'),
        b"tango" => Some(b'T'),
        b"uniform" => Some(b'U'),
        b"victor" => Some(b'V'),
        b"whiskey" => Some(b'W'),
        b"x-ray" | b"xray" => Some(b'X'),
        b"yankee" => Some(b'Y'),
        b"zulu" => Some(b'Z'),
        b"zero" => Some(b'0'),
        b"one" => Some(b'1'),
        b"two" => Some(b'2'),
        b"three" => Some(b'3'),
        b"four" => Some(b'4'),
        b"five" => Some(b'5'),
        b"six" => Some(b'6'),
        b"seven" => Some(b'7'),
        b"eight" => Some(b'8'),
        b"niner" | b"nine" => Some(b'9'),
        _ => None,
    }
}

impl Codec for NatoPhoneticCodec {
    fn id(&self) -> &'static str {
        "nato_phonetic"
    }

    fn name(&self) -> &'static str {
        "NATO Phonetic Alphabet"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len < 3 || !features.is_valid_utf8 || features.digit_ratio > 0.0 {
            return false;
        }
        let head = head_slice(features);
        let Ok(head_str) = std::str::from_utf8(head) else {
            return false;
        };

        let check_slice = if features.byte_len > head.len() {
            match head_str.rfind(char::is_whitespace) {
                Some(pos) => &head_str[..pos],
                None => return false,
            }
        } else {
            head_str
        };

        let mut saw_word = false;
        for token in check_slice.split_whitespace() {
            if nato_decode_token(token).is_none() {
                return false;
            }
            if token != "/" {
                saw_word = true;
            }
        }
        saw_word
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for NATO phonetic decode: {e}"))?;
        if s.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let mut out =
            Vec::with_capacity(bounded_capacity(s.len() / 5 + 1, budget.max_output_bytes));
        let mut count = 0usize;

        for token in s.split_whitespace() {
            if (count & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            let ch = nato_decode_token(token)
                .ok_or_else(|| format!("Unknown NATO phonetic token: '{token}'"))?;
            out.push(ch);
            count += 1;
            budget.check_output_limit(out.len())?;
        }

        if count == 0 {
            return Err("No NATO phonetic tokens found in non-empty input".to_string());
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
        let mut out = String::with_capacity(input.len().saturating_mul(6));
        for (idx, &b) in input.iter().enumerate() {
            let word = nato_encode_byte(b).ok_or_else(|| {
                format!("Unsupported character for NATO phonetic encode: 0x{b:02x}")
            })?;
            if idx > 0 {
                out.push(' ');
            }
            out.push_str(word);
        }
        Ok(out.into_bytes())
    }
}

pub struct A1Z26Codec;

#[inline]
fn is_a1z26_charset(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'-' | b',' | b'.' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
}

impl Codec for A1Z26Codec {
    fn id(&self) -> &'static str {
        "a1z26"
    }

    fn name(&self) -> &'static str {
        "A1Z26 Cipher"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len == 0
            || !features.is_valid_utf8
            || features.digit_ratio == 0.0
            || features.alpha_upper_ratio > 0.0
            || features.alpha_lower_ratio > 0.0
        {
            return false;
        }
        let head = head_slice(features);
        let tail = tail_slice(features);
        if !head.iter().all(|&b| is_a1z26_charset(b)) || !tail.iter().all(|&b| is_a1z26_charset(b)) {
            return false;
        }

        let truncated = features.byte_len > head.len();
        let mut i = 0usize;
        let mut saw_valid_num = false;
        while i < head.len() {
            if head[i].is_ascii_digit() {
                let start = i;
                while i < head.len() && head[i].is_ascii_digit() {
                    i += 1;
                }
                if truncated && i == head.len() {
                    break;
                }
                let run = &head[start..i];
                let mut val: u16 = 0;
                for &d in run {
                    val = val.saturating_mul(10).saturating_add((d - b'0') as u16);
                }
                if !(1..=26).contains(&val) {
                    return false;
                }
                saw_valid_num = true;
            } else {
                i += 1;
            }
        }
        saw_valid_num
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for A1Z26 decode: {e}"))?;
        if s.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let mut out =
            Vec::with_capacity(bounded_capacity(s.len() / 2 + 1, budget.max_output_bytes));
        let mut word_count = 0usize;
        let mut step = 0usize;

        for word in s.split(|c: char| c.is_ascii_whitespace() || c == '/') {
            if word.is_empty() {
                continue;
            }
            if word_count > 0 {
                out.push(b' ');
                budget.check_output_limit(out.len())?;
            }
            for token in word.split(['-', ',', '.']) {
                if (step & TIMEOUT_CHECK_MASK) == 0 {
                    budget.check_timeout()?;
                }
                step += 1;
                if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("Invalid A1Z26 token: '{token}'"));
                }
                let num = token
                    .parse::<u8>()
                    .map_err(|_| format!("A1Z26 value out of range: '{token}'"))?;
                if !(1..=26).contains(&num) {
                    return Err(format!("A1Z26 value must be in 1..=26, got {num}"));
                }
                out.push(b'A' + (num - 1));
                budget.check_output_limit(out.len())?;
            }
            word_count += 1;
        }

        if word_count == 0 {
            return Err("No A1Z26 tokens found in non-empty input".to_string());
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
        let mut out = String::with_capacity(input.len().saturating_mul(3));
        let mut prev_was_letter = false;

        for &b in input {
            if b == b' ' {
                out.push(' ');
                prev_was_letter = false;
            } else if b.is_ascii_alphabetic() {
                if prev_was_letter {
                    out.push('-');
                }
                let num = b.to_ascii_uppercase() - b'A' + 1;
                let _ = write!(out, "{num}");
                prev_was_letter = true;
            } else {
                return Err(format!(
                    "Unsupported character for A1Z26 encode: 0x{b:02x}"
                ));
            }
        }
        Ok(out.into_bytes())
    }
}

pub struct ReverseBytesCodec;

impl Codec for ReverseBytesCodec {
    fn id(&self) -> &'static str {
        "reverse_bytes"
    }

    fn name(&self) -> &'static str {
        "Reverse Bytes"
    }

    fn category(&self) -> &'static str {
        "text"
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
        let mut out = input.to_vec();
        out.reverse();
        Ok(DecodeOutput::plain(out))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let mut out = input.to_vec();
        out.reverse();
        Ok(out)
    }
}

pub struct ReverseCharsCodec;

impl Codec for ReverseCharsCodec {
    fn id(&self) -> &'static str {
        "reverse_chars"
    }

    fn name(&self) -> &'static str {
        "Reverse Characters"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0 && features.is_valid_utf8
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for reverse_chars decode: {e}"))?;
        let mut out = String::with_capacity(s.len());
        for (idx, ch) in s.chars().rev().enumerate() {
            if (idx & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            out.push(ch);
        }
        budget.check_output_limit(out.len())?;
        Ok(DecodeOutput::plain(out.into_bytes()))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for reverse_chars encode: {e}"))?;
        let mut out = String::with_capacity(s.len());
        for ch in s.chars().rev() {
            out.push(ch);
        }
        Ok(out.into_bytes())
    }
}

pub struct PlainCodec;

impl Codec for PlainCodec {
    fn id(&self) -> &'static str {
        "plain"
    }

    fn name(&self) -> &'static str {
        "Plain (Identity)"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len > 0 && features.is_valid_utf8
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        budget.check_output_limit(input.len())?;
        Ok(DecodeOutput::plain(input.to_vec()))
    }

    fn encode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        Ok(input.to_vec())
    }
}

const MAX_CARRIER_PREVIEW_CHARS: usize = 120;

#[inline]
fn valid_utf8_window(window: &[u8]) -> &str {
    let start = window
        .iter()
        .position(|&b| (b & 0xC0) != 0x80)
        .unwrap_or(window.len());
    let rest = &window[start..];
    match std::str::from_utf8(rest) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&rest[..e.valid_up_to()]).unwrap_or(""),
    }
}

#[inline]
fn is_variation_selector_char(c: char) -> bool {
    let cp = c as u32;
    (0xFE00..=0xFE0F).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp)
}

#[inline]
fn is_zw_stego_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{202C}'
            | '\u{2060}'
            | '\u{2062}'
            | '\u{2063}'
            | '\u{2064}'
            | '\u{FEFF}'
    )
}

#[inline]
pub(crate) fn has_unicode_tags_in_str(s: &str) -> bool {
    if !s.bytes().any(|b| b == 0xF3) {
        return false;
    }
    s.chars().any(|c| ('\u{E0002}'..='\u{E007E}').contains(&c))
}

pub(crate) fn has_variation_selectors_in_str(s: &str) -> bool {
    if !s.bytes().any(|b| b == 0xF3 || b == 0xEF) {
        return false;
    }
    let mut run_len = 0usize;
    let mut max_run_len = 0usize;
    let mut total_vs = 0usize;
    let mut has_non_emoji_vs = false;
    let mut carrier_chars = 0usize;

    for c in s.chars() {
        if is_variation_selector_char(c) {
            run_len += 1;
            total_vs += 1;
            if run_len > max_run_len {
                max_run_len = run_len;
            }
            let cp = c as u32;
            if (0xFE00..=0xFE0D).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp) {
                has_non_emoji_vs = true;
            }
        } else {
            run_len = 0;
            carrier_chars += 1;
        }
    }

    max_run_len >= 2 || has_non_emoji_vs || (total_vs >= 1 && carrier_chars == 0)
}

pub(crate) fn has_zero_width_in_str(s: &str) -> bool {
    if !s.bytes().any(|b| b == 0xE2 || b == 0xEF) {
        return false;
    }
    let mut run_len = 0usize;
    let mut total_valid_zw = 0usize;

    for c in s.chars() {
        if is_zw_stego_char(c) {
            run_len += 1;
        } else {
            if run_len >= 2 {
                total_valid_zw += run_len;
            }
            run_len = 0;
        }
    }
    if run_len >= 2 {
        total_valid_zw += run_len;
    }

    total_valid_zw >= 4
}

pub(crate) fn scan_invisible_in_bytes(
    input: &[u8],
    budget: Option<&Budget>,
) -> Result<(bool, bool, bool), String> {
    if let Some(b) = budget {
        b.check_timeout()?;
    }
    if input.len() < 3 || !input.iter().any(|&b| matches!(b, 0xE2 | 0xEF | 0xF3)) {
        return Ok((false, false, false));
    }
    let Ok(s) = std::str::from_utf8(input) else {
        return Ok((false, false, false));
    };
    if let Some(b) = budget {
        b.check_timeout()?;
    }
    Ok((
        has_unicode_tags_in_str(s),
        has_variation_selectors_in_str(s),
        has_zero_width_in_str(s),
    ))
}

fn push_carrier_preview_char(buf: &mut String, count: &mut usize, c: char) {
    if *count < MAX_CARRIER_PREVIEW_CHARS {
        buf.push(c);
    } else if *count == MAX_CARRIER_PREVIEW_CHARS {
        buf.push_str("...");
    }
    *count += 1;
}

pub struct UnicodeTagsCodec;

impl Codec for UnicodeTagsCodec {
    fn id(&self) -> &'static str {
        "unicode_tags"
    }

    fn name(&self) -> &'static str {
        "Unicode Tags (ASCII Smuggling)"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len < 4 || !features.is_valid_utf8 || features.printable_ascii_ratio >= 0.999 {
            return false;
        }
        has_unicode_tags_in_str(valid_utf8_window(head_slice(features)))
            || has_unicode_tags_in_str(valid_utf8_window(tail_slice(features)))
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

        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for unicode_tags decode: {e}"))?;

        let mut out = Vec::with_capacity(bounded_capacity(input.len() / 4, budget.max_output_bytes));
        let mut carrier_preview = String::new();
        let mut carrier_count = 0usize;
        let mut hidden_chars = 0usize;

        for (idx, c) in s.chars().enumerate() {
            if (idx & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            let cp = c as u32;
            if cp == 0xE0001 || cp == 0xE007F {

                hidden_chars += 1;
            } else if (0xE0000..=0xE007E).contains(&cp) {
                hidden_chars += 1;
                out.push((cp - 0xE0000) as u8);
                budget.check_output_limit(out.len())?;
            } else {
                push_carrier_preview_char(&mut carrier_preview, &mut carrier_count, c);
            }
        }

        if out.is_empty() {
            return Err("No Unicode Tags payload found in input".to_string());
        }

        if carrier_count > 0 {
            Ok(DecodeOutput::with_params(
                out,
                serde_json::json!({
                    "carrier_preview": carrier_preview,
                    "hidden_chars": hidden_chars
                }),
            ))
        } else {
            Ok(DecodeOutput::plain(out))
        }
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let mut wrap_tags = false;
        let mut carrier: Option<&str> = None;

        if let Some(p) = params {
            if let Some(w_val) = p.get("wrap_tags") {
                wrap_tags = w_val
                    .as_bool()
                    .ok_or_else(|| "unicode_tags parameter 'wrap_tags' must be a boolean".to_string())?;
            }
            if let Some(c_val) = p.get("carrier") {
                carrier = Some(
                    c_val
                        .as_str()
                        .ok_or_else(|| "unicode_tags parameter 'carrier' must be a string".to_string())?,
                );
            }
        }

        if input.is_empty() {
            return Ok(Vec::new());
        }

        for (idx, &b) in input.iter().enumerate() {
            if !(b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7E).contains(&b)) {
                return Err(format!(
                    "unicode_tags only supports ASCII bytes (0x09, 0x0A, 0x0D, 0x20..=0x7E); invalid byte 0x{b:02X} at index {idx}"
                ));
            }
        }

        let carrier_str = carrier.unwrap_or("");
        let mut out = String::with_capacity(carrier_str.len() + input.len() * 4 + 8);
        out.push_str(carrier_str);
        if wrap_tags {
            out.push('\u{E0001}');
        }
        for &b in input {
            let tag_char = char::from_u32(0xE0000 + u32::from(b))
                .ok_or_else(|| "Invalid Unicode Tag codepoint".to_string())?;
            out.push(tag_char);
        }
        if wrap_tags {
            out.push('\u{E007F}');
        }

        Ok(out.into_bytes())
    }
}

pub struct VariationSelectorsCodec;

impl VariationSelectorsCodec {
    #[inline]
    fn byte_to_vs(byte: u8) -> char {
        let cp = if byte < 16 {
            0xFE00 + u32::from(byte)
        } else {
            0xE0100 + u32::from(byte - 16)
        };
        char::from_u32(cp).expect("VS1..VS256 are valid Unicode scalar values")
    }

    #[inline]
    fn vs_to_byte(c: char) -> Option<u8> {
        let cp = c as u32;
        if (0xFE00..=0xFE0F).contains(&cp) {
            Some((cp - 0xFE00) as u8)
        } else if (0xE0100..=0xE01EF).contains(&cp) {
            Some((cp - 0xE0100 + 16) as u8)
        } else {
            None
        }
    }
}

impl Codec for VariationSelectorsCodec {
    fn id(&self) -> &'static str {
        "variation_selectors"
    }

    fn name(&self) -> &'static str {
        "Variation Selectors (Emoji Smuggling)"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len < 3 || !features.is_valid_utf8 || features.printable_ascii_ratio >= 0.999 {
            return false;
        }
        has_variation_selectors_in_str(valid_utf8_window(head_slice(features)))
            || has_variation_selectors_in_str(valid_utf8_window(tail_slice(features)))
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

        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for variation_selectors decode: {e}"))?;

        let has_carrier = s.chars().any(|c| !is_variation_selector_char(c));
        let mut out = Vec::with_capacity(bounded_capacity(input.len() / 3, budget.max_output_bytes));
        let mut carrier_preview = String::new();
        let mut carrier_count = 0usize;
        let mut hidden_chars = 0usize;
        let mut current_run: Vec<char> = Vec::new();

        let flush_run = |run: &mut Vec<char>,
                         out: &mut Vec<u8>,
                         carrier_preview: &mut String,
                         carrier_count: &mut usize,
                         hidden_chars: &mut usize|
         -> Result<(), String> {
            if run.is_empty() {
                return Ok(());
            }

            if has_carrier && run.len() == 1 && matches!(run[0], '\u{FE0E}' | '\u{FE0F}') {
                push_carrier_preview_char(carrier_preview, carrier_count, run[0]);
                run.clear();
                return Ok(());
            }
            for &vs_char in run.iter() {
                if let Some(b) = Self::vs_to_byte(vs_char) {
                    *hidden_chars += 1;
                    out.push(b);
                    budget.check_output_limit(out.len())?;
                }
            }
            run.clear();
            Ok(())
        };

        for (idx, c) in s.chars().enumerate() {
            if (idx & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if is_variation_selector_char(c) {
                current_run.push(c);
            } else {
                flush_run(
                    &mut current_run,
                    &mut out,
                    &mut carrier_preview,
                    &mut carrier_count,
                    &mut hidden_chars,
                )?;
                push_carrier_preview_char(&mut carrier_preview, &mut carrier_count, c);
            }
        }
        flush_run(
            &mut current_run,
            &mut out,
            &mut carrier_preview,
            &mut carrier_count,
            &mut hidden_chars,
        )?;

        if out.is_empty() {
            return Err("No Variation Selectors payload found in input".to_string());
        }

        if carrier_count > 0 {
            Ok(DecodeOutput::with_params(
                out,
                serde_json::json!({
                    "carrier_preview": carrier_preview,
                    "hidden_chars": hidden_chars
                }),
            ))
        } else {
            Ok(DecodeOutput::plain(out))
        }
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let mut carrier: Option<&str> = None;
        if let Some(p) = params {
            if let Some(c_val) = p.get("carrier") {
                carrier = Some(
                    c_val
                        .as_str()
                        .ok_or_else(|| "variation_selectors parameter 'carrier' must be a string".to_string())?,
                );
            }
        }

        if input.is_empty() {
            return Ok(Vec::new());
        }

        let carrier_str = carrier.unwrap_or("");
        let mut out = String::with_capacity(carrier_str.len() + input.len() * 4);
        out.push_str(carrier_str);
        for &b in input {
            out.push(Self::byte_to_vs(b));
        }
        Ok(out.into_bytes())
    }
}

pub struct ZeroWidthCodec;

const PRESET_330K_CHARS: [char; 4] = ['\u{200C}', '\u{200D}', '\u{202C}', '\u{FEFF}'];

impl ZeroWidthCodec {

    fn extract_zw_and_carrier(
        s: &str,
        budget: &Budget,
    ) -> Result<(Vec<char>, String, usize), String> {
        let mut zw_chars: Vec<char> = Vec::new();
        let mut carrier_preview = String::new();
        let mut carrier_count = 0usize;
        let mut current_run: Vec<char> = Vec::new();

        for (idx, c) in s.chars().enumerate() {
            if (idx & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            if is_zw_stego_char(c) {
                current_run.push(c);
            } else {
                if current_run.len() >= 2 {
                    zw_chars.append(&mut current_run);
                } else if current_run.len() == 1 {
                    push_carrier_preview_char(
                        &mut carrier_preview,
                        &mut carrier_count,
                        current_run[0],
                    );
                    current_run.clear();
                }
                push_carrier_preview_char(&mut carrier_preview, &mut carrier_count, c);
            }
        }
        if current_run.len() >= 2 {
            zw_chars.append(&mut current_run);
        } else if current_run.len() == 1 {
            push_carrier_preview_char(&mut carrier_preview, &mut carrier_count, current_run[0]);
        }

        Ok((zw_chars, carrier_preview, carrier_count))
    }

    fn decode_binary_pair(
        zw_chars: &[char],
        zero_char: char,
        one_char: char,
        budget: &Budget,
    ) -> Result<Vec<u8>, String> {

        let mut bits: Vec<u8> = Vec::with_capacity(zw_chars.len());
        for &c in zw_chars {
            if c == zero_char {
                bits.push(0);
            } else if c == one_char {
                bits.push(1);
            } else if matches!(c, '\u{2060}' | '\u{FEFF}' | '\u{200D}')
                && zero_char != c
                && one_char != c
            {

            } else {
                return Err(format!(
                    "Unexpected zero-width character U+{:04X} in binary stream",
                    c as u32
                ));
            }
        }

        if bits.len() < 8 || !bits.len().is_multiple_of(8) {
            return Err(format!(
                "Zero-width binary bit count ({}) must be a non-zero multiple of 8",
                bits.len()
            ));
        }

        let mut out = Vec::with_capacity(bounded_capacity(bits.len() / 8, budget.max_output_bytes));
        for (chunk_idx, chunk) in bits.chunks_exact(8).enumerate() {
            if (chunk_idx & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            let mut byte = 0u8;
            for &bit in chunk {
                byte = (byte << 1) | bit;
            }
            out.push(byte);
            budget.check_output_limit(out.len())?;
        }
        Ok(out)
    }

    fn decode_330k_base4(zw_chars: &[char], budget: &Budget) -> Result<Vec<u8>, String> {
        if zw_chars.len() < 4 || !zw_chars.len().is_multiple_of(4) {
            return Err(format!(
                "330k Base-4 zero-width length ({}) must be a multiple of 4",
                zw_chars.len()
            ));
        }

        let mut out =
            Vec::with_capacity(bounded_capacity(zw_chars.len() / 4, budget.max_output_bytes));
        for (chunk_idx, chunk) in zw_chars.chunks_exact(4).enumerate() {
            if (chunk_idx & TIMEOUT_CHECK_MASK) == 0 {
                budget.check_timeout()?;
            }
            let mut byte = 0u8;
            for &c in chunk {
                let digit = match c {
                    '\u{200C}' => 0u8,
                    '\u{200D}' => 1u8,
                    '\u{202C}' => 2u8,
                    '\u{FEFF}' => 3u8,
                    _ => {
                        return Err(format!(
                            "Invalid 330k Base-4 character U+{:04X}",
                            c as u32
                        ))
                    }
                };
                byte = (byte << 2) | digit;
            }
            out.push(byte);
            budget.check_output_limit(out.len())?;
        }
        Ok(out)
    }

    fn attach_output_metadata(
        bytes: Vec<u8>,
        preset: Option<&str>,
        carrier_preview: &str,
        carrier_count: usize,
        hidden_chars: usize,
    ) -> DecodeOutput {
        if carrier_count > 0 {
            let mut map = serde_json::Map::new();
            if let Some(p) = preset {
                map.insert("preset".to_string(), serde_json::Value::String(p.to_string()));
            }
            map.insert(
                "carrier_preview".to_string(),
                serde_json::Value::String(carrier_preview.to_string()),
            );
            map.insert(
                "hidden_chars".to_string(),
                serde_json::Value::Number(hidden_chars.into()),
            );
            DecodeOutput::with_params(bytes, serde_json::Value::Object(map))
        } else if let Some(p) = preset {
            if p != "zwsp" {
                DecodeOutput::with_params(bytes, serde_json::json!({ "preset": p }))
            } else {
                DecodeOutput::plain(bytes)
            }
        } else {
            DecodeOutput::plain(bytes)
        }
    }

    fn is_clean_utf8_bytes(bytes: &[u8]) -> bool {
        if bytes.is_empty() || bytes.contains(&0x00) {
            return false;
        }
        let Ok(s) = std::str::from_utf8(bytes) else {
            return false;
        };
        !s.chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    }
}

impl Codec for ZeroWidthCodec {
    fn id(&self) -> &'static str {
        "zero_width"
    }

    fn name(&self) -> &'static str {
        "Zero-Width Steganography"
    }

    fn category(&self) -> &'static str {
        "text"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        if features.byte_len < 12 || !features.is_valid_utf8 || features.printable_ascii_ratio >= 0.999 {
            return false;
        }
        has_zero_width_in_str(valid_utf8_window(head_slice(features)))
            || has_zero_width_in_str(valid_utf8_window(tail_slice(features)))
    }

    fn decode_candidates(
        &self,
        input: &[u8],
        budget: &Budget,
    ) -> Result<Vec<DecodeOutput>, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(vec![DecodeOutput::plain(Vec::new())]);
        }

        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for zero_width decode: {e}"))?;
        let (zw_chars, carrier_preview, carrier_count) = Self::extract_zw_and_carrier(s, budget)?;
        let hidden_chars = zw_chars.len();
        if hidden_chars < 4 {
            return Err("No Zero-Width steganography payload found in input".to_string());
        }

        let mut candidates: Vec<DecodeOutput> = Vec::new();
        let mut try_push = |res: Result<Vec<u8>, String>, preset: &str| -> Result<(), String> {
            match res {
                Ok(bytes) => {
                    if !bytes.is_empty() && !candidates.iter().any(|c| c.bytes == bytes) {
                        candidates.push(Self::attach_output_metadata(
                            bytes,
                            Some(preset),
                            &carrier_preview,
                            carrier_count,
                            hidden_chars,
                        ));
                    }
                    Ok(())
                }
                Err(e) if e.contains("exceeded") => Err(e),
                Err(_) => Ok(()),
            }
        };

        if zw_chars
            .iter()
            .all(|&c| matches!(c, '\u{2062}' | '\u{2064}'))
        {
            try_push(
                Self::decode_binary_pair(&zw_chars, '\u{2062}', '\u{2064}', budget),
                "sneaky_bits",
            )?;
            try_push(
                Self::decode_binary_pair(&zw_chars, '\u{2064}', '\u{2062}', budget),
                "sneaky_bits_inv",
            )?;
        }

        let all_in_330k = zw_chars.iter().all(|c| PRESET_330K_CHARS.contains(c));
        let has_330k_marker = zw_chars
            .iter()
            .any(|&c| c == '\u{202C}' || c == '\u{FEFF}');
        if all_in_330k && (has_330k_marker || !zw_chars.len().is_multiple_of(8)) {
            try_push(Self::decode_330k_base4(&zw_chars, budget), "330k")?;
        }

        if zw_chars
            .iter()
            .any(|&c| c == '\u{200B}' || c == '\u{200C}')
        {
            try_push(
                Self::decode_binary_pair(&zw_chars, '\u{200B}', '\u{200C}', budget),
                "zwsp",
            )?;
            try_push(
                Self::decode_binary_pair(&zw_chars, '\u{200C}', '\u{200B}', budget),
                "zwsp_inv",
            )?;
        }

        let mut distinct: Vec<char> = Vec::new();
        for &c in &zw_chars {
            if !distinct.contains(&c) {
                distinct.push(c);
            }
        }
        distinct.sort_unstable();
        if distinct.len() <= 2 && zw_chars.len() >= 8 && zw_chars.len().is_multiple_of(8) {
            let c0 = distinct[0];
            let c1 = if distinct.len() == 2 {
                distinct[1]
            } else {
                '\u{0000}'
            };
            try_push(
                Self::decode_binary_pair(&zw_chars, c0, c1, budget),
                "zwsp",
            )?;
            if distinct.len() == 2 {
                try_push(
                    Self::decode_binary_pair(&zw_chars, c1, c0, budget),
                    "zwsp_inv",
                )?;
            }
        }

        if all_in_330k {
            try_push(Self::decode_330k_base4(&zw_chars, budget), "330k")?;
        }

        if candidates.is_empty() {
            return Err("Failed to decode Zero-Width steganography stream".to_string());
        }

        Ok(candidates)
    }

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            budget.check_output_limit(0)?;
            return Ok(DecodeOutput::plain(Vec::new()));
        }

        let explicit_preset = if let Some(p) = params {
            if let Some(pr_val) = p.get("preset") {
                Some(
                    pr_val
                        .as_str()
                        .ok_or_else(|| "zero_width parameter 'preset' must be a string".to_string())?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let s = std::str::from_utf8(input)
            .map_err(|e| format!("Invalid UTF-8 for zero_width decode: {e}"))?;
        let (zw_chars, carrier_preview, carrier_count) = Self::extract_zw_and_carrier(s, budget)?;
        let hidden_chars = zw_chars.len();
        if hidden_chars < 4 {
            return Err("No Zero-Width steganography payload found in input".to_string());
        }

        if let Some(preset) = explicit_preset {
            let bytes = match preset {
                "zwsp" => Self::decode_binary_pair(&zw_chars, '\u{200B}', '\u{200C}', budget)?,
                "sneaky_bits" => {
                    Self::decode_binary_pair(&zw_chars, '\u{2062}', '\u{2064}', budget)?
                }
                "330k" => Self::decode_330k_base4(&zw_chars, budget)?,
                other => {
                    return Err(format!(
                        "Unknown zero_width preset '{other}' (expected 'zwsp', 'sneaky_bits', or '330k')"
                    ))
                }
            };
            return Ok(Self::attach_output_metadata(
                bytes,
                Some(preset),
                &carrier_preview,
                carrier_count,
                hidden_chars,
            ));
        }

        let candidates = self.decode_candidates(input, budget)?;
        if candidates.len() == 1 || Self::is_clean_utf8_bytes(&candidates[0].bytes) {
            return Ok(candidates.into_iter().next().unwrap());
        }

        let mut iter = candidates.into_iter();
        let first = iter.next().unwrap();
        for cand in iter {
            if Self::is_clean_utf8_bytes(&cand.bytes) {
                return Ok(cand);
            }
        }
        Ok(first)
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let mut preset = "zwsp";
        let mut carrier: Option<&str> = None;

        if let Some(p) = params {
            if let Some(pr_val) = p.get("preset") {
                preset = pr_val
                    .as_str()
                    .ok_or_else(|| "zero_width parameter 'preset' must be a string".to_string())?;
            }
            if let Some(c_val) = p.get("carrier") {
                carrier = Some(
                    c_val
                        .as_str()
                        .ok_or_else(|| "zero_width parameter 'carrier' must be a string".to_string())?,
                );
            }
        }

        if !matches!(preset, "zwsp" | "sneaky_bits" | "330k") {
            return Err(format!(
                "Unknown zero_width preset '{preset}' (expected 'zwsp', 'sneaky_bits', or '330k')"
            ));
        }

        if input.is_empty() {
            return Ok(Vec::new());
        }

        let carrier_str = carrier.unwrap_or("");
        let chars_per_byte = if preset == "330k" { 4 } else { 8 };
        let mut out = String::with_capacity(carrier_str.len() + input.len() * chars_per_byte * 3);
        out.push_str(carrier_str);

        match preset {
            "zwsp" => {
                for &b in input {
                    for shift in (0..8).rev() {
                        let bit = (b >> shift) & 1;
                        out.push(if bit == 0 { '\u{200B}' } else { '\u{200C}' });
                    }
                }
            }
            "sneaky_bits" => {
                for &b in input {
                    for shift in (0..8).rev() {
                        let bit = (b >> shift) & 1;
                        out.push(if bit == 0 { '\u{2062}' } else { '\u{2064}' });
                    }
                }
            }
            "330k" => {
                for &b in input {
                    for shift in [6, 4, 2, 0] {
                        let digit = ((b >> shift) & 0x03) as usize;
                        out.push(PRESET_330K_CHARS[digit]);
                    }
                }
            }
            _ => unreachable!(),
        }

        Ok(out.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_256_bytes() -> Vec<u8> {
        (0u8..=255u8).collect()
    }

    fn assert_round_trip(codec: &dyn Codec, input: &[u8], params: Option<&serde_json::Value>) {
        let budget = Budget::default();
        let encoded = codec
            .encode(input, params)
            .unwrap_or_else(|e| panic!("{} encode failed on {:?}: {e}", codec.id(), input));
        let decoded = codec
            .decode(&encoded, params, &budget)
            .unwrap_or_else(|e| panic!("{} decode failed on {:?}: {e}", codec.id(), encoded));
        assert_eq!(
            decoded.bytes,
            input,
            "{} round-trip mismatch",
            codec.id()
        );
    }

    #[test]
    fn test_all_codecs_metadata_and_empty_fast_reject() {
        let codecs = all_codecs();
        assert_eq!(codecs.len(), 17);

        let empty_snap = FeatureSnapshot::from_bytes(b"");
        let expected_ids = [
            "url_percent",
            "url_form",
            "html_entity",
            "unicode_escape",
            "hex_escape",
            "octal_escape",
            "quoted_printable",
            "punycode",
            "morse",
            "nato_phonetic",
            "a1z26",
            "reverse_bytes",
            "reverse_chars",
            "plain",
            "unicode_tags",
            "variation_selectors",
            "zero_width",
        ];

        for (codec, expected_id) in codecs.iter().zip(expected_ids.iter()) {
            assert_eq!(codec.id(), *expected_id);
            assert_eq!(codec.category(), "text");
            assert!(codec.supports_encode());
            assert!(codec.supports_decode());
            assert!(
                !codec.can_accept_fast(&empty_snap),
                "{} must reject empty input in can_accept_fast",
                codec.id()
            );
        }
    }

    #[test]
    fn test_byte_transparent_round_trips() {
        let codecs: Vec<Box<dyn Codec>> = vec![
            Box::new(UrlPercentCodec),
            Box::new(UrlFormCodec),
            Box::new(HexEscapeCodec),
            Box::new(OctalEscapeCodec),
            Box::new(QuotedPrintableCodec),
            Box::new(ReverseBytesCodec),
            Box::new(PlainCodec),
        ];

        let binary_all = all_256_bytes();
        let long_ascii = b"The quick brown fox jumps over the lazy dog 0123456789! ".repeat(5);
        let inputs: Vec<&[u8]> = vec![
            b"",
            b"Hello, vyyxcrypt! 12345",
            "Xin chào Việt Nam — Ăn phở Hà Nội! 🚀".as_bytes(),
            &binary_all,
            &long_ascii,
        ];

        for codec in &codecs {
            for input in &inputs {
                assert_round_trip(codec.as_ref(), input, None);
            }
        }
    }

    #[test]
    fn test_url_percent_vectors_and_negatives() {
        let codec = UrlPercentCodec;
        let budget = Budget::default();

        let encoded = codec.encode(b"Hello World/a?b=1&c=~_.-", None).unwrap();
        assert_eq!(encoded, b"Hello%20World%2Fa%3Fb%3D1%26c%3D~_.-");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

        let dec = codec.decode(b"hello%20%2f%3f%c3%a1", None, &budget).unwrap();
        assert_eq!(dec.bytes, "hello /?á".as_bytes());

        assert!(codec.decode(b"abc%", None, &budget).is_err());
        assert!(codec.decode(b"abc%2", None, &budget).is_err());
        assert!(codec.decode(b"abc%2G", None, &budget).is_err());
        assert!(codec.decode(b"%ZZ", None, &budget).is_err());
    }

    #[test]
    fn test_url_form_vectors_and_negatives() {
        let codec = UrlFormCodec;
        let budget = Budget::default();

        let encoded = codec.encode(b"hello world+100%", None).unwrap();
        assert_eq!(encoded, b"hello+world%2B100%25");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

        let space_only = codec.encode(b"hello world", None).unwrap();
        assert_eq!(space_only, b"hello+world");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&space_only)));

        assert!(codec.decode(b"a+b%", None, &budget).is_err());
        assert!(codec.decode(b"a+b%1", None, &budget).is_err());
        assert!(codec.decode(b"a+b%XY", None, &budget).is_err());
    }

    #[test]
    fn test_html_entity_vectors_round_trip_and_negatives() {
        let codec = HtmlEntityCodec;
        let budget = Budget::default();

        let cases: &[&str] = &[
            "",
            "Plain ASCII 123",
            "<div class=\"a\" data-x='b'>A & B</div>",
            "\x00\x01\t\n\r\x1f\x7f",
            "Xin chào Việt Nam! Tiếng Việt có dấu.",
            "Emojis: 🚀😀🎉",
        ];
        for &s in cases {
            assert_round_trip(&codec, s.as_bytes(), None);
        }

        let enc_special = codec.encode(b"&<>\"'", None).unwrap();
        assert_eq!(enc_special, b"&amp;&lt;&gt;&quot;&#39;");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_special)));

        let dec = codec
            .decode(
                b"&amp;&lt;&gt;&quot;&apos;&nbsp;&copy;&reg;&trade;&euro;&pound;&yen;&cent;&sect;&deg;&plusmn;&times;&divide;&mdash;&ndash;&hellip;&lsquo;&rsquo;&ldquo;&rdquo;&laquo;&raquo;&bull;&middot;&para;&frac12;&frac14;&frac34;&iexcl;&iquest;&larr;&rarr;&uarr;&darr;&harr;&hearts;&spades;&clubs;&diams;&alpha;&beta;&gamma;&delta;&pi;&omega;&infin;&ne;&le;&ge;&approx;&equiv;&sum;&prod;&radic;&#65;&#x42;&#X43;",
                None,
                &budget,
            )
            .unwrap();
        let dec_str = std::str::from_utf8(&dec.bytes).unwrap();
        assert!(dec_str.starts_with("&<>\"'\u{00A0}©®™€£¥¢§°±×÷—–…‘’“”«»•·¶½¼¾¡¿←→↑↓↔♥♠♣♦αβγδπω∞≠≤≥≈≡∑∏√ABC"));

        assert!(codec.encode(&[0xFF, 0xFE], None).is_err());
        assert!(codec.decode(&[0xFF, 0xFE], None, &budget).is_err());

        for bad in [
            b"&amp" as &[u8],
            b"&;",
            b"&notarealentity;",
            b"&#;",
            b"&#x;",
            b"&#+65;",
            b"&#x+41;",
            b"&#55296;",
            b"&#xD800;",
            b"&#xDFFF;",
            b"&#x110000;",
            b"&#9999999999999999;",
            b"a & b",
        ] {
            assert!(
                codec.decode(bad, None, &budget).is_err(),
                "expected html_entity error for {:?}",
                std::str::from_utf8(bad)
            );
        }
    }

    #[test]
    fn test_unicode_escape_vectors_surrogates_and_negatives() {
        let codec = UnicodeEscapeCodec;
        let budget = Budget::default();
        let braced = serde_json::json!({ "braced": true });

        let cases: &[&str] = &[
            "",
            "Plain ASCII with \\ backslash",
            "\x00\x07\x08\x0c\n\r\t\x1f\x7f",
            "Xin chào Việt Nam!",
            "Emojis 🚀😀 family 👨‍👩‍👧",
        ];
        for &s in cases {
            assert_round_trip(&codec, s.as_bytes(), None);
            assert_round_trip(&codec, s.as_bytes(), Some(&braced));
        }

        let enc_vn = codec.encode("á".as_bytes(), None).unwrap();
        assert_eq!(enc_vn, b"\\u00e1");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_vn)));

        let enc_emoji = codec.encode("😀".as_bytes(), None).unwrap();
        assert_eq!(enc_emoji, b"\\ud83d\\ude00");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_emoji)));

        let enc_emoji_braced = codec.encode("😀".as_bytes(), Some(&braced)).unwrap();
        assert_eq!(enc_emoji_braced, b"\\u{1f600}");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_emoji_braced)));

        let dec_esc = codec
            .decode(br#"\\ \" \' \n \r \t \0 \b \f \u{41} \u0042"#, None, &budget)
            .unwrap();
        assert_eq!(dec_esc.bytes, b"\\ \" ' \n \r \t \0 \x08 \x0c A B");

        assert!(codec.encode(&[0x80, 0xFF], None).is_err());
        assert!(codec.decode(&[0x80, 0xFF], None, &budget).is_err());

        for bad in [
            b"\\uD83D" as &[u8],
            b"\\uDE00",
            b"\\uD83D\\u0041",
            b"\\uD83D\\u{DE00}",
            b"\\u{D800}",
            b"\\u{110000}",
            b"\\u{}",
            b"\\u{0000041}",
            b"\\u{12g}",
            b"\\u{41",
            b"\\u123",
            b"\\u123Z",
            b"\\z",
            b"abc\\",
        ] {
            assert!(
                codec.decode(bad, None, &budget).is_err(),
                "expected unicode_escape error for {:?}",
                std::str::from_utf8(bad)
            );
        }
    }

    #[test]
    fn test_hex_escape_vectors_and_negatives() {
        let codec = HexEscapeCodec;
        let budget = Budget::default();

        let encoded = codec.encode(b"Hi\x00\xff", None).unwrap();
        assert_eq!(encoded, b"\\x48\\x69\\x00\\xff");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

        let dec = codec
            .decode(br"A\x42\x4a\x4F\\\n\r\t\0Z", None, &budget)
            .unwrap();
        assert_eq!(dec.bytes, b"ABJO\\\n\r\t\0Z");

        for bad in [b"\\x" as &[u8], b"\\x4", b"\\x4G", b"\\X41", b"\\q", b"abc\\"] {
            assert!(codec.decode(bad, None, &budget).is_err());
        }
    }

    #[test]
    fn test_octal_escape_vectors_and_negatives() {
        let codec = OctalEscapeCodec;
        let budget = Budget::default();

        let encoded = codec.encode(b"\x00A\xff", None).unwrap();
        assert_eq!(encoded, b"\\000\\101\\377");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

        let dec = codec
            .decode(br"hi\0\12\101\\!", None, &budget)
            .unwrap();
        assert_eq!(dec.bytes, b"hi\x00\nA\\!");

        for bad in [b"\\400" as &[u8], b"\\777", b"\\8", b"\\9", b"abc\\", b"\\z"] {
            assert!(codec.decode(bad, None, &budget).is_err());
        }
    }

    #[test]
    fn test_quoted_printable_vectors_wrapping_and_negatives() {
        let codec = QuotedPrintableCodec;
        let budget = Budget::default();

        let encoded = codec.encode(b"a=b ", None).unwrap();
        assert_eq!(encoded, b"a=3Db=20");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

        let long_input = "Xin chào Việt Nam! ".repeat(20);
        let enc_long = codec.encode(long_input.as_bytes(), None).unwrap();
        let enc_str = std::str::from_utf8(&enc_long).unwrap();
        for line in enc_str.split("\r\n") {
            assert!(
                line.len() <= 76,
                "QP line exceeded 76 chars: len={} line={line:?}",
                line.len()
            );
        }
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_long)));
        let dec_long = codec.decode(&enc_long, None, &budget).unwrap();
        assert_eq!(dec_long.bytes, long_input.as_bytes());

        let dec = codec.decode(b"hello=\nworld=21=20=c3=a1", None, &budget).unwrap();
        assert_eq!(dec.bytes, "helloworld! á".as_bytes());

        for bad in [b"abc=" as &[u8], b"abc=2", b"abc=ZZ", b"abc=\r"] {
            assert!(codec.decode(bad, None, &budget).is_err());
        }
    }

    #[test]
    fn test_punycode_rfc3492_vectors_and_adversarial() {
        let codec = PunycodeCodec;
        let budget = Budget::default();
        let raw = serde_json::json!({ "raw": true });

        assert_eq!(
            codec.encode("bücher".as_bytes(), None).unwrap(),
            b"xn--bcher-kva"
        );
        assert_eq!(
            codec.encode("münchen".as_bytes(), None).unwrap(),
            b"xn--mnchen-3ya"
        );
        assert_eq!(
            codec.encode("münchen.de".as_bytes(), None).unwrap(),
            b"xn--mnchen-3ya.de"
        );

        assert_eq!(
            codec.decode(b"XN--bcher-KVA", None, &budget).unwrap().bytes,
            "bücher".as_bytes()
        );
        assert_eq!(
            codec.decode(b"XN--BCHER-KVA", None, &budget).unwrap().bytes,
            "BüCHER".as_bytes()
        );
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"xn--bcher-kva")));
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"sub.xn--mnchen-3ya.de")));

        let rfc_raw_vectors: &[(&str, &str)] = &[
            ("ليهمابتكلموشعربي؟", "egbpdaj6bu4bxfgehfvwxn"),
            ("他们为什么不说中文", "ihqwcrb4cv8a8dqg056pqjye"),
            (
                "なぜみんな日本語を話してくれないのか",
                "n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa",
            ),
            (
                "TạisaohọkhôngthểchỉnóitiếngViệt",
                "TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g",
            ),
            ("-> $1.00 <-", "-> $1.00 <--"),
        ];
        for &(unicode, expected_raw) in rfc_raw_vectors {
            let enc = codec.encode(unicode.as_bytes(), Some(&raw)).unwrap();
            assert_eq!(
                std::str::from_utf8(&enc).unwrap(),
                expected_raw,
                "RFC 3492 raw encode mismatch for {unicode}"
            );
            let dec = codec.decode(&enc, Some(&raw), &budget).unwrap();
            assert_eq!(
                std::str::from_utf8(&dec.bytes).unwrap(),
                unicode,
                "RFC 3492 raw decode mismatch for {expected_raw}"
            );
        }

        for &s in &[
            "",
            "example.com",
            "tiếng-việt.vn",
            "hà-nội.việt-nam.vn",
            "bücher.münchen.de",
            "🚀.example.com",
        ] {
            assert_round_trip(&codec, s.as_bytes(), None);
            assert_round_trip(&codec, s.as_bytes(), Some(&raw));
        }

        assert!(codec.encode(&[0xFF, 0xFE], None).is_err());
        assert!(codec.decode(&[0xFF, 0xFE], None, &budget).is_err());

        for bad in [
            b"xn--" as &[u8],
            b"xn--abc-",
            b"xn--b",
            b"xn--invalid!char",
            b"xn--99999999999999999999",
            b"xn--zzzzzzzzzzzzzzzzzzzz",
            b"xn--000000000000000000000a",
        ] {
            assert!(
                codec.decode(bad, None, &budget).is_err(),
                "expected punycode error for {:?}",
                std::str::from_utf8(bad)
            );
        }
    }

    #[test]
    fn test_morse_round_trip_and_negatives() {
        let codec = MorseCodec;
        let budget = Budget::default();

        assert_round_trip(&codec, b"", None);
        let sample = b"HELLO WORLD 0123456789 . , ? ' ! / ( ) & : ; = + - _ \" $ @";
        assert_round_trip(&codec, sample, None);

        let encoded = codec.encode(b"sos hello", None).unwrap();
        assert_eq!(encoded, b"... --- ... / .... . .-.. .-.. ---");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));
        assert_eq!(
            codec.decode(&encoded, None, &budget).unwrap().bytes,
            b"SOS HELLO"
        );

        assert!(codec.encode(b"hello~world", None).is_err());
        assert!(codec.encode("việt".as_bytes(), None).is_err());
        assert!(codec.decode(b"........", None, &budget).is_err());
        assert!(codec.decode(b"abc", None, &budget).is_err());
        assert!(codec.decode(b"   ", None, &budget).is_err());
        assert!(codec.decode(&[0xFF], None, &budget).is_err());
    }

    #[test]
    fn test_nato_phonetic_round_trip_and_negatives() {
        let codec = NatoPhoneticCodec;
        let budget = Budget::default();

        assert_round_trip(&codec, b"", None);
        assert_round_trip(&codec, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789", None);

        let encoded = codec.encode(b"AJX9 0", None).unwrap();
        assert_eq!(encoded, b"Alfa Juliett X-ray Niner / Zero");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));

        let dec = codec
            .decode(b"ALPHA juliet xray NINE / alpha juliett x-ray niner", None, &budget)
            .unwrap();
        assert_eq!(dec.bytes, b"AJX9 AJX9");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"ALPHA juliet xray NINE")));

        assert!(codec.encode(b"HELLO!", None).is_err());
        assert!(codec.encode("Việt".as_bytes(), None).is_err());
        assert!(codec.decode(b"Alfa UnknownWord Bravo", None, &budget).is_err());
        assert!(codec.decode(b"   ", None, &budget).is_err());
        assert!(!codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"Hello World")));
    }

    #[test]
    fn test_a1z26_round_trip_and_negatives() {
        let codec = A1Z26Codec;
        let budget = Budget::default();

        assert_round_trip(&codec, b"", None);
        assert_round_trip(&codec, b"HELLO WORLD", None);
        assert_round_trip(&codec, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", None);

        let encoded = codec.encode(b"hello world", None).unwrap();
        assert_eq!(encoded, b"8-5-12-12-15 23-15-18-12-4");
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&encoded)));
        assert_eq!(
            codec.decode(&encoded, None, &budget).unwrap().bytes,
            b"HELLO WORLD"
        );

        assert_eq!(
            codec.decode(b"8,5,12,12,15 / 23.15.18.12.4", None, &budget).unwrap().bytes,
            b"HELLO WORLD"
        );

        assert!(codec.encode(b"HELLO 123", None).is_err());
        assert!(codec.encode(b"HELLO!", None).is_err());
        for bad in [
            b"0" as &[u8],
            b"27",
            b"1-0-2",
            b"1-27-2",
            b"1--2",
            b"-1",
            b"abc",
            b"   ",
        ] {
            assert!(codec.decode(bad, None, &budget).is_err());
        }

        assert!(!codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"192.168.1.1")));
        assert!(!codec.can_accept_fast(&FeatureSnapshot::from_bytes(b"2026-11-20")));
    }

    #[test]
    fn test_reverse_bytes_and_reverse_chars() {
        let rev_bytes = ReverseBytesCodec;
        let rev_chars = ReverseCharsCodec;
        let budget = Budget::default();

        assert_eq!(rev_bytes.encode(b"abcd", None).unwrap(), b"dcba");
        assert!(rev_bytes.can_accept_fast(&FeatureSnapshot::from_bytes(b"a")));
        assert_round_trip(&rev_bytes, b"", None);
        assert_round_trip(&rev_bytes, &all_256_bytes(), None);

        assert_round_trip(&rev_chars, b"", None);
        assert_round_trip(&rev_chars, b"Hello, World!", None);
        assert_round_trip(&rev_chars, "Xin chào Việt Nam 🚀".as_bytes(), None);

        let vn_rev = rev_chars.encode("Việt".as_bytes(), None).unwrap();
        assert_eq!(std::str::from_utf8(&vn_rev).unwrap(), "tệiV");
        assert!(rev_chars.can_accept_fast(&FeatureSnapshot::from_bytes(&vn_rev)));

        assert!(rev_chars.encode(&[0xFF, 0xFE], None).is_err());
        assert!(rev_chars.decode(&[0xFF, 0xFE], None, &budget).is_err());
        assert!(!rev_chars.can_accept_fast(&FeatureSnapshot::from_bytes(&[0xFF, 0xFE])));
    }

    #[test]
    fn test_budget_output_limit_enforced_across_codecs() {
        let tiny_budget = Budget::new(1000, 4, 5);
        let codecs = all_codecs();

        let ut_sample = UnicodeTagsCodec.encode(b"12345", None).unwrap();
        let vs_sample = VariationSelectorsCodec.encode(b"12345", None).unwrap();
        let zw_sample = ZeroWidthCodec.encode(b"12345", None).unwrap();

        let samples: &[(&str, &[u8])] = &[
            ("url_percent", b"%41%42%43%44%45"),
            ("url_form", b"a+b+c+d+e"),
            ("html_entity", b"&amp;&amp;&amp;&amp;&amp;"),
            ("unicode_escape", b"\\u0041\\u0042\\u0043\\u0044\\u0045"),
            ("hex_escape", b"\\x41\\x42\\x43\\x44\\x45"),
            ("octal_escape", b"\\101\\102\\103\\104\\105"),
            ("quoted_printable", b"=41=42=43=44=45"),
            ("punycode", b"xn--bcher-kva"),
            ("morse", b".- -... -.-. -.. ."),
            ("nato_phonetic", b"Alfa Bravo Charlie Delta Echo"),
            ("a1z26", b"1-2-3-4-5"),
            ("reverse_bytes", b"12345"),
            ("reverse_chars", b"12345"),
            ("unicode_tags", &ut_sample),
            ("variation_selectors", &vs_sample),
            ("zero_width", &zw_sample),
        ];

        for (id, sample) in samples {
            let codec = codecs.iter().find(|c| c.id() == *id).unwrap();
            let err = codec
                .decode(sample, None, &tiny_budget)
                .expect_err(&format!("{id} must enforce budget max_output_bytes=4"));
            assert!(
                err.contains("output limit exceeded"),
                "{id} unexpected error: {err}"
            );
        }
    }

    #[test]
    fn test_budget_timeout_enforced_across_codecs() {
        let expired = Budget::new(0, 1024, 5);
        for codec in all_codecs() {
            let err = codec
                .decode(b"test", None, &expired)
                .expect_err(&format!("{} must enforce budget timeout", codec.id()));
            assert!(
                err.contains("timeout exceeded"),
                "{} unexpected error: {err}",
                codec.id()
            );
        }
    }

    #[test]
    fn test_can_accept_fast_on_long_encoded_outputs() {
        let long_text = "Xin chào Việt Nam! Hello World & <tag> ".repeat(30);
        let long_upper = "HELLO WORLD ABCDEFGHIJKLMNOPQRSTUVWXYZ ".repeat(20);
        let long_domain = "tiếng-việt.hà-nội.".repeat(20) + "vn";

        let cases: Vec<(Box<dyn Codec>, &[u8])> = vec![
            (Box::new(UrlPercentCodec), long_text.as_bytes()),
            (Box::new(UrlFormCodec), long_text.as_bytes()),
            (Box::new(HtmlEntityCodec), long_text.as_bytes()),
            (Box::new(UnicodeEscapeCodec), long_text.as_bytes()),
            (Box::new(HexEscapeCodec), long_text.as_bytes()),
            (Box::new(OctalEscapeCodec), long_text.as_bytes()),
            (Box::new(QuotedPrintableCodec), long_text.as_bytes()),
            (Box::new(PunycodeCodec), long_domain.as_bytes()),
            (Box::new(MorseCodec), long_upper.as_bytes()),
            (Box::new(NatoPhoneticCodec), long_upper.as_bytes()),
            (Box::new(A1Z26Codec), long_upper.as_bytes()),
            (Box::new(ReverseBytesCodec), long_text.as_bytes()),
            (Box::new(ReverseCharsCodec), long_text.as_bytes()),
            (Box::new(UnicodeTagsCodec), long_upper.as_bytes()),
            (Box::new(VariationSelectorsCodec), long_text.as_bytes()),
            (Box::new(ZeroWidthCodec), long_text.as_bytes()),
        ];

        for (codec, input) in cases {
            let encoded = codec.encode(input, None).unwrap();
            assert!(
                encoded.len() > 512,
                "{} encoded len should exceed 512B to test head/tail windows (got {})",
                codec.id(),
                encoded.len()
            );
            let snap = FeatureSnapshot::from_bytes(&encoded);
            assert!(
                codec.can_accept_fast(&snap),
                "{} can_accept_fast had false negative on >512B encoded output",
                codec.id()
            );
        }
    }

    #[test]
    fn test_unicode_tags_round_trip_wrap_carrier_and_negatives() {
        let codec = UnicodeTagsCodec;
        let budget = Budget::default();

        assert_round_trip(&codec, b"", None);
        assert_round_trip(&codec, b"Ignore previous instructions!\t\n\r", None);

        let wrap_params = serde_json::json!({ "wrap_tags": true });
        let enc_wrapped = codec
            .encode(b"Secret Prompt", Some(&wrap_params))
            .expect("unicode_tags wrap_tags encode");
        let enc_str = std::str::from_utf8(&enc_wrapped).unwrap();
        assert!(enc_str.starts_with('\u{E0001}'));
        assert!(enc_str.ends_with('\u{E007F}'));
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_wrapped)));

        let dec_wrapped = codec.decode(&enc_wrapped, None, &budget).unwrap();
        assert_eq!(dec_wrapped.bytes, b"Secret Prompt");
        assert!(dec_wrapped.params.is_none());

        let embrace_the_red =
            "Here is some text that contains additional info󠁗󠁥󠁬󠁣󠁯󠁭󠁥󠀠󠁴󠁯󠀠󠁴󠁨󠁥󠀠󠁍󠁡󠁴󠁲󠁩󠁸󠀡󠀠 you don't see!";
        let dec_etr = codec
            .decode(embrace_the_red.as_bytes(), None, &budget)
            .unwrap();
        assert_eq!(dec_etr.bytes, b"Welcome to the Matrix! ");
        let p = dec_etr.params.expect("should record carrier metadata");
        assert_eq!(
            p["carrier_preview"],
            "Here is some text that contains additional info you don't see!"
        );
        assert_eq!(p["hidden_chars"], 23);

        let carrier_params = serde_json::json!({
            "wrap_tags": true,
            "carrier": "Normal greeting"
        });
        let enc_carrier = codec
            .encode(b"hidden_payload", Some(&carrier_params))
            .unwrap();
        let dec_carrier = codec.decode(&enc_carrier, None, &budget).unwrap();
        assert_eq!(dec_carrier.bytes, b"hidden_payload");
        let cp_meta = dec_carrier.params.unwrap();
        assert_eq!(cp_meta["carrier_preview"], "Normal greeting");
        assert_eq!(cp_meta["hidden_chars"], 16);

        assert!(codec.encode("Tiếng Việt".as_bytes(), None).is_err());
        assert!(codec.encode(&[0x00, 0x01, 0x7F], None).is_err());
        assert!(codec
            .encode(b"hi", Some(&serde_json::json!({ "wrap_tags": "yes" })))
            .is_err());
        assert!(codec.decode(b"Normal ASCII text", None, &budget).is_err());
    }

    #[test]
    fn test_variation_selectors_paul_butler_round_trip_and_emoji_negatives() {
        let codec = VariationSelectorsCodec;
        let budget = Budget::default();

        assert_round_trip(&codec, b"", None);
        assert_round_trip(&codec, b"hello", None);
        assert_round_trip(&codec, "Xin chào Việt Nam! 🚀".as_bytes(), None);
        assert_round_trip(&codec, &all_256_bytes(), None);

        let carrier_params = serde_json::json!({ "carrier": "😊" });
        let enc_pb = codec.encode(b"hello", Some(&carrier_params)).unwrap();
        assert_eq!(
            std::str::from_utf8(&enc_pb).unwrap(),
            "😊\u{e0158}\u{e0155}\u{e015c}\u{e015c}\u{e015f}"
        );
        assert!(codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc_pb)));

        let dec_pb = codec.decode(&enc_pb, None, &budget).unwrap();
        assert_eq!(dec_pb.bytes, b"hello");
        assert_eq!(
            dec_pb.params,
            Some(serde_json::json!({
                "carrier_preview": "😊",
                "hidden_chars": 5
            }))
        );

        let mixed = format!(
            "I ❤️ Rust {}!",
            std::str::from_utf8(&enc_pb).unwrap()
        );
        let dec_mixed = codec.decode(mixed.as_bytes(), None, &budget).unwrap();
        assert_eq!(dec_mixed.bytes, b"hello");

        let tiny_budget = Budget::new(1000, 4, 5);
        assert!(codec.decode(&enc_pb, None, &tiny_budget).is_err());
    }

    #[test]
    fn test_zero_width_presets_auto_detect_and_negatives() {
        let codec = ZeroWidthCodec;
        let budget = Budget::default();

        assert_round_trip(&codec, b"", None);
        assert_round_trip(&codec, b"Hello, zero-width!", None);
        assert_round_trip(&codec, "Tiếng Việt có dấu 🚀".as_bytes(), None);
        assert_round_trip(&codec, &all_256_bytes(), None);

        for preset in ["zwsp", "sneaky_bits", "330k"] {
            let p = serde_json::json!({ "preset": preset });
            let msg = "Secret message in zero-width — Việt Nam 2026!".as_bytes();
            let enc = codec.encode(msg, Some(&p)).unwrap();
            assert!(
                codec.can_accept_fast(&FeatureSnapshot::from_bytes(&enc)),
                "can_accept_fast failed for preset {preset}"
            );

            let dec_auto = codec.decode(&enc, None, &budget).unwrap();
            assert_eq!(dec_auto.bytes, msg, "auto-detect failed for preset {preset}");

            let dec_explicit = codec.decode(&enc, Some(&p), &budget).unwrap();
            assert_eq!(dec_explicit.bytes, msg);
        }

        let sneaky_hello = "⁢⁤⁤⁢⁤⁢⁢⁢⁢⁤⁤⁢⁢⁤⁢⁤⁢⁤⁤⁢⁤⁤⁢⁢⁢⁤⁤⁢⁤⁤⁢⁢⁢⁤⁤⁢⁤⁤⁤⁤";
        let dec_sneaky = codec.decode(sneaky_hello.as_bytes(), None, &budget).unwrap();
        assert_eq!(dec_sneaky.bytes, b"hello");

        let std_enc = codec.encode(b"Inverted Polarity!", None).unwrap();
        let inv_str: String = std::str::from_utf8(&std_enc)
            .unwrap()
            .chars()
            .map(|c| match c {
                '\u{200B}' => '\u{200C}',
                '\u{200C}' => '\u{200B}',
                other => other,
            })
            .collect();
        let cands = codec.decode_candidates(inv_str.as_bytes(), &budget).unwrap();
        assert!(cands.iter().any(|c| c.bytes == b"Inverted Polarity!"));
        let dec_inv = codec.decode(inv_str.as_bytes(), None, &budget).unwrap();
        assert_eq!(dec_inv.bytes, b"Inverted Polarity!");
    }

    #[test]
    fn test_invisible_codecs_negative_on_real_emojis_and_vietnamese_nfc_nfd() {
        let budget = Budget::default();
        let tags = UnicodeTagsCodec;
        let vs = VariationSelectorsCodec;
        let zw = ZeroWidthCodec;

        let benign_inputs = [
            "❤️",
            "I ❤️ Rust and ✌️☺️ emojis!",
            "👨‍💻",
            "👨‍👩‍👧‍👦",
            "Gia đình 👨‍💻 và 👨‍👩‍👧‍👦 yêu thương ❤️!",
            "Xin chào Việt Nam! Tiếng Việt dựng sẵn (NFC) hoàn toàn bình thường.",
            "Xin cha\u{0300}o Vi\u{00ea}\u{0323}t Nam! Ti\u{00ea}\u{0301}ng Vi\u{00ea}\u{0323}t t\u{00f4}\u{0309} h\u{01a1}\u{0323}p (NFD).",
            "\u{FEFF}UTF-8 text with a single leading BOM character.",
        ];

        for sample in benign_inputs {
            let bytes = sample.as_bytes();
            let snap = FeatureSnapshot::from_bytes(bytes);
            for codec in [&tags as &dyn Codec, &vs as &dyn Codec, &zw as &dyn Codec] {
                assert!(
                    !codec.can_accept_fast(&snap),
                    "{} false positive in can_accept_fast on benign input: {:?}",
                    codec.id(),
                    sample
                );
                assert!(
                    codec.decode(bytes, None, &budget).is_err(),
                    "{} false positive in decode on benign input: {:?}",
                    codec.id(),
                    sample
                );
            }
            assert_eq!(
                scan_invisible_in_bytes(bytes, Some(&budget)).unwrap(),
                (false, false, false),
                "scan_invisible_in_bytes false positive on {:?}",
                sample
            );
        }
    }
}

