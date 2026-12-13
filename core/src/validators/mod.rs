use base64::Engine;

use crate::features::FeatureSnapshot;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub is_clean_utf8: bool,
    pub is_json: bool,
    pub is_jwt: bool,
    pub is_url: bool,
    pub is_xml_html: bool,
    pub is_http_log: bool,
    pub is_email: bool,
    pub is_uuid: bool,
    pub is_ipv4: bool,
    pub is_ipv6: bool,
    pub is_mac_addr: bool,
    pub is_iso_timestamp: bool,
    pub is_file_path: bool,
    pub is_crypto_hash: bool,
    pub is_source_code: bool,
    pub magic: Option<String>,
}

impl ValidationReport {

    pub fn analyze(bytes: &[u8], features: &FeatureSnapshot) -> Self {
        if bytes.is_empty() {
            return Self::default();
        }

        let magic = detect_full_magic(bytes, features.dot_count);
        let is_binary_magic = matches!(
            magic.as_deref(),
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
        );

        let is_clean_utf8 = !is_binary_magic
            && features.is_valid_utf8
            && !has_disallowed_control_bytes(bytes);

        if !is_clean_utf8 {
            return Self {
                is_clean_utf8: false,
                magic,
                ..Self::default()
            };
        }

        let trimmed = bytes.trim_ascii();
        let is_json = validate_json_object_or_array(trimmed);
        let is_jwt = magic.as_deref() == Some("jwt") || validate_jwt(trimmed, features.dot_count);
        let is_url = validate_url(trimmed);
        let is_xml_html = validate_xml_html(trimmed);
        let is_http_log = validate_http_log(trimmed);
        let is_uuid = validate_uuid(trimmed);
        let is_ipv4 = validate_ipv4(trimmed);
        let is_ipv6 = !is_ipv4 && validate_ipv6(trimmed);
        let is_mac_addr = !is_ipv6 && validate_mac_address(trimmed);
        let is_iso_timestamp = validate_iso8601_timestamp(trimmed);
        let is_file_path = !is_url && validate_file_path(trimmed);
        let is_crypto_hash = validate_crypto_hash_or_ssh(trimmed, features);
        let is_source_code = !is_json && !is_xml_html && validate_source_code(trimmed);

        let effective_magic = if is_jwt && magic.is_none() {
            Some("jwt".to_string())
        } else {
            magic
        };

        Self {
            is_clean_utf8,
            is_json,
            is_jwt,
            is_url,
            is_xml_html,
            is_http_log,
            is_email: !is_url && !is_crypto_hash && validate_email(trimmed),
            is_uuid,
            is_ipv4,
            is_ipv6,
            is_mac_addr,
            is_iso_timestamp,
            is_file_path,
            is_crypto_hash,
            is_source_code,
            magic: effective_magic,
        }
    }

    pub fn is_terminal_binary_magic(&self) -> bool {
        matches!(
            self.magic.as_deref(),
            Some(
                "png"
                    | "jpeg"
                    | "gif"
                    | "webp"
                    | "pdf"
                    | "zip"
                    | "elf"
                    | "macho"
                    | "pe"
                    | "sqlite"
            )
        )
    }

    pub fn is_compression_magic(&self) -> bool {
        matches!(self.magic.as_deref(), Some("gzip" | "zlib"))
    }

    pub fn is_terminal_structure(&self) -> bool {
        self.is_json
            || self.is_jwt
            || self.is_url
            || self.is_xml_html
            || self.is_http_log
            || self.is_uuid
            || self.is_email
            || self.is_ipv4
            || self.is_ipv6
            || self.is_mac_addr
            || self.is_iso_timestamp
            || self.is_file_path
            || self.is_crypto_hash
            || self.is_source_code
            || self.is_terminal_binary_magic()
    }
}

pub fn has_disallowed_control_bytes(bytes: &[u8]) -> bool {
    for &b in bytes {
        if b == 0x00 || b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) {
            return true;
        }
    }
    false
}

fn detect_full_magic(bytes: &[u8], dot_count: usize) -> Option<String> {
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
    } else if bytes.len() >= 64
        && bytes.starts_with(b"MZ")
        && bytes[2..16].contains(&0x00)
    {
        Some("pe".to_string())
    } else if is_likely_zlib_stream(bytes) {
        Some("zlib".to_string())
    } else if bytes.starts_with(b"eyJ") && validate_jwt(bytes.trim_ascii(), dot_count) {
        Some("jwt".to_string())
    } else if bytes.starts_with(b"-----BEGIN ") {
        Some("pem".to_string())
    } else {
        None
    }
}

fn is_likely_zlib_stream(bytes: &[u8]) -> bool {
    if bytes.len() < 6 {
        return false;
    }
    let cmf = bytes[0];
    let flg = bytes[1];
    if cmf != 0x78 || !matches!(flg, 0x01 | 0x5e | 0x9c | 0xda) {
        return false;
    }
    let check = (u16::from(cmf) << 8) | u16::from(flg);
    if !check.is_multiple_of(31) {
        return false;
    }

    has_disallowed_control_bytes(bytes) || std::str::from_utf8(bytes).is_err()
}

fn validate_json_object_or_array(trimmed: &[u8]) -> bool {
    if trimmed.len() < 2 {
        return false;
    }
    let is_obj = trimmed.starts_with(b"{") && trimmed.ends_with(b"}");
    let is_arr = trimmed.starts_with(b"[") && trimmed.ends_with(b"]");
    if !is_obj && !is_arr {
        return false;
    }
    match serde_json::from_slice::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Object(map)) => !map.is_empty(),
        Ok(serde_json::Value::Array(arr)) => !arr.is_empty(),
        _ => false,
    }
}

fn decode_b64_flexible(part: &[u8]) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(part))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(part))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(part))
        .ok()
}

fn validate_jwt(trimmed: &[u8], dot_count: usize) -> bool {
    if dot_count < 2 || !trimmed.starts_with(b"eyJ") {
        return false;
    }
    let mut parts = trimmed.split(|&b| b == b'.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header.len() < 4 || payload.len() < 4 || sig.is_empty() {
        return false;
    }
    let is_b64_token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'=');
    if !header.iter().all(|&b| is_b64_token(b))
        || !payload.iter().all(|&b| is_b64_token(b))
        || !sig.iter().all(|&b| is_b64_token(b))
    {
        return false;
    }
    let Some(h_bytes) = decode_b64_flexible(header) else {
        return false;
    };
    let Some(p_bytes) = decode_b64_flexible(payload) else {
        return false;
    };
    let Ok(serde_json::Value::Object(h_obj)) = serde_json::from_slice(&h_bytes) else {
        return false;
    };
    let Ok(serde_json::Value::Object(p_obj)) = serde_json::from_slice(&p_bytes) else {
        return false;
    };
    (h_obj.contains_key("alg") || h_obj.contains_key("typ")) && !p_obj.is_empty()
}

fn validate_url(trimmed: &[u8]) -> bool {
    let rest = if let Some(r) = trimmed.strip_prefix(b"https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix(b"http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix(b"ftp://") {
        r
    } else {
        return false;
    };

    if rest.len() < 4 || rest.iter().any(|&b| b.is_ascii_whitespace() || !b.is_ascii_graphic()) {
        return false;
    }

    let host_end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#' | b':'))
        .unwrap_or(rest.len());
    let host = &rest[..host_end];
    if host.len() < 3 || !host.contains(&b'.') || host.starts_with(b".") || host.ends_with(b".") {
        return false;
    }
    host.iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn validate_xml_html(trimmed: &[u8]) -> bool {
    if trimmed.len() < 7 || !trimmed.starts_with(b"<") || !trimmed.ends_with(b">") {
        return false;
    }
    if trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<!DOCTYPE")
        || trimmed.starts_with(b"<!doctype")
        || trimmed.starts_with(b"<html")
        || trimmed.starts_with(b"<HTML")
        || trimmed.starts_with(b"<svg")
    {
        return true;
    }
    trimmed.windows(2).any(|w| w == b"</")
}

fn validate_http_log(trimmed: &[u8]) -> bool {

    let Some(space_idx) = trimmed.iter().position(|&b| b == b' ') else {
        return false;
    };
    if !validate_ipv4_bare(&trimmed[..space_idx]) {
        return false;
    }
    trimmed.windows(4).any(|w| w == b" - [")
        && (trimmed.windows(6).any(|w| w == b"\"GET /")
            || trimmed.windows(7).any(|w| w == b"\"POST /")
            || trimmed.windows(7).any(|w| w == b" HTTP/1"))
}

fn validate_uuid(trimmed: &[u8]) -> bool {
    if trimmed.len() != 36 {
        return false;
    }
    for (i, &b) in trimmed.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn validate_ipv4_bare(trimmed: &[u8]) -> bool {
    if trimmed.len() < 7 || trimmed.len() > 15 {
        return false;
    }
    let mut octets = 0usize;
    for part in trimmed.split(|&b| b == b'.') {
        if part.is_empty() || part.len() > 3 || !part.iter().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(s) = std::str::from_utf8(part) else {
            return false;
        };
        let Ok(_val) = s.parse::<u8>() else {
            return false;
        };
        octets += 1;
    }
    octets == 4
}

fn validate_ipv4(trimmed: &[u8]) -> bool {
    if trimmed.len() < 7 || trimmed.iter().any(|&b| b.is_ascii_whitespace() || !b.is_ascii_graphic()) {
        return false;
    }
    if validate_ipv4_bare(trimmed) {
        return true;
    }

    let host_end = trimmed
        .iter()
        .position(|&b| b == b':' || b == b'/')
        .unwrap_or(trimmed.len());
    if host_end == trimmed.len() || !validate_ipv4_bare(&trimmed[..host_end]) {
        return false;
    }
    let mut rest = &trimmed[host_end..];
    if let Some(after_colon) = rest.strip_prefix(b":") {
        let port_end = after_colon
            .iter()
            .position(|&b| b == b'/' || b == b'?' || b == b'#')
            .unwrap_or(after_colon.len());
        let port_bytes = &after_colon[..port_end];
        if port_bytes.is_empty() || port_bytes.len() > 5 || !port_bytes.iter().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(port_str) = std::str::from_utf8(port_bytes) else {
            return false;
        };
        if !matches!(port_str.parse::<u16>(), Ok(1..=65535)) {
            return false;
        }
        rest = &after_colon[port_end..];
    }
    if rest.is_empty() {
        return true;
    }
    rest.starts_with(b"/")
}

fn validate_email(trimmed: &[u8]) -> bool {
    if trimmed.len() < 6
        || trimmed.len() > 254
        || trimmed.iter().any(|&b| b.is_ascii_whitespace())
    {
        return false;
    }
    let Some(at_pos) = trimmed.iter().position(|&b| b == b'@') else {
        return false;
    };
    if at_pos == 0 || at_pos + 3 >= trimmed.len() {
        return false;
    }
    let local = &trimmed[..at_pos];
    let domain = &trimmed[at_pos + 1..];
    if domain.contains(&b'@')
        || !domain.contains(&b'.')
        || domain.starts_with(b".")
        || domain.ends_with(b".")
    {
        return false;
    }
    local
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && domain
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn validate_ipv6_bare(s: &[u8]) -> bool {
    if s.len() < 3 || s.len() > 45 || s.iter().any(|&b| b.is_ascii_whitespace()) {
        return false;
    }

    let addr = match s.iter().position(|&b| b == b'%') {
        Some(idx) => {
            let zone = &s[idx + 1..];
            if zone.is_empty() || !zone.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
                return false;
            }
            &s[..idx]
        }
        None => s,
    };

    let colon_count = addr.iter().filter(|&&b| b == b':').count();
    if !(2..=7).contains(&colon_count) {
        return false;
    }
    if addr.windows(3).any(|w| w == b":::") {
        return false;
    }
    let double_colon_count = addr.windows(2).filter(|w| *w == b"::").count();
    if double_colon_count > 1 {
        return false;
    }
    if (addr.starts_with(b":") && !addr.starts_with(b"::"))
        || (addr.ends_with(b":") && !addr.ends_with(b"::"))
    {
        return false;
    }

    let mut groups = 0usize;
    let mut has_non_pair_group = false;
    for part in addr.split(|&b| b == b':') {
        if part.is_empty() {
            continue;
        }
        if part.len() > 4 || !part.iter().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        if part.len() != 2 {
            has_non_pair_group = true;
        }
        groups += 1;
    }

    if double_colon_count == 1 {
        (1..=7).contains(&groups)
    } else {

        groups == 8 && has_non_pair_group
    }
}

fn validate_ipv6(trimmed: &[u8]) -> bool {
    if trimmed.len() < 3
        || trimmed
            .iter()
            .any(|&b| b.is_ascii_whitespace() || !b.is_ascii_graphic())
    {
        return false;
    }

    if let Some(after_open) = trimmed.strip_prefix(b"[") {
        let Some(close_pos) = after_open.iter().position(|&b| b == b']') else {
            return false;
        };
        let host = &after_open[..close_pos];
        if !validate_ipv6_bare(host) {
            return false;
        }
        let mut rest = &after_open[close_pos + 1..];
        if let Some(after_colon) = rest.strip_prefix(b":") {
            let port_end = after_colon
                .iter()
                .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                .unwrap_or(after_colon.len());
            let port_bytes = &after_colon[..port_end];
            if port_bytes.is_empty()
                || port_bytes.len() > 5
                || !port_bytes.iter().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            let Ok(port_str) = std::str::from_utf8(port_bytes) else {
                return false;
            };
            if !matches!(port_str.parse::<u16>(), Ok(1..=65535)) {
                return false;
            }
            rest = &after_colon[port_end..];
        }
        return rest.is_empty() || rest.starts_with(b"/");
    }

    validate_ipv6_bare(trimmed)
}

pub fn validate_mac_address(trimmed: &[u8]) -> bool {
    if trimmed.len() != 17 || !trimmed.iter().any(|b| b.is_ascii_digit()) {
        return false;
    }
    let sep = trimmed[2];
    if !matches!(sep, b':' | b'-') {
        return false;
    }
    let mut non_printable_bytes = 0usize;
    for i in 0..6 {
        let base = i * 3;
        if i > 0 && trimmed[base - 1] != sep {
            return false;
        }
        let hi = match trimmed[base] {
            b'0'..=b'9' => trimmed[base] - b'0',
            b'a'..=b'f' => trimmed[base] - b'a' + 10,
            b'A'..=b'F' => trimmed[base] - b'A' + 10,
            _ => return false,
        };
        let lo = match trimmed[base + 1] {
            b'0'..=b'9' => trimmed[base + 1] - b'0',
            b'a'..=b'f' => trimmed[base + 1] - b'a' + 10,
            b'A'..=b'F' => trimmed[base + 1] - b'A' + 10,
            _ => return false,
        };
        let val = (hi << 4) | lo;
        if !(0x20..=0x7e).contains(&val) {
            non_printable_bytes += 1;
        }
    }
    non_printable_bytes >= 1
}

fn validate_iso8601_timestamp(trimmed: &[u8]) -> bool {
    if trimmed.len() < 19 || trimmed.len() > 40 {
        return false;
    }

    let is_d = |idx: usize| trimmed[idx].is_ascii_digit();
    if !(is_d(0)
        && is_d(1)
        && is_d(2)
        && is_d(3)
        && trimmed[4] == b'-'
        && is_d(5)
        && is_d(6)
        && trimmed[7] == b'-'
        && is_d(8)
        && is_d(9)
        && matches!(trimmed[10], b'T' | b't' | b' ')
        && is_d(11)
        && is_d(12)
        && trimmed[13] == b':'
        && is_d(14)
        && is_d(15)
        && trimmed[16] == b':'
        && is_d(17)
        && is_d(18))
    {
        return false;
    }

    let month = (trimmed[5] - b'0') * 10 + (trimmed[6] - b'0');
    let day = (trimmed[8] - b'0') * 10 + (trimmed[9] - b'0');
    let hour = (trimmed[11] - b'0') * 10 + (trimmed[12] - b'0');
    let min = (trimmed[14] - b'0') * 10 + (trimmed[15] - b'0');
    let sec = (trimmed[17] - b'0') * 10 + (trimmed[18] - b'0');
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return false;
    }

    let mut rest = &trimmed[19..];
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac_len = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
        rest = &after_dot[frac_len..];
    }

    if rest.is_empty() || rest == b"Z" || rest == b"z" {
        return true;
    }
    if matches!(rest[0], b'+' | b'-') {
        let tz = &rest[1..];
        if tz.len() == 5 && tz[2] == b':' {
            return tz[0].is_ascii_digit()
                && tz[1].is_ascii_digit()
                && tz[3].is_ascii_digit()
                && tz[4].is_ascii_digit();
        }
        if tz.len() == 4 || tz.len() == 2 {
            return tz.iter().all(|b| b.is_ascii_digit());
        }
    }
    false
}

fn validate_file_path(trimmed: &[u8]) -> bool {
    if trimmed.len() < 6
        || trimmed.len() > 512
        || trimmed
            .iter()
            .any(|&b| b.is_ascii_whitespace() || !b.is_ascii_graphic())
    {
        return false;
    }

    if trimmed.len() >= 6
        && trimmed[0].is_ascii_alphabetic()
        && trimmed[1] == b':'
        && trimmed[2] == b'\\'
        && trimmed[3..].contains(&b'\\')
        && trimmed[2..].iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'\\' | b'/' | b'.' | b'_' | b'-')
        })
    {
        return true;
    }

    let is_posix_start = trimmed.starts_with(b"/")
        || trimmed.starts_with(b"./")
        || trimmed.starts_with(b"../")
        || trimmed.starts_with(b"~/");
    if !is_posix_start || trimmed.ends_with(b"=") {
        return false;
    }

    let slash_count = trimmed.iter().filter(|&&b| b == b'/').count();
    if slash_count < 2 {
        return false;
    }

    if !trimmed
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~'))
    {
        return false;
    }

    let mut non_empty_segs = 0usize;
    let mut all_clean_path_segs = true;
    let mut has_known_dir_or_ext = false;

    for seg in trimmed.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." || seg == b"~" {
            continue;
        }
        non_empty_segs += 1;

        let has_upper = seg.iter().any(|b| b.is_ascii_uppercase());
        let has_lower = seg.iter().any(|b| b.is_ascii_lowercase());
        if has_upper
            && has_lower
            && !seg.contains(&b'.')
            && !seg.contains(&b'_')
            && !seg.contains(&b'-')
        {
            all_clean_path_segs = false;
        }

        let is_known_dir = matches!(
            seg,
            b"var"
                | b"log"
                | b"usr"
                | b"local"
                | b"bin"
                | b"sbin"
                | b"etc"
                | b"home"
                | b"root"
                | b"opt"
                | b"tmp"
                | b"srv"
                | b"dev"
                | b"proc"
                | b"sys"
                | b"lib"
                | b"lib64"
                | b"run"
                | b"mnt"
                | b"media"
                | b"boot"
                | b"Users"
                | b"Applications"
                | b"Library"
                | b"System"
                | b"Volumes"
                | b"core"
                | b"src"
                | b"apps"
                | b"docs"
                | b"bench"
                | b"scripts"
                | b"ffi"
                | b"cli"
                | b"wasm"
                | b"target"
        );
        if is_known_dir {
            has_known_dir_or_ext = true;
        }

        if let Some(dot_pos) = seg.iter().rposition(|&b| b == b'.') {
            let ext = &seg[dot_pos + 1..];
            if matches!(
                ext,
                b"json"
                    | b"jsonl"
                    | b"log"
                    | b"txt"
                    | b"md"
                    | b"rs"
                    | b"py"
                    | b"js"
                    | b"mjs"
                    | b"ts"
                    | b"toml"
                    | b"yaml"
                    | b"yml"
                    | b"xml"
                    | b"html"
                    | b"css"
                    | b"sh"
                    | b"conf"
                    | b"cfg"
                    | b"ini"
                    | b"c"
                    | b"h"
                    | b"cpp"
                    | b"swift"
                    | b"wasm"
                    | b"vxc"
                    | b"sql"
                    | b"db"
                    | b"pem"
                    | b"crt"
                    | b"key"
                    | b"tar"
                    | b"gz"
                    | b"zip"
                    | b"so"
                    | b"dylib"
                    | b"dll"
                    | b"exe"
            ) {
                has_known_dir_or_ext = true;
            }
        }

        let alpha_count = seg.iter().filter(|b| b.is_ascii_alphabetic()).count();
        let has_vowel = seg.iter().any(|b| {
            matches!(
                b.to_ascii_lowercase(),
                b'a' | b'e' | b'i' | b'o' | b'u' | b'y'
            )
        });
        if alpha_count >= 3 && !has_vowel && !is_known_dir {
            all_clean_path_segs = false;
        }
    }

    non_empty_segs >= 2 && all_clean_path_segs && has_known_dir_or_ext
}

fn validate_crypto_hash_or_ssh(trimmed: &[u8], features: &FeatureSnapshot) -> bool {
    if trimmed.len() < 16 {
        return false;
    }

    if (59..=61).contains(&trimmed.len())
        && (trimmed.starts_with(b"$2a$")
            || trimmed.starts_with(b"$2b$")
            || trimmed.starts_with(b"$2y$")
            || trimmed.starts_with(b"$2x$"))
        && trimmed[4].is_ascii_digit()
        && trimmed[5].is_ascii_digit()
        && trimmed[6] == b'$'
        && trimmed[7..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/'))
    {
        return true;
    }

    if (trimmed.starts_with(b"$argon2i$")
        || trimmed.starts_with(b"$argon2d$")
        || trimmed.starts_with(b"$argon2id$")
        || trimmed.starts_with(b"$scrypt$")
        || trimmed.starts_with(b"$pbkdf2")
        || trimmed.starts_with(b"$1$")
        || trimmed.starts_with(b"$5$")
        || trimmed.starts_with(b"$6$")
        || trimmed.starts_with(b"$y$"))
        && !trimmed.iter().any(|b| b.is_ascii_whitespace())
        && trimmed.iter().filter(|&&b| b == b'$').count() >= 3
    {
        return true;
    }

    if let Some(rest) = trimmed.strip_prefix(b"SHA256:") {
        let token_end = rest
            .iter()
            .position(|b| b.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let b64_part = &rest[..token_end];
        if (32..=64).contains(&b64_part.len())
            && b64_part
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return true;
        }
    }
    if (trimmed.starts_with(b"ssh-ed25519 ")
        || trimmed.starts_with(b"ssh-rsa ")
        || trimmed.starts_with(b"ecdsa-sha2-")
        || trimmed.starts_with(b"sk-ssh-ed25519@openssh.com "))
        && trimmed.windows(5).any(|w| w == b" AAAA")
    {
        return true;
    }

    if matches!(trimmed.len(), 32 | 40 | 56 | 64 | 96 | 128)
        && features.shannon_entropy >= 3.30
        && trimmed.iter().all(|b| b.is_ascii_hexdigit())
    {
        let has_upper = trimmed.iter().any(|b| b.is_ascii_uppercase());
        let has_lower = trimmed.iter().any(|b| b.is_ascii_lowercase());
        let digits = trimmed.iter().filter(|b| b.is_ascii_digit()).count();
        let letters = trimmed.len() - digits;

        if has_upper != has_lower && digits >= 4 && letters >= 4 {
            let byte_len = trimmed.len() / 2;
            let mut raw = Vec::with_capacity(byte_len);
            for pair in trimmed.chunks_exact(2) {
                let hi = match pair[0] {
                    b'0'..=b'9' => pair[0] - b'0',
                    b'a'..=b'f' => pair[0] - b'a' + 10,
                    b'A'..=b'F' => pair[0] - b'A' + 10,
                    _ => return false,
                };
                let lo = match pair[1] {
                    b'0'..=b'9' => pair[1] - b'0',
                    b'a'..=b'f' => pair[1] - b'a' + 10,
                    b'A'..=b'F' => pair[1] - b'A' + 10,
                    _ => return false,
                };
                raw.push((hi << 4) | lo);
            }

            let is_utf8 =
                std::str::from_utf8(&raw).is_ok() && !has_disallowed_control_bytes(&raw);
            if is_utf8 || detect_full_magic(&raw, 0).is_some() {
                return false;
            }

            let high_bit_count = raw.iter().filter(|&&b| b >= 0x80).count();

            if high_bit_count < 2 || high_bit_count + 2 > raw.len() {
                return false;
            }
            if crate::codecs::classic::is_likely_xor_binary(&raw) {
                return false;
            }
            return true;
        }
    }

    false
}

fn validate_source_code(trimmed: &[u8]) -> bool {
    if trimmed.len() < 16 || !trimmed.contains(&b' ') {
        return false;
    }
    let Ok(s) = std::str::from_utf8(trimmed) else {
        return false;
    };

    let is_rust = (s.starts_with("pub fn ")
        || s.starts_with("fn ")
        || s.starts_with("pub async fn ")
        || s.starts_with("async fn ")
        || s.starts_with("pub struct ")
        || s.starts_with("pub enum ")
        || s.starts_with("impl ")
        || s.starts_with("let mut ")
        || s.starts_with("pub const "))
        && ((s.contains('(') && s.contains(')')) || (s.contains('{') && s.contains('}')))
        && (s.contains("->")
            || s.contains(": ")
            || s.contains("&[")
            || s.contains("&str")
            || s.contains(" = "));

    if is_rust {
        return true;
    }

    let is_python = (s.starts_with("def ")
        || s.starts_with("async def ")
        || s.starts_with("class ")
        || s.starts_with("from ")
        || s.starts_with("import "))
        && ((s.contains('(') && s.contains(')') && s.contains(':'))
            || (s.contains(" import ") && s.contains('.')))
        && (s.contains("return ")
            || s.contains("->")
            || s.contains("self")
            || s.contains(" for ")
            || s.contains(" in "));

    if is_python {
        return true;
    }

    (s.starts_with("export const ")
        || s.starts_with("export function ")
        || s.starts_with("export async function ")
        || s.starts_with("const ")
        || s.starts_with("let ")
        || s.starts_with("function ")
        || s.starts_with("async function "))
        && s.contains('(')
        && s.contains(')')
        && (s.contains("=>")
            || s.contains("return ")
            || s.contains("await ")
            || (s.contains('{') && s.contains('}')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze_slice(input: &[u8]) -> ValidationReport {
        let snap = FeatureSnapshot::from_bytes(input);
        ValidationReport::analyze(input, &snap)
    }

    #[test]
    fn test_validate_json_and_jwt() {
        let json = br#"{"env": "cal", "user_id": 1848, "roles": ["admin"]}"#;
        let rep = analyze_slice(json);
        assert!(rep.is_clean_utf8);
        assert!(rep.is_json);
        assert!(rep.is_terminal_structure());

        let jwt = b"eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJzdWIiOiAidXNlcl9jYWxfMDA4MTMiLCAiaXNzIjogImh0dHBzOi8vYXV0aC5jYWwudnhjLmlvIn0.c2lnX2NhbF84MTM";
        let rep_jwt = analyze_slice(jwt);
        assert!(rep_jwt.is_clean_utf8);
        assert!(rep_jwt.is_jwt);
        assert_eq!(rep_jwt.magic.as_deref(), Some("jwt"));
        assert!(rep_jwt.is_terminal_structure());
    }

    #[test]
    fn test_validate_url_log_xml_uuid_ipv4_email() {
        let url = b"https://api.cal.vyyxcrypt.io/v1/search?q=m%C3%A3%20h%C3%B3a&limit=50";
        let rep_url = analyze_slice(url);
        assert!(rep_url.is_url);
        assert!(rep_url.is_terminal_structure());

        let log = br#"10.1.245.236 - - [20/Nov/2026:22:35:00 +0700] "GET /api/v1/cal/resource_995 HTTP/1.1" 200 4523 "-" "vxc-agent/cal""#;
        let rep_log = analyze_slice(log);
        assert!(rep_log.is_http_log);
        assert!(rep_log.is_terminal_structure());

        let xml = b"<?xml version=\"1.0\"?><root><item>vxc</item></root>";
        assert!(analyze_slice(xml).is_xml_html);

        let uuid = b"550e8400-e29b-41d4-a716-446655440000";
        assert!(analyze_slice(uuid).is_uuid);

        let ip = b"192.168.1.254";
        assert!(analyze_slice(ip).is_ipv4);

        let email = b"security@vyyxcrypt.io";
        assert!(analyze_slice(email).is_email);
    }

    #[test]
    fn test_validate_magic_bytes() {
        assert_eq!(
            analyze_slice(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").magic.as_deref(),
            Some("png")
        );
        assert_eq!(
            analyze_slice(b"\xff\xd8\xff\xe0\x00\x10JFIF").magic.as_deref(),
            Some("jpeg")
        );
        assert_eq!(
            analyze_slice(b"GIF89a\x20\x00\x20\x00").magic.as_deref(),
            Some("gif")
        );
        assert_eq!(
            analyze_slice(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3").magic.as_deref(),
            Some("pdf")
        );
        assert_eq!(
            analyze_slice(b"PK\x03\x04\x14\x00\x00\x00").magic.as_deref(),
            Some("zip")
        );
        assert_eq!(
            analyze_slice(b"\x7fELF\x02\x01\x01\x00").magic.as_deref(),
            Some("elf")
        );
        assert_eq!(
            analyze_slice(b"SQLite format 3\x00\x10\x00").magic.as_deref(),
            Some("sqlite")
        );
        assert_eq!(
            analyze_slice(b"\x1f\x8b\x08\x00\x00\x00\x00\x00").magic.as_deref(),
            Some("gzip")
        );
    }

    #[test]
    fn test_validate_structured_plain_invariants() {

        assert!(analyze_slice(b"[2001:db8:85a3::8a2e:370:7334]:8443/oauth2/token").is_ipv6);
        assert!(analyze_slice(b"fe80::1ff:fe23:4567:890a").is_ipv6);

        assert!(analyze_slice(b"00:1B:63:84:45:E6").is_mac_addr);
        assert!(!analyze_slice(b"DE:AD:BE:EF:CA:FE").is_mac_addr);

        assert!(analyze_slice(b"2026-11-21T18:42:39.847120+07:00").is_iso_timestamp);

        assert!(analyze_slice(b"/var/log/vyyxcrypt/audit_2026_11_21_release.jsonl").is_file_path);
        assert!(!analyze_slice(b"/i2/inhyg/frperg").is_file_path);

        assert!(
            analyze_slice(b"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
                .is_crypto_hash
        );
        assert!(
            analyze_slice(b"$2b$12$KIX9p9t1r8W8y5mY6qV2uO7G8kL1mN3pQ5rS7tU9vW1xY3zA5bC7e")
                .is_crypto_hash
        );
        assert!(
            analyze_slice(b"SHA256:mK9xR4vL2pQ8wN5tY7jF1hG3dS6aZ0cV9bN2mK4lP8q ops@vyyxcrypt.dev")
                .is_crypto_hash
        );

        assert!(
            analyze_slice(
                b"pub fn is_valid_token(slice: &[u8]) -> bool { !slice.is_empty() && slice.len() <= 4096 }"
            )
            .is_source_code
        );
    }
}
