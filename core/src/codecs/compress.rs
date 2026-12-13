use std::io::Write;

use flate2::bufread::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use flate2::Compression;

use crate::budget::Budget;
use crate::codecs::{Codec, DecodeOutput};
use crate::features::FeatureSnapshot;

fn parse_compression_level(params: Option<&serde_json::Value>) -> Result<Compression, String> {
    let Some(val) = params else {
        return Ok(Compression::default());
    };
    if val.is_null() {
        return Ok(Compression::default());
    }
    let Some(obj) = val.as_object() else {
        return Err("Invalid params: expected JSON object".to_string());
    };
    let Some(level_val) = obj.get("level") else {
        return Ok(Compression::default());
    };
    let Some(level) = level_val.as_u64() else {
        return Err(format!(
            "Invalid 'level' parameter: expected integer in 0..=9, got {level_val}"
        ));
    };
    if level > 9 {
        return Err(format!(
            "Invalid 'level' parameter: {level} out of allowed range 0..=9"
        ));
    }
    Ok(Compression::new(level as u32))
}

#[inline]
fn is_valid_zlib_header(cmf: u8, flg: u8) -> bool {
    let cm = cmf & 0x0f;
    let cinfo = cmf >> 4;
    let header = u16::from(cmf) * 256 + u16::from(flg);
    cm == 8 && cinfo <= 7 && header.is_multiple_of(31)
}

pub struct GzipCodec;

impl Codec for GzipCodec {
    fn id(&self) -> &'static str {
        "gzip"
    }

    fn name(&self) -> &'static str {
        "Gzip"
    }

    fn category(&self) -> &'static str {
        "compress"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 18 && features.magic_hint.as_deref() == Some("gzip")
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.len() < 18 || !input.starts_with(&[0x1f, 0x8b]) {
            return Err(
                "Invalid gzip input: missing magic header or shorter than 18 bytes".to_string(),
            );
        }

        let mut decoder = MultiGzDecoder::new(input);
        let decoded = budget.read_bounded(&mut decoder, input.len())?;

        if !decoder.into_inner().is_empty() {
            return Err("Invalid gzip input: trailing unconsumed bytes".to_string());
        }

        Ok(DecodeOutput::plain(decoded))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let level = parse_compression_level(params)?;
        let mut encoder = GzEncoder::new(Vec::new(), level);
        encoder
            .write_all(input)
            .map_err(|e| format!("Gzip encode error: {e}"))?;
        encoder
            .finish()
            .map_err(|e| format!("Gzip encode finish error: {e}"))
    }
}

pub struct ZlibCodec;

impl Codec for ZlibCodec {
    fn id(&self) -> &'static str {
        "zlib"
    }

    fn name(&self) -> &'static str {
        "Zlib"
    }

    fn category(&self) -> &'static str {
        "compress"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 6
            && features.head_len >= 2
            && is_valid_zlib_header(features.head_bytes[0], features.head_bytes[1])
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.len() < 6 {
            return Err("Invalid zlib input: shorter than 6 bytes".to_string());
        }
        if !is_valid_zlib_header(input[0], input[1]) {
            return Err("Invalid zlib input: failed RFC 1950 header check".to_string());
        }

        let mut decoder = ZlibDecoder::new(input);
        let decoded = budget.read_bounded(&mut decoder, input.len())?;

        if !decoder.into_inner().is_empty() {
            return Err("Invalid zlib input: trailing unconsumed bytes".to_string());
        }

        Ok(DecodeOutput::plain(decoded))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let level = parse_compression_level(params)?;
        let mut encoder = ZlibEncoder::new(Vec::new(), level);
        encoder
            .write_all(input)
            .map_err(|e| format!("Zlib encode error: {e}"))?;
        encoder
            .finish()
            .map_err(|e| format!("Zlib encode finish error: {e}"))
    }
}

pub struct RawDeflateCodec;

impl Codec for RawDeflateCodec {
    fn id(&self) -> &'static str {
        "raw_deflate"
    }

    fn name(&self) -> &'static str {
        "Raw Deflate"
    }

    fn category(&self) -> &'static str {
        "compress"
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
        features.byte_len >= 2
    }

    fn decode(
        &self,
        input: &[u8],
        _params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String> {
        budget.check_timeout()?;
        if input.is_empty() {
            return Err("Invalid raw deflate input: empty buffer".to_string());
        }

        let mut decoder = DeflateDecoder::new(input);
        let decoded = budget.read_bounded(&mut decoder, input.len())?;

        if !decoder.into_inner().is_empty() {
            return Err("Invalid raw deflate input: trailing unconsumed bytes".to_string());
        }

        Ok(DecodeOutput::plain(decoded))
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String> {
        let level = parse_compression_level(params)?;
        let mut encoder = DeflateEncoder::new(Vec::new(), level);
        encoder
            .write_all(input)
            .map_err(|e| format!("Raw deflate encode error: {e}"))?;
        encoder
            .finish()
            .map_err(|e| format!("Raw deflate encode finish error: {e}"))
    }
}

pub fn all_codecs() -> Vec<Box<dyn Codec>> {
    vec![
        Box::new(GzipCodec),
        Box::new(ZlibCodec),
        Box::new(RawDeflateCodec),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_16k_text() -> Vec<u8> {
        let mut buf = Vec::with_capacity(17 * 1024);
        let mut i = 0u32;
        while buf.len() < 16 * 1024 {
            let line = format!(
                "row={i:05} hash={:08x} msg=Xin chào Việt Nam! vyyxcrypt deterministic codec check #{}\n",
                i.wrapping_mul(2_654_435_761),
                i % 97
            );
            buf.extend_from_slice(line.as_bytes());
            i += 1;
        }
        buf
    }

    fn all_roundtrip_payloads() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("empty", Vec::new()),
            ("ascii", b"Hello, vyyxcrypt pure-Rust compression!".to_vec()),
            (
                "vietnamese_utf8",
                "Xin chào Việt Nam! Tiếng Việt có dấu: ĂÂĐÊÔƠƯ ăâđêôơư ệộự.".as_bytes().to_vec(),
            ),
            ("full_binary_0_255", (0u8..=255u8).collect()),
            ("large_16k_text", sample_16k_text()),
        ]
    }

    #[test]
    fn test_all_codecs_metadata() {
        let codecs = all_codecs();
        assert_eq!(codecs.len(), 3);
        let ids: Vec<&str> = codecs.iter().map(|c| c.id()).collect();
        assert_eq!(ids, vec!["gzip", "zlib", "raw_deflate"]);
        for codec in &codecs {
            assert_eq!(codec.category(), "compress");
            assert!(codec.supports_encode());
            assert!(codec.supports_decode());
        }
    }

    #[test]
    fn test_roundtrip_all_codecs_and_levels() {
        let budget = Budget::default();
        let payloads = all_roundtrip_payloads();
        let levels: [Option<serde_json::Value>; 4] = [
            None,
            Some(serde_json::json!({"level": 0})),
            Some(serde_json::json!({"level": 1})),
            Some(serde_json::json!({"level": 9})),
        ];

        for codec in all_codecs() {
            for (label, payload) in &payloads {
                for level in &levels {
                    let encoded = codec
                        .encode(payload, level.as_ref())
                        .unwrap_or_else(|e| {
                            panic!(
                                "encode failed for codec={} payload={} level={:?}: {}",
                                codec.id(),
                                label,
                                level,
                                e
                            )
                        });
                    let decoded = codec
                        .decode(&encoded, None, &budget)
                        .unwrap_or_else(|e| {
                            panic!(
                                "decode failed for codec={} payload={} level={:?}: {}",
                                codec.id(),
                                label,
                                level,
                                e
                            )
                        });
                    assert_eq!(
                        &decoded.bytes,
                        payload,
                        "round-trip mismatch for codec={} payload={} level={:?}",
                        codec.id(),
                        label,
                        level
                    );
                    assert!(decoded.params.is_none());
                }
            }

            let big = sample_16k_text();
            let enc0 = codec
                .encode(&big, Some(&serde_json::json!({"level": 0})))
                .unwrap();
            let enc9 = codec
                .encode(&big, Some(&serde_json::json!({"level": 9})))
                .unwrap();
            assert!(
                enc9.len() < enc0.len(),
                "codec={} expected level 9 ({}) < level 0 ({})",
                codec.id(),
                enc9.len(),
                enc0.len()
            );
        }
    }

    #[test]
    fn test_gzip_multi_member_stream() {
        let codec = GzipCodec;
        let budget = Budget::default();
        let mut combined = codec.encode(b"First member ", None).unwrap();
        combined.extend_from_slice(&codec.encode(b"and second member!", None).unwrap());

        let decoded = codec.decode(&combined, None, &budget).unwrap();
        assert_eq!(decoded.bytes, b"First member and second member!");

        let mut truncated_second = codec.encode(b"First member ", None).unwrap();
        truncated_second.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00]);
        assert!(codec.decode(&truncated_second, None, &budget).is_err());

        let mut bomb_second = codec.encode(b"Safe prefix ", None).unwrap();
        let bomb_member = codec
            .encode(&vec![0u8; 512 * 1024], Some(&serde_json::json!({"level": 9})))
            .unwrap();
        bomb_second.extend_from_slice(&bomb_member);
        let err = codec
            .decode(&bomb_second, None, &budget)
            .expect_err("multi-member gzip bomb must be rejected");
        assert!(
            err.contains("expansion ratio exceeded"),
            "expected 'expansion ratio exceeded', got: {err}"
        );
    }

    #[test]
    fn test_can_accept_fast_positive_and_negative() {
        let payload = b"vyyxcrypt fast prefilter test payload";

        let gzip_bytes = GzipCodec.encode(payload, None).unwrap();
        let gzip_snap = FeatureSnapshot::from_bytes(&gzip_bytes);
        assert!(GzipCodec.can_accept_fast(&gzip_snap));

        let short_gzip = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(!GzipCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&short_gzip)));

        assert!(!GzipCodec.can_accept_fast(&FeatureSnapshot::from_bytes(
            b"This is plain ASCII text longer than 18 bytes"
        )));
        assert!(!GzipCodec.can_accept_fast(&FeatureSnapshot::from_bytes(b"")));

        let zlib_bytes = ZlibCodec.encode(payload, None).unwrap();
        let zlib_snap = FeatureSnapshot::from_bytes(&zlib_bytes);
        assert!(ZlibCodec.can_accept_fast(&zlib_snap));

        for lvl in [0, 1, 9] {
            let z = ZlibCodec
                .encode(payload, Some(&serde_json::json!({"level": lvl})))
                .unwrap();
            assert!(ZlibCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&z)));
        }

        assert!(!ZlibCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&[
            0x78, 0x9c, 0x03, 0x00, 0x00
        ])));

        assert!(!ZlibCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&[
            0x78, 0x9d, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01
        ])));

        assert!(!ZlibCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&[
            0x79, 0x7b, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01
        ])));

        assert!(!ZlibCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&[
            0x88, 0x1c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01
        ])));

        assert!(!ZlibCodec.can_accept_fast(&gzip_snap));

        let deflate_bytes = RawDeflateCodec.encode(payload, None).unwrap();
        assert!(RawDeflateCodec.can_accept_fast(&FeatureSnapshot::from_bytes(&deflate_bytes)));
        assert!(!RawDeflateCodec.can_accept_fast(&FeatureSnapshot::from_bytes(b"")));
        assert!(!RawDeflateCodec.can_accept_fast(&FeatureSnapshot::from_bytes(b"a")));
    }

    #[test]
    fn test_invalid_level_params() {
        let invalid_params = [
            serde_json::json!({"level": 10}),
            serde_json::json!({"level": 999}),
            serde_json::json!({"level": u64::MAX}),
            serde_json::json!({"level": -1}),
            serde_json::json!({"level": "high"}),
            serde_json::json!({"level": 1.5}),
            serde_json::json!({"level": true}),
            serde_json::json!({"level": null}),
            serde_json::json!("not_an_object"),
            serde_json::json!([1, 2, 3]),
        ];

        for codec in all_codecs() {
            for bad in &invalid_params {
                assert!(
                    codec.encode(b"hello", Some(bad)).is_err(),
                    "codec={} should reject invalid params={:?}",
                    codec.id(),
                    bad
                );
            }

            assert!(codec.encode(b"hello", Some(&serde_json::json!({}))).is_ok());
            assert!(codec
                .encode(b"hello", Some(&serde_json::Value::Null))
                .is_ok());
        }
    }

    #[test]
    fn test_negative_empty_truncated_corrupted_trailing_and_wrong_magic() {
        let budget = Budget::default();
        let payload = b"Negative test payload for gzip, zlib, and raw deflate checksum/truncation checks!";
        let large_payload = sample_16k_text();

        for codec in all_codecs() {

            assert!(
                codec.decode(b"", None, &budget).is_err(),
                "{}: empty input must fail",
                codec.id()
            );

            let encoded = codec.encode(payload, None).unwrap();
            for cut in 1..encoded.len() {
                assert!(
                    codec.decode(&encoded[..cut], None, &budget).is_err(),
                    "{}: truncated stream at len {} / {} must fail",
                    codec.id(),
                    cut,
                    encoded.len()
                );
            }

            let encoded_large = codec.encode(&large_payload, None).unwrap();
            for base in [&encoded, &encoded_large] {
                for garbage in [&[0x00u8][..], &[0xde, 0xad, 0xbe, 0xef][..], b"trailing garbage bytes"] {
                    let mut with_trailing = base.clone();
                    with_trailing.extend_from_slice(garbage);
                    assert!(
                        codec.decode(&with_trailing, None, &budget).is_err(),
                        "{}: trailing garbage ({:?}) must be rejected",
                        codec.id(),
                        garbage
                    );
                }
            }
        }

        let gz = GzipCodec.encode(payload, None).unwrap();
        let mut gz_bad_crc = gz.clone();
        let crc_idx = gz_bad_crc.len() - 8;
        gz_bad_crc[crc_idx] ^= 0xff;
        assert!(GzipCodec.decode(&gz_bad_crc, None, &budget).is_err());

        let mut gz_bad_isize = gz.clone();
        let isize_idx = gz_bad_isize.len() - 1;
        gz_bad_isize[isize_idx] ^= 0x01;
        assert!(GzipCodec.decode(&gz_bad_isize, None, &budget).is_err());

        let mut gz_wrong_magic = gz;
        gz_wrong_magic[0] = 0x00;
        assert!(GzipCodec.decode(&gz_wrong_magic, None, &budget).is_err());

        let mut gz_fake_18 = [0u8; 18];
        gz_fake_18[0] = 0x1f;
        gz_fake_18[1] = 0x8b;
        assert!(GzipCodec.decode(&gz_fake_18, None, &budget).is_err());

        let zl = ZlibCodec.encode(payload, None).unwrap();
        let mut zl_bad_adler = zl.clone();
        let last = zl_bad_adler.len() - 1;
        zl_bad_adler[last] ^= 0xff;
        assert!(ZlibCodec.decode(&zl_bad_adler, None, &budget).is_err());

        let mut zl_wrong_header = zl.clone();
        zl_wrong_header[0] = 0x1f;
        zl_wrong_header[1] = 0x8b;
        assert!(ZlibCodec.decode(&zl_wrong_header, None, &budget).is_err());

        let zl_fdict = [0x78, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert!(ZlibCodec.decode(&zl_fdict, None, &budget).is_err());

        let mut zl_concat = zl.clone();
        zl_concat.extend_from_slice(&zl);
        assert!(ZlibCodec.decode(&zl_concat, None, &budget).is_err());

        assert!(RawDeflateCodec.decode(&[0x00], None, &budget).is_err());
        assert!(RawDeflateCodec.decode(&[0x03], None, &budget).is_err());
        assert!(RawDeflateCodec
            .decode(&[0x01, 0x00, 0x00, 0xff], None, &budget)
            .is_err());
        assert!(RawDeflateCodec.decode(&[0x06, 0x00], None, &budget).is_err());
        assert!(RawDeflateCodec
            .decode(b"definitely not a valid raw deflate stream!", None, &budget)
            .is_err());

        assert!(RawDeflateCodec
            .decode(b"\x03\x00extra", None, &budget)
            .is_err());
    }

    #[test]
    fn test_decompression_bomb_expansion_ratio_all_codecs() {

        let zeros = vec![0u8; 512 * 1024];
        let level9 = serde_json::json!({"level": 9});

        for codec in all_codecs() {
            let bomb = codec.encode(&zeros, Some(&level9)).unwrap();
            assert!(
                bomb.len() < 1024,
                "{}: expected bomb compressed len < 1024, got {}",
                codec.id(),
                bomb.len()
            );

            let budget = Budget::default();
            let err = codec
                .decode(&bomb, None, &budget)
                .expect_err(&format!("{}: bomb must be rejected", codec.id()));
            assert!(
                err.contains("expansion ratio exceeded"),
                "{}: expected 'expansion ratio exceeded', got: {err}",
                codec.id()
            );
        }
    }

    #[test]
    fn test_budget_max_output_bytes_exceeded_all_codecs() {

        let payload = sample_16k_text();

        for codec in all_codecs() {
            let compressed = codec.encode(&payload, None).unwrap();
            let budget = Budget::new(1000, 4096, 5);
            let err = codec
                .decode(&compressed, None, &budget)
                .expect_err(&format!("{}: must exceed max_output_bytes", codec.id()));
            assert!(
                err.contains("output limit exceeded"),
                "{}: expected 'output limit exceeded', got: {err}",
                codec.id()
            );
        }
    }

    #[test]
    fn test_budget_expired_timeout_all_codecs() {
        let payload = b"Small payload for expired timeout test";

        for codec in all_codecs() {
            let compressed = codec.encode(payload, None).unwrap();
            let expired_budget = Budget::new(0, 1024 * 1024, 5);
            let err = codec
                .decode(&compressed, None, &expired_budget)
                .expect_err(&format!("{}: expired budget must fail", codec.id()));
            assert!(
                err.contains("timeout"),
                "{}: expected timeout error, got: {err}",
                codec.id()
            );
        }
    }
}
