use std::collections::HashMap;
use std::sync::OnceLock;

use crate::budget::Budget;
use crate::features::FeatureSnapshot;

pub mod base;
pub mod classic;
pub mod compress;
pub mod structured;
pub mod text;

#[derive(Debug, Clone, PartialEq)]
pub struct DecodeOutput {
    pub bytes: Vec<u8>,
    pub params: Option<serde_json::Value>,
}

impl DecodeOutput {
    pub fn plain(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            params: None,
        }
    }

    pub fn with_params(bytes: Vec<u8>, params: serde_json::Value) -> Self {
        Self {
            bytes,
            params: Some(params),
        }
    }
}

pub trait Codec: Send + Sync {

    fn id(&self) -> &'static str;

    fn name(&self) -> &'static str;

    fn category(&self) -> &'static str;

    fn supports_encode(&self) -> bool {
        true
    }

    fn supports_decode(&self) -> bool {
        true
    }

    fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool;

    fn decode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
        budget: &Budget,
    ) -> Result<DecodeOutput, String>;

    fn decode_candidates(
        &self,
        input: &[u8],
        budget: &Budget,
    ) -> Result<Vec<DecodeOutput>, String> {
        Ok(vec![self.decode(input, None, budget)?])
    }

    fn encode(
        &self,
        input: &[u8],
        params: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, String>;
}

pub struct CodecRegistry {
    codecs: HashMap<&'static str, Box<dyn Codec>>,
}

static GLOBAL_REGISTRY: OnceLock<CodecRegistry> = OnceLock::new();

impl CodecRegistry {

    pub fn new() -> Self {
        let mut reg = Self {
            codecs: HashMap::new(),
        };
        for codec in Self::builtin_codecs() {
            reg.register(codec);
        }
        reg
    }

    pub fn builtin_codecs() -> Vec<Box<dyn Codec>> {
        let mut all = Vec::new();
        all.extend(base::all_codecs());
        all.extend(text::all_codecs());
        all.extend(classic::all_codecs());
        all.extend(compress::all_codecs());
        all.extend(structured::all_codecs());
        all
    }

    pub fn global() -> &'static Self {
        GLOBAL_REGISTRY.get_or_init(Self::new)
    }

    pub fn register(&mut self, codec: Box<dyn Codec>) {
        self.codecs.insert(codec.id(), codec);
    }

    pub fn len(&self) -> usize {
        self.codecs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.codecs.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&dyn Codec> {
        self.codecs.get(id).map(|b| b.as_ref())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &dyn Codec)> {
        self.codecs.iter().map(|(&id, b)| (id, b.as_ref()))
    }

    pub fn all_ids(&self) -> Vec<&'static str> {
        let mut ids: Vec<_> = self.codecs.keys().copied().collect();
        ids.sort();
        ids
    }
}

impl Default for CodecRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_codec_registry_base64() {
        let reg = CodecRegistry::global();
        let codec = reg.get("base64").expect("base64 should be registered");
        assert_eq!(codec.id(), "base64");
        assert_eq!(codec.category(), "base");
        assert!(reg.iter().any(|(id, _)| id == "base64"));

        let input = b"Hello, vyyxcrypt!";
        let encoded = codec.encode(input, None).expect("encode should succeed");
        assert_eq!(encoded, b"SGVsbG8sIHZ5eXhjcnlwdCE=");

        let budget = Budget::default();
        let decoded = codec
            .decode(&encoded, None, &budget)
            .expect("decode should succeed");
        assert_eq!(decoded.bytes, input);
        assert!(decoded.params.is_none());

        let candidates = codec
            .decode_candidates(&encoded, &budget)
            .expect("decode_candidates should succeed");
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].bytes, input);
    }

    #[test]
    fn test_codec_fast_filter() {
        let reg = CodecRegistry::global();
        let codec = reg.get("base64").unwrap();

        let valid_features = FeatureSnapshot::from_bytes(b"SGVsbG8sIHZ5eXhjcnlwdCE=");
        assert!(codec.can_accept_fast(&valid_features));

        let invalid_features = FeatureSnapshot::from_bytes(b"invalid%^&*123");
        assert!(!codec.can_accept_fast(&invalid_features));
    }

    struct MockCaesarCodec;

    impl MockCaesarCodec {
        fn shift_bytes(input: &[u8], shift: u8) -> Vec<u8> {
            input
                .iter()
                .map(|&b| match b {
                    b'A'..=b'Z' => b'A' + (b - b'A' + shift) % 26,
                    b'a'..=b'z' => b'a' + (b - b'a' + shift) % 26,
                    _ => b,
                })
                .collect()
        }
    }

    impl Codec for MockCaesarCodec {
        fn id(&self) -> &'static str {
            "mock_caesar"
        }

        fn name(&self) -> &'static str {
            "Mock Caesar"
        }

        fn category(&self) -> &'static str {
            "classic"
        }

        fn can_accept_fast(&self, features: &FeatureSnapshot) -> bool {
            features.byte_len > 0 && features.printable_ascii_ratio >= 0.8
        }

        fn decode(
            &self,
            input: &[u8],
            params: Option<&serde_json::Value>,
            budget: &Budget,
        ) -> Result<DecodeOutput, String> {
            budget.check_timeout()?;
            budget.check_output_limit(input.len())?;
            let shift = params
                .and_then(|p| p.get("shift"))
                .and_then(|s| s.as_u64())
                .ok_or_else(|| "Missing required 'shift' parameter".to_string())?;
            let shift_mod = (shift % 26) as u8;
            let inv_shift = (26 - shift_mod) % 26;
            Ok(DecodeOutput::with_params(
                Self::shift_bytes(input, inv_shift),
                serde_json::json!({ "shift": shift_mod }),
            ))
        }

        fn decode_candidates(
            &self,
            input: &[u8],
            budget: &Budget,
        ) -> Result<Vec<DecodeOutput>, String> {
            budget.check_timeout()?;
            budget.check_output_limit(input.len())?;
            let mut out = Vec::with_capacity(25);
            for shift in 1u8..26 {
                budget.check_timeout()?;
                let inv_shift = (26 - shift) % 26;
                out.push(DecodeOutput::with_params(
                    Self::shift_bytes(input, inv_shift),
                    serde_json::json!({ "shift": shift }),
                ));
            }
            Ok(out)
        }

        fn encode(
            &self,
            input: &[u8],
            params: Option<&serde_json::Value>,
        ) -> Result<Vec<u8>, String> {
            let shift = params
                .and_then(|p| p.get("shift"))
                .and_then(|s| s.as_u64())
                .ok_or_else(|| "Missing required 'shift' parameter".to_string())?;
            Ok(Self::shift_bytes(input, (shift % 26) as u8))
        }
    }

    #[test]
    fn test_codec_decode_candidates_and_params() {
        let codec = MockCaesarCodec;
        let budget = Budget::default();
        let params = serde_json::json!({ "shift": 3 });

        let encoded = codec
            .encode(b"Hello", Some(&params))
            .expect("encode with shift=3 should succeed");
        assert_eq!(encoded, b"Khoor");

        let decoded = codec
            .decode(&encoded, Some(&params), &budget)
            .expect("decode with shift=3 should succeed");
        assert_eq!(decoded.bytes, b"Hello");
        assert_eq!(decoded.params, Some(serde_json::json!({ "shift": 3 })));

        let candidates = codec
            .decode_candidates(&encoded, &budget)
            .expect("decode_candidates should return all 25 shifts");
        assert_eq!(candidates.len(), 25);
        assert!(candidates
            .iter()
            .any(|c| c.bytes == b"Hello" && c.params == Some(serde_json::json!({ "shift": 3 }))));
    }

    const BENCHMARK_CODEC_IDS: &[&str] = &[
        "base64",
        "base64_url",
        "base64_nopad",
        "hex",
        "base32",
        "base85",
        "url_percent",
        "rot13",
        "rot47",
        "caesar",
        "atbash",
        "xor_1byte",
        "binary_str",
        "octal_str",
        "morse",
        "gzip",
        "zlib",
        "jwt_unpack",
        "plain",
        "html_entity",
        "decimal_ascii",
    ];

    #[test]
    fn test_registry_inventory_no_duplicate_ids() {
        let builtin = CodecRegistry::builtin_codecs();
        let mut seen = std::collections::HashSet::new();
        for c in &builtin {
            assert!(seen.insert(c.id()), "duplicate codec_id: {}", c.id());
            assert!(
                matches!(
                    c.category(),
                    "base" | "text" | "classic" | "compress" | "structured"
                ),
                "unexpected category for {}: {}",
                c.id(),
                c.category()
            );
        }
        let reg = CodecRegistry::global();
        assert_eq!(reg.len(), builtin.len(), "registry must not drop/merge IDs");
        let ids = reg.all_ids();
        println!("REGISTERED_CODECS total={} ids={:?}", ids.len(), ids);
        assert_eq!(ids.len(), 60, "expected 60 total registered codecs, got {}", ids.len());
        for inv_id in ["unicode_tags", "variation_selectors", "zero_width"] {
            assert!(reg.get(inv_id).is_some(), "missing invisible codec '{inv_id}'");
        }
    }

    #[test]
    fn test_registry_covers_all_benchmark_codec_ids() {
        let reg = CodecRegistry::global();
        for id in BENCHMARK_CODEC_IDS {
            let codec = reg
                .get(id)
                .unwrap_or_else(|| panic!("benchmark codec_id '{id}' missing from registry"));
            assert_eq!(codec.id(), *id);
            assert!(codec.supports_decode(), "{id} must support decode");
        }
    }

    fn default_params(id: &str) -> Option<serde_json::Value> {
        match id {
            "caesar" => Some(serde_json::json!({ "shift": 7 })),
            "vigenere" => Some(serde_json::json!({ "key": "LEMON" })),
            "rail_fence" => Some(serde_json::json!({ "rails": 3 })),
            "affine" => Some(serde_json::json!({ "a": 5, "b": 8 })),
            "xor_key" => Some(serde_json::json!({ "key": "vxc" })),
            "xor_1byte" => Some(serde_json::json!({ "key": 42 })),
            _ => None,
        }
    }

    fn is_case_folding(id: &str) -> bool {
        matches!(id, "morse" | "nato_phonetic" | "a1z26" | "bacon" | "polybius")
    }

    #[test]
    fn test_registry_wide_roundtrip_all_bidirectional_codecs() {
        let reg = CodecRegistry::global();
        let budget = Budget::default();
        let binary: Vec<u8> = (0u8..=255u8).collect();
        let inputs: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("ascii", b"Hello, vyyxcrypt! 123".to_vec()),
            ("letters", b"HELLO WORLD".to_vec()),
            (
                "vietnamese",
                "Xin chào Việt Nam! Mã hóa dữ liệu — 2026".as_bytes().to_vec(),
            ),
            ("binary", binary),
            ("json", br#"{"a":1,"b":[true,null,"x"]}"#.to_vec()),
        ];

        let mut checked = 0usize;
        for (id, codec) in reg.iter() {
            if !(codec.supports_encode() && codec.supports_decode()) {
                continue;
            }
            let params = default_params(id);
            for (label, input) in &inputs {
                let Ok(encoded) = codec.encode(input, params.as_ref()) else {

                    continue;
                };
                let decoded = codec
                    .decode(&encoded, params.as_ref(), &budget)
                    .unwrap_or_else(|e| panic!("{id}/{label}: decode(encode(x)) failed: {e}"));
                if id == "json_pretty" {
                    let a: serde_json::Value = serde_json::from_slice(input).unwrap();
                    let b: serde_json::Value = serde_json::from_slice(&decoded.bytes).unwrap();
                    assert_eq!(a, b, "{id}/{label}: JSON semantics changed");
                } else if is_case_folding(id) {
                    let norm = |v: &[u8]| -> Vec<u8> {
                        v.iter()
                            .map(|b| match b.to_ascii_uppercase() {
                                b'J' if id == "polybius" => b'I',
                                x => x,
                            })
                            .collect()
                    };
                    assert_eq!(norm(&decoded.bytes), norm(input), "{id}/{label}");
                } else {
                    assert_eq!(&decoded.bytes, input, "{id}/{label}: round-trip mismatch");
                }
                checked += 1;
            }
        }
        println!("ROUNDTRIP_CASES_CHECKED={checked}");
        assert!(checked >= 150, "too few round-trip cases checked: {checked}");
    }

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    #[test]
    fn test_registry_fuzz_smoke_never_panics() {
        let reg = CodecRegistry::global();
        let mut rng = XorShift(0x2026_1121_DEAD_BEEF);
        let mut corpus: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"=".to_vec(),
            b"%".to_vec(),
            b"%4".to_vec(),
            b"&#".to_vec(),
            b"&#x".to_vec(),
            b"\\".to_vec(),
            b"\\u".to_vec(),
            b"\\u{".to_vec(),
            b"\\x4".to_vec(),
            b"xn--".to_vec(),
            b"xn--99999999999999999999".to_vec(),
            b"data:".to_vec(),
            b"begin 644 x\n".to_vec(),
            b"-----BEGIN X-----".to_vec(),
            b"eyJ.eyJ.".to_vec(),
            b"<~".to_vec(),
            b"zzzzz".to_vec(),
            b"~~~~~".to_vec(),
            vec![0x1f, 0x8b, 0x08],
            vec![0x78, 0x9c],
            vec![0xff; 64],
        ];

        let sample = "Xin chào Việt Nam! HELLO 123".as_bytes();
        for (id, codec) in reg.iter() {
            if let Ok(enc) = codec.encode(sample, default_params(id).as_ref()) {
                for cut in 0..enc.len().min(96) {
                    corpus.push(enc[..cut].to_vec());
                }
                let mut flipped = enc.clone();
                if let Some(b) = flipped.get_mut(enc.len() / 2) {
                    *b ^= 0x5a;
                }
                corpus.push(flipped);
            }
        }

        for _ in 0..300 {
            let len = (rng.next() % 80) as usize;
            let printable = rng.next().is_multiple_of(2);
            let v: Vec<u8> = (0..len)
                .map(|_| {
                    let r = rng.next() as u8;
                    if printable {
                        32 + (r % 95)
                    } else {
                        r
                    }
                })
                .collect();
            corpus.push(v);
        }

        let mut calls = 0usize;
        for (id, codec) in reg.iter() {
            let params = default_params(id);
            for input in &corpus {
                let budget = Budget::default();
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = codec.decode(input, None, &budget);
                    let _ = codec.decode(input, params.as_ref(), &budget);
                    let _ = codec.decode_candidates(input, &budget);
                    let _ = codec.encode(input, None);
                    let _ = codec.encode(input, params.as_ref());
                    let _ = codec.can_accept_fast(&FeatureSnapshot::from_bytes(input));
                }));
                assert!(
                    res.is_ok(),
                    "codec '{id}' panicked on input {:?}",
                    String::from_utf8_lossy(input)
                );
                calls += 1;
            }
        }
        println!("FUZZ_SMOKE codecs={} inputs={} cases={calls}", reg.len(), corpus.len());
    }

    #[test]
    fn test_registry_wrong_type_params_return_err() {
        let reg = CodecRegistry::global();
        let budget = Budget::default();
        let bad = serde_json::json!({ "shift": "x", "key": 12.5, "rails": "two", "a": "z", "b": [] });
        for id in ["caesar", "vigenere", "rail_fence", "affine", "xor_key", "xor_1byte"] {
            let codec = reg.get(id).unwrap();
            assert!(codec.encode(b"HELLO", None).is_err(), "{id}: encode w/o params must Err");
            assert!(
                codec.encode(b"HELLO", Some(&bad)).is_err(),
                "{id}: encode with wrong-type params must Err"
            );
            assert!(
                codec.decode(b"HELLO", Some(&bad), &budget).is_err(),
                "{id}: decode with wrong-type params must Err"
            );
        }
    }
}

