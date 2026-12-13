pub mod ai_gbdt;

pub use ai_gbdt::{
    AiPackEngine, AI_FLAG_DEEP_JUNK_HEAD, AI_GBDT_FORMAT_ID, AI_GBDT_MAGIC, AI_JUNK_FEAT_DIM,
    AI_RANKER_FEAT_DIM, AI_SCORER_FEAT_DIM,
};
pub use ed25519_dalek;
#[cfg(any(test, feature = "pack-sign"))]
use ed25519_dalek::Signer;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
pub use sha2;
use sha2::{Digest, Sha256};

use crate::features::FEATURE_SCHEMA_VERSION;

pub const VXC_MAGIC: &[u8; 4] = b"VXC\0";

pub const VXC_PACK_FORMAT: u16 = 1;

pub const MAX_MANIFEST_SIZE: usize = 65_536;

pub const MAX_PAYLOAD_SIZE: usize = 33_554_432;

pub const HEADER_PREFIX_LEN: usize = 4 + 2 + 64 + 4;

pub const MAX_PACK_SIZE: usize = HEADER_PREFIX_LEN + MAX_MANIFEST_SIZE + 8 + MAX_PAYLOAD_SIZE;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackManifest {
    pub pack_id: String,
    pub pack_type: String,
    pub engine_format: String,
    pub version: String,
    pub required_feature_version: u32,
    pub min_core_version: String,
    pub size_bytes: usize,
    pub recommended_ram_mb: usize,
    pub sha256_payload: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PackMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description_vi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description_en: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackInfo {
    #[serde(flatten)]
    pub manifest: PackManifest,
    #[serde(flatten)]
    pub metadata: PackMetadata,
}

#[derive(Debug, Clone)]
pub struct VxcPack {
    pub manifest: PackManifest,
    pub metadata: PackMetadata,
    pub payload: Vec<u8>,
}

impl VxcPack {

    pub fn pack_info(&self) -> PackInfo {
        PackInfo {
            manifest: self.manifest.clone(),
            metadata: self.metadata.clone(),
        }
    }
}

pub fn parse_pack(input: &[u8], verifying_key: &VerifyingKey) -> Result<VxcPack, String> {
    if input.len() < HEADER_PREFIX_LEN {
        return Err(format!(
            "Input too short for VXC pack header: {} < {}",
            input.len(),
            HEADER_PREFIX_LEN
        ));
    }
    if input.len() > MAX_PACK_SIZE {
        return Err(format!(
            "VXC pack exceeds maximum allowed size: {} > {}",
            input.len(),
            MAX_PACK_SIZE
        ));
    }

    if &input[0..4] != VXC_MAGIC {
        return Err(format!(
            "Invalid VXC magic bytes: expected {:?}, got {:?}",
            VXC_MAGIC,
            &input[0..4]
        ));
    }

    let format_version = u16::from_le_bytes(
        input[4..6]
            .try_into()
            .map_err(|_| "Failed to read format_version")?,
    );
    if format_version != VXC_PACK_FORMAT {
        return Err(format!(
            "Unsupported VXC pack format version: expected {}, got {}",
            VXC_PACK_FORMAT, format_version
        ));
    }

    let sig_bytes: [u8; 64] = input[6..70]
        .try_into()
        .map_err(|_| "Failed to extract 64-byte Ed25519 signature")?;
    let signature = Signature::from_bytes(&sig_bytes);

    let manifest_len_u32 = u32::from_le_bytes(
        input[70..74]
            .try_into()
            .map_err(|_| "Failed to read manifest_len")?,
    );
    if u64::from(manifest_len_u32) > MAX_MANIFEST_SIZE as u64 {
        return Err(format!(
            "Manifest size exceeds 64 KiB limit: {} > {}",
            manifest_len_u32, MAX_MANIFEST_SIZE
        ));
    }
    let manifest_len =
        usize::try_from(manifest_len_u32).map_err(|_| "manifest_len overflowed usize")?;

    let manifest_end = HEADER_PREFIX_LEN
        .checked_add(manifest_len)
        .ok_or_else(|| "manifest_end overflowed usize".to_string())?;
    let payload_start = manifest_end
        .checked_add(8)
        .ok_or_else(|| "payload_start overflowed usize".to_string())?;

    if input.len() < payload_start {
        return Err("Truncated VXC pack: missing manifest data or payload_len".to_string());
    }

    let manifest_bytes = &input[HEADER_PREFIX_LEN..manifest_end];

    let payload_len_u64 = u64::from_le_bytes(
        input[manifest_end..payload_start]
            .try_into()
            .map_err(|_| "Failed to read payload_len")?,
    );
    if payload_len_u64 > MAX_PAYLOAD_SIZE as u64 {
        return Err(format!(
            "Payload size exceeds 32 MiB limit: {} > {}",
            payload_len_u64, MAX_PAYLOAD_SIZE
        ));
    }
    let payload_len =
        usize::try_from(payload_len_u64).map_err(|_| "payload_len overflowed usize")?;

    let payload_end = payload_start
        .checked_add(payload_len)
        .ok_or_else(|| "payload_end overflowed usize".to_string())?;

    if input.len() < payload_end {
        return Err(format!(
            "Truncated VXC pack payload: expected {} bytes, got {}",
            payload_end,
            input.len()
        ));
    }
    if input.len() != payload_end {
        return Err(format!(
            "Unexpected trailing bytes in VXC pack: expected exact {} bytes, got {}",
            payload_end,
            input.len()
        ));
    }

    let payload_bytes = &input[payload_start..payload_end];

    let body = &input[70..payload_end];
    let signed_len = 6usize
        .checked_add(body.len())
        .ok_or_else(|| "Signed message size overflowed usize".to_string())?;
    let mut signed_msg = Vec::with_capacity(signed_len);
    signed_msg.extend_from_slice(&input[0..6]);
    signed_msg.extend_from_slice(body);
    verifying_key
        .verify_strict(&signed_msg, &signature)
        .map_err(|e| format!("Ed25519 signature verification failed: {e}"))?;
    drop(signed_msg);

    let pack_info: PackInfo = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("Invalid manifest JSON: {e}"))?;
    let manifest = pack_info.manifest;
    let metadata = pack_info.metadata;
    validate_pack_metadata(&metadata)?;

    if manifest.required_feature_version != FEATURE_SCHEMA_VERSION {
        return Err(format!(
            "Incompatible feature schema version: pack requires v{}, core has v{}",
            manifest.required_feature_version, FEATURE_SCHEMA_VERSION
        ));
    }

    validate_min_core_version(&manifest.min_core_version, env!("CARGO_PKG_VERSION"))?;

    if manifest.size_bytes != payload_bytes.len() {
        return Err(format!(
            "Manifest size_bytes mismatch: manifest declares {}, actual payload is {} bytes",
            manifest.size_bytes,
            payload_bytes.len()
        ));
    }

    if manifest.sha256_payload.len() != 64
        || !manifest
            .sha256_payload
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err("Invalid manifest sha256_payload format: expected 64 hex chars".to_string());
    }
    let mut hasher = Sha256::new();
    hasher.update(payload_bytes);
    let computed_hash = format!("{:x}", hasher.finalize());
    if !computed_hash.eq_ignore_ascii_case(&manifest.sha256_payload) {
        return Err(format!(
            "Payload SHA-256 mismatch: expected {}, computed {}",
            manifest.sha256_payload, computed_hash
        ));
    }

    Ok(VxcPack {
        manifest,
        metadata,
        payload: payload_bytes.to_vec(),
    })
}

fn validate_pack_metadata(meta: &PackMetadata) -> Result<(), String> {
    if let Some(ref name) = meta.display_name {
        if name.len() > 128 {
            return Err(format!(
                "Manifest display_name exceeds 128 bytes ({} bytes)",
                name.len()
            ));
        }
    }
    if let Some(ref desc_vi) = meta.description_vi {
        if desc_vi.len() > 1024 {
            return Err(format!(
                "Manifest description_vi exceeds 1024 bytes ({} bytes)",
                desc_vi.len()
            ));
        }
    }
    if let Some(ref desc_en) = meta.description_en {
        if desc_en.len() > 1024 {
            return Err(format!(
                "Manifest description_en exceeds 1024 bytes ({} bytes)",
                desc_en.len()
            ));
        }
    }
    if meta.capabilities.len() > 32 {
        return Err(format!(
            "Manifest capabilities count {} exceeds maximum 32",
            meta.capabilities.len()
        ));
    }
    for cap in &meta.capabilities {
        if cap.is_empty() || cap.len() > 64 {
            return Err(format!(
                "Invalid capability string length {} (must be 1..=64)",
                cap.len()
            ));
        }
    }
    Ok(())
}

fn parse_semver_triple(v: &str) -> Option<(u64, u64, u64)> {
    let core_part = v.split(['-', '+']).next()?;
    let mut parts = core_part.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn validate_min_core_version(min_required: &str, current_core: &str) -> Result<(), String> {
    let req = parse_semver_triple(min_required)
        .ok_or_else(|| format!("Invalid min_core_version format: '{min_required}'"))?;
    let cur = parse_semver_triple(current_core)
        .ok_or_else(|| format!("Invalid current core version: '{current_core}'"))?;
    if cur < req {
        return Err(format!(
            "Core version too old: pack requires >= {}, current core is {}",
            min_required, current_core
        ));
    }
    Ok(())
}

pub const EMBEDDED_PUBLIC_KEY: [u8; 32] = [
    0x19, 0x7f, 0x6b, 0x23, 0xe1, 0x6c, 0x85, 0x32, 0xc6, 0xab, 0xc8, 0x38, 0xfa, 0xcd, 0x5e, 0xa7,
    0x89, 0xbe, 0x0c, 0x76, 0xb2, 0x92, 0x03, 0x34, 0x03, 0x9b, 0xfa, 0x8b, 0x3d, 0x36, 0x8d, 0x61,
];

pub fn embedded_verifying_key() -> VerifyingKey {
    VerifyingKey::from_bytes(&EMBEDDED_PUBLIC_KEY)
        .expect("Embedded Ed25519 public key must be valid")
}

pub fn load_pack_from_slice(data: &[u8]) -> Result<VxcPack, String> {
    let vk = embedded_verifying_key();
    parse_pack(data, &vk)
}

#[cfg(any(test, feature = "pack-sign"))]
pub fn create_pack(
    manifest: &PackManifest,
    payload: &[u8],
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<Vec<u8>, String> {
    create_pack_with_metadata(manifest, &PackMetadata::default(), payload, signing_key)
}

#[cfg(any(test, feature = "pack-sign"))]
pub fn create_pack_with_metadata(
    manifest: &PackManifest,
    metadata: &PackMetadata,
    payload: &[u8],
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<Vec<u8>, String> {
    validate_pack_metadata(metadata)?;
    let full_info = PackInfo {
        manifest: manifest.clone(),
        metadata: metadata.clone(),
    };
    let manifest_json = serde_json::to_vec(&full_info)
        .map_err(|e| format!("Failed to serialize manifest: {e}"))?;

    if manifest_json.len() > MAX_MANIFEST_SIZE {
        return Err(format!(
            "Manifest size exceeds 64 KiB limit: {} > {}",
            manifest_json.len(),
            MAX_MANIFEST_SIZE
        ));
    }
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(format!(
            "Payload size exceeds 32 MiB limit: {} > {}",
            payload.len(),
            MAX_PAYLOAD_SIZE
        ));
    }

    let manifest_len =
        u32::try_from(manifest_json.len()).map_err(|_| "manifest_len overflowed u32")?;
    let payload_len = u64::try_from(payload.len()).map_err(|_| "payload_len overflowed u64")?;

    let signed_cap = 4usize
        .checked_add(2)
        .and_then(|v| v.checked_add(4))
        .and_then(|v| v.checked_add(manifest_json.len()))
        .and_then(|v| v.checked_add(8))
        .and_then(|v| v.checked_add(payload.len()))
        .ok_or_else(|| "Signed pack size overflowed usize".to_string())?;

    let mut signed_msg = Vec::with_capacity(signed_cap);
    signed_msg.extend_from_slice(VXC_MAGIC);
    signed_msg.extend_from_slice(&VXC_PACK_FORMAT.to_le_bytes());
    signed_msg.extend_from_slice(&manifest_len.to_le_bytes());
    signed_msg.extend_from_slice(&manifest_json);
    signed_msg.extend_from_slice(&payload_len.to_le_bytes());
    signed_msg.extend_from_slice(payload);

    let signature = signing_key.sign(&signed_msg);

    let total_cap = signed_msg
        .len()
        .checked_add(64)
        .ok_or_else(|| "Total pack size overflowed usize".to_string())?;
    let mut pack = Vec::with_capacity(total_cap);
    pack.extend_from_slice(&signed_msg[0..6]);
    pack.extend_from_slice(&signature.to_bytes());
    pack.extend_from_slice(&signed_msg[6..]);

    Ok(pack)
}

use std::sync::{Arc, OnceLock, RwLock};
use crate::features::FeatureSnapshot;
use crate::scoring::{
    is_common_en_vi_bigram, score_baseline_with_report, CandidateRanker, OutputScorer,
    COMMON_EN_WORDS, COMMON_VI_WORDS,
};
use crate::validators::ValidationReport;

pub const NGRAM_LUT_MAGIC: &[u8; 4] = b"NGL1";

pub const NGRAM_LUT_MIN_LEN: usize = 4 + 26 * 2 + 676 * 2 + 2;

pub const DEFAULT_NGRAM_PACK_ID: &str = "lang-vi-en-ngram-v1";

#[derive(Debug, Clone)]
pub struct NgramPackScorer {
    pub pack_id: String,
    pub unigrams: [u16; 26],
    pub bigrams: [u16; 676],
    pub words: Vec<(String, u16)>,
}

impl NgramPackScorer {

    pub fn from_pack(pack: &VxcPack) -> Result<Self, String> {
        let data = &pack.payload;
        if data.len() < NGRAM_LUT_MIN_LEN {
            return Err(format!(
                "ngram_lut_v1 payload too short: {} < {}",
                data.len(),
                NGRAM_LUT_MIN_LEN
            ));
        }
        if &data[0..4] != NGRAM_LUT_MAGIC {
            return Err("Invalid ngram_lut_v1 payload magic: expected b\"NGL1\"".to_string());
        }

        let mut cursor = 4usize;
        let mut unigrams = [0u16; 26];
        for slot in &mut unigrams {
            let val = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
            if val > 1000 {
                return Err(format!("Unigram weight {val} exceeds maximum 1000"));
            }
            *slot = val;
            cursor += 2;
        }

        let mut bigrams = [0u16; 676];
        for slot in &mut bigrams {
            let val = u16::from_le_bytes([data[cursor], data[cursor + 1]]);
            if val > 1000 {
                return Err(format!("Bigram weight {val} exceeds maximum 1000"));
            }
            *slot = val;
            cursor += 2;
        }

        let word_count = u16::from_le_bytes([data[cursor], data[cursor + 1]]) as usize;
        cursor += 2;
        if word_count > 4096 {
            return Err(format!("Word count {word_count} exceeds maximum 4096"));
        }

        let mut words = Vec::with_capacity(word_count);
        for _ in 0..word_count {
            let Some(&wlen_u8) = data.get(cursor) else {
                return Err("Truncated word entry length in ngram_lut_v1 payload".to_string());
            };
            cursor += 1;
            let wlen = wlen_u8 as usize;
            if wlen == 0 || wlen > 32 {
                return Err(format!("Invalid word length {wlen} in ngram_lut_v1 payload"));
            }
            let end_word = cursor
                .checked_add(wlen)
                .ok_or_else(|| "Word slice overflow".to_string())?;
            let end_entry = end_word
                .checked_add(2)
                .ok_or_else(|| "Word weight slice overflow".to_string())?;
            if end_entry > data.len() {
                return Err("Truncated word bytes or weight in ngram_lut_v1 payload".to_string());
            }
            let word_bytes = &data[cursor..end_word];
            if !word_bytes.iter().all(|b| b.is_ascii_lowercase()) {
                return Err("Word entry in ngram_lut_v1 must be lowercase ASCII".to_string());
            }
            let word_str = std::str::from_utf8(word_bytes)
                .map_err(|_| "Invalid UTF-8 in word entry".to_string())?
                .to_string();
            let weight = u16::from_le_bytes([data[end_word], data[end_word + 1]]);
            if weight > 1000 {
                return Err(format!("Word weight {weight} exceeds maximum 1000"));
            }
            words.push((word_str, weight));
            cursor = end_entry;
        }

        if cursor != data.len() {
            return Err(format!(
                "Trailing bytes in ngram_lut_v1 payload: consumed {}, total {}",
                cursor,
                data.len()
            ));
        }

        Ok(Self {
            pack_id: pack.manifest.pack_id.clone(),
            unigrams,
            bigrams,
            words,
        })
    }

    pub fn evaluate_lut(&self, bytes: &[u8]) -> f32 {
        let mut unigram_sum = 0u64;
        let mut unigram_count = 0u64;
        let mut bigram_sum = 0u64;
        let mut bigram_count = 0u64;
        let mut prev_idx: Option<usize> = None;

        for &b in bytes {
            if b.is_ascii_alphabetic() {
                let idx = (b.to_ascii_lowercase() - b'a') as usize;
                unigram_sum += u64::from(self.unigrams[idx]);
                unigram_count += 1;
                if let Some(p) = prev_idx {
                    bigram_sum += u64::from(self.bigrams[p * 26 + idx]);
                    bigram_count += 1;
                }
                prev_idx = Some(idx);
            } else {
                prev_idx = None;
            }
        }

        if unigram_count == 0 {
            return 0.5;
        }

        let uni_avg = (unigram_sum as f32) / ((unigram_count as f32) * 1000.0);
        let bi_avg = if bigram_count > 0 {
            (bigram_sum as f32) / ((bigram_count as f32) * 1000.0)
        } else {
            uni_avg
        };
        (0.40 * uni_avg + 0.60 * bi_avg).clamp(0.0, 1.0)
    }
}

impl OutputScorer for NgramPackScorer {
    fn id(&self) -> &str {
        &self.pack_id
    }

    fn score(&self, bytes: &[u8], features: &FeatureSnapshot) -> (f32, Vec<String>) {
        let report = ValidationReport::analyze(bytes, features);
        self.score_with_report(bytes, features, &report)
    }

    fn score_with_report(
        &self,
        bytes: &[u8],
        features: &FeatureSnapshot,
        report: &ValidationReport,
    ) -> (f32, Vec<String>) {
        let (base_score, mut explain) = score_baseline_with_report(bytes, features, report);
        explain.push(format!("pack:{}", self.pack_id));

        if report.is_clean_utf8 && !report.is_terminal_structure() && bytes.len() >= 4 {
            let lut_score = self.evaluate_lut(bytes);
            explain.push(format!("ngram_lut={:.2}", lut_score));

            let blended = if base_score >= 0.60 {
                (base_score + 0.04 * (lut_score - 0.50).max(0.0)).clamp(0.0, 0.99)
            } else {
                base_score
            };
            (blended, explain)
        } else {
            (base_score, explain)
        }
    }
}

pub fn build_default_ngram_payload() -> Vec<u8> {

    const UNIGRAM_LUT: [u16; 26] = [
        880,
        240,
        420,
        460,
        920,
        220,
        380,
        680,
        760,
        60,
        210,
        440,
        390,
        820,
        810,
        280,
        90,
        600,
        620,
        860,
        520,
        220,
        230,
        110,
        310,
        50,
    ];

    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(NGRAM_LUT_MAGIC);
    for &u in &UNIGRAM_LUT {
        out.extend_from_slice(&u.to_le_bytes());
    }

    let is_vowel = |idx: usize| matches!(b'a' + (idx as u8), b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
    for i in 0..26usize {
        for j in 0..26usize {
            let a = b'a' + (i as u8);
            let b = b'a' + (j as u8);
            let w: u16 = if is_common_en_vi_bigram(a, b) {
                920
            } else if is_vowel(i) != is_vowel(j) {

                540
            } else if is_vowel(i) && is_vowel(j) {
                380
            } else {
                120
            };
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    let mut selected_words: Vec<(&str, u16)> = Vec::new();
    for &w in COMMON_EN_WORDS.iter().take(32) {
        selected_words.push((w, 900));
    }
    for &w in COMMON_VI_WORDS.iter().take(32) {
        selected_words.push((w, 900));
    }

    let word_count = selected_words.len() as u16;
    out.extend_from_slice(&word_count.to_le_bytes());
    for (w, weight) in selected_words {
        out.push(w.len() as u8);
        out.extend_from_slice(w.as_bytes());
        out.extend_from_slice(&weight.to_le_bytes());
    }
    out
}

#[derive(Default)]
pub struct PackRegistry {
    infos: Vec<PackInfo>,
    scorers: Vec<(String, Arc<dyn OutputScorer>)>,
    rankers: Vec<(String, Arc<dyn CandidateRanker>)>,
    ai_engines: Vec<(String, Arc<AiPackEngine>)>,
}

static GLOBAL_PACK_REGISTRY: OnceLock<RwLock<PackRegistry>> = OnceLock::new();

impl PackRegistry {
    pub fn global() -> &'static RwLock<PackRegistry> {
        GLOBAL_PACK_REGISTRY.get_or_init(|| RwLock::new(PackRegistry::default()))
    }

    pub fn load_and_register_info(data: &[u8]) -> Result<PackInfo, String> {
        type PackComponents = (
            Option<Arc<dyn CandidateRanker>>,
            Option<Arc<dyn OutputScorer>>,
            Option<Arc<AiPackEngine>>,
        );
        let pack = load_pack_from_slice(data)?;
        let (maybe_ranker, maybe_scorer, maybe_ai): PackComponents =
            match pack.manifest.engine_format.as_str() {
                "ngram_lut_v1" => {
                    let s: Arc<dyn OutputScorer> = Arc::new(NgramPackScorer::from_pack(&pack)?);
                    (None, Some(s), None)
                }
                AI_GBDT_FORMAT_ID => {
                    let engine = Arc::new(AiPackEngine::from_pack(&pack)?);
                    let r: Arc<dyn CandidateRanker> =
                        Arc::clone(&engine) as Arc<dyn CandidateRanker>;
                    let s: Arc<dyn OutputScorer> = Arc::clone(&engine) as Arc<dyn OutputScorer>;
                    (Some(r), Some(s), Some(engine))
                }
                _ => (None, None, None),
            };

        let mut guard = Self::global()
            .write()
            .map_err(|_| "PackRegistry RwLock poisoned".to_string())?;
        let pack_id = pack.manifest.pack_id.clone();
        guard.infos.retain(|i| i.manifest.pack_id != pack_id);
        guard.scorers.retain(|(id, _)| id != &pack_id);
        guard.rankers.retain(|(id, _)| id != &pack_id);
        guard.ai_engines.retain(|(id, _)| id != &pack_id);

        if let Some(ranker) = maybe_ranker {
            guard.rankers.push((pack_id.clone(), ranker));
        }
        if let Some(scorer) = maybe_scorer {
            guard.scorers.push((pack_id.clone(), scorer));
        }
        if let Some(ai_eng) = maybe_ai {
            guard.ai_engines.push((pack_id, ai_eng));
        }
        let info = pack.pack_info();
        guard.infos.push(info.clone());
        Ok(info)
    }

    pub fn load_and_register(data: &[u8]) -> Result<PackManifest, String> {
        Self::load_and_register_info(data).map(|info| info.manifest)
    }

    pub fn unload(pack_id: &str) -> bool {
        let Ok(mut guard) = Self::global().write() else {
            return false;
        };
        let before = guard.infos.len();
        guard.infos.retain(|i| i.manifest.pack_id != pack_id);
        guard.scorers.retain(|(id, _)| id != pack_id);
        guard.rankers.retain(|(id, _)| id != pack_id);
        guard.ai_engines.retain(|(id, _)| id != pack_id);
        guard.infos.len() < before
    }

    pub fn loaded_pack_ids() -> Vec<String> {
        let Ok(guard) = Self::global().read() else {
            return Vec::new();
        };
        guard.infos.iter().map(|i| i.manifest.pack_id.clone()).collect()
    }

    pub fn loaded_manifests() -> Vec<PackManifest> {
        let Ok(guard) = Self::global().read() else {
            return Vec::new();
        };
        guard.infos.iter().map(|i| i.manifest.clone()).collect()
    }

    pub fn loaded_pack_infos() -> Vec<PackInfo> {
        let Ok(guard) = Self::global().read() else {
            return Vec::new();
        };
        guard.infos.clone()
    }

    pub fn pack_info(pack_id: Option<&str>) -> Option<PackInfo> {
        let Ok(guard) = Self::global().read() else {
            return None;
        };
        match pack_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(target) => guard
                .infos
                .iter()
                .rev()
                .find(|i| i.manifest.pack_id == target)
                .cloned(),
            None => guard.infos.last().cloned(),
        }
    }

    pub fn active_ranker() -> Option<Arc<dyn CandidateRanker>> {
        let Ok(guard) = Self::global().read() else {
            return None;
        };
        guard.rankers.last().map(|(_, r)| Arc::clone(r))
    }

    pub fn active_scorer() -> Option<Arc<dyn OutputScorer>> {
        let Ok(guard) = Self::global().read() else {
            return None;
        };
        guard.scorers.last().map(|(_, s)| Arc::clone(s))
    }

    pub fn active_ai_engine() -> Option<Arc<AiPackEngine>> {
        let Ok(guard) = Self::global().read() else {
            return None;
        };
        guard.ai_engines.last().map(|(_, e)| Arc::clone(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn generate_test_keys() -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    fn sample_manifest(payload: &[u8]) -> PackManifest {
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let sha256_payload = format!("{:x}", hasher.finalize());

        PackManifest {
            pack_id: "test-pack-v1".to_string(),
            pack_type: "ngram".to_string(),
            engine_format: "binary".to_string(),
            version: "1.0.0".to_string(),
            required_feature_version: FEATURE_SCHEMA_VERSION,
            min_core_version: "0.1.0".to_string(),
            size_bytes: payload.len(),
            recommended_ram_mb: 8,
            sha256_payload,
        }
    }

    #[test]
    fn test_embedded_public_key_is_valid() {
        assert_eq!(embedded_verifying_key().to_bytes(), EMBEDDED_PUBLIC_KEY);
    }

    #[test]
    fn test_valid_pack_roundtrip() {
        let (sk, vk) = generate_test_keys();
        let payload = b"MODEL_WEIGHTS_DATA_HERE_12345";
        let mut manifest = sample_manifest(payload);
        manifest.sha256_payload = manifest.sha256_payload.to_uppercase();

        let pack_bytes = create_pack(&manifest, payload, &sk).expect("create_pack should succeed");
        assert_eq!(&pack_bytes[0..4], b"VXC\0");
        assert_eq!(u16::from_le_bytes([pack_bytes[4], pack_bytes[5]]), 1);

        let parsed = parse_pack(&pack_bytes, &vk).expect("parse_pack should succeed");
        assert_eq!(parsed.manifest.pack_id, "test-pack-v1");
        assert_eq!(parsed.payload, payload);

        let presigned: &[u8] = include_bytes!("../../../packs/lang-vi-en-ngram-v1.vxc");
        let loaded = load_pack_from_slice(presigned).expect("load_pack_from_slice should pass");
        assert_eq!(loaded.manifest.pack_id, DEFAULT_NGRAM_PACK_ID);
    }

    #[test]
    fn test_invalid_signature_tampered_payload() {
        let (sk, vk) = generate_test_keys();
        let payload = b"LEGITIMATE_DATA";
        let manifest = sample_manifest(payload);

        let mut pack_bytes = create_pack(&manifest, payload, &sk).unwrap();
        let last_idx = pack_bytes.len() - 1;
        pack_bytes[last_idx] ^= 0xFF;

        let res = parse_pack(&pack_bytes, &vk);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Ed25519 signature verification failed"));
    }

    #[test]
    fn test_trailing_bytes_rejected() {
        let (sk, vk) = generate_test_keys();
        let payload = b"LEGITIMATE_DATA";
        let manifest = sample_manifest(payload);

        let mut pack_bytes = create_pack(&manifest, payload, &sk).unwrap();
        pack_bytes.extend_from_slice(b"TRAILING_JUNK");

        let res = parse_pack(&pack_bytes, &vk);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Unexpected trailing bytes"));
    }

    #[test]
    fn test_manifest_size_bytes_mismatch_rejected() {
        let (sk, vk) = generate_test_keys();
        let payload = b"ACTUAL_PAYLOAD_BYTES";
        let mut manifest = sample_manifest(payload);
        manifest.size_bytes = 0;

        let pack_bytes = create_pack(&manifest, payload, &sk).unwrap();
        let res = parse_pack(&pack_bytes, &vk);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Manifest size_bytes mismatch"));
    }

    #[test]
    fn test_min_core_version_too_high_rejected() {
        let (sk, vk) = generate_test_keys();
        let payload = b"SAMPLE_DATA";
        let mut manifest = sample_manifest(payload);
        manifest.min_core_version = "9.9.9".to_string();

        let pack_bytes = create_pack(&manifest, payload, &sk).unwrap();
        let res = parse_pack(&pack_bytes, &vk);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Core version too old"));
    }

    #[test]
    fn test_schema_version_mismatch() {
        let (sk, vk) = generate_test_keys();
        let payload = b"SAMPLE_DATA";
        let mut manifest = sample_manifest(payload);
        manifest.required_feature_version = 999;

        let pack_bytes = create_pack(&manifest, payload, &sk).unwrap();
        let res = parse_pack(&pack_bytes, &vk);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Incompatible feature schema version"));
    }

    #[test]
    fn test_invalid_magic_bytes() {
        let (sk, vk) = generate_test_keys();
        let payload = b"SAMPLE_DATA";
        let manifest = sample_manifest(payload);

        let mut pack_bytes = create_pack(&manifest, payload, &sk).unwrap();
        pack_bytes[0..4].copy_from_slice(b"VXC1");

        let res = parse_pack(&pack_bytes, &vk);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Invalid VXC magic bytes"));
    }

    #[test]
    fn test_unsupported_format_version_rejected() {
        let (sk, vk) = generate_test_keys();
        let payload = b"SAMPLE_DATA";
        let manifest = sample_manifest(payload);

        let mut pack_bytes = create_pack(&manifest, payload, &sk).unwrap();
        pack_bytes[4..6].copy_from_slice(&2u16.to_le_bytes());

        let res = parse_pack(&pack_bytes, &vk);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Unsupported VXC pack format version"));
    }

    #[test]
    fn test_oversized_manifest_rejected() {
        let (_, vk) = generate_test_keys();
        let mut malformed = Vec::new();
        malformed.extend_from_slice(VXC_MAGIC);
        malformed.extend_from_slice(&VXC_PACK_FORMAT.to_le_bytes());
        malformed.extend_from_slice(&[0u8; 64]);
        let oversized = (MAX_MANIFEST_SIZE + 1) as u32;
        malformed.extend_from_slice(&oversized.to_le_bytes());

        let res = parse_pack(&malformed, &vk);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Manifest size exceeds 64 KiB limit"));
    }

    #[test]
    fn test_oversized_u64_payload_len_rejected() {
        let (_, vk) = generate_test_keys();
        let mut malformed = Vec::new();
        malformed.extend_from_slice(VXC_MAGIC);
        malformed.extend_from_slice(&VXC_PACK_FORMAT.to_le_bytes());
        malformed.extend_from_slice(&[0u8; 64]);
        malformed.extend_from_slice(&2u32.to_le_bytes());
        malformed.extend_from_slice(b"{}");
        let huge_payload_len: u64 = (1u64 << 32) + 16;
        malformed.extend_from_slice(&huge_payload_len.to_le_bytes());

        let res = parse_pack(&malformed, &vk);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Payload size exceeds 32 MiB limit"));
    }

    #[test]
    fn test_create_pack_rejects_oversized_manifest() {
        let (sk, _) = generate_test_keys();
        let payload = b"ok";
        let mut manifest = sample_manifest(payload);
        manifest.pack_id = "x".repeat(MAX_MANIFEST_SIZE + 10);

        let res = create_pack(&manifest, payload, &sk);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Manifest size exceeds 64 KiB limit"));
    }

    #[test]
    fn test_vic_metadata_ed25519_signing_and_pack_info() {
        let (sk, vk) = generate_test_keys();
        let payload = build_default_ngram_payload();
        let mut manifest = sample_manifest(&payload);
        manifest.pack_id = "vic-meta-test".to_string();
        manifest.version = "1.1.1".to_string();
        manifest.engine_format = "ngram_lut_v1".to_string();

        let metadata = PackMetadata {
            display_name: Some("Vic-1.1.1".to_string()),
            description_vi: Some("Mo hinh phan loai Nhom B va loc nhanh rac Deep Decode.".to_string()),
            description_en: Some("Group B codec ranker and Deep Decode junk filter.".to_string()),
            capabilities: vec![
                "group_b_ranker".to_string(),
                "deep_junk_filter".to_string(),
                "vi_en_readability".to_string(),
            ],
        };

        let pack_bytes = create_pack_with_metadata(&manifest, &metadata, &payload, &sk)
            .expect("create_pack_with_metadata should succeed");

        let parsed = parse_pack(&pack_bytes, &vk).expect("parse_pack with metadata should pass");
        assert_eq!(parsed.manifest.pack_id, "vic-meta-test");
        assert_eq!(parsed.manifest.version, "1.1.1");
        assert_eq!(parsed.metadata, metadata);

        let mut tampered_meta = pack_bytes.clone();
        tampered_meta[HEADER_PREFIX_LEN + 10] ^= 0x01;
        let err = parse_pack(&tampered_meta, &vk).unwrap_err();
        assert!(err.contains("Ed25519 signature verification failed"));
    }
}


