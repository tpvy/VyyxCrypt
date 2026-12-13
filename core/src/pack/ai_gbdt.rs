use crate::codecs::CodecRegistry;
use crate::features::FeatureSnapshot;
use crate::pack::VxcPack;
use crate::scoring::{
    calibration::interpolate_lut_11, is_cipher_substituted_json, score_baseline_with_report,
    CandidateRanker, HeuristicRanker, OutputScorer,
};
use crate::validators::{has_disallowed_control_bytes, ValidationReport};

pub const AI_GBDT_MAGIC: &[u8; 4] = b"VAI1";

pub const AI_GBDT_FORMAT_ID: &str = "ai_gbdt_v1";

pub const AI_GBDT_PAYLOAD_VERSION: u16 = 1;

pub const AI_FLAG_DEEP_JUNK_HEAD: u16 = 0x0001;

pub const AI_RANKER_FEAT_DIM: usize = 40;

pub const AI_SCORER_FEAT_DIM: usize = 36;

pub const AI_JUNK_FEAT_DIM: usize = 40;

pub const TRIGRAM_LUT_LEN: usize = 26 * 26 * 26;

pub const MAX_AI_CLASSES: usize = 32;
pub const MAX_RANKER_TREES: usize = 1024;
pub const MAX_SCORER_TREES: usize = 512;
pub const MAX_JUNK_TREES: usize = 512;
pub const MAX_NODES_PER_TREE: usize = 127;
pub const MAX_AI_WORDS: usize = 2048;

const LEAF_FEATURE_MARKER: u8 = 255;

#[derive(Debug, Clone, Copy)]
pub struct GbdtNode {

    pub feature_idx: u8,

    pub left_idx: u8,

    pub right_idx: u8,

    pub val: f32,
}

#[derive(Debug, Clone)]
pub struct GbdtTree {
    pub class_idx: u16,
    pub nodes: Vec<GbdtNode>,
}

impl GbdtTree {

    #[inline]
    pub fn evaluate(&self, features: &[f32]) -> f32 {
        let mut idx = 0usize;

        for _ in 0..self.nodes.len() {
            let node = self.nodes[idx];
            if node.feature_idx == LEAF_FEATURE_MARKER {
                return node.val;
            }
            let fval = features[node.feature_idx as usize];
            idx = if fval <= node.val {
                node.left_idx as usize
            } else {
                node.right_idx as usize
            };
        }
        0.0
    }
}

#[derive(Debug, Clone)]
pub struct AiPackEngine {
    pub pack_id: String,
    pub class_names: Vec<String>,
    pub unigrams: [u16; 26],
    pub bigrams: [u16; 676],
    pub trigrams: Vec<u8>,
    pub words: Vec<(String, u16)>,
    pub ranker_base_scores: Vec<f32>,
    pub ranker_trees: Vec<GbdtTree>,
    pub scorer_base_score: f32,
    pub scorer_trees: Vec<GbdtTree>,
    pub calibration_lut: [f32; 11],

    pub blend_params: [f32; 4],
    pub junk_base_score: f32,
    pub junk_keep_threshold: f32,
    pub junk_temperature: f32,
    pub junk_trees: Vec<GbdtTree>,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "ai_gbdt_v1 cursor overflow".to_string())?;
        if end > self.data.len() {
            return Err(format!(
                "Truncated ai_gbdt_v1 payload: needed {} bytes at offset {}, total {}",
                len,
                self.pos,
                self.data.len()
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_f32(&mut self) -> Result<f32, String> {
        let b = self.read_bytes(4)?;
        let val = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if !val.is_finite() {
            return Err("Non-finite f32 value in ai_gbdt_v1 payload".to_string());
        }
        Ok(val)
    }
}

fn parse_gbdt_trees(
    cur: &mut Cursor<'_>,
    num_trees: usize,
    max_classes: usize,
    feat_dim: usize,
) -> Result<Vec<GbdtTree>, String> {
    let mut trees = Vec::with_capacity(num_trees);
    for t_idx in 0..num_trees {
        let class_idx = cur.read_u16()?;
        if (class_idx as usize) >= max_classes {
            return Err(format!(
                "Tree {t_idx} class_idx {class_idx} out of range (max {max_classes})"
            ));
        }
        let num_nodes = cur.read_u16()? as usize;
        if num_nodes == 0 || num_nodes > MAX_NODES_PER_TREE {
            return Err(format!(
                "Tree {t_idx} invalid node count {num_nodes} (must be 1..={MAX_NODES_PER_TREE})"
            ));
        }
        let mut nodes = Vec::with_capacity(num_nodes);
        for n_idx in 0..num_nodes {
            let feature_idx = cur.read_u8()?;
            let left_idx = cur.read_u8()?;
            let right_idx = cur.read_u8()?;
            let _pad = cur.read_u8()?;
            let val = cur.read_f32()?;
            if feature_idx != LEAF_FEATURE_MARKER {
                if (feature_idx as usize) >= feat_dim {
                    return Err(format!(
                        "Tree {t_idx} node {n_idx} feature_idx {feature_idx} >= feat_dim {feat_dim}"
                    ));
                }
                if (left_idx as usize) >= num_nodes
                    || (right_idx as usize) >= num_nodes
                    || (left_idx as usize) <= n_idx
                    || (right_idx as usize) <= n_idx
                {
                    return Err(format!(
                        "Tree {t_idx} node {n_idx} invalid or cyclic child indices ({left_idx}, {right_idx}) for num_nodes={num_nodes}"
                    ));
                }
            }
            nodes.push(GbdtNode {
                feature_idx,
                left_idx,
                right_idx,
                val,
            });
        }
        trees.push(GbdtTree { class_idx, nodes });
    }
    Ok(trees)
}

impl AiPackEngine {

    pub fn from_pack(pack: &VxcPack) -> Result<Self, String> {
        let mut cur = Cursor::new(&pack.payload);

        let magic = cur.read_bytes(4)?;
        if magic != AI_GBDT_MAGIC {
            return Err("Invalid ai_gbdt_v1 payload magic: expected b\"VAI1\"".to_string());
        }
        let payload_version = cur.read_u16()?;
        if payload_version != AI_GBDT_PAYLOAD_VERSION {
            return Err(format!(
                "Unsupported ai_gbdt_v1 payload version: expected {}, got {}",
                AI_GBDT_PAYLOAD_VERSION, payload_version
            ));
        }
        let flags = cur.read_u16()?;
        if (flags & !AI_FLAG_DEEP_JUNK_HEAD) != 0 {
            return Err(format!("Unsupported ai_gbdt_v1 flags: 0x{flags:04x}"));
        }

        let ranker_feat_dim = cur.read_u16()? as usize;
        if ranker_feat_dim != AI_RANKER_FEAT_DIM {
            return Err(format!(
                "ai_gbdt_v1 ranker feature dim mismatch: expected {}, got {}",
                AI_RANKER_FEAT_DIM, ranker_feat_dim
            ));
        }
        let scorer_feat_dim = cur.read_u16()? as usize;
        if scorer_feat_dim != AI_SCORER_FEAT_DIM {
            return Err(format!(
                "ai_gbdt_v1 scorer feature dim mismatch: expected {}, got {}",
                AI_SCORER_FEAT_DIM, scorer_feat_dim
            ));
        }

        let num_classes = cur.read_u16()? as usize;
        if num_classes == 0 || num_classes > MAX_AI_CLASSES {
            return Err(format!(
                "Invalid ai_gbdt_v1 num_classes: {num_classes} (must be 1..={MAX_AI_CLASSES})"
            ));
        }
        let mut class_names = Vec::with_capacity(num_classes);
        for _ in 0..num_classes {
            let clen = cur.read_u8()? as usize;
            if clen == 0 || clen > 48 {
                return Err(format!("Invalid class name length {clen} in ai_gbdt_v1"));
            }
            let cbytes = cur.read_bytes(clen)?;
            if !cbytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
            {
                return Err("Invalid class name characters in ai_gbdt_v1".to_string());
            }
            let cname = std::str::from_utf8(cbytes)
                .map_err(|_| "Invalid UTF-8 class name".to_string())?
                .to_string();
            class_names.push(cname);
        }

        let mut unigrams = [0u16; 26];
        for slot in &mut unigrams {
            let v = cur.read_u16()?;
            if v > 1000 {
                return Err(format!("ai_gbdt_v1 unigram weight {v} > 1000"));
            }
            *slot = v;
        }
        let mut bigrams = [0u16; 676];
        for slot in &mut bigrams {
            let v = cur.read_u16()?;
            if v > 1000 {
                return Err(format!("ai_gbdt_v1 bigram weight {v} > 1000"));
            }
            *slot = v;
        }
        let trigrams = cur.read_bytes(TRIGRAM_LUT_LEN)?.to_vec();

        let word_count = cur.read_u16()? as usize;
        if word_count > MAX_AI_WORDS {
            return Err(format!(
                "ai_gbdt_v1 word_count {word_count} exceeds max {MAX_AI_WORDS}"
            ));
        }
        let mut words = Vec::with_capacity(word_count);
        for _ in 0..word_count {
            let wlen = cur.read_u8()? as usize;
            if wlen == 0 || wlen > 32 {
                return Err(format!("Invalid ai_gbdt_v1 word length {wlen}"));
            }
            let wbytes = cur.read_bytes(wlen)?;
            if !wbytes.iter().all(|b| b.is_ascii_lowercase()) {
                return Err("ai_gbdt_v1 word must be lowercase ASCII".to_string());
            }
            let wstr = std::str::from_utf8(wbytes)
                .map_err(|_| "Invalid UTF-8 word in ai_gbdt_v1".to_string())?
                .to_string();
            let weight = cur.read_u16()?;
            if weight > 1000 {
                return Err(format!("ai_gbdt_v1 word weight {weight} > 1000"));
            }
            words.push((wstr, weight));
        }
        words.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut ranker_base_scores = Vec::with_capacity(num_classes);
        for _ in 0..num_classes {
            ranker_base_scores.push(cur.read_f32()?);
        }
        let num_ranker_trees = cur.read_u16()? as usize;
        if num_ranker_trees > MAX_RANKER_TREES {
            return Err(format!(
                "ai_gbdt_v1 ranker tree count {num_ranker_trees} > {MAX_RANKER_TREES}"
            ));
        }
        let ranker_trees = parse_gbdt_trees(&mut cur, num_ranker_trees, num_classes, AI_RANKER_FEAT_DIM)?;

        let scorer_base_score = cur.read_f32()?;
        let num_scorer_trees = cur.read_u16()? as usize;
        if num_scorer_trees > MAX_SCORER_TREES {
            return Err(format!(
                "ai_gbdt_v1 scorer tree count {num_scorer_trees} > {MAX_SCORER_TREES}"
            ));
        }
        let scorer_trees = parse_gbdt_trees(&mut cur, num_scorer_trees, 1, AI_SCORER_FEAT_DIM)?;

        let mut calibration_lut = [0.0f32; 11];
        for i in 0..11 {
            let v = cur.read_f32()?;
            if !(0.0..=1.0).contains(&v) {
                return Err(format!("ai_gbdt_v1 calibration knot[{i}]={v} out of [0,1]"));
            }
            if i > 0 && v < calibration_lut[i - 1] {
                return Err(format!(
                    "ai_gbdt_v1 calibration_lut not monotonic at knot {i}: {} < {}",
                    v,
                    calibration_lut[i - 1]
                ));
            }
            calibration_lut[i] = v;
        }
        let mut blend_params = [0.0f32; 4];
        for slot in &mut blend_params {
            let v = cur.read_f32()?;
            if !(0.0..=1.0).contains(&v) {
                return Err(format!("ai_gbdt_v1 blend_param {v} out of [0,1]"));
            }
            *slot = v;
        }

        let (junk_base_score, junk_keep_threshold, junk_temperature, junk_trees) =
            if (flags & AI_FLAG_DEEP_JUNK_HEAD) != 0 {
                let junk_feat_dim = cur.read_u16()? as usize;
                if junk_feat_dim != AI_JUNK_FEAT_DIM {
                    return Err(format!(
                        "ai_gbdt_v1 junk feature dim mismatch: expected {}, got {}",
                        AI_JUNK_FEAT_DIM, junk_feat_dim
                    ));
                }
                let j_base = cur.read_f32()?;
                let j_thresh = cur.read_f32()?;
                if !(0.05..=0.95).contains(&j_thresh) {
                    return Err(format!(
                        "ai_gbdt_v1 junk_keep_threshold {j_thresh} out of [0.05, 0.95]"
                    ));
                }
                let j_temp = cur.read_f32()?;
                if !(0.20..=5.0).contains(&j_temp) {
                    return Err(format!(
                        "ai_gbdt_v1 junk_temperature {j_temp} out of [0.20, 5.0]"
                    ));
                }
                let num_junk_trees = cur.read_u16()? as usize;
                if num_junk_trees == 0 || num_junk_trees > MAX_JUNK_TREES {
                    return Err(format!(
                        "ai_gbdt_v1 junk tree count {num_junk_trees} out of 1..={MAX_JUNK_TREES}"
                    ));
                }
                let j_trees = parse_gbdt_trees(&mut cur, num_junk_trees, 1, AI_JUNK_FEAT_DIM)?;
                (j_base, j_thresh, j_temp, j_trees)
            } else {
                (0.0, 0.50, 1.0, Vec::new())
            };

        if cur.remaining() != 0 {
            return Err(format!(
                "Trailing bytes in ai_gbdt_v1 payload: {} bytes left",
                cur.remaining()
            ));
        }

        Ok(Self {
            pack_id: pack.manifest.pack_id.clone(),
            class_names,
            unigrams,
            bigrams,
            trigrams,
            words,
            ranker_base_scores,
            ranker_trees,
            scorer_base_score,
            scorer_trees,
            calibration_lut,
            blend_params,
            junk_base_score,
            junk_keep_threshold,
            junk_temperature,
            junk_trees,
        })
    }

    pub fn evaluate_ngram_stats(&self, bytes: &[u8]) -> (f32, f32, f32) {
        let mut uni_sum = 0u64;
        let mut uni_cnt = 0u64;
        let mut bi_sum = 0u64;
        let mut bi_cnt = 0u64;
        let mut tri_sum = 0u64;
        let mut tri_cnt = 0u64;
        let mut long_run_alpha_cnt = 0u64;

        let sample_bytes = &bytes[..bytes.len().min(256)];
        let (sample_len, has_ws, digit_cnt) = if sample_bytes.is_ascii() {
            let ws = sample_bytes.iter().any(|b| b.is_ascii_whitespace());
            let dc = sample_bytes.iter().filter(|b| b.is_ascii_digit()).count();
            (sample_bytes.len(), ws, dc)
        } else if let Ok(s) = std::str::from_utf8(bytes) {
            let mut len = 0usize;
            let mut ws = false;
            let mut dc = 0usize;
            for c in s.chars().take(256) {
                if !is_combining_mark(c) {
                    len += 1;
                    if c.is_whitespace() {
                        ws = true;
                    } else if c.is_ascii_digit() {
                        dc += 1;
                    }
                }
            }
            (len, ws, dc)
        } else {
            let ws = sample_bytes.iter().any(|b| b.is_ascii_whitespace());
            let dc = sample_bytes.iter().filter(|b| b.is_ascii_digit()).count();
            (sample_bytes.len(), ws, dc)
        };

        let is_digit_heavy_spaceless = !has_ws && sample_len >= 8 && digit_cnt * 4 >= sample_len;

        let mut run_len = 0usize;
        let mut r0 = 0usize;
        let mut r1 = 0usize;
        let mut r2 = 0usize;
        let mut prev2: Option<usize> = None;
        let mut prev1: Option<usize> = None;

        let mut push_step = |opt_idx: Option<usize>| {
            let Some(idx) = opt_idx else {
                run_len = 0;
                prev2 = None;
                prev1 = None;
                return;
            };
            uni_sum += u64::from(self.unigrams[idx]);
            uni_cnt += 1;
            run_len += 1;

            if is_digit_heavy_spaceless {
                match run_len {
                    1 => r0 = idx,
                    2 => r1 = idx,
                    3 => r2 = idx,
                    4 => {
                        bi_sum += u64::from(self.bigrams[r0 * 26 + r1])
                            + u64::from(self.bigrams[r1 * 26 + r2])
                            + u64::from(self.bigrams[r2 * 26 + idx]);
                        bi_cnt += 3;
                        tri_sum += u64::from(self.trigrams[r0 * 676 + r1 * 26 + r2])
                            + u64::from(self.trigrams[r1 * 676 + r2 * 26 + idx]);
                        tri_cnt += 2;
                        long_run_alpha_cnt += 4;
                        prev2 = Some(r2);
                        prev1 = Some(idx);
                    }
                    _ => {
                        if let Some(p1) = prev1 {
                            bi_sum += u64::from(self.bigrams[p1 * 26 + idx]);
                            bi_cnt += 1;
                            if let Some(p2) = prev2 {
                                tri_sum += u64::from(self.trigrams[p2 * 676 + p1 * 26 + idx]);
                                tri_cnt += 1;
                            }
                        }
                        long_run_alpha_cnt += 1;
                        prev2 = prev1;
                        prev1 = Some(idx);
                    }
                }
            } else {
                if let Some(p1) = prev1 {
                    bi_sum += u64::from(self.bigrams[p1 * 26 + idx]);
                    bi_cnt += 1;
                    if let Some(p2) = prev2 {
                        tri_sum += u64::from(self.trigrams[p2 * 676 + p1 * 26 + idx]);
                        tri_cnt += 1;
                    }
                }
                prev2 = prev1;
                prev1 = Some(idx);
            }
        };

        if bytes.is_ascii() {
            for &b in sample_bytes {
                if b.is_ascii_alphabetic() {
                    push_step(Some((b.to_ascii_lowercase() - b'a') as usize));
                } else {
                    push_step(None);
                }
            }
        } else if let Ok(s) = std::str::from_utf8(bytes) {
            for c in s.chars().take(256) {
                if let Some(letter) = fold_latin_lower(c) {
                    push_step(Some((letter - b'a') as usize));
                } else if !is_combining_mark(c) {
                    push_step(None);
                }
            }
        } else {
            for &b in sample_bytes {
                if b.is_ascii_alphabetic() {
                    push_step(Some((b.to_ascii_lowercase() - b'a') as usize));
                } else {
                    push_step(None);
                }
            }
        }

        if uni_cnt == 0 {
            return (0.0, 0.0, 0.0);
        }
        let uni_avg = ((uni_sum as f32) / ((uni_cnt as f32) * 1000.0)).clamp(0.0, 1.0);
        if is_digit_heavy_spaceless {
            let coverage = if digit_cnt * 3 >= sample_len {
                (long_run_alpha_cnt as f32 / uni_cnt as f32).clamp(0.0, 1.0)
            } else {
                1.0
            };
            let bi_avg = if bi_cnt > 0 {
                (((bi_sum as f32) / ((bi_cnt as f32) * 1000.0)) * coverage).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let tri_avg = if tri_cnt > 0 {
                (((tri_sum as f32) / ((tri_cnt as f32) * 255.0)) * coverage).clamp(0.0, 1.0)
            } else {
                0.0
            };
            (uni_avg, bi_avg, tri_avg)
        } else {
            let bi_avg = if bi_cnt > 0 {
                ((bi_sum as f32) / ((bi_cnt as f32) * 1000.0)).clamp(0.0, 1.0)
            } else {
                uni_avg
            };
            let tri_avg = if tri_cnt > 0 {
                ((tri_sum as f32) / ((tri_cnt as f32) * 255.0)).clamp(0.0, 1.0)
            } else if uni_cnt < 3 || has_ws {
                bi_avg
            } else {
                0.0
            };
            (uni_avg, bi_avg, tri_avg)
        }
    }

    fn evaluate_ranker_ngram_stats(&self, bytes: &[u8]) -> (f32, f32, f32) {
        let mut uni_sum = 0u64;
        let mut uni_cnt = 0u64;
        let mut bi_sum = 0u64;
        let mut bi_cnt = 0u64;
        let mut tri_sum = 0u64;
        let mut tri_cnt = 0u64;
        let mut prev2: Option<usize> = None;
        let mut prev1: Option<usize> = None;

        if bytes.is_ascii() {
            for &b in bytes.iter().take(256) {
                if b.is_ascii_alphabetic() {
                    let idx = (b.to_ascii_lowercase() - b'a') as usize;
                    uni_sum += u64::from(self.unigrams[idx]);
                    uni_cnt += 1;
                    if let Some(p1) = prev1 {
                        bi_sum += u64::from(self.bigrams[p1 * 26 + idx]);
                        bi_cnt += 1;
                    }
                    if let (Some(p2), Some(p1)) = (prev2, prev1) {
                        tri_sum += u64::from(self.trigrams[p2 * 676 + p1 * 26 + idx]);
                        tri_cnt += 1;
                    }
                    prev2 = prev1;
                    prev1 = Some(idx);
                } else {
                    prev2 = None;
                    prev1 = None;
                }
            }
        } else if let Ok(s) = std::str::from_utf8(bytes) {
            for c in s.chars().take(256) {
                if let Some(letter) = fold_latin_lower(c) {
                    let idx = (letter - b'a') as usize;
                    uni_sum += u64::from(self.unigrams[idx]);
                    uni_cnt += 1;
                    if let Some(p1) = prev1 {
                        bi_sum += u64::from(self.bigrams[p1 * 26 + idx]);
                        bi_cnt += 1;
                    }
                    if let (Some(p2), Some(p1)) = (prev2, prev1) {
                        tri_sum += u64::from(self.trigrams[p2 * 676 + p1 * 26 + idx]);
                        tri_cnt += 1;
                    }
                    prev2 = prev1;
                    prev1 = Some(idx);
                } else if !is_combining_mark(c) {
                    prev2 = None;
                    prev1 = None;
                }
            }
        } else {
            for &b in bytes.iter().take(256) {
                if b.is_ascii_alphabetic() {
                    let idx = (b.to_ascii_lowercase() - b'a') as usize;
                    uni_sum += u64::from(self.unigrams[idx]);
                    uni_cnt += 1;
                    if let Some(p1) = prev1 {
                        bi_sum += u64::from(self.bigrams[p1 * 26 + idx]);
                        bi_cnt += 1;
                    }
                    if let (Some(p2), Some(p1)) = (prev2, prev1) {
                        tri_sum += u64::from(self.trigrams[p2 * 676 + p1 * 26 + idx]);
                        tri_cnt += 1;
                    }
                    prev2 = prev1;
                    prev1 = Some(idx);
                } else {
                    prev2 = None;
                    prev1 = None;
                }
            }
        }

        if uni_cnt == 0 {
            return (0.0, 0.0, 0.0);
        }
        let uni_avg = ((uni_sum as f32) / ((uni_cnt as f32) * 1000.0)).clamp(0.0, 1.0);
        let bi_avg = if bi_cnt > 0 {
            ((bi_sum as f32) / ((bi_cnt as f32) * 1000.0)).clamp(0.0, 1.0)
        } else {
            uni_avg
        };
        let tri_avg = if tri_cnt > 0 {
            ((tri_sum as f32) / ((tri_cnt as f32) * 255.0)).clamp(0.0, 1.0)
        } else {
            bi_avg
        };
        (uni_avg, bi_avg, tri_avg)
    }

    #[inline]
    fn evaluate_ascii_transformed_trigram(&self, slice: &[u8], mode: u8) -> f32 {
        let mut tri_sum = 0u64;
        let mut tri_cnt = 0u64;
        let mut bi_sum = 0u64;
        let mut bi_cnt = 0u64;
        let mut prev2: Option<usize> = None;
        let mut prev1: Option<usize> = None;

        for &raw in slice {
            let b = match mode {
                1 => {
                    if raw.is_ascii_lowercase() {
                        b'a' + (raw - b'a' + 13) % 26
                    } else if raw.is_ascii_uppercase() {
                        b'A' + (raw - b'A' + 13) % 26
                    } else {
                        raw
                    }
                }
                2 => {
                    if raw.is_ascii_lowercase() {
                        b'z' - (raw - b'a')
                    } else if raw.is_ascii_uppercase() {
                        b'Z' - (raw - b'A')
                    } else {
                        raw
                    }
                }
                _ => raw,
            };
            if b.is_ascii_alphabetic() {
                let idx = (b.to_ascii_lowercase() - b'a') as usize;
                if let Some(p1) = prev1 {
                    bi_sum += u64::from(self.bigrams[p1 * 26 + idx]);
                    bi_cnt += 1;
                    if let Some(p2) = prev2 {
                        tri_sum += u64::from(self.trigrams[p2 * 676 + p1 * 26 + idx]);
                        tri_cnt += 1;
                    }
                }
                prev2 = prev1;
                prev1 = Some(idx);
            } else {
                prev2 = None;
                prev1 = None;
            }
        }
        if tri_cnt > 0 {
            ((tri_sum as f32) / ((tri_cnt as f32) * 255.0)).clamp(0.0, 1.0)
        } else if bi_cnt > 0 {
            ((bi_sum as f32) / ((bi_cnt as f32) * 1000.0)).clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    fn evaluate_word_and_corruption_stats(&self, bytes: &[u8]) -> (f32, f32) {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return (0.0, 0.0);
        };
        let mut total_words = 0usize;
        let mut hit_words = 0usize;
        let mut corrupt_words = 0usize;
        let mut buf = [0u8; 32];

        for raw_tok in text.split_whitespace().take(64) {
            let punct_trimmed = raw_tok.trim_matches(|c: char| {
                matches!(
                    c,
                    '.' | ',' | '!' | '?' | ':' | ';' | '"' | '\'' | '—' | '–'
                )
            });
            if punct_trimmed.is_empty() {
                continue;
            }

            let trimmed = if (punct_trimmed.starts_with('(')
                && punct_trimmed.ends_with(')')
                && punct_trimmed.len() > 2
                && !punct_trimmed[1..punct_trimmed.len() - 1].contains(['(', ')']))
                || (punct_trimmed.starts_with('[')
                    && punct_trimmed.ends_with(']')
                    && punct_trimmed.len() > 2
                    && !punct_trimmed[1..punct_trimmed.len() - 1].contains(['[', ']']))
            {
                &punct_trimmed[1..punct_trimmed.len() - 1]
            } else if let Some(open_idx) = punct_trimmed.find('(') {
                if open_idx >= 2
                    && punct_trimmed.ends_with(')')
                    && !punct_trimmed[open_idx + 1..punct_trimmed.len() - 1].is_empty()
                    && punct_trimmed[open_idx + 1..punct_trimmed.len() - 1]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                {
                    &punct_trimmed[..open_idx]
                } else {
                    punct_trimmed
                }
            } else {
                punct_trimmed
            };

            if trimmed.is_empty() {
                continue;
            }
            let mut has_letter = false;
            let mut has_corrupt_sym = false;
            let mut buf_len = 0usize;
            let mut pure_latin = true;

            for c in trimmed.chars() {
                if let Some(b) = fold_latin_lower(c) {
                    has_letter = true;
                    if buf_len < buf.len() {
                        buf[buf_len] = b;
                        buf_len += 1;
                    } else {
                        pure_latin = false;
                    }
                } else if is_combining_mark(c) {
                    continue;
                } else if is_rot47_corrupt_symbol(c) {
                    has_corrupt_sym = true;
                    pure_latin = false;
                } else if c != '-' && c != '\'' {
                    pure_latin = false;
                }
            }

            if has_letter {
                total_words += 1;
                if has_corrupt_sym {
                    corrupt_words += 1;
                } else if pure_latin && buf_len >= 2 && !self.words.is_empty() {
                    if let Ok(key) = std::str::from_utf8(&buf[..buf_len]) {
                        if self
                            .words
                            .binary_search_by(|(w, _)| w.as_str().cmp(key))
                            .is_ok()
                        {
                            hit_words += 1;
                        }
                    }
                }
            } else if trimmed.chars().any(is_rot47_corrupt_symbol) {
                let is_standalone_op = matches!(trimmed, "+" | "=" | "&" | "*");
                let num_core = trimmed
                    .trim_start_matches(['$', '#', '+'])
                    .trim_end_matches('%');
                let is_clean_numeric_unit = !num_core.is_empty()
                    && num_core
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b','));
                if !is_standalone_op && !is_clean_numeric_unit {
                    total_words += 1;
                    corrupt_words += 1;
                }
            }
        }

        if total_words == 0 {
            return (0.0, 0.0);
        }
        (
            (hit_words as f32) / (total_words as f32),
            (corrupt_words as f32) / (total_words as f32),
        )
    }

    pub fn extract_ranker_features(&self, features: &FeatureSnapshot) -> [f32; AI_RANKER_FEAT_DIM] {
        let mut x = [0.0f32; AI_RANKER_FEAT_DIM];
        fill_v1_features(features, &mut x[..24]);

        let raw_head = &features.head_bytes[..features.head_len];
        let trimmed = raw_head.trim_ascii();
        let tlen = if features.byte_len <= features.head_len {
            trimmed.len()
        } else {
            let lead = raw_head.iter().take_while(|b| b.is_ascii_whitespace()).count();
            let raw_tail = &features.tail_bytes[..features.tail_len];
            let trail = raw_tail
                .iter()
                .rev()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            features.byte_len.saturating_sub(lead + trail)
        };

        x[24] = (tlen % 4) as f32;
        x[25] = (tlen % 8) as f32;

        let n = trimmed.len();
        if n > 0 {
            let nf = n as f32;
            let mut has_b64_std = false;
            let mut has_b64_url = false;
            let mut non_b64_print = 0usize;
            let mut b85_chars = 0usize;
            let mut b58_chars = 0usize;
            let mut b32hex_chars = 0usize;
            let mut hex_letters = 0usize;
            let mut non_hex_letters = 0usize;
            let mut rot47_syms = 0usize;
            let mut vowels = 0usize;
            let mut alphas = 0usize;

            for &b in trimmed {
                if b == b'+' || b == b'/' {
                    has_b64_std = true;
                }
                if b == b'-' || b == b'_' {
                    has_b64_url = true;
                }
                let is_b64 =
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_');
                if (b.is_ascii_graphic() || b == b' ') && !is_b64 {
                    non_b64_print += 1;
                }
                if is_rfc1924_or_z85_byte(b) {
                    b85_chars += 1;
                }
                if is_base58_byte(b) {
                    b58_chars += 1;
                }
                if matches!(b, b'0'..=b'9' | b'A'..=b'V' | b'a'..=b'v' | b'=') {
                    b32hex_chars += 1;
                }
                if matches!(b, b'a'..=b'f' | b'A'..=b'F') {
                    hex_letters += 1;
                } else if b.is_ascii_alphabetic() {
                    non_hex_letters += 1;
                }
                if is_rot47_heavy_symbol_byte(b) {
                    rot47_syms += 1;
                }
                if b.is_ascii_alphabetic() {
                    alphas += 1;
                    if matches!(b.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
                        vowels += 1;
                    }
                }
            }

            x[26] = if has_b64_std { 1.0 } else { 0.0 };
            x[27] = if has_b64_url { 1.0 } else { 0.0 };
            x[28] = non_b64_print as f32 / nf;
            x[29] = b85_chars as f32 / nf;
            x[30] = b58_chars as f32 / nf;
            x[31] = b32hex_chars as f32 / nf;
            x[32] = hex_letters as f32 / nf;
            x[33] = non_hex_letters as f32 / nf;
            x[34] = rot47_syms as f32 / nf;
            let alpha_sum = features.alpha_upper_ratio + features.alpha_lower_ratio;
            x[35] = if alpha_sum > 1e-6 {
                features.alpha_upper_ratio.min(features.alpha_lower_ratio) / alpha_sum
            } else {
                0.0
            };
            x[36] = if alphas > 0 {
                vowels as f32 / alphas as f32
            } else {
                0.0
            };

            let (_, bi_avg, tri_avg) = self.evaluate_ranker_ngram_stats(trimmed);
            x[37] = bi_avg;
            x[38] = tri_avg;
            let rot13_tri = self.evaluate_ascii_transformed_trigram(trimmed, 1);
            let atbash_tri = self.evaluate_ascii_transformed_trigram(trimmed, 2);
            x[39] = rot13_tri - atbash_tri;
        }

        x
    }

    pub fn extract_scorer_features(
        &self,
        bytes: &[u8],
        features: &FeatureSnapshot,
        report: &ValidationReport,
        base_score: f32,
    ) -> [f32; AI_SCORER_FEAT_DIM] {
        let mut x = [0.0f32; AI_SCORER_FEAT_DIM];
        fill_v1_features(features, &mut x[..24]);

        x[24] = base_score;
        x[25] = if report.is_clean_utf8 { 1.0 } else { 0.0 };
        x[26] = if report.is_terminal_structure() { 1.0 } else { 0.0 };

        let (uni, bi, tri) = self.evaluate_ngram_stats(bytes);
        x[27] = uni;
        x[28] = bi;
        x[29] = tri;

        let (word_hit, corrupt_word) = self.evaluate_word_and_corruption_stats(bytes);
        x[30] = word_hit;
        x[31] = corrupt_word;

        let sample_len = bytes.len().min(512);
        let mut susp_punct = 0usize;
        let mut alphas = 0usize;
        let mut vowels = 0usize;
        let mut cur_cons = 0usize;
        let mut max_cons = 0usize;
        for &b in &bytes[..sample_len] {
            if is_suspicious_punct_byte(b) {
                susp_punct += 1;
            }
            if b.is_ascii_alphabetic() {
                alphas += 1;
                if matches!(b.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u' | b'y') {
                    vowels += 1;
                    cur_cons = 0;
                } else {
                    cur_cons += 1;
                    if cur_cons > max_cons {
                        max_cons = cur_cons;
                    }
                }
            } else {
                cur_cons = 0;
            }
        }
        x[32] = if sample_len > 0 {
            susp_punct as f32 / sample_len as f32
        } else {
            0.0
        };
        x[33] = if alphas > 0 {
            vowels as f32 / alphas as f32
        } else {
            0.0
        };
        x[34] = features.alpha_upper_ratio + features.alpha_lower_ratio;
        x[35] = (max_cons.min(12) as f32) / 12.0;

        x
    }

    pub fn predict_ranker_probs(
        &self,
        feats: &[f32; AI_RANKER_FEAT_DIM],
    ) -> ([f32; MAX_AI_CLASSES], usize) {
        let nc = self.class_names.len().min(MAX_AI_CLASSES);
        let mut logits = [0.0f32; MAX_AI_CLASSES];
        for (i, &b) in self.ranker_base_scores.iter().take(nc).enumerate() {
            logits[i] = b;
        }
        for tree in &self.ranker_trees {
            let c = tree.class_idx as usize;
            if c < nc {
                logits[c] += tree.evaluate(feats);
            }
        }

        let mut max_l = f32::NEG_INFINITY;
        for &l in &logits[..nc] {
            if l > max_l {
                max_l = l;
            }
        }
        let mut sum_exp = 0.0f32;
        let mut probs = [0.0f32; MAX_AI_CLASSES];
        for i in 0..nc {
            let e = (logits[i] - max_l).clamp(-40.0, 0.0).exp();
            probs[i] = e;
            sum_exp += e;
        }
        if sum_exp > 0.0 {
            for p in &mut probs[..nc] {
                *p /= sum_exp;
            }
        }
        (probs, nc)
    }

    pub fn predict_scorer_prob(&self, feats: &[f32; AI_SCORER_FEAT_DIM]) -> f32 {
        let mut logit = self.scorer_base_score;
        for tree in &self.scorer_trees {
            logit += tree.evaluate(feats);
        }
        let clamped = logit.clamp(-20.0, 20.0);
        1.0 / (1.0 + (-clamped).exp())
    }

    #[inline]
    pub fn has_deep_junk_head(&self) -> bool {
        !self.junk_trees.is_empty()
    }

    #[inline]
    pub fn classify_deep_op_code(op: &str) -> f32 {
        match op {
            "caesar" | "caesar_auto" | "rot13" | "atbash" | "rot18" => 1.0,
            "rot47" => 2.0,
            "xor_1byte" | "xor_single_byte_auto" | "xor_repeating_auto" | "xor_key"
            | "bit_not" => 3.0,
            "reverse_bytes" | "reverse_chars" | "rail_fence" | "affine" | "vigenere" => 4.0,
            _ => 0.0,
        }
    }

    pub fn evaluate_max_d26_trigram(&self, bytes: &[u8]) -> f32 {
        let sample = &bytes[..bytes.len().min(192)];
        let has_ws = sample.iter().any(|b| b.is_ascii_whitespace());
        let digit_cnt = sample.iter().filter(|b| b.is_ascii_digit()).count();
        let is_digit_heavy_spaceless = !has_ws && sample.len() >= 8 && digit_cnt * 4 >= sample.len();

        let mut sums = [0u32; 52];
        let mut tri_cnt = 0u32;
        let mut alpha_cnt = 0u32;
        let mut long_run_alpha_cnt = 0u32;
        let mut run_len = 0usize;
        let mut r0_buf = 0usize;
        let mut r1_buf = 0usize;
        let mut r2_buf = 0usize;
        let mut prev2: Option<usize> = None;
        let mut prev1: Option<usize> = None;

        let mut add_trigram = |a: usize, b: usize, c: usize| {
            tri_cnt += 1;
            for s in 0..26usize {
                let x0 = (a + s) % 26;
                let x1 = (b + s) % 26;
                let x2 = (c + s) % 26;
                sums[s] += u32::from(self.trigrams[x0 * 676 + x1 * 26 + x2]);

                let f0 = (25 + s - a) % 26;
                let f1 = (25 + s - b) % 26;
                let f2 = (25 + s - c) % 26;
                sums[26 + s] += u32::from(self.trigrams[f0 * 676 + f1 * 26 + f2]);
            }
        };

        for &b in sample {
            if b.is_ascii_alphabetic() {
                let idx = (b.to_ascii_lowercase() - b'a') as usize;
                alpha_cnt += 1;
                run_len += 1;
                if is_digit_heavy_spaceless {
                    match run_len {
                        1 => r0_buf = idx,
                        2 => r1_buf = idx,
                        3 => r2_buf = idx,
                        4 => {
                            add_trigram(r0_buf, r1_buf, r2_buf);
                            add_trigram(r1_buf, r2_buf, idx);
                            long_run_alpha_cnt += 4;
                            prev2 = Some(r2_buf);
                            prev1 = Some(idx);
                        }
                        _ => {
                            if let (Some(p2), Some(p1)) = (prev2, prev1) {
                                add_trigram(p2, p1, idx);
                            }
                            long_run_alpha_cnt += 1;
                            prev2 = prev1;
                            prev1 = Some(idx);
                        }
                    }
                } else {
                    if let (Some(p2), Some(p1)) = (prev2, prev1) {
                        add_trigram(p2, p1, idx);
                    }
                    prev2 = prev1;
                    prev1 = Some(idx);
                }
            } else {
                run_len = 0;
                prev2 = None;
                prev1 = None;
            }
        }

        if tri_cnt == 0 {
            return 0.0;
        }
        let coverage = if is_digit_heavy_spaceless && digit_cnt * 3 >= sample.len() && alpha_cnt > 0 {
            (long_run_alpha_cnt as f32 / alpha_cnt as f32).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let max_sum = sums.into_iter().max().unwrap_or(0);
        (((max_sum as f32) / ((tri_cnt as f32) * 255.0)) * coverage).clamp(0.0, 1.0)
    }

    pub fn compute_mid_case_flip_ratio(bytes: &[u8]) -> f32 {
        let sample = &bytes[..bytes.len().min(256)];
        let mut alpha_tokens = 0usize;
        let mut irregular_tokens = 0usize;

        for raw_tok in sample
            .split(|b| b.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .take(48)
        {
            let start = raw_tok
                .iter()
                .position(|&b| {
                    !matches!(
                        b,
                        b'.' | b',' | b'!' | b'?' | b':' | b';' | b'"' | b'\'' | b'(' | b')'
                            | b'[' | b']'
                    )
                })
                .unwrap_or(raw_tok.len());
            let end = raw_tok
                .iter()
                .rposition(|&b| {
                    !matches!(
                        b,
                        b'.' | b',' | b'!' | b'?' | b':' | b';' | b'"' | b'\'' | b'(' | b')'
                            | b'[' | b']'
                    )
                })
                .map(|p| p + 1)
                .unwrap_or(0);
            if start >= end {
                continue;
            }
            let tok = &raw_tok[start..end];
            if !tok.iter().any(|b| b.is_ascii_alphabetic()) {
                continue;
            }
            alpha_tokens += 1;

            let mut prev_lower = false;
            let mut irregular = false;
            for (i, &b) in tok.iter().enumerate() {
                if b.is_ascii_uppercase() && prev_lower {
                    irregular = true;
                    break;
                }
                prev_lower = b.is_ascii_lowercase();
                if is_suspicious_punct_byte(b) || matches!(b, b';' | b'[' | b']' | b'{' | b'}') {
                    irregular = true;
                    break;
                }
                if i >= 2 {
                    let a = tok[i - 2];
                    let m = tok[i - 1];
                    if (a.is_ascii_alphabetic() && m.is_ascii_digit() && b.is_ascii_alphabetic())
                        || (a.is_ascii_digit() && m.is_ascii_alphabetic() && b.is_ascii_digit())
                    {
                        irregular = true;
                        break;
                    }
                }
            }
            if irregular {
                irregular_tokens += 1;
            }
        }

        if alpha_tokens == 0 {
            0.0
        } else {
            (irregular_tokens as f32) / (alpha_tokens as f32)
        }
    }

    pub fn extract_deep_junk_features(
        &self,
        op: &str,
        bytes: &[u8],
        features: &FeatureSnapshot,
        report: &ValidationReport,
        base_score: f32,
        sub_lookahead: f32,
    ) -> [f32; AI_JUNK_FEAT_DIM] {
        let mut x = [0.0f32; AI_JUNK_FEAT_DIM];
        let scorer_feats = self.extract_scorer_features(bytes, features, report, base_score);
        x[..AI_SCORER_FEAT_DIM].copy_from_slice(&scorer_feats);
        x[36] = Self::classify_deep_op_code(op);
        x[37] = self.evaluate_max_d26_trigram(bytes);
        x[38] = Self::compute_mid_case_flip_ratio(bytes);
        x[39] = sub_lookahead.clamp(0.0, 1.0);
        x
    }

    pub fn predict_deep_keep_prob(&self, feats: &[f32; AI_JUNK_FEAT_DIM]) -> f32 {
        if self.junk_trees.is_empty() {
            return 1.0;
        }
        let mut logit = self.junk_base_score;
        for tree in &self.junk_trees {
            logit += tree.evaluate(feats);
        }
        let temp = self.junk_temperature.clamp(0.20, 5.0);
        let scaled = (logit / temp).clamp(-20.0, 20.0);
        1.0 / (1.0 + (-scaled).exp())
    }

    pub fn evaluate_deep_keep_prob(
        &self,
        op: &str,
        bytes: &[u8],
        features: &FeatureSnapshot,
        report: &ValidationReport,
        base_score: f32,
        sub_lookahead: f32,
    ) -> f32 {
        if self.junk_trees.is_empty() {
            return 1.0;
        }
        let feats =
            self.extract_deep_junk_features(op, bytes, features, report, base_score, sub_lookahead);
        self.predict_deep_keep_prob(&feats)
    }
}

impl CandidateRanker for AiPackEngine {
    fn id(&self) -> &str {
        &self.pack_id
    }

    fn rank(&self, features: &FeatureSnapshot) -> Vec<(String, f32, Vec<String>)> {
        let mut candidates = HeuristicRanker.rank(features);
        if features.byte_len == 0 {
            return candidates;
        }

        let head = &features.head_bytes[..features.head_len];
        if features.magic_hint.as_deref().is_some()
            || !features.is_valid_utf8
            || has_disallowed_control_bytes(head)
            || candidates.first().is_some_and(|(op, conf, _)| {
                *conf >= 0.94
                    && matches!(
                        op.as_str(),
                        "unicode_tags"
                            | "variation_selectors"
                            | "zero_width"
                            | "unicode_escape"
                            | "hex_escape"
                            | "base85_ascii85"
                            | "binary_str"
                            | "morse"
                    )
            })
        {
            return candidates;
        }

        let feats = self.extract_ranker_features(features);
        let (probs, nc) = self.predict_ranker_probs(&feats);
        let ranker_alpha = self.blend_params[0].clamp(0.0, 0.85);
        let min_inject_prob = self.blend_params[2].clamp(0.05, 0.60);

        for (op, conf, explain) in &mut candidates {
            if let Some(c_idx) = self.class_names.iter().position(|c| c == op) {
                if c_idx < nc {
                    let p = probs[c_idx];
                    *conf = ((1.0 - ranker_alpha) * *conf + ranker_alpha * p).clamp(0.01, 0.99);
                    explain.push(format!("ai_rank={p:.2}"));
                }
            }
        }

        let registry = CodecRegistry::global();
        let is_pure_even_hex =
            features.mod2 && features.hex_char_ratio >= 0.999 && features.whitespace_ratio == 0.0;
        let mut injected = 0usize;
        for (c_idx, &p) in probs.iter().enumerate().take(nc) {
            if injected >= 2 {
                break;
            }
            let cname = &self.class_names[c_idx];
            if cname == "plain" || candidates.iter().any(|(op, _, _)| op == cname) {
                continue;
            }

            let required_p = if cname == "caesar" || cname == "xor_1byte" {
                min_inject_prob.max(0.45)
            } else {
                min_inject_prob
            };
            if p < required_p {
                continue;
            }

            if is_pure_even_hex
                && matches!(
                    cname.as_str(),
                    "base64" | "base64_nopad" | "base64_url" | "base85" | "base58_btc"
                )
            {
                continue;
            }
            if let Some(codec) = registry.get(cname) {
                if codec.supports_decode() && codec.can_accept_fast(features) {
                    let conf = (0.58 + 0.36 * p).clamp(0.58, 0.94);
                    candidates.push((
                        cname.clone(),
                        conf,
                        vec![format!("ai_gbdt_inject={p:.2}")],
                    ));
                    injected += 1;
                }
            }
        }

        candidates.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        candidates
    }
}

impl OutputScorer for AiPackEngine {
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

        let is_cipher_json =
            report.is_json && is_cipher_substituted_json(bytes.trim_ascii());
        if bytes.len() < 4
            || report.is_terminal_binary_magic()
            || report.is_compression_magic()
            || (report.is_terminal_structure() && !is_cipher_json)
        {
            return (base_score, explain);
        }

        if !report.is_clean_utf8 && (bytes.len() > 24 || features.printable_ascii_ratio < 0.70) {
            return (base_score, explain);
        }

        if report.is_clean_utf8 && features.digit_ratio >= 0.999 && base_score >= 0.80 {
            return (base_score, explain);
        }

        if report.is_clean_utf8
            && bytes.len() > 48
            && (base_score < 0.20 || (base_score <= 0.30 && features.whitespace_ratio == 0.0))
        {
            return (base_score, explain);
        }

        let feats = self.extract_scorer_features(bytes, features, report, base_score);
        let ai_prob = self.predict_scorer_prob(&feats);
        let tri_score = feats[29];
        let corrupt_word_ratio = feats[31];
        let scorer_alpha = self.blend_params[1].clamp(0.0, 0.85);

        explain.push(format!("ai_score={ai_prob:.2}"));
        explain.push(format!("tri_lut={tri_score:.2}"));

        if report.is_clean_utf8 {
            let mut blended = (1.0 - scorer_alpha) * base_score + scorer_alpha * ai_prob;

            if features.whitespace_ratio == 0.0
                && bytes.len() >= 8
                && features.digit_ratio >= 0.25
                && base_score <= 0.30
                && ai_prob < 0.25
            {
                blended = blended.min(base_score).min(0.08);
            }

            if corrupt_word_ratio >= 0.08 && ai_prob < 0.65 && base_score >= 0.72 {
                blended = blended.min(0.70);
                explain.push("ai_corrupt_prose_penalty".to_string());
            } else if base_score >= 0.84
                && corrupt_word_ratio == 0.0
                && tri_score >= 0.34
                && feats[32] <= 0.03
            {

                let floor = if ai_prob >= 0.35 {
                    0.845 + 0.11 * tri_score.min(1.0)
                } else {
                    0.76 + 0.12 * tri_score.min(1.0)
                };
                blended = blended.max(floor);
            }

            (blended.clamp(0.0, 0.99), explain)
        } else {

            let lifted = base_score.max(0.26 + 0.14 * ai_prob).min(0.42);
            (lifted, explain)
        }
    }

    fn calibrate(&self, raw: f32) -> f32 {
        if !raw.is_finite() || raw <= 0.0 {
            return 0.0;
        }
        interpolate_lut_11(raw.clamp(0.0, 1.0), &self.calibration_lut)
    }
}

#[inline]
fn fill_v1_features(f: &FeatureSnapshot, out: &mut [f32]) {
    out[0] = f.byte_len as f32;
    out[1] = if f.mod2 { 1.0 } else { 0.0 };
    out[2] = if f.mod4 { 1.0 } else { 0.0 };
    out[3] = if f.mod8 { 1.0 } else { 0.0 };
    out[4] = f.shannon_entropy;
    out[5] = f.bigram_entropy;
    out[6] = f.index_of_coincidence;
    out[7] = f.printable_ascii_ratio;
    out[8] = f.whitespace_ratio;
    out[9] = f.digit_ratio;
    out[10] = f.alpha_upper_ratio;
    out[11] = f.alpha_lower_ratio;
    out[12] = f.hex_char_ratio;
    out[13] = f.base32_char_ratio;
    out[14] = f.base64_char_ratio;
    out[15] = f.percent_escape_ratio;
    out[16] = f.trailing_equals_count as f32;
    out[17] = f.dot_count as f32;
    out[18] = if f.is_valid_utf8 { 1.0 } else { 0.0 };
    out[19] = if f.has_vietnamese_diacritics { 1.0 } else { 0.0 };
    out[20] = if f.magic_hint.is_some() { 1.0 } else { 0.0 };
    out[21] = f.head_len as f32;
    out[22] = f.tail_len as f32;
    out[23] = if f.byte_len == 0 { 1.0 } else { 0.0 };
}

#[inline]
fn is_combining_mark(c: char) -> bool {
    matches!(c, '\u{0300}'..='\u{036F}')
}

#[inline]
fn fold_latin_lower(c: char) -> Option<u8> {
    if c.is_ascii_alphabetic() {
        return Some((c as u8).to_ascii_lowercase());
    }
    match c {
        'à' | 'á' | 'â' | 'ã' | 'ă' | 'ạ' | 'ả' | 'ấ' | 'ầ' | 'ẩ' | 'ẫ' | 'ậ' | 'ắ' | 'ằ' | 'ẳ'
        | 'ẵ' | 'ặ' | 'À' | 'Á' | 'Â' | 'Ã' | 'Ă' | 'Ạ' | 'Ả' | 'Ấ' | 'Ầ' | 'Ẩ' | 'Ẫ' | 'Ậ'
        | 'Ắ' | 'Ằ' | 'Ẳ' | 'Ẵ' | 'Ặ' => Some(b'a'),
        'đ' | 'Đ' => Some(b'd'),
        'è' | 'é' | 'ê' | 'ẹ' | 'ẻ' | 'ẽ' | 'ế' | 'ề' | 'ể' | 'ễ' | 'ệ' | 'È' | 'É' | 'Ê' | 'Ẹ'
        | 'Ẻ' | 'Ẽ' | 'Ế' | 'Ề' | 'Ể' | 'Ễ' | 'Ệ' => Some(b'e'),
        'ì' | 'í' | 'ĩ' | 'ị' | 'ỉ' | 'Ì' | 'Í' | 'Ĩ' | 'Ị' | 'Ỉ' => Some(b'i'),
        'ò' | 'ó' | 'ô' | 'õ' | 'ơ' | 'ọ' | 'ỏ' | 'ố' | 'ồ' | 'ổ' | 'ỗ' | 'ộ' | 'ớ' | 'ờ' | 'ở'
        | 'ỡ' | 'ợ' | 'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ơ' | 'Ọ' | 'Ỏ' | 'Ố' | 'Ồ' | 'Ổ' | 'Ỗ' | 'Ộ'
        | 'Ớ' | 'Ờ' | 'Ở' | 'Ỡ' | 'Ợ' => Some(b'o'),
        'ù' | 'ú' | 'ũ' | 'ư' | 'ụ' | 'ủ' | 'ứ' | 'ừ' | 'ử' | 'ữ' | 'ự' | 'Ù' | 'Ú' | 'Ũ' | 'Ư'
        | 'Ụ' | 'Ủ' | 'Ứ' | 'Ừ' | 'Ử' | 'Ữ' | 'Ự' => Some(b'u'),
        'ỳ' | 'ý' | 'ỵ' | 'ỷ' | 'ỹ' | 'Ỳ' | 'Ý' | 'Ỵ' | 'Ỷ' | 'Ỹ' => Some(b'y'),
        _ => None,
    }
}

#[inline]
fn is_rot47_corrupt_symbol(c: char) -> bool {
    matches!(
        c,
        '#' | '$' | '%' | '&' | '(' | ')' | '*' | '+' | '<' | '=' | '>' | '@' | '[' | '\\' | ']'
            | '^' | '`' | '{' | '|' | '}' | '~'
    )
}

#[inline]
fn is_suspicious_punct_byte(b: u8) -> bool {
    matches!(
        b,
        b'#' | b'$' | b'%' | b'&' | b'*' | b'+' | b'<' | b'=' | b'>' | b'@' | b'\\' | b'^' | b'`'
            | b'|' | b'~'
    )
}

#[inline]
fn is_rot47_heavy_symbol_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'"' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b','
            | b';' | b'<' | b'=' | b'>' | b'?' | b'@' | b'[' | b'\\' | b']' | b'^' | b'`'
            | b'{' | b'|' | b'}' | b'~'
    )
}

#[inline]
fn is_base58_byte(b: u8) -> bool {
    matches!(
        b,
        b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
    )
}

#[inline]
fn is_rfc1924_or_z85_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'(' | b')' | b'*' | b'+' | b'-' | b';' | b'<'
                | b'=' | b'>' | b'?' | b'@' | b'^' | b'_' | b'`' | b'{' | b'|' | b'}' | b'~'
                | b'.' | b':' | b'/' | b'[' | b']'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::FEATURE_SCHEMA_VERSION;
    use crate::pack::{create_pack, parse_pack, PackManifest};
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use sha2::{Digest, Sha256};

    fn build_minimal_ai_payload(cyclic: bool, bad_lut: bool) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(AI_GBDT_MAGIC);
        p.extend_from_slice(&AI_GBDT_PAYLOAD_VERSION.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&(AI_RANKER_FEAT_DIM as u16).to_le_bytes());
        p.extend_from_slice(&(AI_SCORER_FEAT_DIM as u16).to_le_bytes());

        let classes = ["plain", "hex"];
        p.extend_from_slice(&(classes.len() as u16).to_le_bytes());
        for c in classes {
            p.push(c.len() as u8);
            p.extend_from_slice(c.as_bytes());
        }

        for _ in 0..26 {
            p.extend_from_slice(&500u16.to_le_bytes());
        }
        for _ in 0..676 {
            p.extend_from_slice(&500u16.to_le_bytes());
        }
        p.extend(std::iter::repeat_n(128u8, TRIGRAM_LUT_LEN));
        p.extend_from_slice(&1u16.to_le_bytes());
        p.push(5u8);
        p.extend_from_slice(b"hello");
        p.extend_from_slice(&900u16.to_le_bytes());

        p.extend_from_slice(&0.0f32.to_le_bytes());
        p.extend_from_slice(&0.0f32.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&3u16.to_le_bytes());
        let left_idx = if cyclic { 0u8 } else { 1u8 };
        p.extend_from_slice(&[12u8, left_idx, 2u8, 0u8]);
        p.extend_from_slice(&0.99f32.to_le_bytes());
        p.extend_from_slice(&[255u8, 0u8, 0u8, 0u8]);
        p.extend_from_slice(&(-1.0f32).to_le_bytes());
        p.extend_from_slice(&[255u8, 0u8, 0u8, 0u8]);
        p.extend_from_slice(&2.0f32.to_le_bytes());

        p.extend_from_slice(&0.0f32.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&1u16.to_le_bytes());
        p.extend_from_slice(&[255u8, 0u8, 0u8, 0u8]);
        p.extend_from_slice(&0.5f32.to_le_bytes());

        let mut lut = [0.05f32, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95];
        if bad_lut {
            lut[5] = 0.2;
        }
        for v in lut {
            p.extend_from_slice(&v.to_le_bytes());
        }
        for v in [0.45f32, 0.35f32, 0.12f32, 0.0f32] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        p
    }

    fn sign_ai_pack(pack_id: &str, payload: &[u8]) -> (Vec<u8>, VerifyingKey) {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let vk = sk.verifying_key();
        let mut h = Sha256::new();
        h.update(payload);
        let manifest = PackManifest {
            pack_id: pack_id.to_string(),
            pack_type: "ai_hybrid".to_string(),
            engine_format: AI_GBDT_FORMAT_ID.to_string(),
            version: "1.0.0".to_string(),
            required_feature_version: FEATURE_SCHEMA_VERSION,
            min_core_version: "0.1.0".to_string(),
            size_bytes: payload.len(),
            recommended_ram_mb: 4,
            sha256_payload: format!("{:x}", h.finalize()),
        };
        (create_pack(&manifest, payload, &sk).expect("sign_ai_pack"), vk)
    }

    #[test]
    fn test_ai_gbdt_pack_roundtrip_and_inference() {
        let payload = build_minimal_ai_payload(false, false);
        let (bytes, vk) = sign_ai_pack("test-ai-gbdt-v1", &payload);

        let pack = parse_pack(&bytes, &vk).expect("verify Ed25519 ai_gbdt_v1 pack");
        assert_eq!(pack.manifest.pack_id, "test-ai-gbdt-v1");
        assert_eq!(pack.manifest.engine_format, AI_GBDT_FORMAT_ID);

        let engine = AiPackEngine::from_pack(&pack).expect("parse ai_gbdt_v1 engine");
        assert_eq!(CandidateRanker::id(&engine), "test-ai-gbdt-v1");
        assert_eq!(OutputScorer::id(&engine), "test-ai-gbdt-v1");

        let feat = FeatureSnapshot::from_bytes(b"48656c6c6f");
        let ranked = engine.rank(&feat);
        assert!(ranked.iter().any(|(op, _, _)| op == "hex"));

        let (score, tags) = engine.score(b"Hello world from vyyxcrypt", &FeatureSnapshot::from_bytes(b"Hello world from vyyxcrypt"));
        assert!(score > 0.5, "expected plausible score > 0.5, got {score}");
        assert!(tags.iter().any(|t| t == "pack:test-ai-gbdt-v1"));
        assert!(engine.calibrate(0.5) >= engine.calibrate(0.1));

        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(parse_pack(&tampered, &vk).is_err());
    }

    #[test]
    fn test_ai_gbdt_rejects_cyclic_tree_and_bad_lut() {
        let cyclic_payload = build_minimal_ai_payload(true, false);
        let (cyclic_bytes, vk) = sign_ai_pack("bad-cyclic", &cyclic_payload);
        let cyclic_pack = parse_pack(&cyclic_bytes, &vk).unwrap();
        let err = AiPackEngine::from_pack(&cyclic_pack).unwrap_err();
        assert!(err.contains("cyclic"));

        let bad_lut_payload = build_minimal_ai_payload(false, true);
        let (bad_lut_bytes, vk2) = sign_ai_pack("bad-lut", &bad_lut_payload);
        let bad_lut_pack = parse_pack(&bad_lut_bytes, &vk2).unwrap();
        let err2 = AiPackEngine::from_pack(&bad_lut_pack).unwrap_err();
        assert!(err2.contains("monotonic"));
    }

    #[test]
    fn test_ai_gbdt_deep_junk_head_roundtrip() {
        let mut payload = build_minimal_ai_payload(false, false);
        payload[6..8].copy_from_slice(&AI_FLAG_DEEP_JUNK_HEAD.to_le_bytes());
        payload.extend_from_slice(&(AI_JUNK_FEAT_DIM as u16).to_le_bytes());
        payload.extend_from_slice(&0.0f32.to_le_bytes());
        payload.extend_from_slice(&0.35f32.to_le_bytes());
        payload.extend_from_slice(&1.10f32.to_le_bytes());
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&3u16.to_le_bytes());
        payload.extend_from_slice(&[38u8, 1u8, 2u8, 0u8]);
        payload.extend_from_slice(&0.30f32.to_le_bytes());
        payload.extend_from_slice(&[255u8, 0u8, 0u8, 0u8]);
        payload.extend_from_slice(&2.2f32.to_le_bytes());
        payload.extend_from_slice(&[255u8, 0u8, 0u8, 0u8]);
        payload.extend_from_slice(&(-2.5f32).to_le_bytes());

        let (bytes, vk) = sign_ai_pack("vic-1.1.1", &payload);
        let pack = parse_pack(&bytes, &vk).unwrap();
        let engine = AiPackEngine::from_pack(&pack).unwrap();
        assert!(engine.has_deep_junk_head());
        assert!((engine.junk_keep_threshold - 0.35).abs() < 1e-6);

        let clean = b"Clean bilingual prose survives the Deep Junk Filter head.";
        let clean_f = FeatureSnapshot::from_bytes(clean);
        let clean_r = ValidationReport::analyze(clean, &clean_f);
        let p_clean = engine.evaluate_deep_keep_prob("caesar", clean, &clean_f, &clean_r, 0.88, 0.0);
        assert!(p_clean > 0.80, "expected high keep prob, got {p_clean}");

        let junk = b"uL8b;uFaisFV9k]L<AvIsAlgrEzhftlWxtUd<kFdTAlTf";
        let junk_f = FeatureSnapshot::from_bytes(junk);
        let junk_r = ValidationReport::analyze(junk, &junk_f);
        let p_junk = engine.evaluate_deep_keep_prob("rot47", junk, &junk_f, &junk_r, 0.12, 0.0);
        assert!(
            p_junk < engine.junk_keep_threshold,
            "expected junk keep prob < {}, got {p_junk}",
            engine.junk_keep_threshold
        );
    }
}

