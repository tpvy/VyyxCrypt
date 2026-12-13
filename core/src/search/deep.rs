use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::budget::{Budget, DEFAULT_MAX_EXPANSION_RATIO, DEFAULT_MAX_OUTPUT_BYTES, MAX_TIMEOUT_MS};
use crate::codecs::{classic, Codec, CodecRegistry, DecodeOutput};
pub use crate::contract::{
    DecodeCandidate, DeepDecodeConfig, DeepLayerSnapshot, DeepTreeNode, DEEP_ROOT_NODE_ID,
};
use crate::contract::{format_safe_preview, DecodeMode, DecodeNode, DecodeResponse};
use crate::features::FeatureSnapshot;
use crate::pack::{AiPackEngine, NgramPackScorer, PackRegistry};
use crate::scoring::{CandidateRanker, HeuristicRanker, HeuristicScorer, OutputScorer};
use crate::validators::ValidationReport;

use super::{
    algebra::{self, AlgebraicClass},
    extract_embedded_tokens, extract_scan_clusters, is_length_preserving_substitution_op,
    is_shrinking_or_format_op, match_target_aim, sha256_bytes, should_run_embedded_extractor,
    split_target_patterns,
    viability::{self, ViabilityReport},
    DecodeConfig, DEFAULT_DEPTH_PENALTY_LAMBDA,
};

#[derive(Clone)]
pub struct Scorer {
    scorer: Arc<dyn OutputScorer>,
    ranker: Option<Arc<dyn CandidateRanker>>,
    ai_engine: Option<Arc<AiPackEngine>>,
}

impl Scorer {

    pub fn heuristic() -> Self {
        Self {
            scorer: Arc::new(HeuristicScorer),
            ranker: None,
            ai_engine: None,
        }
    }

    pub fn active() -> Self {
        Self {
            scorer: PackRegistry::active_scorer().unwrap_or_else(|| Arc::new(HeuristicScorer)),
            ranker: PackRegistry::active_ranker(),
            ai_engine: PackRegistry::active_ai_engine(),
        }
    }

    pub fn with_pack_state(no_packs: bool) -> Self {
        if no_packs {
            Self::heuristic()
        } else {
            Self::active()
        }
    }

    pub fn from_arc(
        scorer: Arc<dyn OutputScorer>,
        ranker: Option<Arc<dyn CandidateRanker>>,
    ) -> Self {
        let ai_engine = PackRegistry::active_ai_engine().filter(|e| e.pack_id == scorer.id());
        Self {
            scorer,
            ranker,
            ai_engine,
        }
    }

    pub fn from_ai_engine(engine: Arc<AiPackEngine>) -> Self {
        let r: Arc<dyn CandidateRanker> = Arc::clone(&engine) as Arc<dyn CandidateRanker>;
        let s: Arc<dyn OutputScorer> = Arc::clone(&engine) as Arc<dyn OutputScorer>;
        Self {
            scorer: s,
            ranker: Some(r),
            ai_engine: Some(engine),
        }
    }

    pub fn ranker_id(&self) -> &str {
        self.ranker
            .as_deref()
            .map(CandidateRanker::id)
            .unwrap_or_else(|| HeuristicRanker.id())
    }

    pub fn ai_engine(&self) -> Option<&AiPackEngine> {
        self.ai_engine.as_deref()
    }
}

impl Default for Scorer {
    fn default() -> Self {
        Self::active()
    }
}

impl OutputScorer for Scorer {
    fn id(&self) -> &str {
        self.scorer.id()
    }

    fn score(&self, bytes: &[u8], features: &FeatureSnapshot) -> (f32, Vec<String>) {
        self.scorer.score(bytes, features)
    }

    fn score_with_report(
        &self,
        bytes: &[u8],
        features: &FeatureSnapshot,
        report: &ValidationReport,
    ) -> (f32, Vec<String>) {
        self.scorer.score_with_report(bytes, features, report)
    }

    fn calibrate(&self, raw: f32) -> f32 {
        self.scorer.calibrate(raw)
    }
}

pub trait AsDeepScorer {
    fn as_deep_scorer(&self) -> Scorer;
}

impl AsDeepScorer for Scorer {
    fn as_deep_scorer(&self) -> Scorer {
        self.clone()
    }
}

impl AsDeepScorer for HeuristicScorer {
    fn as_deep_scorer(&self) -> Scorer {
        Scorer::heuristic()
    }
}

impl AsDeepScorer for NgramPackScorer {
    fn as_deep_scorer(&self) -> Scorer {
        Scorer::from_arc(Arc::new(self.clone()), None)
    }
}

impl AsDeepScorer for AiPackEngine {
    fn as_deep_scorer(&self) -> Scorer {
        Scorer::from_ai_engine(Arc::new(self.clone()))
    }
}

impl AsDeepScorer for Arc<AiPackEngine> {
    fn as_deep_scorer(&self) -> Scorer {
        Scorer::from_ai_engine(Arc::clone(self))
    }
}

impl AsDeepScorer for Arc<dyn OutputScorer> {
    fn as_deep_scorer(&self) -> Scorer {
        Scorer::from_arc(Arc::clone(self), PackRegistry::active_ranker())
    }
}

#[derive(Clone)]
struct DeepArenaNode {
    parent_idx: Option<usize>,
    id: String,
    depth: usize,
    op: String,
    params: Option<serde_json::Value>,
    path: Vec<String>,
    status: String,
    detect_conf: f32,
    output_conf: f32,
    final_conf: f32,
    beam_priority: f32,
    viability_reason: String,
    explain: Vec<String>,
    bytes: Vec<u8>,
    features: FeatureSnapshot,
    report: ValidationReport,
    viability: ViabilityReport,
    is_pure_sub_xor_path: bool,
}

pub struct DeepSearchSession {
    input: Vec<u8>,
    input_features: FeatureSnapshot,
    input_report: ValidationReport,
    input_viability: ViabilityReport,
    input_plain_raw: f32,
    input_has_invisible: bool,
    root_invisible_flags: (bool, bool, bool),
    root_url_has_percent_escapes: bool,
    input_already_strong_plain: bool,
    config: DeepDecodeConfig,
    equiv_decode_cfg: DecodeConfig,
    scorer: Scorer,
    visited: HashSet<[u8; 32]>,
    arena: Vec<DeepArenaNode>,
    frontier: Vec<Option<usize>>,
    terminals: Vec<DecodeCandidate>,
    terminal_hashes: HashSet<[u8; 32]>,
    current_depth: usize,
    total_elapsed_ms: f64,
    done: bool,
}

impl DeepSearchSession {

    pub fn new<S: AsDeepScorer + ?Sized>(
        input: &[u8],
        config: DeepDecodeConfig,
        scorer: &S,
    ) -> Self {
        let sanitized_cfg = config.sanitized();
        let resolved_scorer = if sanitized_cfg.no_packs {
            Scorer::heuristic()
        } else {
            scorer.as_deep_scorer()
        };

        let init_budget = Budget::new(MAX_TIMEOUT_MS, DEFAULT_MAX_OUTPUT_BYTES, sanitized_cfg.max_depth)
            .with_max_expansion_ratio(DEFAULT_MAX_EXPANSION_RATIO);

        let input_features = FeatureSnapshot::from_bytes(input);
        let input_report = ValidationReport::analyze(input, &input_features);
        let input_viability = viability::assess_viability(input);
        let (input_plain_raw, _) =
            resolved_scorer.score_with_report(input, &input_features, &input_report);

        let root_invisible_flags =
            if input_features.is_valid_utf8 && input_features.printable_ascii_ratio < 1.0 {
                crate::codecs::text::scan_invisible_in_bytes(input, Some(&init_budget))
                    .unwrap_or((false, false, false))
            } else {
                (false, false, false)
            };
        let input_has_invisible =
            root_invisible_flags.0 || root_invisible_flags.1 || root_invisible_flags.2;

        let root_url_has_percent_escapes =
            input_report.is_url && input_features.percent_escape_ratio > 0.0;
        let input_already_strong_plain = !input_has_invisible
            && !root_url_has_percent_escapes
            && (input_report.is_terminal_structure()
                || (input_report.is_clean_utf8
                    && input_features.percent_escape_ratio == 0.0
                    && ((input_features.whitespace_ratio >= 0.08 && input_plain_raw >= 0.84)
                        || (input_features.digit_ratio >= 0.85 && input_plain_raw >= 0.80))));

        let mut visited = HashSet::with_capacity(256);
        if !input.is_empty() {
            visited.insert(sha256_bytes(input));
        }

        let equiv_decode_cfg = DecodeConfig {
            mode: sanitized_cfg.mode,
            timeout_ms: MAX_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_depth: sanitized_cfg.max_depth,
            beam_width: sanitized_cfg.beam_width.min(16),
            max_expansion_ratio: DEFAULT_MAX_EXPANSION_RATIO,
            max_total_nodes: 512,
            depth_penalty_lambda: DEFAULT_DEPTH_PENALTY_LAMBDA,
            no_packs: sanitized_cfg.no_packs,
            target_pattern: sanitized_cfg.target_pattern.clone(),
            target_case_sensitive: sanitized_cfg.target_case_sensitive,
        };

        let is_empty = input.is_empty();
        Self {
            input: input.to_vec(),
            input_features,
            input_report,
            input_viability,
            input_plain_raw,
            input_has_invisible,
            root_invisible_flags,
            root_url_has_percent_escapes,
            input_already_strong_plain,
            config: sanitized_cfg,
            equiv_decode_cfg,
            scorer: resolved_scorer,
            visited,
            arena: Vec::with_capacity(128),
            frontier: if is_empty { Vec::new() } else { vec![None] },
            terminals: Vec::new(),
            terminal_hashes: HashSet::new(),
            current_depth: 0,
            total_elapsed_ms: 0.0,
            done: is_empty,
        }
    }

    pub fn is_done(&self) -> bool {
        self.done
    }

    pub fn current_depth(&self) -> usize {
        self.current_depth
    }

    pub fn terminals(&self) -> &[DecodeCandidate] {
        &self.terminals
    }

    pub fn step_layer(&mut self) -> DeepLayerSnapshot {
        if self.done || self.frontier.is_empty() || self.current_depth >= self.config.max_depth {
            self.done = true;
            return DeepLayerSnapshot {
                depth: self.current_depth,
                done: true,
                elapsed_ms: self.total_elapsed_ms,
                expanded_count: 0,
                kept_count: 0,
                pruned_junk_count: 0,
                pruned_algebra_count: 0,
                pruned_duplicate_count: 0,
                nodes: Vec::new(),
                terminals: self.terminals.clone(),
            };
        }

        let layer_budget =
            Budget::new(MAX_TIMEOUT_MS, DEFAULT_MAX_OUTPUT_BYTES, self.config.max_depth)
                .with_max_expansion_ratio(DEFAULT_MAX_EXPANSION_RATIO);
        let registry = CodecRegistry::global();

        let depth = self.current_depth + 1;
        self.current_depth = depth;

        let per_codec_quota = (self.config.beam_width / 4)
            .max(2)
            .min(self.config.beam_width);

        let active_patterns: Vec<String> = self
            .config
            .target_pattern
            .as_deref()
            .map(|raw| {
                split_target_patterns(raw)
                    .into_iter()
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let active_pattern_refs: Vec<&str> = active_patterns.iter().map(String::as_str).collect();

        let current_frontier = std::mem::take(&mut self.frontier);
        let mut layer_arena_indices: Vec<usize> = Vec::new();
        let mut pruned_junk_count = 0usize;
        let mut pruned_algebra_count = 0usize;
        let mut pruned_duplicate_count = 0usize;

        for parent_opt in current_frontier {
            if layer_budget.is_expired() {
                break;
            }

            let (curr_bytes, curr_features, curr_report, curr_viab, parent_path, parent_sub_xor): (
                Vec<u8>,
                FeatureSnapshot,
                ValidationReport,
                ViabilityReport,
                Vec<String>,
                bool,
            ) = match parent_opt {
                None => (
                    self.input.clone(),
                    self.input_features.clone(),
                    self.input_report.clone(),
                    self.input_viability.clone(),
                    Vec::new(),
                    true,
                ),
                Some(p_idx) => {
                    let p = &self.arena[p_idx];
                    (
                        p.bytes.clone(),
                        p.features.clone(),
                        p.report.clone(),
                        p.viability.clone(),
                        p.path.clone(),
                        p.is_pure_sub_xor_path,
                    )
                }
            };

            let (curr_raw_score, _) =
                self.scorer
                    .score_with_report(&curr_bytes, &curr_features, &curr_report);
            let parent_history_owned = self.collect_op_history(parent_opt);
            let parent_history: Vec<&str> =
                parent_history_owned.iter().map(String::as_str).collect();

            let mut spawned_scan_clusters = false;
            if depth == 1 && self.config.max_depth > 1 {
                if self.config.mode == DecodeMode::Scan {
                    if let Ok(curr_text) = std::str::from_utf8(&curr_bytes) {
                        let clusters = extract_scan_clusters(curr_text, &layer_budget);
                        for cl in clusters {
                            let h = sha256_bytes(&cl.bytes);
                            if !self.visited.insert(h) {
                                pruned_duplicate_count += 1;
                                continue;
                            }
                            spawned_scan_clusters = true;
                            let idx = self.push_embedded_node(
                                parent_opt,
                                depth,
                                &parent_path,
                                cl.bytes,
                                &cl.source,
                                cl.shape,
                                Some((cl.start, cl.end)),
                                cl.priority,
                            );
                            layer_arena_indices.push(idx);
                        }
                    }
                } else if self.config.mode == DecodeMode::Auto
                    && should_run_embedded_extractor(
                        &curr_bytes,
                        &curr_features,
                        &curr_report,
                        &self.equiv_decode_cfg,
                    )
                {
                    if let Ok(curr_text) = std::str::from_utf8(&curr_bytes) {
                        let extracted = extract_embedded_tokens(curr_text, &layer_budget);
                        for tok in extracted {
                            let h = sha256_bytes(&tok.bytes);
                            if !self.visited.insert(h) {
                                pruned_duplicate_count += 1;
                                continue;
                            }
                            let idx = self.push_embedded_node(
                                parent_opt,
                                depth,
                                &parent_path,
                                tok.bytes,
                                &tok.source,
                                tok.shape,
                                None,
                                tok.priority,
                            );
                            layer_arena_indices.push(idx);
                        }
                    }
                }
            }

            if depth == 1 && self.config.mode == DecodeMode::Scan && spawned_scan_clusters {

                continue;
            }

            if depth == 1 && algebra::is_canonical_transition(&parent_history, "plain") {
                let idx = self.evaluate_and_push_candidate(
                    parent_opt,
                    depth,
                    "plain",
                    None,
                    1.0,
                    vec!["identity_plain".to_string()],
                    curr_bytes.clone(),
                    &parent_path,
                    false,
                    &layer_budget,
                    registry,
                    &mut pruned_junk_count,
                );
                layer_arena_indices.push(idx);
            }

            let (has_tags, has_vs, has_zw) = if parent_opt.is_none() {
                self.root_invisible_flags
            } else if curr_features.is_valid_utf8 && curr_features.printable_ascii_ratio < 1.0 {
                crate::codecs::text::scan_invisible_in_bytes(&curr_bytes, Some(&layer_budget))
                    .unwrap_or((false, false, false))
            } else {
                (false, false, false)
            };

            let embedded_shape: Option<String> = parent_opt.and_then(|p_idx| {
                if self.arena[p_idx].op == "extract_embedded" {
                    self.arena[p_idx]
                        .params
                        .as_ref()
                        .and_then(|p| p.get("shape"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                } else {
                    None
                }
            });

            let ranked_hints: HashMap<String, (f32, Vec<String>)> = match &self.scorer.ranker {
                Some(r) => r
                    .rank(&curr_features)
                    .into_iter()
                    .map(|(op, c, ex)| (op, (c, ex)))
                    .collect(),
                None => HeuristicRanker
                    .rank(&curr_features)
                    .into_iter()
                    .map(|(op, c, ex)| (op, (c, ex)))
                    .collect(),
            };

            let mut det_radix_codecs: Vec<(&'static str, &dyn Codec)> = registry
                .iter()
                .filter(|&(id, codec)| {
                    codec.supports_decode()
                        && !matches!(id, "plain" | "json_pretty")
                        && matches!(
                            algebra::classify_codec(id),
                            AlgebraicClass::Deterministic | AlgebraicClass::Radix
                        )
                })
                .collect();

            det_radix_codecs.sort_by(|(id_a, _), (id_b, _)| {
                let ca = ranked_hints.get(*id_a).map(|x| x.0).unwrap_or(0.40);
                let cb = ranked_hints.get(*id_b).map(|x| x.0).unwrap_or(0.40);
                cb.total_cmp(&ca).then_with(|| id_a.cmp(id_b))
            });

            for (op_id, codec) in det_radix_codecs {
                if layer_budget.is_expired() {
                    break;
                }

                let forced_invisible = (op_id == "unicode_tags" && has_tags)
                    || (op_id == "variation_selectors" && has_vs)
                    || (op_id == "zero_width" && has_zw);
                let forced_shape =
                    (op_id == "base58_btc" && embedded_shape.as_deref() == Some("base58"))
                        || (op_id == "base64_url"
                            && embedded_shape.as_deref() == Some("base64_url"));

                if !forced_invisible && !forced_shape && !codec.can_accept_fast(&curr_features) {
                    continue;
                }

                if op_id == "url_form"
                    && depth > 1
                    && self.config.target_pattern.is_none()
                    && embedded_shape.is_none()
                    && !curr_bytes.contains(&b'%')
                    && !curr_bytes.contains(&b'&')
                {
                    continue;
                }

                if !algebra::is_canonical_transition(&parent_history, op_id) {
                    pruned_algebra_count += 1;
                    continue;
                }

                let Ok(outputs) = codec.decode_candidates(&curr_bytes, &layer_budget) else {
                    continue;
                };

                let (detect_conf, base_explain) = ranked_hints
                    .get(op_id)
                    .cloned()
                    .unwrap_or_else(|| (0.65, vec!["deep_broad_scan".to_string()]));

                for out in outputs.into_iter().take(per_codec_quota) {
                    if out.bytes.is_empty() || out.bytes == curr_bytes {
                        continue;
                    }
                    let out_hash = sha256_bytes(&out.bytes);
                    if !self.visited.insert(out_hash) {
                        pruned_duplicate_count += 1;
                        continue;
                    }
                    let idx = self.evaluate_and_push_candidate(
                        parent_opt,
                        depth,
                        op_id,
                        out.params,
                        detect_conf,
                        base_explain.clone(),
                        out.bytes,
                        &parent_path,
                        false,
                        &layer_budget,
                        registry,
                        &mut pruned_junk_count,
                    );
                    layer_arena_indices.push(idx);
                }
            }

            let bijective_ops: &[&str] = &[
                "reverse_bytes",
                "reverse_chars",
                "rot13",
                "atbash",
                "rot47",
                "rot5",
                "rot18",
                "bit_not",
            ];

            for &op_id in bijective_ops {
                if layer_budget.is_expired() {
                    break;
                }
                let alpha_sum = curr_features.alpha_upper_ratio + curr_features.alpha_lower_ratio;
                let applicable = match op_id {
                    "reverse_bytes" => {
                        curr_bytes.len() >= 2
                            && (curr_report.is_clean_utf8
                                || curr_viab.has_bidirectional_magic
                                || curr_viab.has_printable_utf8
                                || depth == 1)
                    }
                    "reverse_chars" => {
                        curr_bytes.len() >= 4 && curr_report.is_clean_utf8 && !curr_bytes.is_ascii()
                    }
                    "rot13" | "atbash" => curr_report.is_clean_utf8 && alpha_sum > 0.0,
                    "rot47" => curr_report.is_clean_utf8 && curr_features.printable_ascii_ratio > 0.0,
                    "rot5" => {
                        curr_report.is_clean_utf8
                            && curr_features.digit_ratio > 0.0
                            && alpha_sum == 0.0
                    }
                    "rot18" => {
                        curr_report.is_clean_utf8
                            && alpha_sum > 0.0
                            && curr_features.digit_ratio > 0.0
                    }
                    "bit_not" => {
                        !curr_report.is_clean_utf8
                            && !curr_report.is_compression_magic()
                            && !curr_report.is_terminal_binary_magic()
                    }
                    _ => false,
                };
                if !applicable {
                    continue;
                }

                if !algebra::is_canonical_transition(&parent_history, op_id)
                    && !self.is_newly_revealed_reversal(parent_opt, op_id)
                {
                    pruned_algebra_count += 1;
                    continue;
                }

                let Some(codec) = registry.get(op_id) else {
                    continue;
                };
                let Ok(out) = codec.decode(&curr_bytes, None, &layer_budget) else {
                    continue;
                };
                if out.bytes.is_empty() || out.bytes == curr_bytes {
                    continue;
                }

                let out_hash = sha256_bytes(&out.bytes);
                if !self.visited.insert(out_hash) {
                    pruned_duplicate_count += 1;
                    continue;
                }

                let (detect_conf, base_explain) = ranked_hints
                    .get(op_id)
                    .cloned()
                    .unwrap_or_else(|| (0.60, vec!["deep_bijective_scan".to_string()]));

                let is_sub_path = parent_sub_xor && is_length_preserving_substitution_op(op_id);
                let idx = self.evaluate_and_push_candidate(
                    parent_opt,
                    depth,
                    op_id,
                    out.params,
                    detect_conf,
                    base_explain,
                    out.bytes,
                    &parent_path,
                    is_sub_path,
                    &layer_budget,
                    registry,
                    &mut pruned_junk_count,
                );
                layer_arena_indices.push(idx);
            }

            let alpha_sum = curr_features.alpha_upper_ratio + curr_features.alpha_lower_ratio;
            if curr_report.is_clean_utf8 && alpha_sum > 0.0 && !layer_budget.is_expired() {
                if !algebra::is_canonical_transition(&parent_history, "caesar") {
                    pruned_algebra_count += 1;
                } else if let Some(caesar_codec) = registry.get("caesar") {
                    if let Ok(all_shifts) =
                        caesar_codec.decode_candidates(&curr_bytes, &layer_budget)
                    {
                        let keep_shifts = (per_codec_quota + 3).max(6);
                        let ranked_shifts = self.rank_multi_key_candidates(
                            "caesar",
                            all_shifts,
                            keep_shifts,
                            &layer_budget,
                            registry,
                            &mut pruned_duplicate_count,
                        );
                        for out in ranked_shifts {
                            let idx = self.evaluate_and_push_candidate(
                                parent_opt,
                                depth,
                                "caesar",
                                out.params,
                                0.68,
                                vec!["deep_caesar_25".to_string()],
                                out.bytes,
                                &parent_path,
                                parent_sub_xor,
                                &layer_budget,
                                registry,
                                &mut pruned_junk_count,
                            );
                            layer_arena_indices.push(idx);
                        }
                    }
                }
            }

            let parent_allows_ascii_xor = parent_opt.is_none_or(|p_idx| {
                is_shrinking_or_format_op(&self.arena[p_idx].op)
                    || self.arena[p_idx].op == "extract_embedded"
                    || self.arena[p_idx].op == "reverse_bytes"
            });
            let xor1_applicable = !curr_bytes.is_empty()
                && !curr_report.is_terminal_binary_magic()
                && !curr_report.is_compression_magic()
                && (!curr_report.is_clean_utf8
                    || (parent_allows_ascii_xor
                        && curr_raw_score < 0.78
                        && !curr_report.is_terminal_structure()));
            let mut xor1_solved_parent = false;
            if xor1_applicable && !layer_budget.is_expired() {
                if !algebra::is_canonical_transition(&parent_history, "xor_1byte") {
                    pruned_algebra_count += 1;
                } else {
                    let max_xor_cands = (per_codec_quota + 3).max(6);
                    let raw_xor_outs = if self.config.exhaustive_xor_1byte {
                        classic::crack_xor_1byte_deep(
                            &curr_bytes,
                            &active_pattern_refs,
                            self.config.target_case_sensitive,
                            max_xor_cands * 2,
                            &layer_budget,
                        )
                        .unwrap_or_default()
                    } else if let Some(c) = registry.get("xor_1byte") {
                        c.decode_candidates(&curr_bytes, &layer_budget)
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };

                    let ranked_xor = self.rank_multi_key_candidates(
                        "xor_1byte",
                        raw_xor_outs,
                        max_xor_cands,
                        &layer_budget,
                        registry,
                        &mut pruned_duplicate_count,
                    );
                    for out in ranked_xor {
                        let idx = self.evaluate_and_push_candidate(
                            parent_opt,
                            depth,
                            "xor_1byte",
                            out.params,
                            0.76,
                            vec!["deep_xor_1byte_256".to_string()],
                            out.bytes,
                            &parent_path,
                            parent_sub_xor,
                            &layer_budget,
                            registry,
                            &mut pruned_junk_count,
                        );
                        if self.arena[idx].status == "terminal" {
                            xor1_solved_parent = true;
                        }
                        layer_arena_indices.push(idx);
                    }
                }
            }

            let rep_xor_applicable = curr_bytes.len() >= 4
                && (!xor1_solved_parent || self.config.target_pattern.is_some())
                && !curr_report.is_terminal_binary_magic()
                && !curr_report.is_compression_magic()
                && (!curr_report.is_clean_utf8
                    || (curr_bytes.len() >= 16
                        && parent_allows_ascii_xor
                        && curr_raw_score < 0.72
                        && !curr_report.is_terminal_structure()));
            if rep_xor_applicable && !layer_budget.is_expired() {
                if !algebra::is_canonical_transition(&parent_history, "xor_repeating_auto") {
                    pruned_algebra_count += 1;
                } else if curr_viab.viable
                    || classic::has_2byte_xor_compression_magic(&curr_bytes, &layer_budget)
                    || self.config.target_pattern.is_some()
                {
                    if let Ok(rep_outs) = classic::crack_repeating_xor_deep(
                        &curr_bytes,
                        self.config.max_xor_key_len,
                        &curr_viab.short_xor_periods,
                        self.config.target_pattern.as_deref(),
                        self.config.target_case_sensitive,
                        &layer_budget,
                    ) {
                        for out in rep_outs.into_iter().take(per_codec_quota) {
                            if out.bytes.is_empty() || out.bytes == curr_bytes {
                                continue;
                            }
                            let out_hash = sha256_bytes(&out.bytes);
                            if !self.visited.insert(out_hash) {
                                pruned_duplicate_count += 1;
                                continue;
                            }
                            let method_explain = out
                                .params
                                .as_ref()
                                .and_then(|p| p.get("method"))
                                .and_then(|v| v.as_str())
                                .map(|m| format!("xor_repeating_{m}"))
                                .unwrap_or_else(|| "xor_repeating_deep".to_string());
                            let idx = self.evaluate_and_push_candidate(
                                parent_opt,
                                depth,
                                "xor_repeating_auto",
                                out.params,
                                0.88,
                                vec![method_explain],
                                out.bytes,
                                &parent_path,
                                false,
                                &layer_budget,
                                registry,
                                &mut pruned_junk_count,
                            );
                            layer_arena_indices.push(idx);
                        }
                    }
                }
            }

            if curr_report.is_clean_utf8 && curr_raw_score < 0.75 && !layer_budget.is_expired() {
                for &extra_op in &["rail_fence", "affine"] {
                    if !ranked_hints.contains_key(extra_op) {
                        continue;
                    }
                    if !algebra::is_canonical_transition(&parent_history, extra_op) {
                        pruned_algebra_count += 1;
                        continue;
                    }
                    if let Some(c) = registry.get(extra_op) {
                        if let Ok(outs) = c.decode_candidates(&curr_bytes, &layer_budget) {
                            let ranked = self.rank_multi_key_candidates(
                                extra_op,
                                outs,
                                per_codec_quota.min(2),
                                &layer_budget,
                                registry,
                                &mut pruned_duplicate_count,
                            );
                            for out in ranked {
                                let idx = self.evaluate_and_push_candidate(
                                    parent_opt,
                                    depth,
                                    extra_op,
                                    out.params,
                                    0.58,
                                    vec![format!("deep_{extra_op}")],
                                    out.bytes,
                                    &parent_path,
                                    false,
                                    &layer_budget,
                                    registry,
                                    &mut pruned_junk_count,
                                );
                                layer_arena_indices.push(idx);
                            }
                        }
                    }
                }
            }
        }

        let mut candidate_beam_indices: Vec<usize> = layer_arena_indices
            .iter()
            .copied()
            .filter(|&idx| self.arena[idx].status == "active")
            .collect();

        candidate_beam_indices.sort_by(|&a, &b| {
            self.arena[b]
                .beam_priority
                .total_cmp(&self.arena[a].beam_priority)
                .then_with(|| self.arena[b].final_conf.total_cmp(&self.arena[a].final_conf))
                .then_with(|| self.arena[b].detect_conf.total_cmp(&self.arena[a].detect_conf))
        });

        let mut kept_indices: Vec<usize> = Vec::with_capacity(self.config.beam_width);
        let mut op_counts: HashMap<String, usize> = HashMap::new();

        for idx in candidate_beam_indices {
            let family = canonical_quota_family(&self.arena[idx].op);
            let used = op_counts.get(family).copied().unwrap_or(0);
            if kept_indices.len() < self.config.beam_width && used < per_codec_quota {
                op_counts.insert(family.to_string(), used + 1);
                kept_indices.push(idx);
            } else {
                self.arena[idx].status = "pruned_beam".to_string();
            }
        }

        self.terminals.sort_by(|a, b| {
            b.target_matched
                .cmp(&a.target_matched)
                .then_with(|| b.score.total_cmp(&a.score))
                .then_with(|| a.depth.cmp(&b.depth))
        });

        let solved_unambiguous_pure = self.config.mode == DecodeMode::Pure
            && !self.input_has_invisible
            && self.terminals.iter().any(|t| {
                t.op != "plain"
                    && if self.config.target_pattern.is_some() {
                        t.target_matched && t.score >= 0.95
                    } else {
                        t.score >= 0.85
                    }
            });

        let kept_count = kept_indices.len();
        if depth >= self.config.max_depth || kept_indices.is_empty() || solved_unambiguous_pure {
            self.frontier.clear();
            self.done = true;
        } else {
            self.frontier = kept_indices.into_iter().map(Some).collect();
        }

        let step_ms = layer_budget.elapsed().as_secs_f64() * 1000.0;
        self.total_elapsed_ms += step_ms;

        let nodes: Vec<DeepTreeNode> = layer_arena_indices
            .iter()
            .map(|&idx| {
                let n = &self.arena[idx];
                let parent_id = match n.parent_idx {
                    None => Some(DEEP_ROOT_NODE_ID.to_string()),
                    Some(p) => Some(self.arena[p].id.clone()),
                };
                let magic_ref = n
                    .report
                    .magic
                    .as_deref()
                    .or(n.features.magic_hint.as_deref());
                let (_, preview) = format_safe_preview(&n.bytes, magic_ref);
                DeepTreeNode {
                    id: n.id.clone(),
                    parent_id,
                    depth: n.depth,
                    op: n.op.clone(),
                    params: n.params.clone(),
                    status: n.status.clone(),
                    score: n.final_conf,
                    viability_reason: n.viability_reason.clone(),
                    preview,
                    byte_len: n.bytes.len(),
                    path: n.path.clone(),
                }
            })
            .collect();

        DeepLayerSnapshot {
            depth,
            done: self.done,
            elapsed_ms: self.total_elapsed_ms,
            expanded_count: nodes.len(),
            kept_count,
            pruned_junk_count,
            pruned_algebra_count,
            pruned_duplicate_count,
            nodes,
            terminals: self.terminals.clone(),
        }
    }

    pub fn to_decode_response(&self) -> DecodeResponse {
        if self.arena.is_empty() {
            return DecodeResponse::error(
                "No candidate nodes decoded in DeepSearchSession".to_string(),
                self.total_elapsed_ms,
            );
        }

        let n = self.arena.len();
        let mut keep = vec![false; n];

        let mut any_marked = false;
        for term in &self.terminals {
            if let Some(idx) = self.arena.iter().position(|a| a.id == term.id) {
                any_marked = true;
                let mut cur = Some(idx);
                while let Some(i) = cur {
                    if keep[i] {
                        break;
                    }
                    keep[i] = true;
                    cur = self.arena[i].parent_idx;
                }
            }
        }

        if !any_marked {
            let plain_root_opt = self
                .arena
                .iter()
                .position(|a| a.parent_idx.is_none() && a.op == "plain");
            let plain_floor = plain_root_opt
                .map(|idx| self.arena[idx].final_conf)
                .unwrap_or(0.0);
            if self.input_report.is_clean_utf8 {
                if let Some(p_idx) = plain_root_opt {
                    keep[p_idx] = true;
                }
            }

            let mut best_indices: Vec<usize> = (0..n)
                .filter(|&i| {
                    let node = &self.arena[i];
                    if node.status == "pruned_junk" {
                        return false;
                    }
                    if node.depth > 1 && !node.report.is_clean_utf8 && node.report.magic.is_none() {
                        return false;
                    }
                    if node.is_pure_sub_xor_path
                        && !node.explain.iter().any(|t| t == "target_match")
                        && node.final_conf <= plain_floor + 0.001
                    {
                        return false;
                    }
                    true
                })
                .collect();
            if best_indices.is_empty() && !keep.iter().any(|&k| k) {
                best_indices = (0..n).take(4).collect();
            }
            best_indices
                .sort_by(|&a, &b| self.arena[b].final_conf.total_cmp(&self.arena[a].final_conf));
            for idx in best_indices.into_iter().take(8) {
                let mut cur = Some(idx);
                while let Some(i) = cur {
                    keep[i] = true;
                    cur = self.arena[i].parent_idx;
                }
            }
        }

        let mut children_map: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut root_indices: Vec<usize> = Vec::new();
        for (idx, item) in self.arena.iter().enumerate() {
            if !keep[idx] {
                continue;
            }
            if let Some(p) = item.parent_idx {
                if keep[p] {
                    children_map[p].push(idx);
                }
            } else {
                root_indices.push(idx);
            }
        }

        let mut subtree_score: Vec<f32> = self
            .arena
            .iter()
            .map(|a| {
                if a.explain.iter().any(|t| t == "target_match") {
                    a.final_conf + 1.0
                } else {
                    a.final_conf
                }
            })
            .collect();

        for idx in (0..n).rev() {
            if !keep[idx] {
                continue;
            }
            let mut best = subtree_score[idx];
            for &c in &children_map[idx] {
                if subtree_score[c] > best {
                    best = subtree_score[c];
                }
            }
            subtree_score[idx] = best;
        }

        fn build_decode_node(
            idx: usize,
            arena: &[DeepArenaNode],
            children_map: &[Vec<usize>],
            subtree_score: &[f32],
        ) -> DecodeNode {
            let item = &arena[idx];
            let mut kids: Vec<(f32, DecodeNode)> = children_map[idx]
                .iter()
                .map(|&c| {
                    (
                        subtree_score[c],
                        build_decode_node(c, arena, children_map, subtree_score),
                    )
                })
                .collect();
            kids.sort_by(|a, b| b.0.total_cmp(&a.0));

            let magic = item
                .report
                .magic
                .clone()
                .or_else(|| item.features.magic_hint.clone());
            let mut node = DecodeNode::new(
                item.id.clone(),
                item.depth,
                item.op.clone(),
                item.detect_conf,
                item.output_conf,
                item.final_conf,
                item.explain.clone(),
                &item.bytes,
                magic,
            )
            .with_op_params(item.params.clone());
            node.children = kids.into_iter().map(|(_, n)| n).collect();
            node
        }

        let mut roots: Vec<(f32, DecodeNode)> = root_indices
            .into_iter()
            .map(|r| {
                (
                    subtree_score[r],
                    build_decode_node(r, &self.arena, &children_map, &subtree_score),
                )
            })
            .collect();
        roots.sort_by(|a, b| b.0.total_cmp(&a.0));

        DecodeResponse::ok(
            roots.into_iter().map(|(_, n)| n).collect(),
            self.total_elapsed_ms,
            self.scorer.ranker_id(),
            self.scorer.id(),
        )
    }

    fn collect_op_history(&self, mut idx_opt: Option<usize>) -> Vec<String> {
        let mut rev_ops = Vec::with_capacity(8);
        while let Some(idx) = idx_opt {
            let op = self.arena[idx].op.as_str();
            if op != "extract_embedded" {
                rev_ops.push(op.to_string());
            }
            idx_opt = self.arena[idx].parent_idx;
        }
        rev_ops.reverse();
        rev_ops
    }

    fn is_newly_revealed_reversal(&self, parent_opt: Option<usize>, next_op: &str) -> bool {
        if !algebra::is_reversal_op(next_op) {
            return false;
        }
        let Some(mut curr_idx) = parent_opt else {
            return false;
        };
        let seg_root_opt = loop {
            let op = self.arena[curr_idx].op.as_str();
            if algebra::is_reversal_op(op) {
                return false;
            }
            let in_seg = matches!(algebra::classify_codec(op), AlgebraicClass::Bijective)
                || matches!(
                    op,
                    "caesar" | "caesar_auto" | "xor_1byte" | "xor_single_byte_auto"
                );
            if !in_seg {
                break Some(curr_idx);
            }
            match self.arena[curr_idx].parent_idx {
                Some(p) => {
                    let p_op = self.arena[p].op.as_str();
                    let p_in_seg =
                        matches!(algebra::classify_codec(p_op), AlgebraicClass::Bijective)
                            || matches!(
                                p_op,
                                "caesar" | "caesar_auto" | "xor_1byte" | "xor_single_byte_auto"
                            );
                    if p_in_seg {
                        curr_idx = p;
                    } else {
                        break Some(p);
                    }
                }
                None => break None,
            }
        };
        !self.arena.iter().any(|n| {
            n.parent_idx == seg_root_opt
                && algebra::is_reversal_op(&n.op)
                && n.status == "active"
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn push_embedded_node(
        &mut self,
        parent_opt: Option<usize>,
        depth: usize,
        parent_path: &[String],
        bytes: Vec<u8>,
        source: &str,
        shape: &str,
        span: Option<(usize, usize)>,
        priority: f32,
    ) -> usize {
        let features = FeatureSnapshot::from_bytes(&bytes);
        let report = ValidationReport::analyze(&bytes, &features);
        let viab = viability::assess_viability(&bytes);
        let id = format!("deep_d{depth}_{}", self.arena.len() + 1);
        let mut path = parent_path.to_vec();
        path.push(format!("extract_embedded({source})"));

        let params = match span {
            Some((s, e)) => serde_json::json!({
                "source": source,
                "shape": shape,
                "span": [s, e],
            }),
            None => serde_json::json!({
                "source": source,
                "shape": shape,
            }),
        };

        let idx = self.arena.len();
        self.arena.push(DeepArenaNode {
            parent_idx: parent_opt,
            id,
            depth,
            op: "extract_embedded".to_string(),
            params: Some(params),
            path,
            status: "active".to_string(),
            detect_conf: priority,
            output_conf: 0.20,
            final_conf: 0.20,
            beam_priority: 0.96,
            viability_reason: format!("exempt:embedded_cluster({shape})"),
            explain: vec![
                format!("embedded_source={source}"),
                format!("token_shape={shape}"),
            ],
            bytes,
            features,
            report,
            viability: viab,
            is_pure_sub_xor_path: false,
        });
        idx
    }

    fn rank_multi_key_candidates(
        &mut self,
        op: &str,
        outputs: Vec<DecodeOutput>,
        max_keep: usize,
        budget: &Budget,
        registry: &CodecRegistry,
        pruned_duplicate_count: &mut usize,
    ) -> Vec<DecodeOutput> {
        let mut scored: Vec<(bool, f32, DecodeOutput, [u8; 32])> = Vec::with_capacity(outputs.len());

        for out in outputs {
            if budget.is_expired() {
                break;
            }
            if out.bytes.is_empty() {
                continue;
            }
            let h = sha256_bytes(&out.bytes);
            if self.visited.contains(&h) {
                *pruned_duplicate_count += 1;
                continue;
            }

            let feat = FeatureSnapshot::from_bytes(&out.bytes);
            let rep = ValidationReport::analyze(&out.bytes, &feat);
            let (raw_conf, explain) = self.scorer.score_with_report(&out.bytes, &feat, &rep);
            let matched = match_target_aim(&out.bytes, &feat, &rep, &self.equiv_decode_cfg);
            let verified_hit = matched.is_some()
                && verify_whole_text_target_quality(&out.bytes, &rep, raw_conf, &explain, &out.params);

            let mut rank_sc = raw_conf;
            if rep.is_compression_magic() || rep.is_terminal_binary_magic() {
                rank_sc = rank_sc.max(0.96);
            } else if let Some(inner_q) =
                unlocks_deep_radix_or_escape(&out.bytes, &feat, registry, budget)
            {
                rank_sc = rank_sc.max(0.84 + 0.11 * inner_q);
            } else if matches!(op, "xor_1byte" | "caesar") && raw_conf < 0.65 {
                let tail = &feat.tail_bytes[..feat.tail_len];
                if crate::scoring::has_reversed_compression_magic(tail) {
                    rank_sc = rank_sc.max(0.89);
                } else if rep.is_clean_utf8 {
                    let mut rev = out.bytes.trim_ascii().to_vec();
                    rev.reverse();
                    let rev_f = FeatureSnapshot::from_bytes(&rev);
                    if let Some(inner_q) =
                        unlocks_deep_radix_or_escape(&rev, &rev_f, registry, budget)
                    {
                        rank_sc = rank_sc.max(0.84 + 0.11 * inner_q);
                    }
                }
            }
            if rep.is_clean_utf8 && rank_sc < 0.84 {
                if let Some(ai) = self.scorer.ai_engine().filter(|e| e.has_deep_junk_head()) {
                    let keep_p =
                        ai.evaluate_deep_keep_prob(op, &out.bytes, &feat, &rep, raw_conf, 0.0);
                    rank_sc = 0.72 * rank_sc + 0.28 * keep_p;
                }
            }

            scored.push((verified_hit, rank_sc, out, h));
        }

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.total_cmp(&a.1)));
        scored.truncate(max_keep);

        let mut selected = Vec::with_capacity(scored.len());
        for (_, _, out, h) in scored {
            if self.visited.insert(h) {
                selected.push(out);
            } else {
                *pruned_duplicate_count += 1;
            }
        }
        selected
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_and_push_candidate(
        &mut self,
        parent_opt: Option<usize>,
        depth: usize,
        op: &str,
        params: Option<serde_json::Value>,
        detect_conf: f32,
        base_explain: Vec<String>,
        bytes: Vec<u8>,
        parent_path: &[String],
        is_pure_sub_xor_path: bool,
        budget: &Budget,
        registry: &CodecRegistry,
        pruned_junk_count: &mut usize,
    ) -> usize {
        let out_features = FeatureSnapshot::from_bytes(&bytes);
        let out_report = ValidationReport::analyze(&bytes, &out_features);
        let out_viab = viability::assess_viability(&bytes);

        let (mut raw_conf, scorer_explain) =
            self.scorer
                .score_with_report(&bytes, &out_features, &out_report);

        let matched_target =
            match_target_aim(&bytes, &out_features, &out_report, &self.equiv_decode_cfg);

        let is_invisible_op =
            matches!(op, "unicode_tags" | "variation_selectors" | "zero_width");
        if depth == 1 && self.input_has_invisible && !is_invisible_op {
            raw_conf *= 0.25;
        }
        if depth == 1 && self.root_url_has_percent_escapes {
            if op == "plain" {
                raw_conf = raw_conf.min(0.72);
            } else if op == "url_percent"
                && out_report.is_clean_utf8
                && out_features.percent_escape_ratio == 0.0
            {
                raw_conf = raw_conf.max(0.97);
            }
        }
        let is_classical_char_sub = matches!(
            op,
            "caesar" | "caesar_auto" | "rot13" | "atbash" | "rot47" | "rot18"
        );
        let is_unstructured_spaceless_out = out_features.whitespace_ratio == 0.0
            && out_features.digit_ratio >= 0.25
            && scorer_explain.iter().any(|t| {
                t == "spaceless_token"
                    || t == "hex_ciphertext_shape"
                    || t.starts_with("short_token=")
            });
        let ai_score_val: Option<f32> = scorer_explain
            .iter()
            .find_map(|t| t.strip_prefix("ai_score=")?.parse::<f32>().ok());
        let mut force_below_plain = false;

        if is_classical_char_sub
            && is_unstructured_spaceless_out
            && matched_target.is_none()
            && ai_score_val.is_none_or(|s| s < 0.25)
            && raw_conf < 0.50
        {
            raw_conf = raw_conf.min((self.input_plain_raw * 0.45).min(0.02));
            force_below_plain = true;
        }

        if op == "plain" && self.input_already_strong_plain {
            raw_conf = (raw_conf + 0.08).min(0.98);
        } else if is_pure_sub_xor_path
            && self.input_report.is_clean_utf8
            && !self.input_has_invisible
            && matched_target.is_none()
        {
            if raw_conf < 0.38 || (raw_conf < 0.52 && raw_conf <= self.input_plain_raw + 0.15) {
                raw_conf = (self.input_plain_raw * 0.45).min(0.03);
                force_below_plain = true;
            } else if self.input_already_strong_plain && raw_conf <= self.input_plain_raw + 0.02 {
                raw_conf *= 0.45;
                force_below_plain = true;
            }
        }

        let pure_raw_conf = raw_conf;

        let mut explain = base_explain;
        explain.extend(scorer_explain.clone());
        if depth > 1 {
            explain.push(format!("depth={depth}"));
        }

        let trimmed_out = bytes.trim_ascii();
        let looks_like_json_envelope = (trimmed_out.starts_with(b"{\"")
            && trimmed_out.ends_with(b"}"))
            || (trimmed_out.starts_with(b"[\"") && trimmed_out.ends_with(b"]"));
        let is_cipher_json = out_report.is_clean_utf8
            && looks_like_json_envelope
            && (!out_report.is_json || crate::scoring::is_cipher_substituted_json(trimmed_out));

        let mut verified_target_match = false;
        let (output_conf, final_conf, pure_final_conf) =
            if let Some(ref matched_pat) = matched_target {
                if op == "plain" {
                    explain.push("raw_target_match".to_string());
                    explain.push(format!("target_pattern={matched_pat}"));
                    (0.950, 0.950, 0.950)
                } else if verify_whole_text_target_quality(
                    &bytes,
                    &out_report,
                    pure_raw_conf,
                    &scorer_explain,
                    &params,
                ) {
                    explain.push("target_match".to_string());
                    explain.push(format!("target_pattern={matched_pat}"));
                    if is_cipher_json {
                        let sc = (0.985 - 0.001 * ((depth - 1) as f32)).clamp(0.0, 1.0);
                        (0.985, sc, sc)
                    } else {
                        verified_target_match = true;
                        let sc = (0.999 - 0.001 * ((depth - 1) as f32)).clamp(0.0, 1.0);
                        (0.999, sc, sc)
                    }
                } else {
                    explain.push("low_quality_crib_capped".to_string());
                    let capped = (pure_raw_conf + 0.06).min(0.42);
                    (capped, capped, capped)
                }
            } else {
                let mut cal = self.scorer.calibrate(raw_conf);
                let mut pure_cal = self.scorer.calibrate(pure_raw_conf);
                if force_below_plain && self.input_report.is_clean_utf8 {
                    let plain_cal_cap = self.scorer.calibrate(self.input_plain_raw) * 0.50;
                    cal = cal.min(plain_cal_cap);
                    pure_cal = pure_cal.min(plain_cal_cap);
                }
                let depth_pen = DEFAULT_DEPTH_PENALTY_LAMBDA * ((depth - 1) as f32);
                (
                    cal,
                    (cal - depth_pen).clamp(0.0, 1.0),
                    (pure_cal - depth_pen).clamp(0.0, 1.0),
                )
            };

        let inner_has_invisible =
            if out_features.is_valid_utf8 && out_features.printable_ascii_ratio < 1.0 {
                crate::codecs::text::scan_invisible_in_bytes(&bytes, Some(budget))
                    .is_ok_and(|(t, v, z)| t || v || z)
            } else {
                false
            };
        let has_inner_escape =
            out_report.is_clean_utf8 && has_valid_escape_marker(&bytes, &out_features);
        let is_nato_or_bacon = out_report.is_clean_utf8
            && (registry
                .get("nato_phonetic")
                .is_some_and(|c| c.can_accept_fast(&out_features))
                || registry
                    .get("bacon")
                    .is_some_and(|c| c.can_accept_fast(&out_features)));
        let has_inner_wrapper =
            inner_has_invisible || has_inner_escape || is_cipher_json || is_nato_or_bacon;

        let (layer1_exempt, layer1_priority) = evaluate_layer1_exemption(
            op,
            &bytes,
            &out_features,
            &out_report,
            &out_viab,
            registry,
            budget,
        );

        let harvested_tier: Option<u8> = if (verified_target_match
            && !inner_has_invisible
            && !is_cipher_json)
            || (op == "plain" && matched_target.is_some() && self.input_already_strong_plain)
        {
            Some(if out_report.is_terminal_structure() { 1 } else { 2 })
        } else if !has_inner_wrapper
            && out_report.is_terminal_structure()
            && final_conf >= 0.75
            && (!self.input_already_strong_plain
                || op == "plain"
                || pure_raw_conf > self.input_plain_raw + 0.02)
        {
            Some(1)
        } else if !has_inner_wrapper
            && is_tier2_natural_language_terminal(
                op,
                &bytes,
                &out_features,
                &out_report,
                pure_raw_conf,
                &scorer_explain,
                self.input_already_strong_plain,
                self.input_plain_raw,
            )
        {
            Some(2)
        } else {
            None
        };

        let step_label = format_step_label(op, params.as_ref());
        let mut path = parent_path.to_vec();
        path.push(step_label);
        let id = format!("deep_d{depth}_{}", self.arena.len() + 1);

        let (status, viability_reason, beam_priority) = if let Some(tier) = harvested_tier {
            let reason = if verified_target_match {
                "terminal:verified_target_match".to_string()
            } else if tier == 1 {
                format!(
                    "terminal:tier1_syntax({})",
                    out_report.magic.as_deref().unwrap_or("structured")
                )
            } else {
                "terminal:tier2_natural_language".to_string()
            };

            let term_hash = sha256_bytes(&bytes);
            if self.terminal_hashes.insert(term_hash) {
                let magic = out_report
                    .magic
                    .clone()
                    .or_else(|| out_features.magic_hint.clone());
                let cand = DecodeCandidate::from_bytes(
                    id.clone(),
                    depth,
                    tier,
                    op.to_string(),
                    params.clone(),
                    path.clone(),
                    output_conf,
                    final_conf,
                    verified_target_match || (op == "plain" && matched_target.is_some()),
                    explain.clone(),
                    &bytes,
                    magic,
                );
                self.terminals.push(cand);
            }
            ("terminal".to_string(), reason, 0.0)
        } else if op == "plain" {

            if !out_viab.viable || !out_report.is_clean_utf8 || final_conf < 0.35 {
                *pruned_junk_count += 1;
                (
                    "pruned_junk".to_string(),
                    format!(
                        "junk:non_terminal_plain(H={:.2},ioc={:.3})",
                        out_viab.shannon_entropy, out_viab.max_periodic_ioc
                    ),
                    0.0,
                )
            } else {
                (
                    "pruned_beam".to_string(),
                    "non_terminal_plain".to_string(),
                    0.0,
                )
            }
        } else if let Some(exempt_reason) = layer1_exempt {
            let lineage_bonus = if !is_pure_sub_xor_path { 0.02 } else { 0.0 };
            let prio = (layer1_priority + lineage_bonus).max(0.65 + 0.25 * pure_final_conf);
            ("active".to_string(), exempt_reason, prio)
        } else {

            if !out_viab.viable {
                *pruned_junk_count += 1;
                (
                    "pruned_junk".to_string(),
                    format!(
                        "junk:non_viable(H={:.2},ioc={:.4})",
                        out_viab.shannon_entropy, out_viab.max_periodic_ioc
                    ),
                    0.0,
                )
            } else if !out_report.is_clean_utf8 {
                *pruned_junk_count += 1;
                (
                    "pruned_junk".to_string(),
                    "junk:unstructured_binary".to_string(),
                    0.0,
                )
            } else {
                let sub_ioc = viability::periodic_ioc(&bytes, 1);
                let has_clean_sub_shape = !classic::has_chaotic_symbol_cluster(&bytes)
                    && (sub_ioc >= 0.042
                        || (out_features.alpha_upper_ratio + out_features.alpha_lower_ratio)
                            >= 0.45);
                let is_format_or_xor =
                    is_shrinking_or_format_op(op) || matches!(op, "xor_repeating_auto" | "xor_1byte");
                let has_vic_junk_filter = self
                    .scorer
                    .ai_engine()
                    .is_some_and(AiPackEngine::has_deep_junk_head);
                let sub_lookahead = if (is_format_or_xor && pure_raw_conf < 0.65)
                    || (!has_clean_sub_shape && pure_final_conf < 0.25 && !is_cipher_json)
                    || (has_vic_junk_filter && pure_raw_conf < 0.65 && !is_cipher_json)
                {
                    compute_deep_sub_lookahead(
                        op,
                        &bytes,
                        &self.visited,
                        registry,
                        &self.scorer,
                        &self.equiv_decode_cfg,
                        budget,
                    )
                } else {
                    0.0
                };

                if sub_lookahead >= 0.70 {
                    (
                        "active".to_string(),
                        "viable:next_sub_lookahead".to_string(),
                        0.84 + 0.10 * sub_lookahead,
                    )
                } else if is_cipher_json || has_inner_wrapper {
                    (
                        "active".to_string(),
                        "viable:inner_wrapper".to_string(),
                        0.88,
                    )
                } else if let Some(ai) = self
                    .scorer
                    .ai_engine()
                    .filter(|e| e.has_deep_junk_head())
                {
                    let keep_prob = ai.evaluate_deep_keep_prob(
                        op,
                        &bytes,
                        &out_features,
                        &out_report,
                        pure_raw_conf,
                        sub_lookahead,
                    );
                    explain.push(format!("vic_keep={keep_prob:.2}"));

                    let is_det_format = is_shrinking_or_format_op(op);
                    if keep_prob < ai.junk_keep_threshold && !(is_det_format && has_clean_sub_shape)
                    {
                        *pruned_junk_count += 1;
                        (
                            "pruned_junk".to_string(),
                            "vic_junk_pruned".to_string(),
                            0.0,
                        )
                    } else if has_clean_sub_shape || pure_final_conf >= 0.25 || keep_prob >= 0.65 {
                        let base_prio = if is_det_format && sub_ioc >= 0.050 {
                            0.94 + 0.05 * pure_final_conf
                        } else if is_format_or_xor {
                            0.82 + 0.14 * pure_final_conf
                        } else {
                            0.58 + 0.25 * pure_final_conf + 0.80 * sub_ioc.min(0.08)
                        };
                        let prio = base_prio + 0.12 * (keep_prob - 0.50).max(0.0);
                        (
                            "active".to_string(),
                            format!("viable:vic_clean(keep={keep_prob:.2},ioc={sub_ioc:.3})"),
                            prio,
                        )
                    } else {
                        *pruned_junk_count += 1;
                        (
                            "pruned_junk".to_string(),
                            "vic_junk_pruned".to_string(),
                            0.0,
                        )
                    }
                } else if has_clean_sub_shape || pure_final_conf >= 0.25 {
                    let prio = if is_shrinking_or_format_op(op) && sub_ioc >= 0.050 {
                        0.94 + 0.05 * pure_final_conf
                    } else if is_format_or_xor {
                        0.82 + 0.14 * pure_final_conf
                    } else {
                        0.58 + 0.25 * pure_final_conf + 0.80 * sub_ioc.min(0.08)
                    };
                    (
                        "active".to_string(),
                        format!("viable:clean_utf8(ioc={sub_ioc:.3})"),
                        prio,
                    )
                } else {
                    *pruned_junk_count += 1;
                    (
                        "pruned_junk".to_string(),
                        format!("junk:low_scorer_quality({final_conf:.2})"),
                        0.0,
                    )
                }
            }
        };

        let idx = self.arena.len();
        self.arena.push(DeepArenaNode {
            parent_idx: parent_opt,
            id,
            depth,
            op: op.to_string(),
            params,
            path,
            status,
            detect_conf,
            output_conf,
            final_conf,
            beam_priority,
            viability_reason,
            explain,
            bytes,
            features: out_features,
            report: out_report,
            viability: out_viab,
            is_pure_sub_xor_path,
        });
        idx
    }
}

fn canonical_quota_family(op: &str) -> &str {
    match op {
        "caesar" | "caesar_auto" => "caesar",
        "xor_1byte" | "xor_single_byte_auto" => "xor_1byte",
        _ => op,
    }
}

fn format_step_label(op: &str, params: Option<&serde_json::Value>) -> String {
    let Some(p) = params else {
        return op.to_string();
    };
    if let Some(shift) = p.get("shift").and_then(|v| v.as_u64()) {
        return format!("{op}(shift={shift})");
    }
    if let Some(key_str) = p.get("key").and_then(|v| v.as_str()) {
        return format!("{op}(key={key_str})");
    }
    if let Some(key_hex) = p.get("key_hex").and_then(|v| v.as_str()) {
        return format!("{op}(key={key_hex})");
    }
    if let Some(src) = p.get("source").and_then(|v| v.as_str()) {
        return format!("{op}({src})");
    }
    op.to_string()
}

fn has_valid_escape_marker(bytes: &[u8], features: &FeatureSnapshot) -> bool {
    if features.percent_escape_ratio > 0.0 {
        return true;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.windows(4).any(|w| {
        w[0] == b'\\' && w[1] == b'x' && w[2].is_ascii_hexdigit() && w[3].is_ascii_hexdigit()
    }) {
        return true;
    }
    if sample.windows(6).any(|w| {
        w[0] == b'\\'
            && w[1] == b'u'
            && w[2].is_ascii_hexdigit()
            && w[3].is_ascii_hexdigit()
            && w[4].is_ascii_hexdigit()
            && w[5].is_ascii_hexdigit()
    }) {
        return true;
    }
    if sample.windows(4).any(|w| {
        w[0] == b'\\'
            && matches!(w[1], b'0'..=b'3')
            && matches!(w[2], b'0'..=b'7')
            && matches!(w[3], b'0'..=b'7')
    }) {
        return true;
    }

    for (i, &b) in sample.iter().enumerate() {
        if b == b'&' {
            let rest = &sample[i + 1..sample.len().min(i + 10)];
            if let Some(semi) = rest.iter().position(|&c| c == b';') {
                if semi >= 2
                    && rest[..semi]
                        .iter()
                        .all(|&c| c.is_ascii_alphanumeric() || c == b'#')
                {
                    return true;
                }
            }
        }
    }
    false
}

fn evaluate_layer1_exemption(
    op: &str,
    bytes: &[u8],
    features: &FeatureSnapshot,
    report: &ValidationReport,
    viab: &ViabilityReport,
    registry: &CodecRegistry,
    budget: &Budget,
) -> (Option<String>, f32) {
    if report.is_compression_magic() {
        let m = report.magic.as_deref().unwrap_or("compress");
        return (Some(format!("exempt:magic({m})")), 0.98);
    }
    if report.is_terminal_binary_magic() {
        let m = report.magic.as_deref().unwrap_or("binary");
        return (Some(format!("exempt:magic({m})")), 0.96);
    }
    if viab.has_bidirectional_magic {

        let tail = &bytes[bytes.len().saturating_sub(32)..];
        if crate::scoring::has_reversed_compression_magic(tail) {
            let mut rev = bytes.to_vec();
            rev.reverse();
            let valid_rev_comp = registry
                .get("zlib")
                .and_then(|c| c.decode(&rev, None, budget).ok())
                .is_some_and(|o| !o.bytes.is_empty())
                || registry
                    .get("gzip")
                    .and_then(|c| c.decode(&rev, None, budget).ok())
                    .is_some_and(|o| !o.bytes.is_empty());
            if valid_rev_comp {
                return (Some("exempt:reversed_compression_magic".to_string()), 0.96);
            }
        } else {
            return (Some("exempt:bidirectional_magic".to_string()), 0.95);
        }
    }

    if !report.is_clean_utf8 && classic::has_2byte_xor_compression_magic(bytes, budget) {
        return (Some("exempt:xor2b_compression_magic".to_string()), 0.95);
    }

    if viab.has_escape_or_invisible {
        let has_invis = features.is_valid_utf8
            && features.printable_ascii_ratio < 1.0
            && crate::codecs::text::scan_invisible_in_bytes(bytes, Some(budget))
                .is_ok_and(|(t, v, z)| t || v || z);
        if has_invis || has_valid_escape_marker(bytes, features) {
            return (Some("exempt:escape_or_invisible".to_string()), 0.91);
        }
    }

    if !report.is_clean_utf8 && viab.has_printable_utf8 {
        let mut rev = bytes.to_vec();
        rev.reverse();
        if std::str::from_utf8(&rev).is_ok()
            && !crate::validators::has_disallowed_control_bytes(&rev)
        {
            return (Some("exempt:reversed_utf8".to_string()), 0.92);
        }
    }

    if viab.has_radix_alphabet && is_full_slice_strict_radix(bytes) {
        if let Some(inner_q) = unlocks_deep_radix_or_escape(bytes, features, registry, budget) {
            return (
                Some("exempt:radix_verified_unlock".to_string()),
                0.88 + 0.08 * inner_q,
            );
        }

        let mut rev = bytes.trim_ascii().to_vec();
        rev.reverse();
        let rev_feat = FeatureSnapshot::from_bytes(&rev);
        if let Some(inner_q) = unlocks_deep_radix_or_escape(&rev, &rev_feat, registry, budget) {
            return (
                Some("exempt:reversed_radix_unlock".to_string()),
                0.88 + 0.08 * inner_q,
            );
        }
        let prio =
            if is_shrinking_or_format_op(op) || op == "xor_repeating_auto" || op == "xor_1byte" {
                0.78
            } else {
                0.62
            };
        return (Some("exempt:radix_alphabet".to_string()), prio);
    }

    if !report.is_clean_utf8 {
        let ascii_xor_1b = classic::is_ascii_xor_binary(bytes);
        let strong_ioc = viab.max_periodic_ioc >= 0.032
            || ascii_xor_1b
            || (viab.max_periodic_ioc >= 0.012
                && classic::has_periodic_xor_highbit_signature(bytes));
        if strong_ioc {
            let p = viab.best_period.unwrap_or(1);
            return (
                Some(format!(
                    "exempt:periodic_ioc({:.3},p={p})",
                    viab.max_periodic_ioc
                )),
                0.90,
            );
        }
    }

    (None, 0.0)
}

fn is_full_slice_strict_radix(bytes: &[u8]) -> bool {
    let trimmed = bytes.trim_ascii();
    if trimmed.len() < 4 {
        return false;
    }
    let check = &trimmed[..trimmed.len().min(8192)];
    if check.iter().any(|&b| {
        b >= 0x80 || b == 0x00 || b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
    }) {
        return false;
    }
    if (trimmed.starts_with(b"<~") && trimmed.ends_with(b"~>"))
        || (trimmed.starts_with(b"~>") && trimmed.ends_with(b"<~"))
    {
        return true;
    }
    if check
        .iter()
        .all(|&b| matches!(b, b'.' | b'-' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
        && check.iter().any(|&b| b == b'.' || b == b'-')
    {
        return true;
    }
    if check.iter().all(|&b| {
        b.is_ascii_hexdigit() || b.is_ascii_whitespace() || matches!(b, b':' | b'x' | b'X')
    }) {
        return true;
    }
    if check
        .iter()
        .any(|&b| b.is_ascii_whitespace() && b != b'\r' && b != b'\n')
    {
        return false;
    }
    if check.iter().all(|&b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_' | b'\r' | b'\n')
    }) {
        return true;
    }
    if !check.iter().any(|b| b.is_ascii_whitespace())
        && check
            .iter()
            .all(|&b| crate::scoring::is_rfc1924_base85_byte(b))
    {
        return true;
    }
    false
}

fn unlocks_deep_radix_or_escape(
    bytes: &[u8],
    features: &FeatureSnapshot,
    registry: &CodecRegistry,
    budget: &Budget,
) -> Option<f32> {
    if bytes.len() < 4 || features.whitespace_ratio > 0.05 || budget.is_expired() {
        return None;
    }
    let probe_ops: &[&str] = &[
        "url_percent",
        "hex",
        "base64",
        "base64_nopad",
        "base64_url",
        "base64_mime",
        "base32",
        "base32_hex",
        "base32_crockford",
        "base58_btc",
        "base85",
        "base85_ascii85",
        "base85_z85",
        "base62",
        "base45",
        "unicode_escape",
        "hex_escape",
    ];
    let mut best: Option<f32> = None;
    for &op in probe_ops {
        if budget.is_expired() {
            return best;
        }
        if op == "url_percent" && features.percent_escape_ratio == 0.0 {
            continue;
        }
        if let Some(codec) = registry.get(op) {
            if !codec.can_accept_fast(features) {
                continue;
            }
            if let Ok(out) = codec.decode(bytes, None, budget) {
                if out.bytes.is_empty() || out.bytes == bytes {
                    continue;
                }
                let f = FeatureSnapshot::from_bytes(&out.bytes);
                let rep = ValidationReport::analyze(&out.bytes, &f);
                let q = if rep.is_compression_magic() || rep.is_terminal_binary_magic() {
                    Some(0.98)
                } else if rep.is_clean_utf8 {
                    let (sc, _) = crate::scoring::score_baseline_with_report(&out.bytes, &f, &rep);
                    let floor = if f.whitespace_ratio > 0.05
                        || (f.alpha_upper_ratio + f.alpha_lower_ratio) >= 0.50
                    {
                        0.88
                    } else {
                        0.80
                    };
                    Some(sc.max(floor).clamp(0.80, 1.0))
                } else if classic::is_likely_xor_binary(&out.bytes) {
                    Some(0.65)
                } else {
                    None
                };
                if let Some(val) = q {
                    best = Some(best.unwrap_or(0.0).max(val));
                }
            }
        }
    }
    best
}

fn compute_deep_sub_lookahead(
    last_op: &str,
    bytes: &[u8],
    visited: &HashSet<[u8; 32]>,
    registry: &CodecRegistry,
    scorer: &dyn OutputScorer,
    config: &DecodeConfig,
    budget: &Budget,
) -> f32 {
    let mut best = 0.0f32;
    for &sub_op in &["reverse_bytes", "rot13", "atbash", "rot47"] {
        if budget.is_expired() {
            break;
        }
        if !algebra::is_canonical_transition(&[last_op], sub_op) {
            continue;
        }
        if let Some(c) = registry.get(sub_op) {
            if let Ok(out) = c.decode(bytes, None, budget) {
                if out.bytes.is_empty() || out.bytes == bytes {
                    continue;
                }
                if visited.contains(&sha256_bytes(&out.bytes)) {
                    continue;
                }
                let f = FeatureSnapshot::from_bytes(&out.bytes);
                let rep = ValidationReport::analyze(&out.bytes, &f);
                if let Some(inner_q) = unlocks_deep_radix_or_escape(&out.bytes, &f, registry, budget)
                {
                    best = best.max(0.82 + 0.12 * inner_q);
                    continue;
                }
                let (sc, ex) = scorer.score_with_report(&out.bytes, &f, &rep);
                if match_target_aim(&out.bytes, &f, &rep, config).is_some()
                    && verify_whole_text_target_quality(&out.bytes, &rep, sc, &ex, &None)
                {
                    return 0.95;
                }
                if sc > best {
                    best = sc;
                }
            }
        }
    }
    best
}

fn verify_whole_text_target_quality(
    bytes: &[u8],
    report: &ValidationReport,
    raw_output_conf: f32,
    scorer_explain: &[String],
    params: &Option<serde_json::Value>,
) -> bool {
    if !report.is_clean_utf8 || bytes.is_empty() {
        return false;
    }
    let key_is_junk = params
        .as_ref()
        .and_then(|p| p.get("key"))
        .and_then(|v| v.as_str())
        .is_some_and(|k| k.bytes().any(classic::is_junk_xor_key_byte));
    if key_is_junk {
        return false;
    }

    let has_symbol_noise = (!report.is_terminal_structure()
        && classic::has_chaotic_symbol_cluster(bytes))
        || scorer_explain.iter().any(|t| {
            t == "symbol_dominated_noise"
                || t == "low_alpha_prose_noise"
                || t == "ai_corrupt_prose_penalty"
                || t.starts_with("high_sym_penalty=")
        });
    if has_symbol_noise {
        return false;
    }

    let is_clean_flag = classic::is_clean_anchored_flag_bytes(bytes);
    if is_clean_flag {
        return raw_output_conf >= 0.28;
    }
    if report.is_terminal_structure() {
        return raw_output_conf >= 0.50;
    }

    let low_lang_fit_val: Option<f32> = scorer_explain
        .iter()
        .find_map(|t| t.strip_prefix("low_lang_fit=")?.parse::<f32>().ok());
    let has_scrambled_flag = scorer_explain.iter().any(|t| t == "scrambled_flag_shape");
    if has_scrambled_flag || low_lang_fit_val.is_some_and(|v| v < 0.40) {
        return false;
    }

    raw_output_conf >= 0.55
}

#[allow(clippy::too_many_arguments)]
fn is_tier2_natural_language_terminal(
    op: &str,
    bytes: &[u8],
    features: &FeatureSnapshot,
    report: &ValidationReport,
    pure_raw_conf: f32,
    scorer_explain: &[String],
    input_already_strong_plain: bool,
    input_plain_raw: f32,
) -> bool {
    if !report.is_clean_utf8 || bytes.is_empty() {
        return false;
    }
    if op == "plain" && input_already_strong_plain {
        return true;
    }
    if input_already_strong_plain && op != "plain" && pure_raw_conf <= input_plain_raw + 0.02 {
        return false;
    }

    let has_noise_tag = scorer_explain.iter().any(|t| {
        t == "symbol_dominated_noise"
            || t == "low_alpha_prose_noise"
            || t == "scrambled_flag_shape"
            || t == "corrupted_vietnamese_syllables"
            || t == "ai_corrupt_prose_penalty"
            || t.starts_with("low_lang_fit=")
            || t.starts_with("high_sym_penalty=")
    });
    if has_noise_tag || classic::has_chaotic_symbol_cluster(bytes) {
        return false;
    }

    let has_bit_corrupted_word = bytes.windows(2).any(|w| {
        (matches!(w[0], b'{' | b'}' | b'~' | b'^' | b'|' | b'`') && w[1].is_ascii_lowercase())
            || (w[0].is_ascii_lowercase() && matches!(w[1], b'~' | b'^' | b'|' | b'`'))
    });
    if has_bit_corrupted_word {
        return false;
    }

    let trimmed = bytes.trim_ascii();
    if trimmed.len() >= 2
        && matches!(trimmed[0], b'.' | b'!' | b'?' | b',' | b';' | b':')
        && trimmed[1].is_ascii_alphabetic()
    {
        return false;
    }
    if let Ok(s) = std::str::from_utf8(trimmed) {
        let mut alpha_words = 0usize;
        let mut mid_case_flip_words = 0usize;
        for w in s.split_whitespace() {
            let clean = w.trim_matches(|c: char| c.is_ascii_punctuation());
            if clean.chars().any(|c| c.is_alphabetic()) {
                alpha_words += 1;
                let mut prev_lower = false;
                let mut flips = 0usize;
                for ch in clean.chars() {
                    if ch.is_uppercase() && prev_lower {
                        flips += 1;
                    }
                    prev_lower = ch.is_lowercase();
                }
                if flips > 0 {
                    mid_case_flip_words += 1;
                }
            }
        }
        if alpha_words >= 4 && mid_case_flip_words * 3 >= alpha_words {
            return false;
        }
    }

    let has_verified_lang_tag = scorer_explain
        .iter()
        .any(|t| matches!(t.as_str(), "lang_en" | "lang_vi" | "vietnamese_text"));

    if has_verified_lang_tag && features.whitespace_ratio >= 0.06 && pure_raw_conf >= 0.70 {
        return true;
    }
    if features.whitespace_ratio >= 0.08 && pure_raw_conf >= 0.84 {
        return true;
    }
    if features.has_vietnamese_diacritics && pure_raw_conf >= 0.80 {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_prng_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            out.push((val >> 56) as u8);
        }
        out
    }

    fn run_to_completion(
        input: &[u8],
        cfg: DeepDecodeConfig,
        scorer: &Scorer,
    ) -> (Vec<DeepLayerSnapshot>, DeepSearchSession) {
        let mut session = DeepSearchSession::new(input, cfg, scorer);
        let mut snaps = Vec::new();
        while !session.is_done() {
            snaps.push(session.step_layer());
        }
        (snaps, session)
    }

    #[test]
    fn test_deep_per_codec_quota_prevents_beam_collapse() {
        let reg = CodecRegistry::global();
        let scorer = Scorer::heuristic();
        let pt = b"The mountain observatory recorded every hidden signal clearly before sunrise arrived.";

        let b64 = reg.get("base64").unwrap().encode(pt, None).unwrap();
        let rev = reg.get("reverse_bytes").unwrap().encode(&b64, None).unwrap();
        let c9 = reg
            .get("caesar")
            .unwrap()
            .encode(&rev, Some(&serde_json::json!({ "shift": 9 })))
            .unwrap();

        let cfg = DeepDecodeConfig {
            beam_width: 12,
            max_depth: 5,
            mode: DecodeMode::Pure,
            ..DeepDecodeConfig::default()
        };
        let quota = (cfg.beam_width / 4).max(2);
        assert_eq!(quota, 3);

        let (snaps, session) = run_to_completion(&c9, cfg, &scorer);
        assert!(!snaps.is_empty());

        for snap in &snaps {
            assert!(
                snap.kept_count <= 12,
                "kept_count={} exceeded beam_width=12 at depth {}",
                snap.kept_count,
                snap.depth
            );
            let mut active_by_family: HashMap<&str, usize> = HashMap::new();
            for node in &snap.nodes {
                if node.status == "active" {
                    let fam = canonical_quota_family(&node.op);
                    *active_by_family.entry(fam).or_insert(0) += 1;
                }
            }
            for (fam, count) in active_by_family {
                assert!(
                    count <= quota,
                    "codec family '{fam}' took {count} > quota={quota} slots at depth {}",
                    snap.depth
                );
            }
        }

        assert!(
            snaps[0]
                .nodes
                .iter()
                .any(|n| n.op == "caesar" && n.status == "pruned_beam"),
            "expected excess caesar shifts beyond quota=3 to be marked pruned_beam"
        );
        assert!(
            !session.terminals().is_empty(),
            "expected true branch to survive beam and reach terminal"
        );
        assert_eq!(
            session.terminals()[0].preview,
            std::str::from_utf8(pt).unwrap()
        );
    }

    #[test]
    fn test_deep_multilayer_reversal_and_xor_chains() {
        let reg = CodecRegistry::global();
        let scorer = Scorer::heuristic();
        let pt = b"Deep beam search unlocks multi-layer reversals and repeating XOR ciphers cleanly.";
        let pt_str = std::str::from_utf8(pt).unwrap();

        let a_b85 = reg.get("base85").unwrap().encode(pt, None).unwrap();
        let a_rev = reg.get("reverse_bytes").unwrap().encode(&a_b85, None).unwrap();
        let a_b32 = reg.get("base32").unwrap().encode(&a_rev, None).unwrap();
        let (_, sess_a) = run_to_completion(&a_b32, DeepDecodeConfig::default(), &scorer);
        assert!(!sess_a.terminals().is_empty(), "Chain A must find terminal");
        assert_eq!(sess_a.terminals()[0].preview, pt_str);

        let b_c7 = reg
            .get("caesar")
            .unwrap()
            .encode(pt, Some(&serde_json::json!({ "shift": 7 })))
            .unwrap();
        let b_b64 = reg.get("base64").unwrap().encode(&b_c7, None).unwrap();
        let b_xor2 = reg
            .get("xor_key")
            .unwrap()
            .encode(&b_b64, Some(&serde_json::json!({ "key": "K2" })))
            .unwrap();
        let b_zlib = reg.get("zlib").unwrap().encode(&b_xor2, None).unwrap();
        let (_, sess_b) = run_to_completion(&b_zlib, DeepDecodeConfig::default(), &scorer);
        assert!(!sess_b.terminals().is_empty(), "Chain B must find terminal");
        assert_eq!(sess_b.terminals()[0].preview, pt_str);

        let c_atb = reg.get("atbash").unwrap().encode(pt, None).unwrap();
        let c_xor3 = reg
            .get("xor_key")
            .unwrap()
            .encode(&c_atb, Some(&serde_json::json!({ "key": "VXC" })))
            .unwrap();
        let c_b58 = reg.get("base58_btc").unwrap().encode(&c_xor3, None).unwrap();
        let (_, sess_c) = run_to_completion(&c_b58, DeepDecodeConfig::default(), &scorer);
        assert!(!sess_c.terminals().is_empty(), "Chain C must find terminal");
        assert_eq!(sess_c.terminals()[0].preview, pt_str);

        let d_b64 = reg.get("base64").unwrap().encode(pt, None).unwrap();
        let d_rev = reg.get("reverse_bytes").unwrap().encode(&d_b64, None).unwrap();
        let d_x1 = reg
            .get("xor_1byte")
            .unwrap()
            .encode(&d_rev, Some(&serde_json::json!({ "key": 0x9b })))
            .unwrap();
        let d_zlib = reg.get("zlib").unwrap().encode(&d_x1, None).unwrap();
        let d_hex = reg.get("hex").unwrap().encode(&d_zlib, None).unwrap();
        let (_, sess_d) = run_to_completion(&d_hex, DeepDecodeConfig::default(), &scorer);
        assert!(
            !sess_d.terminals().is_empty(),
            "Chain D (5 layers) must find terminal"
        );
        assert_eq!(sess_d.terminals()[0].preview, pt_str);
        assert_eq!(sess_d.terminals()[0].depth, 5);
    }

    #[test]
    fn test_deep_preserves_binary_intermediates_and_prunes_high_entropy_noise() {
        let reg = CodecRegistry::global();
        let scorer = Scorer::heuristic();
        let pt = b"Compressed binary layers and two-byte XOR streams survive Layer 1 mathematical exemption.";
        let pt_str = std::str::from_utf8(pt).unwrap();

        let z = reg.get("zlib").unwrap().encode(pt, None).unwrap();
        let rev_z = reg.get("reverse_bytes").unwrap().encode(&z, None).unwrap();
        let b64_rev_z = reg.get("base64").unwrap().encode(&rev_z, None).unwrap();
        let (snaps_rev, sess_rev) =
            run_to_completion(&b64_rev_z, DeepDecodeConfig::default(), &scorer);
        assert!(
            snaps_rev[0]
                .nodes
                .iter()
                .any(|n| n.op == "base64" && n.status == "active"),
            "reversed zlib intermediate after base64 must be exempted as active"
        );
        assert_eq!(sess_rev.terminals()[0].preview, pt_str);

        let xor2_z = reg
            .get("xor_key")
            .unwrap()
            .encode(&z, Some(&serde_json::json!({ "key": "Z2" })))
            .unwrap();
        let b64_xor2_z = reg.get("base64").unwrap().encode(&xor2_z, None).unwrap();
        let (snaps_xz, sess_xz) =
            run_to_completion(&b64_xor2_z, DeepDecodeConfig::default(), &scorer);
        assert!(
            snaps_xz[0]
                .nodes
                .iter()
                .any(|n| n.op == "base64" && n.status == "active"),
            "2B-XORed zlib intermediate after base64 must be exempted as active"
        );
        assert_eq!(sess_xz.terminals()[0].preview, pt_str);

        let prng = generate_prng_bytes(0xD1B5_4A32_D192_ED03, 512);
        let (noise_snaps, noise_sess) =
            run_to_completion(&prng, DeepDecodeConfig::default(), &scorer);
        assert!(
            noise_snaps.len() <= 2,
            "high-entropy PRNG noise must terminate within depth 1..=2, took {} layers",
            noise_snaps.len()
        );
        assert!(noise_snaps.last().unwrap().done);
        assert!(noise_snaps[0].pruned_junk_count >= 1);
        assert!(noise_sess.terminals().is_empty());
        for snap in &noise_snaps {
            for node in &snap.nodes {
                assert!(
                    node.score <= 0.50,
                    "PRNG noise node {} ({}) had false positive score {}",
                    node.id,
                    node.op,
                    node.score
                );
            }
        }
    }

    #[test]
    fn test_deep_anti_crib_overfit_random_binary_with_short_target() {
        let scorer = Scorer::heuristic();
        for (seed, len) in [
            (0x9E37_79B9_7F4A_7C15u64, 32usize),
            (0xBF58_476D_1CE4_E5B9u64, 64usize),
            (0x94D0_49BB_1331_11EBu64, 256usize),
        ] {
            let noise = generate_prng_bytes(seed, len);
            let cfg = DeepDecodeConfig {
                target_pattern: Some("boss".to_string()),
                exhaustive_xor_1byte: true,
                max_xor_key_len: 8,
                ..DeepDecodeConfig::default()
            };
            let (snaps, sess) = run_to_completion(&noise, cfg, &scorer);
            for term in sess.terminals() {
                assert!(
                    term.score <= 0.50,
                    "Crib overfit false positive terminal (len={len}): score={} preview={}",
                    term.score,
                    term.preview
                );
            }
            for snap in &snaps {
                for node in &snap.nodes {
                    assert!(
                        node.score <= 0.50,
                        "Crib overfit false positive node (len={len}, op={}): score={} preview={}",
                        node.op,
                        node.score,
                        node.preview
                    );
                }
            }
        }

        let reg = CodecRegistry::global();
        let real_pt = b"The boss approved the security deployment schedule before dawn.";
        let enc_xor5 = reg
            .get("xor_key")
            .unwrap()
            .encode(real_pt, Some(&serde_json::json!({ "key": "K5X9Q" })))
            .unwrap();
        let pos_cfg = DeepDecodeConfig {
            target_pattern: Some("boss".to_string()),
            max_xor_key_len: 8,
            ..DeepDecodeConfig::default()
        };
        let (_, pos_sess) = run_to_completion(&enc_xor5, pos_cfg, &scorer);
        assert!(!pos_sess.terminals().is_empty());
        assert_eq!(
            pos_sess.terminals()[0].preview,
            std::str::from_utf8(real_pt).unwrap()
        );
        assert!(pos_sess.terminals()[0].score > 0.95);
    }

    #[test]
    fn test_deep_progress_tree_telemetry_parent_links_and_termination() {
        let reg = CodecRegistry::global();
        let scorer = Scorer::heuristic();
        let pt = b"Telemetry verification confirms every node links cleanly back to the root.";

        let s1 = reg
            .get("caesar")
            .unwrap()
            .encode(pt, Some(&serde_json::json!({ "shift": 5 })))
            .unwrap();
        let s2 = reg.get("base64").unwrap().encode(&s1, None).unwrap();
        let s3 = reg
            .get("xor_key")
            .unwrap()
            .encode(&s2, Some(&serde_json::json!({ "key": "T2" })))
            .unwrap();
        let s4 = reg.get("zlib").unwrap().encode(&s3, None).unwrap();

        let cfg = DeepDecodeConfig {
            beam_width: 16,
            max_depth: 5,
            ..DeepDecodeConfig::default()
        };
        let mut session = DeepSearchSession::new(&s4, cfg, &scorer);

        let mut all_nodes: HashMap<String, DeepTreeNode> = HashMap::new();
        let mut expected_depth = 0usize;
        let mut last_done = false;

        while !session.is_done() {
            expected_depth += 1;
            let snap = session.step_layer();
            assert_eq!(snap.depth, expected_depth, "depth must increment by 1 each step");
            assert_eq!(snap.expanded_count, snap.nodes.len());

            for node in &snap.nodes {
                assert_eq!(node.depth, snap.depth);
                assert_eq!(node.path.len(), snap.depth);
                assert!(
                    matches!(
                        node.status.as_str(),
                        "active" | "terminal" | "pruned_junk" | "pruned_beam"
                    ),
                    "invalid node status: {}",
                    node.status
                );
                let pid = node
                    .parent_id
                    .as_deref()
                    .expect("every emitted layer node must have Some(parent_id)");
                if snap.depth == 1 {
                    assert_eq!(pid, DEEP_ROOT_NODE_ID);
                } else {
                    let parent = all_nodes
                        .get(pid)
                        .expect("parent_id must reference a node from depth - 1");
                    assert_eq!(parent.depth, snap.depth - 1);
                    assert_eq!(parent.status, "active");
                }
                all_nodes.insert(node.id.clone(), node.clone());
            }
            last_done = snap.done;
        }

        assert!(last_done && session.is_done());

        for node in all_nodes.values() {
            let mut hops = 0usize;
            let mut curr_pid = node.parent_id.as_deref();
            while let Some(pid) = curr_pid {
                hops += 1;
                if pid == DEEP_ROOT_NODE_ID {
                    break;
                }
                curr_pid = all_nodes[pid].parent_id.as_deref();
            }
            assert_eq!(hops, node.depth, "node {} must reach root in exact depth hops", node.id);
        }

        let final_resp = session.to_decode_response();
        assert_eq!(final_resp.status, "ok");
        assert_eq!(
            super::super::winning_leaf(&final_resp.tree[0]).preview,
            std::str::from_utf8(pt).unwrap()
        );
    }

    #[test]
    fn test_deep_preserves_plain_and_sanitizes_config_bounds() {
        let clamped = DeepDecodeConfig::from_json(Some(
            r#"{"beam_width": 999, "max_depth": 0, "max_xor_key_len": 1, "target_pattern": "***"}"#,
        ))
        .unwrap();
        assert_eq!(clamped.beam_width, 64);
        assert_eq!(clamped.max_depth, 1);
        assert_eq!(clamped.max_xor_key_len, 2);
        assert_eq!(clamped.target_pattern, None);

        let scorer = Scorer::heuristic();
        for plain_sample in [
            "Xin chào Việt Nam! Hệ thống giải mã đa tầng hoạt động hoàn toàn ngoại tuyến.",
            "{\"status\":\"ok\",\"version\":1,\"items\":[10,20,30]}",
            "550e8400-e29b-41d4-a716-446655440000",
        ] {
            let (_, sess) = run_to_completion(
                plain_sample.as_bytes(),
                DeepDecodeConfig::default(),
                &scorer,
            );
            assert!(!sess.terminals().is_empty());
            assert_eq!(sess.terminals()[0].op, "plain");
            assert_eq!(sess.terminals()[0].preview, plain_sample);
        }
    }

    #[test]
    fn test_deep_solves_4layer_technical_97b_en_and_vi_chains() {
        let reg = CodecRegistry::global();
        let scorer = Scorer::heuristic();

        let cases = [
            "Deep Decode WASM session solves 4-layer zlib + 2B XOR + Base64 + Caesar(7) step by step cleanly!",
            "Ban tin 2026: he thong zlib + XOR-2B da giai thanh cong 100%!",
            "Bản tin 2026: hệ thống WASM + zlib + XOR-2B + Base64 đã giải thành công 100%!",
        ];

        for (idx, pt_str) in cases.iter().enumerate() {
            let pt = pt_str.as_bytes();
            let c7 = reg
                .get("caesar")
                .unwrap()
                .encode(pt, Some(&serde_json::json!({ "shift": 7 })))
                .unwrap();
            let b64 = reg.get("base64").unwrap().encode(&c7, None).unwrap();
            let xor2 = reg
                .get("xor_key")
                .unwrap()
                .encode(&b64, Some(&serde_json::json!({ "key": "K2" })))
                .unwrap();
            let zlib_blob = reg.get("zlib").unwrap().encode(&xor2, None).unwrap();
            if idx == 0 {
                assert!(
                    (96..=98).contains(&pt.len()),
                    "expected ~97-byte technical string from Turn 027 reproduction"
                );
            }

            let (_, sess) = run_to_completion(&zlib_blob, DeepDecodeConfig::default(), &scorer);
            assert!(
                !sess.terminals().is_empty(),
                "4-layer technical case #{idx} failed to harvest any terminal: {pt_str}"
            );
            assert_eq!(
                sess.terminals()[0].preview,
                *pt_str,
                "4-layer technical case #{idx} Top-1 mismatch"
            );
            assert_eq!(sess.terminals()[0].depth, 4);
        }
    }

    #[test]
    fn test_deep_vic_1_1_1_prunes_wrong_decode_junk_and_preserves_multilayer() {
        let pack_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../packs/vic-1.1.1.vxc");
        let pack_bytes = std::fs::read(&pack_path)
            .expect("packs/vic-1.1.1.vxc must exist for Vic-1.1.1 deep integration test");

        let parsed = crate::pack::load_pack_from_slice(&pack_bytes)
            .expect("packs/vic-1.1.1.vxc must pass Ed25519 signature verification");
        assert_eq!(parsed.manifest.pack_id, "vic-1.1.1");
        assert_eq!(parsed.metadata.display_name.as_deref(), Some("Vic-1.1.1"));
        assert_eq!(parsed.manifest.version, "1.1.1");
        assert!(parsed
            .metadata
            .capabilities
            .iter()
            .any(|c| c == "deep_junk_filter"));

        let ai_engine = Arc::new(
            AiPackEngine::from_pack(&parsed)
                .expect("AiPackEngine must parse Vic-1.1.1 payload"),
        );
        assert!(
            ai_engine.has_deep_junk_head(),
            "Vic-1.1.1 must contain active Section 5 Deep Junk Filter head"
        );

        let heur_scorer = Scorer::heuristic();
        let vic_scorer = Scorer::from_ai_engine(ai_engine);
        let reg = CodecRegistry::global();

        let pt_ambig =
            b"Offline neural decision trees prune wrong substitution branches while keeping true multi-layer paths intact.";
        let a_c7 = reg
            .get("caesar")
            .unwrap()
            .encode(pt_ambig, Some(&serde_json::json!({ "shift": 7 })))
            .unwrap();
        let a_zlib = reg.get("zlib").unwrap().encode(&a_c7, None).unwrap();
        let a_b64 = reg.get("base64").unwrap().encode(&a_zlib, None).unwrap();
        let a_r47 = reg.get("rot47").unwrap().encode(&a_b64, None).unwrap();

        let cfg = DeepDecodeConfig {
            beam_width: 20,
            max_depth: 5,
            mode: DecodeMode::Pure,
            ..DeepDecodeConfig::default()
        };

        let (heur_snaps, heur_sess) = run_to_completion(&a_r47, cfg.clone(), &heur_scorer);
        let (vic_snaps, vic_sess) = run_to_completion(&a_r47, cfg.clone(), &vic_scorer);

        assert_eq!(
            heur_sess.terminals()[0].preview,
            std::str::from_utf8(pt_ambig).unwrap()
        );
        assert_eq!(
            vic_sess.terminals()[0].preview,
            std::str::from_utf8(pt_ambig).unwrap()
        );

        let vic_junk_pruned_nodes: usize = vic_snaps
            .iter()
            .flat_map(|s| s.nodes.iter())
            .filter(|n| n.status == "pruned_junk" && n.viability_reason == "vic_junk_pruned")
            .count();
        assert!(
            vic_junk_pruned_nodes > 0,
            "expected Vic-1.1.1 to mark wrong-decode candidates with viability_reason = 'vic_junk_pruned'"
        );

        let heur_deeper_kept: usize = heur_snaps.iter().map(|s| s.kept_count).sum();
        let vic_deeper_kept: usize = vic_snaps.iter().map(|s| s.kept_count).sum();
        let heur_deeper_expanded: usize =
            heur_snaps.iter().skip(1).map(|s| s.expanded_count).sum();
        let vic_deeper_expanded: usize = vic_snaps.iter().skip(1).map(|s| s.expanded_count).sum();

        assert!(
            vic_deeper_kept < heur_deeper_kept && vic_deeper_expanded < heur_deeper_expanded,
            "expected Vic-1.1.1 to reduce surviving junk branches (kept: vic={vic_deeper_kept} vs heur={heur_deeper_kept}, deeper_expanded: vic={vic_deeper_expanded} vs heur={heur_deeper_expanded})"
        );

        let s1 = reg
            .get("caesar")
            .unwrap()
            .encode(pt_ambig, Some(&serde_json::json!({ "shift": 5 })))
            .unwrap();
        let s2 = reg.get("base64").unwrap().encode(&s1, None).unwrap();
        let s3 = reg.get("reverse_bytes").unwrap().encode(&s2, None).unwrap();
        let s4 = reg
            .get("caesar")
            .unwrap()
            .encode(&s3, Some(&serde_json::json!({ "shift": 11 })))
            .unwrap();
        let (_, vic_s4_sess) = run_to_completion(&s4, cfg, &vic_scorer);
        assert!(!vic_s4_sess.terminals().is_empty());
        assert_eq!(
            vic_s4_sess.terminals()[0].preview,
            std::str::from_utf8(pt_ambig).unwrap()
        );

        let pt_tech =
            "Deep Decode WASM session solves 4-layer zlib + 2B XOR + Base64 + Caesar(7) step by step cleanly!";
        let t_c7 = reg
            .get("caesar")
            .unwrap()
            .encode(pt_tech.as_bytes(), Some(&serde_json::json!({ "shift": 7 })))
            .unwrap();
        let t_b64 = reg.get("base64").unwrap().encode(&t_c7, None).unwrap();
        let t_xor2 = reg
            .get("xor_key")
            .unwrap()
            .encode(&t_b64, Some(&serde_json::json!({ "key": "K2" })))
            .unwrap();
        let t_zlib = reg.get("zlib").unwrap().encode(&t_xor2, None).unwrap();
        let (_, vic_tech_sess) =
            run_to_completion(&t_zlib, DeepDecodeConfig::default(), &vic_scorer);
        assert!(!vic_tech_sess.terminals().is_empty());
        assert_eq!(vic_tech_sess.terminals()[0].preview, pt_tech);

        let pt_5layer =
            "Layer 1 mathematical exemption protects 5-layer hex + zlib + XOR + reversal + Base64 under Vic-1.1.1!";
        let l5_b64 = reg
            .get("base64")
            .unwrap()
            .encode(pt_5layer.as_bytes(), None)
            .unwrap();
        let l5_rev = reg
            .get("reverse_bytes")
            .unwrap()
            .encode(&l5_b64, None)
            .unwrap();
        let l5_x1 = reg
            .get("xor_1byte")
            .unwrap()
            .encode(&l5_rev, Some(&serde_json::json!({ "key": 0x9b })))
            .unwrap();
        let l5_zlib = reg.get("zlib").unwrap().encode(&l5_x1, None).unwrap();
        let l5_hex = reg.get("hex").unwrap().encode(&l5_zlib, None).unwrap();
        let (_, vic_5_sess) = run_to_completion(&l5_hex, DeepDecodeConfig::default(), &vic_scorer);
        assert!(!vic_5_sess.terminals().is_empty());
        assert_eq!(vic_5_sess.terminals()[0].preview, pt_5layer);
        assert_eq!(vic_5_sess.terminals()[0].depth, 5);
    }
}
