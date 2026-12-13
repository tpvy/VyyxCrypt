#![forbid(unsafe_code)]

pub mod budget;
pub mod codecs;
pub mod contract;
pub mod features;
pub mod pack;
pub mod scoring;
pub mod search;
pub mod validators;

pub use budget::Budget;
pub use codecs::{Codec, CodecRegistry, DecodeOutput};
pub use contract::{
    DecodeCandidate, DecodeMode, DecodeNode, DecodeResponse, DeepDecodeConfig, DeepLayerSnapshot,
    DeepTreeNode, EncodeResponse, RecipeResponse, DEEP_ROOT_NODE_ID, JSON_CONTRACT_VERSION,
};
pub use features::{FeatureSnapshot, FEATURE_SCHEMA_VERSION, FEATURE_VECTOR_DIM};
#[cfg(any(test, feature = "pack-sign"))]
pub use pack::create_pack;
pub use pack::{
    build_default_ngram_payload, load_pack_from_slice, parse_pack, NgramPackScorer, PackManifest,
    PackRegistry, VxcPack, DEFAULT_NGRAM_PACK_ID, MAX_PACK_SIZE, VXC_PACK_FORMAT,
};
pub use scoring::{
    calibrate_score, compute_ece_10bin, fit_isotonic_lut_11, CandidateRanker, HeuristicRanker,
    HeuristicScorer, OutputScorer,
};
pub use search::{
    beam_search_decode, winning_leaf, AsDeepScorer, DecodeConfig, DeepSearchSession, Scorer,
};
pub use validators::ValidationReport;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn decode(input: &[u8], config_json: Option<&str>) -> DecodeResponse {
    search::beam_search_decode(input, config_json)
}

pub fn encode(input: &[u8], op: &str) -> EncodeResponse {
    encode_with_params(input, op, None)
}

pub fn encode_with_params(
    input: &[u8],
    op: &str,
    params: Option<&serde_json::Value>,
) -> EncodeResponse {
    let registry = CodecRegistry::global();
    let target_op = if op.trim().is_empty() {
        "base64"
    } else {
        op.trim()
    };

    match registry.get(target_op) {
        Some(codec) => {
            if !codec.supports_encode() {
                return EncodeResponse::error(format!(
                    "Codec '{target_op}' does not support encoding"
                ));
            }
            match codec.encode(input, params) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes).to_string();
                    let byte_len = bytes.len();
                    EncodeResponse::ok(text, byte_len)
                }
                Err(e) => EncodeResponse::error(format!("Encode error: {e}")),
            }
        }
        None => EncodeResponse::error(format!("Unknown codec operation: {target_op}")),
    }
}

pub fn run_recipe(input: &[u8], recipe_json: &str) -> DecodeResponse {
    let registry = CodecRegistry::global();
    let budget = Budget::default();

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum RecipeStep {
        Name(String),
        WithParams {
            op: String,
            #[serde(default)]
            params: Option<serde_json::Value>,
        },
    }

    #[derive(serde::Deserialize)]
    struct RecipeInput {
        #[serde(default)]
        pipeline: Vec<RecipeStep>,
    }

    let recipe: RecipeInput = match serde_json::from_str(recipe_json) {
        Ok(r) => r,
        Err(e) => {
            let elapsed = budget.elapsed().as_secs_f64() * 1000.0;
            return DecodeResponse::error(format!("Invalid recipe JSON: {e}"), elapsed);
        }
    };

    let mut current = input.to_vec();
    let mut step_nodes = Vec::new();

    for (idx, step) in recipe.pipeline.into_iter().enumerate() {
        if let Err(e) = budget.check_timeout() {
            let elapsed = budget.elapsed().as_secs_f64() * 1000.0;
            return DecodeResponse::error(e, elapsed);
        }

        let (op_name, params) = match step {
            RecipeStep::Name(name) => (name, None),
            RecipeStep::WithParams { op, params } => (op, params),
        };

        let codec = match registry.get(&op_name) {
            Some(c) => c,
            None => {
                let elapsed = budget.elapsed().as_secs_f64() * 1000.0;
                return DecodeResponse::error(
                    format!("Step {}: unknown codec '{}'", idx, op_name),
                    elapsed,
                );
            }
        };

        match codec.decode(&current, params.as_ref(), &budget) {
            Ok(out) => {
                let features = FeatureSnapshot::from_bytes(&out.bytes);
                let (output_conf, explain) = HeuristicScorer.score(&out.bytes, &features);
                let node = DecodeNode::new(
                    format!("step_{}", idx + 1),
                    idx + 1,
                    op_name,
                    1.0,
                    output_conf,
                    output_conf,
                    explain,
                    &out.bytes,
                    features.magic_hint,
                )
                .with_op_params(out.params.or(params));
                step_nodes.push(node);
                current = out.bytes;
            }
            Err(e) => {
                let elapsed = budget.elapsed().as_secs_f64() * 1000.0;
                return DecodeResponse::error(format!("Step {op_name} failed: {e}"), elapsed);
            }
        }
    }

    let elapsed = budget.elapsed().as_secs_f64() * 1000.0;
    DecodeResponse::ok(step_nodes, elapsed, "recipe", "recipe")
}

pub fn decode_base64(input: &[u8]) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let s = std::str::from_utf8(input).map_err(|e| format!("Invalid UTF-8: {e}"))?;
    let trimmed = s.trim();
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| format!("Base64 decode error: {e}"))
}

pub fn encode_base64(input: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_core_decode_pipeline() {
        let original = b"Hello, vyyxcrypt Gate 2A!";
        let encoded = encode_base64(original);

        let resp = decode(encoded.as_bytes(), None);
        assert_eq!(resp.status, "ok");
        assert!(!resp.tree.is_empty());
        assert_eq!(resp.tree[0].preview, "Hello, vyyxcrypt Gate 2A!");
        assert_eq!(resp.tree[0].kind, "utf8");
    }

    #[test]
    fn test_core_encode_pipeline() {
        let original = b"Hello, vyyxcrypt Gate 2A!";
        let resp = encode(original, "base64");
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.text, encode_base64(original));
    }

    #[test]
    fn test_core_recipe_pipeline() {
        let original = b"Recipe test string";
        let encoded = encode_base64(original);
        let recipe_json = r#"{"pipeline": ["base64"]}"#;
        let resp = run_recipe(encoded.as_bytes(), recipe_json);
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.tree.len(), 1);
        assert_eq!(resp.tree[0].preview, "Recipe test string");

        let recipe_obj = r#"{"pipeline": [{"op": "base64", "params": {"strict": true}}]}"#;
        let resp2 = run_recipe(encoded.as_bytes(), recipe_obj);
        assert_eq!(resp2.status, "ok");
        assert_eq!(resp2.tree[0].preview, "Recipe test string");
        assert_eq!(
            resp2.tree[0].op_params,
            Some(serde_json::json!({ "strict": true }))
        );
    }

    #[test]
    fn test_generate_golden_json_fixtures() {
        use std::path::Path;

        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let fixtures_dir = Path::new(manifest_dir).join("../docs/fixtures");
        std::fs::create_dir_all(&fixtures_dir).expect("Failed to create docs/fixtures directory");

        let write_if_changed = |filename: &str, content: &str| {
            let path = fixtures_dir.join(filename);
            let formatted = format!("{content}\n");
            if std::fs::read_to_string(&path).ok().as_deref() != Some(formatted.as_str()) {
                std::fs::write(&path, formatted).expect("Failed to write golden fixture");
            }
        };

        let no_pack_cfg = Some(r#"{"no_packs": true}"#);

        let reg = CodecRegistry::global();
        let pt1 = b"Hello, vyyxcrypt golden fixture!";
        let rot = reg.get("rot13").unwrap().encode(pt1, None).unwrap();
        let b64 = reg.get("base64").unwrap().encode(&rot, None).unwrap();
        let mut dec_multi = decode(&b64, no_pack_cfg);
        assert_eq!(dec_multi.status, "ok");
        assert_eq!(winning_leaf(&dec_multi.tree[0]).preview, "Hello, vyyxcrypt golden fixture!");
        dec_multi.elapsed_ms = 0.0;
        let multi_json = serde_json::to_string_pretty(&dec_multi).unwrap();
        write_if_changed("decode_multilayer_v1.json", &multi_json);

        let pt_vi = "Xin chào Việt Nam! Mã hóa dữ liệu hai chiều chuẩn xác.".as_bytes();
        let b64_vi = encode_base64(pt_vi);
        let mut dec_vi = decode(b64_vi.as_bytes(), no_pack_cfg);
        assert_eq!(dec_vi.status, "ok");
        assert_eq!(
            dec_vi.tree[0].preview,
            "Xin chào Việt Nam! Mã hóa dữ liệu hai chiều chuẩn xác."
        );
        dec_vi.elapsed_ms = 0.0;
        let vi_json = serde_json::to_string_pretty(&dec_vi).unwrap();
        write_if_changed("decode_vietnamese_v1.json", &vi_json);

        let enc_resp = encode(b"Hello, vyyxcrypt!", "base64");
        assert_eq!(enc_resp.status, "ok");
        let enc_json = serde_json::to_string_pretty(&enc_resp).unwrap();
        write_if_changed("encode_base64_v1.json", &enc_json);

        let mut rec_resp = run_recipe(&b64, r#"{"pipeline": ["base64", "rot13"]}"#);
        assert_eq!(rec_resp.status, "ok");
        assert_eq!(rec_resp.tree.len(), 2);
        assert_eq!(rec_resp.tree[1].preview, "Hello, vyyxcrypt golden fixture!");
        rec_resp.elapsed_ms = 0.0;
        let rec_json = serde_json::to_string_pretty(&rec_resp).unwrap();
        write_if_changed("recipe_pipeline_v1.json", &rec_json);
    }
}

