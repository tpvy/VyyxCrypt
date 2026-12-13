use wasm_bindgen::prelude::*;

const MAX_WASM_INPUT_BYTES: usize = vyyxcrypt_core::budget::MAX_OUTPUT_BYTES_CEILING;

const FALLBACK_DECODE_ERR: &str = r#"{"schema_version":1,"status":"error","error":"Serialization error in vyyxcrypt-wasm","elapsed_ms":0.0,"truncated":false,"active_ranker":"none","active_scorer":"none","tree":[]}"#;
const FALLBACK_ENCODE_ERR: &str = r#"{"schema_version":1,"status":"error","error":"Serialization error in vyyxcrypt-wasm","text":"","byte_len":0}"#;

#[wasm_bindgen]
pub fn version() -> String {
    vyyxcrypt_core::version().to_string()
}

#[wasm_bindgen]
pub fn capabilities() -> String {
    let reg = vyyxcrypt_core::CodecRegistry::global();
    let loaded_packs = vyyxcrypt_core::PackRegistry::loaded_pack_ids();
    let active_scorer = vyyxcrypt_core::PackRegistry::active_scorer()
        .map(|s| s.id().to_string())
        .unwrap_or_else(|| "heuristic_v1".to_string());
    let caps = serde_json::json!({
        "schema_version": vyyxcrypt_core::JSON_CONTRACT_VERSION,
        "status": "ok",
        "codecs": reg.all_ids(),
        "feature_schema_version": vyyxcrypt_core::FEATURE_SCHEMA_VERSION,
        "feature_vector_dim": vyyxcrypt_core::FEATURE_VECTOR_DIM,
        "pack_format": vyyxcrypt_core::VXC_PACK_FORMAT,
        "loaded_packs": loaded_packs,
        "active_ranker": "heuristic_v1",
        "active_scorer": active_scorer
    });
    caps.to_string()
}

#[wasm_bindgen]
pub fn decode_bytes(input: &[u8], config_json: Option<String>) -> String {
    if input.is_empty() {
        let err = vyyxcrypt_core::DecodeResponse::error("Empty input data".to_string(), 0.0);
        return serde_json::to_string(&err).unwrap_or_else(|_| FALLBACK_DECODE_ERR.to_string());
    }
    if input.len() > MAX_WASM_INPUT_BYTES {
        let err = vyyxcrypt_core::DecodeResponse::error(
            "Input length exceeds maximum allowed limit (16 MiB)".to_string(),
            0.0,
        );
        return serde_json::to_string(&err).unwrap_or_else(|_| FALLBACK_DECODE_ERR.to_string());
    }
    let resp = vyyxcrypt_core::decode(input, config_json.as_deref());
    serde_json::to_string(&resp).unwrap_or_else(|_| FALLBACK_DECODE_ERR.to_string())
}

#[wasm_bindgen]
pub fn encode_bytes(input: &[u8], op_json: String) -> String {
    if input.len() > MAX_WASM_INPUT_BYTES {
        let err = vyyxcrypt_core::EncodeResponse::error(
            "Input length exceeds maximum allowed limit (16 MiB)".to_string(),
        );
        return serde_json::to_string(&err).unwrap_or_else(|_| FALLBACK_ENCODE_ERR.to_string());
    }

    let trimmed = op_json.trim();
    let (op, params): (String, Option<serde_json::Value>) = if trimmed.is_empty() {
        ("base64".to_string(), None)
    } else if trimmed.starts_with('{') {
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(v) => {
                let op_name = v
                    .get("op")
                    .and_then(|o| o.as_str())
                    .unwrap_or("base64")
                    .to_string();
                let p = v.get("params").cloned().or(Some(v));
                (op_name, p)
            }
            Err(e) => {
                let err = vyyxcrypt_core::EncodeResponse::error(format!("Invalid op_json: {e}"));
                return serde_json::to_string(&err)
                    .unwrap_or_else(|_| FALLBACK_ENCODE_ERR.to_string());
            }
        }
    } else {
        (trimmed.to_string(), None)
    };

    let resp = vyyxcrypt_core::encode_with_params(input, &op, params.as_ref());
    serde_json::to_string(&resp).unwrap_or_else(|_| FALLBACK_ENCODE_ERR.to_string())
}

#[wasm_bindgen]
pub fn run_recipe_bytes(input: &[u8], recipe_json: String) -> String {
    if input.len() > MAX_WASM_INPUT_BYTES {
        let err = vyyxcrypt_core::DecodeResponse::error(
            "Input length exceeds maximum allowed limit (16 MiB)".to_string(),
            0.0,
        );
        return serde_json::to_string(&err).unwrap_or_else(|_| FALLBACK_DECODE_ERR.to_string());
    }
    let resp = vyyxcrypt_core::run_recipe(input, &recipe_json);
    serde_json::to_string(&resp).unwrap_or_else(|_| FALLBACK_DECODE_ERR.to_string())
}

#[wasm_bindgen]
pub fn load_pack_bytes(pack_bytes: &[u8]) -> String {
    if pack_bytes.len() > vyyxcrypt_core::MAX_PACK_SIZE {
        return serde_json::json!({
            "schema_version": vyyxcrypt_core::JSON_CONTRACT_VERSION,
            "status": "error",
            "error": format!(
                "Pack exceeds maximum allowed size ({} > {} bytes)",
                pack_bytes.len(),
                vyyxcrypt_core::MAX_PACK_SIZE
            )
        })
        .to_string();
    }

    match vyyxcrypt_core::PackRegistry::load_and_register_info(pack_bytes) {
        Ok(info) => {
            let active_ranker = vyyxcrypt_core::PackRegistry::active_ranker()
                .map(|r| r.id().to_string())
                .unwrap_or_else(|| "heuristic_v1".to_string());
            let active_scorer = vyyxcrypt_core::PackRegistry::active_scorer()
                .map(|s| s.id().to_string())
                .unwrap_or_else(|| "heuristic_v1".to_string());
            serde_json::json!({
                "schema_version": vyyxcrypt_core::JSON_CONTRACT_VERSION,
                "status": "ok",
                "pack_id": info.manifest.pack_id,
                "display_name": info.metadata.display_name,
                "pack_type": info.manifest.pack_type,
                "engine_format": info.manifest.engine_format,
                "version": info.manifest.version,
                "size_bytes": info.manifest.size_bytes,
                "recommended_ram_mb": info.manifest.recommended_ram_mb,
                "description_vi": info.metadata.description_vi,
                "description_en": info.metadata.description_en,
                "capabilities": info.metadata.capabilities,
                "loaded_packs": vyyxcrypt_core::PackRegistry::loaded_pack_ids(),
                "active_ranker": active_ranker,
                "active_scorer": active_scorer
            })
            .to_string()
        }
        Err(e) => serde_json::json!({
            "schema_version": vyyxcrypt_core::JSON_CONTRACT_VERSION,
            "status": "error",
            "error": e
        })
        .to_string(),
    }
}

#[wasm_bindgen]
pub fn pack_info(pack_id: Option<String>) -> String {
    match vyyxcrypt_core::PackRegistry::pack_info(pack_id.as_deref()) {
        Some(info) => {
            let active_ranker = vyyxcrypt_core::PackRegistry::active_ranker()
                .map(|r| r.id().to_string())
                .unwrap_or_else(|| "heuristic_v1".to_string());
            let active_scorer = vyyxcrypt_core::PackRegistry::active_scorer()
                .map(|s| s.id().to_string())
                .unwrap_or_else(|| "heuristic_v1".to_string());
            serde_json::json!({
                "schema_version": vyyxcrypt_core::JSON_CONTRACT_VERSION,
                "status": "ok",
                "pack_id": info.manifest.pack_id,
                "display_name": info.metadata.display_name,
                "pack_type": info.manifest.pack_type,
                "engine_format": info.manifest.engine_format,
                "version": info.manifest.version,
                "size_bytes": info.manifest.size_bytes,
                "recommended_ram_mb": info.manifest.recommended_ram_mb,
                "description_vi": info.metadata.description_vi,
                "description_en": info.metadata.description_en,
                "capabilities": info.metadata.capabilities,
                "loaded_packs": vyyxcrypt_core::PackRegistry::loaded_pack_ids(),
                "active_ranker": active_ranker,
                "active_scorer": active_scorer
            })
            .to_string()
        }
        None => serde_json::json!({
            "schema_version": vyyxcrypt_core::JSON_CONTRACT_VERSION,
            "status": "error",
            "error": "Requested pack is not loaded"
        })
        .to_string(),
    }
}

#[wasm_bindgen]
pub fn unload_pack(pack_id: String) -> String {
    let trimmed = pack_id.trim();
    let removed = vyyxcrypt_core::PackRegistry::unload(trimmed);
    let active_scorer = vyyxcrypt_core::PackRegistry::active_scorer()
        .map(|s| s.id().to_string())
        .unwrap_or_else(|| "heuristic_v1".to_string());
    serde_json::json!({
        "schema_version": vyyxcrypt_core::JSON_CONTRACT_VERSION,
        "status": "ok",
        "unloaded_pack_id": trimmed,
        "removed": removed,
        "loaded_packs": vyyxcrypt_core::PackRegistry::loaded_pack_ids(),
        "active_scorer": active_scorer
    })
    .to_string()
}

const FALLBACK_DEEP_STEP_ERR: &str = r#"{"depth":0,"done":true,"elapsed_ms":0.0,"expanded_count":0,"kept_count":0,"pruned_junk_count":0,"pruned_algebra_count":0,"pruned_duplicate_count":0,"nodes":[],"terminals":[]}"#;

#[wasm_bindgen]
pub struct WasmDeepSession {
    session: vyyxcrypt_core::DeepSearchSession,
}

#[wasm_bindgen]
impl WasmDeepSession {

    #[wasm_bindgen(constructor)]
    pub fn new(input: &[u8], config_json: Option<String>) -> Result<WasmDeepSession, JsValue> {
        if input.is_empty() {
            return Err(JsValue::from_str("Empty input data"));
        }
        if input.len() > MAX_WASM_INPUT_BYTES {
            return Err(JsValue::from_str(
                "Input length exceeds maximum allowed limit (16 MiB)",
            ));
        }

        let cfg = vyyxcrypt_core::DeepDecodeConfig::from_json(config_json.as_deref())
            .map_err(|e| JsValue::from_str(&e))?;
        let scorer = vyyxcrypt_core::Scorer::with_pack_state(cfg.no_packs);
        let session = vyyxcrypt_core::DeepSearchSession::new(input, cfg, &scorer);
        Ok(Self { session })
    }

    pub fn step_layer(&mut self) -> String {
        let snap = self.session.step_layer();
        serde_json::to_string(&snap).unwrap_or_else(|_| FALLBACK_DEEP_STEP_ERR.to_string())
    }

    pub fn is_done(&self) -> bool {
        self.session.is_done()
    }

    pub fn final_result_json(&self) -> String {
        let resp = self.session.to_decode_response();
        serde_json::to_string(&resp).unwrap_or_else(|_| FALLBACK_DECODE_ERR.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_bindings_api_contract() {
        assert_eq!(version(), "0.1.0");

        let caps_str = capabilities();
        let caps: serde_json::Value = serde_json::from_str(&caps_str).unwrap();
        assert_eq!(caps["status"], "ok");
        assert_eq!(caps["codecs"].as_array().unwrap().len(), 60);

        let enc_str = encode_bytes(b"DAO{bottle_228217f0de}", "hex".to_string());
        let enc_val: serde_json::Value = serde_json::from_str(&enc_str).unwrap();
        assert_eq!(enc_val["status"], "ok");
        let hex_text = enc_val["text"].as_str().unwrap();

        let b64_str = encode_bytes(hex_text.as_bytes(), r#"{"op":"base64"}"#.to_string());
        let b64_val: serde_json::Value = serde_json::from_str(&b64_str).unwrap();
        let b64_text = b64_val["text"].as_str().unwrap();

        let dec_str = decode_bytes(
            b64_text.as_bytes(),
            Some(r#"{"target_pattern":"DAO{*}"}"#.to_string()),
        );
        let dec_val: serde_json::Value = serde_json::from_str(&dec_str).unwrap();
        assert_eq!(dec_val["status"], "ok");
        assert_eq!(dec_val["tree"][0]["op"], "base64");
        assert_eq!(dec_val["tree"][0]["children"][0]["op"], "hex");
        assert_eq!(
            dec_val["tree"][0]["children"][0]["preview"],
            "DAO{bottle_228217f0de}"
        );

        let rec_str = run_recipe_bytes(
            b64_text.as_bytes(),
            r#"{"pipeline":["base64","hex"]}"#.to_string(),
        );
        let rec_val: serde_json::Value = serde_json::from_str(&rec_str).unwrap();
        assert_eq!(rec_val["status"], "ok");
        assert_eq!(rec_val["tree"][1]["preview"], "DAO{bottle_228217f0de}");
    }

    #[test]
    fn test_wasm_deep_session_step_by_step() {
        let reg = vyyxcrypt_core::CodecRegistry::global();
        let pt = b"Step-by-step WASM Deep Decode session solves multilayer pipelines cleanly.";
        let b85 = reg.get("base85").unwrap().encode(pt, None).unwrap();
        let rev = reg.get("reverse_bytes").unwrap().encode(&b85, None).unwrap();
        let b32 = reg.get("base32").unwrap().encode(&rev, None).unwrap();

        let mut sess = WasmDeepSession::new(
            &b32,
            Some(r#"{"beam_width":16,"max_depth":5}"#.to_string()),
        )
        .unwrap();
        assert!(!sess.is_done());

        let mut last_snap = serde_json::Value::Null;
        while !sess.is_done() {
            let s = sess.step_layer();
            last_snap = serde_json::from_str(&s).unwrap();
        }
        assert_eq!(last_snap["done"], true);
        assert_eq!(
            last_snap["terminals"][0]["preview"],
            std::str::from_utf8(pt).unwrap()
        );

        let final_val: serde_json::Value =
            serde_json::from_str(&sess.final_result_json()).unwrap();
        assert_eq!(final_val["status"], "ok");
    }
}
