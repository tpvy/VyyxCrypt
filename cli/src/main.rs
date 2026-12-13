use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::time::Instant;

use base64::Engine;
use serde::{Deserialize, Serialize};
use vyyxcrypt_core::{
    compute_ece_10bin, decode, encode_with_params, fit_isotonic_lut_11, load_pack_from_slice,
    run_recipe, version, winning_leaf, CodecRegistry, DecodeNode, DecodeResponse, FeatureSnapshot,
    PackRegistry, MAX_PACK_SIZE,
};

fn print_usage() {
    eprintln!(
        "vxc {} — vyyxcrypt bidirectional encode/decode/recipe CLI

USAGE:
  vxc decode|dec [OPTIONS] [INPUT|-]
  vxc encode|enc <CODEC> [OPTIONS] [INPUT|-]
  vxc recipe|pipe \"<op1> -> <op2>\" [OPTIONS] [INPUT|-]
  vxc pack <list|verify|sign> [ARGS]
  vxc bench-eval --dataset <path.jsonl> [--pack <file.vxc>] [--out <path.json>]

OPTIONS:
  --raw               Output only raw Top-1 result bytes (Unix pipe friendly)
  --json              Output full JSON Contract v1 response
  --why               Show explain tags and input feature snapshot details
  --depth <N>         Maximum search depth (default: 5, ceiling: 10)
  --timeout-ms <MS>   Execution timeout in milliseconds (default: 200, ceiling: 5000)
  --target <PATTERN>  Target Aim glob pattern (* and ?, e.g. --target \"DAO{{*}}\")
  --case-sensitive    Use case-sensitive matching for --target (default: false)
  --pack <file.vxc>   Load signed .vxc Model Pack before decoding
  --no-packs          Disable any loaded .vxc Model Packs
  --param <k=v>       Pass codec parameter (e.g. --param shift=3, --param key=secret)",
        version()
    );
}

fn read_input_arg(arg: Option<&str>) -> Result<Vec<u8>, String> {
    match arg {
        None | Some("-") => {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed to read stdin: {e}"))?;

            if buf.ends_with(b"\r\n") {
                buf.truncate(buf.len() - 2);
            } else if buf.ends_with(b"\n") {
                buf.truncate(buf.len() - 1);
            }
            Ok(buf)
        }
        Some(s) => Ok(s.as_bytes().to_vec()),
    }
}

fn read_pack_file_bounded(path: &str) -> Result<Vec<u8>, String> {
    let max_size = MAX_PACK_SIZE as u64;
    let file =
        std::fs::File::open(path).map_err(|e| format!("Failed to open pack '{path}': {e}"))?;
    if let Ok(meta) = file.metadata() {
        if meta.is_file() && meta.len() > max_size {
            return Err(format!(
                "Pack file '{path}' exceeds maximum allowed size ({} > {})",
                meta.len(),
                max_size
            ));
        }
    }
    let mut bytes = Vec::new();
    file.take(max_size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read pack '{path}': {e}"))?;
    if (bytes.len() as u64) > max_size {
        return Err(format!(
            "Pack file '{path}' exceeds maximum allowed size (> {max_size} bytes)"
        ));
    }
    Ok(bytes)
}

fn parse_kv_param(kv: &str, map: &mut serde_json::Map<String, serde_json::Value>) -> Result<(), String> {
    let Some((k, v)) = kv.split_once('=') else {
        return Err(format!("Invalid --param '{kv}': expected key=value"));
    };
    let key = k.trim().to_string();
    let val_str = v.trim();
    let val = if let Ok(n) = val_str.parse::<i64>() {
        serde_json::Value::Number(n.into())
    } else if let Ok(b) = val_str.parse::<bool>() {
        serde_json::Value::Bool(b)
    } else {
        serde_json::Value::String(val_str.to_string())
    };
    map.insert(key, val);
    Ok(())
}

fn extract_node_bytes(node: &DecodeNode) -> Vec<u8> {
    if let Some(ref b64) = node.payload_b64 {
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
            return bytes;
        }
    }
    node.preview.as_bytes().to_vec()
}

fn print_decode_tree_node(node: &DecodeNode, prefix: &str, is_last: bool, show_why: bool) {
    let connector = if is_last { "└─" } else { "├─" };
    let params_str = match &node.op_params {
        Some(v) => format!(" {v}"),
        None => String::new(),
    };
    println!(
        "{prefix}{connector} [d{}] {}{} (final={:.3}, out={:.3}, det={:.2}, kind={}, len={})",
        node.depth,
        node.op,
        params_str,
        node.final_conf,
        node.output_conf,
        node.detect_conf,
        node.kind,
        node.byte_len
    );
    let child_prefix = format!("{prefix}{}", if is_last { "   " } else { "│  " });
    if show_why && !node.explain.is_empty() {
        println!("{child_prefix}why: [{}]", node.explain.join(", "));
    }
    println!("{child_prefix}preview: {}", node.preview);

    for (idx, child) in node.children.iter().enumerate() {
        let last = idx + 1 == node.children.len();
        print_decode_tree_node(child, &child_prefix, last, show_why);
    }
}

fn cmd_decode(args: &[String]) -> Result<(), String> {
    let mut raw = false;
    let mut json_out = false;
    let mut why = false;
    let mut no_packs = false;
    let mut depth: Option<u64> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut beam_width: Option<u64> = None;
    let mut target_pattern: Option<String> = None;
    let mut target_case_sensitive = false;
    let mut pack_paths: Vec<String> = Vec::new();
    let mut input_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--raw" | "-r" => raw = true,
            "--json" | "-j" => json_out = true,
            "--why" | "-w" => why = true,
            "--no-packs" => no_packs = true,
            "--depth" | "-d" => {
                i += 1;
                let v = args.get(i).ok_or("--depth requires a number")?;
                depth = Some(v.parse::<u64>().map_err(|_| "Invalid --depth number")?);
            }
            "--timeout-ms" | "-t" => {
                i += 1;
                let v = args.get(i).ok_or("--timeout-ms requires a number")?;
                timeout_ms = Some(v.parse::<u64>().map_err(|_| "Invalid --timeout-ms number")?);
            }
            "--beam-width" => {
                i += 1;
                let v = args.get(i).ok_or("--beam-width requires a number")?;
                beam_width = Some(v.parse::<u64>().map_err(|_| "Invalid --beam-width number")?);
            }
            "--target" => {
                i += 1;
                let pat = args.get(i).ok_or("--target requires a pattern")?;
                target_pattern = Some(pat.clone());
            }
            "--case-sensitive" => {
                target_case_sensitive = true;
            }
            "--pack" | "-p" => {
                i += 1;
                let p = args.get(i).ok_or("--pack requires a file path")?;
                pack_paths.push(p.clone());
            }
            flag if flag.starts_with("--") => {
                return Err(format!("Unknown decode option: {flag}"));
            }
            pos => {
                if input_arg.is_none() {
                    input_arg = Some(pos.to_string());
                } else {
                    return Err(format!("Unexpected extra positional argument: {pos}"));
                }
            }
        }
        i += 1;
    }

    for path in &pack_paths {
        let bytes = read_pack_file_bounded(path)?;
        PackRegistry::load_and_register(&bytes)?;
    }

    let input_bytes = read_input_arg(input_arg.as_deref())?;

    let mut cfg_map = serde_json::Map::new();
    if let Some(d) = depth {
        cfg_map.insert("max_depth".to_string(), serde_json::Value::Number(d.into()));
    }
    if let Some(t) = timeout_ms {
        cfg_map.insert("timeout_ms".to_string(), serde_json::Value::Number(t.into()));
    }
    if let Some(bw) = beam_width {
        cfg_map.insert("beam_width".to_string(), serde_json::Value::Number(bw.into()));
    }
    if no_packs {
        cfg_map.insert("no_packs".to_string(), serde_json::Value::Bool(true));
    }
    if let Some(pat) = target_pattern {
        cfg_map.insert("target_pattern".to_string(), serde_json::Value::String(pat));
    }
    if target_case_sensitive {
        cfg_map.insert(
            "target_case_sensitive".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    let cfg_json = if cfg_map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(cfg_map).to_string())
    };

    let resp = decode(&input_bytes, cfg_json.as_deref());

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    if resp.status != "ok" || resp.tree.is_empty() {
        return Err(resp
            .error
            .unwrap_or_else(|| "No decode candidate found".to_string()));
    }

    if raw {
        let leaf = winning_leaf(&resp.tree[0]);
        let bytes = extract_node_bytes(leaf);
        io::stdout()
            .write_all(&bytes)
            .map_err(|e| format!("Failed to write stdout: {e}"))?;
        return Ok(());
    }

    if why {
        let snap = FeatureSnapshot::from_bytes(&input_bytes);
        println!(
            "Input Features (v{}): len={}B, entropy={:.2}, ioc={:.4}, utf8={}, vi={}, b64={:.2}, hex={:.2}, pct={:.2}",
            snap.schema_version,
            snap.byte_len,
            snap.shannon_entropy,
            snap.index_of_coincidence,
            snap.is_valid_utf8,
            snap.has_vietnamese_diacritics,
            snap.base64_char_ratio,
            snap.hex_char_ratio,
            snap.percent_escape_ratio
        );
    }

    let top_leaf = winning_leaf(&resp.tree[0]);
    println!(
        "vxc decode: status={} elapsed={:.2}ms ranker={} scorer={} top1={} (conf={:.3})",
        resp.status,
        resp.elapsed_ms,
        resp.active_ranker,
        resp.active_scorer,
        top_leaf.op,
        top_leaf.final_conf
    );
    for (idx, root) in resp.tree.iter().take(5).enumerate() {
        let last = idx + 1 == resp.tree.len().min(5);
        print_decode_tree_node(root, "", last, why);
    }
    Ok(())
}

fn cmd_encode(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Usage: vxc encode <CODEC> [--param k=v] [--raw] [--json] [INPUT|-]".to_string());
    }
    let codec_id = &args[0];
    let mut raw = false;
    let mut json_out = false;
    let mut params_map = serde_json::Map::new();
    let mut input_arg: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--raw" | "-r" => raw = true,
            "--json" | "-j" => json_out = true,
            "--param" | "-p" => {
                i += 1;
                let kv = args.get(i).ok_or("--param requires key=value")?;
                parse_kv_param(kv, &mut params_map)?;
            }
            flag if flag.starts_with("--") => {
                return Err(format!("Unknown encode option: {flag}"));
            }
            pos => {
                if input_arg.is_none() {
                    input_arg = Some(pos.to_string());
                } else {
                    return Err(format!("Unexpected extra positional argument: {pos}"));
                }
            }
        }
        i += 1;
    }

    let input_bytes = read_input_arg(input_arg.as_deref())?;
    let params_val = if params_map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(params_map))
    };

    if raw && !json_out {
        let reg = CodecRegistry::global();
        let codec = reg
            .get(codec_id)
            .ok_or_else(|| format!("Unknown codec operation: {codec_id}"))?;
        if !codec.supports_encode() {
            return Err(format!("Codec '{codec_id}' does not support encoding"));
        }
        let encoded_bytes = codec.encode(&input_bytes, params_val.as_ref())?;
        io::stdout()
            .write_all(&encoded_bytes)
            .map_err(|e| format!("Failed to write stdout: {e}"))?;
        return Ok(());
    }

    let resp = encode_with_params(&input_bytes, codec_id, params_val.as_ref());
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if resp.status != "ok" {
        return Err(resp.error.unwrap_or_else(|| "Encode failed".to_string()));
    }
    println!("{}", resp.text);
    Ok(())
}

fn parse_pipeline_spec(spec: &str) -> Result<String, String> {
    let trimmed = spec.trim();
    if trimmed.starts_with('{') {
        return Ok(trimmed.to_string());
    }
    let mut steps: Vec<serde_json::Value> = Vec::new();
    for raw_step in trimmed.split("->") {
        let s = raw_step.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("utf8") {
            continue;
        }
        if let Some((op_name, rest)) = s.split_once('(') {
            let clean_rest = rest.trim_end_matches(')');
            let mut pmap = serde_json::Map::new();
            for kv in clean_rest.split(',') {
                let kv_trim = kv.trim();
                if !kv_trim.is_empty() {
                    parse_kv_param(kv_trim, &mut pmap)?;
                }
            }
            steps.push(serde_json::json!({
                "op": op_name.trim(),
                "params": serde_json::Value::Object(pmap)
            }));
        } else {
            steps.push(serde_json::Value::String(s.to_string()));
        }
    }
    Ok(serde_json::json!({ "pipeline": steps }).to_string())
}

fn cmd_recipe(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("Usage: vxc recipe \"<op1> -> <op2>\" [--raw] [--json] [--why] [INPUT|-]".to_string());
    }
    let spec = &args[0];
    let mut raw = false;
    let mut json_out = false;
    let mut why = false;
    let mut input_arg: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--raw" | "-r" => raw = true,
            "--json" | "-j" => json_out = true,
            "--why" | "-w" => why = true,
            flag if flag.starts_with("--") => {
                return Err(format!("Unknown recipe option: {flag}"));
            }
            pos => {
                if input_arg.is_none() {
                    input_arg = Some(pos.to_string());
                } else {
                    return Err(format!("Unexpected extra positional argument: {pos}"));
                }
            }
        }
        i += 1;
    }

    let input_bytes = read_input_arg(input_arg.as_deref())?;
    let recipe_json = parse_pipeline_spec(spec)?;
    let resp = run_recipe(&input_bytes, &recipe_json);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if resp.status != "ok" {
        return Err(resp.error.unwrap_or_else(|| "Recipe execution failed".to_string()));
    }
    if raw {
        if let Some(last) = resp.tree.last() {
            let bytes = extract_node_bytes(last);
            io::stdout()
                .write_all(&bytes)
                .map_err(|e| format!("Failed to write stdout: {e}"))?;
        }
        return Ok(());
    }
    for (idx, step) in resp.tree.iter().enumerate() {
        println!(
            "Step {} [{}]: len={}B conf={:.3} preview={}",
            idx + 1,
            step.op,
            step.byte_len,
            step.final_conf,
            step.preview
        );
        if why && !step.explain.is_empty() {
            println!("  why: [{}]", step.explain.join(", "));
        }
    }
    Ok(())
}

fn cmd_pack(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("list");
    match sub {
        "list" => {
            let loaded = PackRegistry::loaded_manifests();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "loaded_count": loaded.len(),
                    "packs": loaded
                }))
                .unwrap()
            );
            Ok(())
        }
        "verify" => {
            let path = args
                .get(1)
                .ok_or("Usage: vxc pack verify <file.vxc>")?;
            let bytes = read_pack_file_bounded(path)?;
            let pack = load_pack_from_slice(&bytes)?;

            if pack.manifest.engine_format == "ngram_lut_v1" {
                let scorer = vyyxcrypt_core::NgramPackScorer::from_pack(&pack)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "ok",
                        "verified_signature": "ed25519_strict",
                        "manifest": pack.manifest,
                        "ngram_words_loaded": scorer.words.len()
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "ok",
                        "verified_signature": "ed25519_strict",
                        "manifest": pack.manifest
                    }))
                    .unwrap()
                );
            }
            Ok(())
        }
        "sign" => {
            let mut out_path = "packs/lang-vi-en-ngram-v1.vxc".to_string();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--out" || args[i] == "-o" {
                    i += 1;
                    out_path = args
                        .get(i)
                        .ok_or("--out requires a file path")?
                        .clone();
                }
                i += 1;
            }
            sign_default_ngram_pack(&out_path)
        }
        other => Err(format!(
            "Unknown pack subcommand '{other}' (expected list|verify|sign)"
        )),
    }
}

#[cfg(feature = "pack-sign")]
fn sign_default_ngram_pack(out_path: &str) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use vyyxcrypt_core::pack::ed25519_dalek::SigningKey;
    use vyyxcrypt_core::{
        build_default_ngram_payload, create_pack, PackManifest, DEFAULT_NGRAM_PACK_ID,
        FEATURE_SCHEMA_VERSION,
    };

    let payload = build_default_ngram_payload();
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let sha256_payload = format!("{:x}", hasher.finalize());

    let manifest = PackManifest {
        pack_id: DEFAULT_NGRAM_PACK_ID.to_string(),
        pack_type: "scorer".to_string(),
        engine_format: "ngram_lut_v1".to_string(),
        version: "1.0.0".to_string(),
        required_feature_version: FEATURE_SCHEMA_VERSION,
        min_core_version: "0.1.0".to_string(),
        size_bytes: payload.len(),
        recommended_ram_mb: 2,
        sha256_payload,
    };

    let key_hex = std::env::var("VXC_SIGNING_KEY_HEX")
        .map_err(|_| "Set VXC_SIGNING_KEY_HEX (64 hex chars) to sign a .vxc pack".to_string())?;
    let trimmed = key_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("VXC_SIGNING_KEY_HEX must be exactly 64 hex characters (32 bytes)".to_string());
    }
    let mut key_bytes = [0u8; 32];
    for i in 0..32 {
        key_bytes[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("Invalid hex in VXC_SIGNING_KEY_HEX: {e}"))?;
    }
    let sk = SigningKey::from_bytes(&key_bytes);
    let pack_bytes = create_pack(&manifest, &payload, &sk)?;

    if let Some(parent) = std::path::Path::new(out_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory: {e}"))?;
        }
    }
    std::fs::write(out_path, &pack_bytes)
        .map_err(|e| format!("Failed to write signed pack to '{out_path}': {e}"))?;

    let verified = vyyxcrypt_core::parse_pack(&pack_bytes, &sk.verifying_key())?;
    let _scorer = vyyxcrypt_core::NgramPackScorer::from_pack(&verified)?;

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "ok",
            "pack_path": out_path,
            "total_pack_bytes": pack_bytes.len(),
            "manifest": verified.manifest
        }))
        .unwrap()
    );
    Ok(())
}

#[cfg(not(feature = "pack-sign"))]
fn sign_default_ngram_pack(_out_path: &str) -> Result<(), String> {
    Err("Pack signing requires building vyyxcrypt-cli with `--features pack-sign` (security invariant: private signing key is never compiled into default builds)".to_string())
}

#[derive(Debug, Deserialize)]
struct BenchSample {
    #[allow(dead_code)]
    id: String,
    group: String,
    depth: usize,
    layer1_codec: String,
    #[allow(dead_code)]
    expected_ops: Vec<String>,
    input_ciphertext: String,
    expected_plaintext: String,
}

#[derive(Default, Clone, Copy)]
struct BucketCounter {
    total: usize,
    l1_top1: usize,
    l1_top3: usize,
    e2e_top1: usize,
    e2e_top3: usize,
}

#[derive(Serialize)]
struct MetricBreakdown {
    top1: f64,
    top3: f64,
    total: usize,
}

fn normalize_bench_codec_id(op: &str) -> &str {
    match op {
        "base64_nopad" | "base64_url" | "base64_mime" => "base64",
        "caesar_auto" => "caesar",
        "xor_single_byte_auto" => "xor_1byte",
        "base32_hex" | "base32_crockford" => "base32",
        "base85_ascii85" | "base85_z85" => "base85",
        other => other,
    }
}

fn percentile_f64(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (p / 100.0) * ((sorted.len() - 1) as f64);
    let lower = idx.floor() as usize;
    let upper = idx.ceil() as usize;
    let weight = idx - (lower as f64);
    sorted[lower] * (1.0 - weight) + sorted[upper] * weight
}

#[inline]
fn round4(val: f64) -> f64 {
    (val * 10000.0).round() / 10000.0
}

#[inline]
fn round3(val: f64) -> f64 {
    (val * 1000.0).round() / 1000.0
}

fn extract_ranked_e2e_outputs(resp: &DecodeResponse) -> Vec<String> {
    let mut leaves: Vec<(f32, String)> = Vec::new();
    for root in &resp.tree {
        let leaf = winning_leaf(root);
        let bytes = extract_node_bytes(leaf);
        let s = String::from_utf8_lossy(&bytes).into_owned();
        if !leaves.iter().any(|(_, existing)| existing == &s) {
            leaves.push((leaf.final_conf, s));
        }
    }
    leaves.into_iter().map(|(_, s)| s).collect()
}

fn cmd_bench_eval(args: &[String]) -> Result<(), String> {
    let mut dataset_path: Option<String> = None;
    let mut pack_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut max_samples: Option<usize> = None;
    let mut fit_calibration = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dataset" | "-d" => {
                i += 1;
                dataset_path = Some(
                    args.get(i)
                        .ok_or("--dataset requires a JSONL path")?
                        .clone(),
                );
            }
            "--pack" | "-p" => {
                i += 1;
                pack_path = Some(args.get(i).ok_or("--pack requires a .vxc path")?.clone());
            }
            "--out" | "-o" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out requires a file path")?.clone());
            }
            "--max-samples" => {
                i += 1;
                let v = args.get(i).ok_or("--max-samples requires a number")?;
                max_samples = Some(v.parse::<usize>().map_err(|_| "Invalid --max-samples")?);
            }
            "--fit-calibration" => {
                fit_calibration = true;
            }
            other => return Err(format!("Unknown bench-eval option: {other}")),
        }
        i += 1;
    }

    let ds_path = dataset_path.ok_or("Missing required --dataset <path.jsonl>")?;

    for id in PackRegistry::loaded_pack_ids() {
        PackRegistry::unload(&id);
    }
    let engine_name = if let Some(ref p) = pack_path {
        let bytes = read_pack_file_bounded(p)?;
        PackRegistry::load_and_register(&bytes)?;
        "vyyxcrypt_with_pack"
    } else {
        "vyyxcrypt_heuristic"
    };

    let _ = decode(b"SGVsbG8sIHZ5eXhjcnlwdCE=", None);
    let _ = decode(b"48656c6c6f", None);

    let content = std::fs::read_to_string(&ds_path)
        .map_err(|e| format!("Failed to read dataset '{ds_path}': {e}"))?;
    let mut samples: Vec<BenchSample> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let s: BenchSample = serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid dataset JSONL line: {e}"))?;
        samples.push(s);
        if let Some(limit) = max_samples {
            if samples.len() >= limit {
                break;
            }
        }
    }

    let total = samples.len();
    let mut latencies_ms: Vec<f64> = Vec::with_capacity(total);
    let mut ece_pairs: Vec<(f32, bool)> = Vec::with_capacity(total);
    let mut timeouts = 0usize;

    let mut l1_top1_total = 0usize;
    let mut l1_top3_total = 0usize;
    let mut e2e_top1_total = 0usize;
    let mut e2e_top3_total = 0usize;

    let mut group_stats: BTreeMap<String, BucketCounter> = BTreeMap::new();
    for g in ["A_multilayer", "B_ambiguous", "C_realworld"] {
        group_stats.insert(g.to_string(), BucketCounter::default());
    }
    let mut depth_stats: BTreeMap<String, BucketCounter> = BTreeMap::new();
    for d in ["d1", "d2", "d3", "d4"] {
        depth_stats.insert(d.to_string(), BucketCounter::default());
    }

    let mut active_ranker = "heuristic_v1".to_string();
    let mut active_scorer = "heuristic_v1".to_string();

    for sample in &samples {
        let group_key = match sample.group.as_str() {
            "A" => "A_multilayer",
            "B" => "B_ambiguous",
            _ => "C_realworld",
        };
        let depth_key = format!("d{}", sample.depth.clamp(1, 4));

        let g_bucket = group_stats.get_mut(group_key).unwrap();
        let d_bucket = depth_stats.get_mut(&depth_key).unwrap();
        g_bucket.total += 1;
        d_bucket.total += 1;

        let t0 = Instant::now();
        let resp = decode(sample.input_ciphertext.as_bytes(), None);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        latencies_ms.push(elapsed_ms);

        if resp.truncated
            && resp
                .truncation_reason
                .as_deref()
                .is_some_and(|r| r.contains("timeout"))
        {
            timeouts += 1;
        }
        active_ranker = resp.active_ranker.clone();
        active_scorer = resp.active_scorer.clone();

        let mut predicted_l1: Vec<&str> = Vec::with_capacity(resp.tree.len());
        for root in &resp.tree {
            let norm = normalize_bench_codec_id(&root.op);
            if !predicted_l1.contains(&norm) {
                predicted_l1.push(norm);
            }
        }

        let l1_hit1 = predicted_l1
            .first()
            .is_some_and(|&op| op == sample.layer1_codec);
        let l1_hit3 = predicted_l1
            .iter()
            .take(3)
            .any(|&op| op == sample.layer1_codec);

        if l1_hit1 {
            l1_top1_total += 1;
            g_bucket.l1_top1 += 1;
            d_bucket.l1_top1 += 1;
        }
        if l1_hit3 {
            l1_top3_total += 1;
            g_bucket.l1_top3 += 1;
            d_bucket.l1_top3 += 1;
        }

        let e2e_outputs = extract_ranked_e2e_outputs(&resp);
        let e2e_hit1 = e2e_outputs
            .first()
            .is_some_and(|out| out == &sample.expected_plaintext);
        let e2e_hit3 = e2e_outputs
            .iter()
            .take(3)
            .any(|out| out == &sample.expected_plaintext);

        if e2e_hit1 {
            e2e_top1_total += 1;
            g_bucket.e2e_top1 += 1;
            d_bucket.e2e_top1 += 1;
        }
        if e2e_hit3 {
            e2e_top3_total += 1;
            g_bucket.e2e_top3 += 1;
            d_bucket.e2e_top3 += 1;
        }

        let top1_conf = resp
            .tree
            .first()
            .map(|r| winning_leaf(r).final_conf)
            .unwrap_or(0.0);
        ece_pairs.push((top1_conf, l1_hit1));
    }

    latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let p50 = round3(percentile_f64(&latencies_ms, 50.0));
    let p95 = round3(percentile_f64(&latencies_ms, 95.0));
    let ece_10bin = round4(compute_ece_10bin(&ece_pairs));

    if fit_calibration {
        let fitted = fit_isotonic_lut_11(&ece_pairs);
        eprintln!("[Calibration Fit on {ds_path}] 11-knot PAVA LUT: {fitted:.4?}");
    }

    let l1_by_group: BTreeMap<String, MetricBreakdown> = group_stats
        .iter()
        .map(|(k, v)| {
            let t = v.total.max(1) as f64;
            (
                k.clone(),
                MetricBreakdown {
                    top1: round4((v.l1_top1 as f64) / t),
                    top3: round4((v.l1_top3 as f64) / t),
                    total: v.total,
                },
            )
        })
        .collect();

    let l1_by_depth: BTreeMap<String, MetricBreakdown> = depth_stats
        .iter()
        .map(|(k, v)| {
            let t = v.total.max(1) as f64;
            (
                k.clone(),
                MetricBreakdown {
                    top1: round4((v.l1_top1 as f64) / t),
                    top3: round4((v.l1_top3 as f64) / t),
                    total: v.total,
                },
            )
        })
        .collect();

    let e2e_by_group: BTreeMap<String, MetricBreakdown> = group_stats
        .iter()
        .map(|(k, v)| {
            let t = v.total.max(1) as f64;
            (
                k.clone(),
                MetricBreakdown {
                    top1: round4((v.e2e_top1 as f64) / t),
                    top3: round4((v.e2e_top3 as f64) / t),
                    total: v.total,
                },
            )
        })
        .collect();

    let e2e_by_depth: BTreeMap<String, MetricBreakdown> = depth_stats
        .iter()
        .map(|(k, v)| {
            let t = v.total.max(1) as f64;
            (
                k.clone(),
                MetricBreakdown {
                    top1: round4((v.e2e_top1 as f64) / t),
                    top3: round4((v.e2e_top3 as f64) / t),
                    total: v.total,
                },
            )
        })
        .collect();

    let total_f = total.max(1) as f64;
    let summary = serde_json::json!({
        "engine": engine_name,
        "version": version(),
        "active_ranker": active_ranker,
        "active_scorer": active_scorer,
        "total_evaluated": total,
        "layer1_detection": {
            "top1_overall": round4((l1_top1_total as f64) / total_f),
            "top3_overall": round4((l1_top3_total as f64) / total_f),
            "by_group": l1_by_group,
            "by_depth": l1_by_depth
        },
        "end_to_end_decode": {
            "top1_overall": round4((e2e_top1_total as f64) / total_f),
            "top3_overall": round4((e2e_top3_total as f64) / total_f),
            "by_group": e2e_by_group,
            "by_depth": e2e_by_depth
        },
        "latency_p50_ms": p50,
        "latency_p95_ms": p95,
        "ece_10bin": ece_10bin,
        "timeouts": timeouts
    });

    let json_str = serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?;
    if let Some(path) = out_path {
        std::fs::write(&path, format!("{json_str}\n"))
            .map_err(|e| format!("Failed to write output JSON '{path}': {e}"))?;
    }
    println!("{json_str}");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        std::process::exit(1);
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let res = match cmd {
        "decode" | "dec" => cmd_decode(rest),
        "encode" | "enc" => cmd_encode(rest),
        "recipe" | "pipe" => cmd_recipe(rest),
        "pack" => cmd_pack(rest),
        "bench-eval" | "bench" => cmd_bench_eval(rest),
        "--version" | "-V" | "version" => {
            println!("vxc {}", version());
            Ok(())
        }
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("Unknown command '{other}'. Run `vxc --help` for usage.")),
    };

    if let Err(err) = res {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parse_pipeline_spec() {
        let json_str = parse_pipeline_spec("utf8 -> base64 -> caesar(shift=3)").unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let arr = val["pipeline"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0], "base64");
        assert_eq!(arr[1]["op"], "caesar");
        assert_eq!(arr[1]["params"]["shift"], 3);
    }

    #[test]
    fn test_cli_normalize_bench_codec_id() {
        assert_eq!(normalize_bench_codec_id("base64_nopad"), "base64");
        assert_eq!(normalize_bench_codec_id("base64_url"), "base64");
        assert_eq!(normalize_bench_codec_id("caesar_auto"), "caesar");
        assert_eq!(normalize_bench_codec_id("xor_single_byte_auto"), "xor_1byte");
        assert_eq!(normalize_bench_codec_id("rot13"), "rot13");
    }

    #[test]
    fn test_cli_decode_target_aim_flags() {
        let args = vec![
            "--target".to_string(),
            "DAO{*}".to_string(),
            "--case-sensitive".to_string(),
            "--why".to_string(),
            "NDQ0MTRmN2I2MjZmNzQ3NDZjNjU1ZjMyMzI4MzIxMzc2ODMyMzEzNzY2MzA2NDY1N2Q=".to_string(),
        ];
        assert!(cmd_decode(&args).is_ok());
    }
}
