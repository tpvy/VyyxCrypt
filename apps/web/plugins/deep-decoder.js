// VyyxCrypt Server Plugin: DeepDecoder (LLM Tool-Calling Agent + Make It Right + Markdown/PDF Report)
// Zero external dependencies. Loaded on demand after Web Crypto SHA-256 verification.

export const PLUGIN_META = {
  id: 'deep-decoder',
  version: '1.0.0',
  tabId: 'deep-decoder',
  tabLabel: 'DeepDecoder',
};

export const MAX_TOOL_ROUNDS = 6;

export const OPENAI_PRESETS = {
  openai: {
    label: 'OpenAI',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
  },
  openrouter: {
    label: 'OpenRouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'google/gemini-2.5-flash',
  },
  groq: {
    label: 'Groq',
    baseUrl: 'https://api.groq.com/openai/v1',
    defaultModel: 'llama-3.3-70b-versatile',
  },
  ollama: {
    label: 'Ollama Local',
    baseUrl: 'http://localhost:11434/v1',
    defaultModel: 'qwen2.5:7b',
  },
};

export const MODEL_SUGGESTIONS = {
  gemini: ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.0-flash'],
  openai: [
    'gpt-4o-mini',
    'gpt-4o',
    'o3-mini',
    'google/gemini-2.5-flash',
    'anthropic/claude-3.5-sonnet',
    'llama-3.3-70b-versatile',
    'qwen2.5:7b',
    'llama3.1:8b',
  ],
};

const STORAGE_CONFIG_KEY = 'vxc_deep_decoder_cfg_v1';
const STORAGE_KEY_SESSION = 'vxc_deep_decoder_key_session_v1';
const STORAGE_KEY_LOCAL = 'vxc_deep_decoder_key_local_v1';

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: false });

const LOCAL_I18N = {
  vi: {
    apiConfigTitle: 'API',
    providerGemini: 'Gemini',
    providerOpenAI: 'OpenAI-compatible',
    baseUrlLabel: 'Base URL',
    modelLabel: 'Model',
    apiKeyLabel: 'API Key',
    apiKeyPlaceholder: 'API key...',
    show: 'Hiện',
    hide: 'Ẩn',
    keySession: 'Phiên',
    keyLocal: 'Lưu máy',
    inputTitle: 'Input & Agent',
    fromAuto: 'Từ Auto',
    paste: 'Dán',
    clear: 'Xóa',
    copy: 'Copy',
    contextLabel: 'Ngữ cảnh',
    contextPlaceholder: 'Manh mối khóa, định dạng, nguồn log...',
    readTargetLabel: 'Target Aim',
    makeItRightLabel: 'Make It Right',
    runDeep: '⚡ DeepDecoder',
    stopDeep: 'Dừng',
    runningRound: (r, max, detail) => `Vòng ${r}/${max}${detail ? ` · ${detail}` : ''}`,
    preScanning: 'Pre-scan WASM...',
    needInput: 'Nhập dữ liệu đầu vào',
    needModel: 'Nhập tên Model',
    needApiKey: 'Nhập API Key',
    abortedMsg: 'Đã dừng phiên phân tích.',
    reportTitle: 'Báo cáo',
    emptyReport: 'Trống',
    verifiedWasm: 'WASM ✓',
    unverifiedWasm: 'Chưa khớp WASM',
    notFoundMeaningful: 'Không tìm thấy dữ liệu có nghĩa',
    maxRoundsHit: 'Chạm trần 6 vòng Tool Call',
    finalResultTitle: 'Kết quả',
    copyResult: 'Copy',
    recipeTitle: 'Recipe',
    openInRecipe: 'Mở trong Recipe',
    noRecipe: 'Không có chuỗi biến đổi',
    reasoningTitle: 'Lập luận & Tool Calls',
    copyMd: 'Copy .md',
    downloadMd: 'Tải .md',
    printPdf: 'In / PDF',
    copiedMd: 'Đã copy Markdown',
    downloadedMd: 'Đã tải file .md',
    openedRecipe: 'Đã mở trong Recipe',
    pulledAuto: 'Đã lấy từ Auto',
    autoEmpty: 'Auto đang trống',
    roundTag: (n) => `#${n}`,
    preScanTag: 'Pre-scan',
    argsLabel: 'Tham số',
    outputLabel: 'Đầu ra WASM',
    infoBaseUrl: 'Endpoint chuẩn OpenAI (/chat/completions). Với Ollama local, chạy kèm OLLAMA_ORIGINS=* ollama serve.',
    infoKeyStorage: 'Phiên lưu trong sessionStorage (tự xóa khi đóng tab). Lưu máy dùng localStorage. Key chỉ gửi tới endpoint đã chọn.',
    infoReadTarget: 'Đính kèm Target Aim từ tab Auto (tự bỏ qua khi bật Make It Right).',
    infoMakeItRight: 'Quét rộng WASM (decode + ký tự ẩn) trước khi gọi LLM, buộc xác minh đầu ra thật qua WASM.',
  },
  en: {
    apiConfigTitle: 'API',
    providerGemini: 'Gemini',
    providerOpenAI: 'OpenAI-compatible',
    baseUrlLabel: 'Base URL',
    modelLabel: 'Model',
    apiKeyLabel: 'API Key',
    apiKeyPlaceholder: 'API key...',
    show: 'Show',
    hide: 'Hide',
    keySession: 'Session',
    keyLocal: 'Device',
    inputTitle: 'Input & Agent',
    fromAuto: 'From Auto',
    paste: 'Paste',
    clear: 'Clear',
    copy: 'Copy',
    contextLabel: 'Context',
    contextPlaceholder: 'Key hints, format, log source...',
    readTargetLabel: 'Target Aim',
    makeItRightLabel: 'Make It Right',
    runDeep: '⚡ DeepDecoder',
    stopDeep: 'Stop',
    runningRound: (r, max, detail) => `Round ${r}/${max}${detail ? ` · ${detail}` : ''}`,
    preScanning: 'WASM pre-scan...',
    needInput: 'Enter input data',
    needModel: 'Enter Model name',
    needApiKey: 'Enter API Key',
    abortedMsg: 'Analysis aborted.',
    reportTitle: 'Report',
    emptyReport: 'Empty',
    verifiedWasm: 'WASM ✓',
    unverifiedWasm: 'Unverified WASM',
    notFoundMeaningful: 'No meaningful data found',
    maxRoundsHit: 'Reached 6-round Tool Call cap',
    finalResultTitle: 'Result',
    copyResult: 'Copy',
    recipeTitle: 'Recipe',
    openInRecipe: 'Open in Recipe',
    noRecipe: 'No pipeline',
    reasoningTitle: 'Reasoning & Tool Calls',
    copyMd: 'Copy .md',
    downloadMd: 'Save .md',
    printPdf: 'Print / PDF',
    copiedMd: 'Copied Markdown',
    downloadedMd: 'Downloaded .md',
    openedRecipe: 'Opened in Recipe',
    pulledAuto: 'Loaded from Auto',
    autoEmpty: 'Auto input is empty',
    roundTag: (n) => `#${n}`,
    preScanTag: 'Pre-scan',
    argsLabel: 'Args',
    outputLabel: 'WASM Output',
    infoBaseUrl: 'OpenAI-compatible base URL (/chat/completions). For local Ollama, launch with OLLAMA_ORIGINS=* ollama serve.',
    infoKeyStorage: 'Session uses sessionStorage (cleared on close). Device uses localStorage. Keys are sent only to your chosen API.',
    infoReadTarget: 'Includes Target Aim patterns from Auto (bypassed when Make It Right is active).',
    infoMakeItRight: 'Runs broad WASM pre-scan (decode + invisible chars) first and requires WASM-verified output.',
  },
};

function lt(lang, key, ...args) {
  const dict = LOCAL_I18N[lang === 'en' ? 'en' : 'vi'] || LOCAL_I18N.vi;
  const val = dict[key] !== undefined ? dict[key] : LOCAL_I18N.vi[key];
  return typeof val === 'function' ? val(...args) : val;
}

function decodeBase64ToUtf8(b64) {
  if (!b64) return '';
  try {
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(b64, 'base64').toString('utf8');
    }
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return utf8Decoder.decode(arr);
  } catch (_) {
    return '';
  }
}

function getNodeFullText(node) {
  if (!node) return '';
  if (node.kind === 'utf8' && node.payload_b64) {
    const decoded = decodeBase64ToUtf8(node.payload_b64);
    if (decoded) return decoded;
  }
  return String(node.preview || '');
}

function formatStepLabel(step) {
  if (!step) return '';
  if (typeof step === 'string') return step;
  const op = step.op || '';
  const params = step.params || step.op_params;
  if (params && typeof params === 'object' && Object.keys(params).length > 0) {
    const kv = Object.entries(params)
      .map(([k, v]) => `${k}=${v}`)
      .join(', ');
    return `${op}(${kv})`;
  }
  return op;
}

function nodeToPipelineStep(node) {
  if (!node || !node.op) return null;
  if (node.op_params && typeof node.op_params === 'object' && Object.keys(node.op_params).length > 0) {
    return { op: node.op, params: { ...node.op_params } };
  }
  return node.op;
}

function flattenDecodeTree(nodes, parentSteps = []) {
  const out = [];
  for (const n of nodes || []) {
    const stepObj = nodeToPipelineStep(n);
    const steps = stepObj ? [...parentSteps, stepObj] : [...parentSteps];
    const explain = Array.isArray(n.explain) ? n.explain : [];
    const text = getNodeFullText(n);
    out.push({
      node: n,
      steps,
      chain: steps.map(formatStepLabel),
      text,
      isTarget: explain.includes('target_match'),
      isRawTarget: explain.includes('raw_target_match'),
    });
    if (Array.isArray(n.children) && n.children.length > 0) {
      out.push(...flattenDecodeTree(n.children, steps));
    }
  }
  return out;
}

/**
 * Pure O(n) invisible Unicode scanner classifying unicode_tags, variation_selectors, zero_width, bom.
 */
export function inspectInvisibleText(text) {
  const str = String(text || '');
  const counts = {
    unicode_tags: 0,
    variation_selectors: 0,
    zero_width: 0,
    bom: 0,
  };
  const samples = [];
  let visibleChars = 0;

  for (const ch of str) {
    const cp = ch.codePointAt(0);
    let bucket = null;
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      bucket = 'unicode_tags';
    } else if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      bucket = 'variation_selectors';
    } else if (cp === 0xfeff) {
      bucket = 'bom';
    } else if (
      cp === 0x200b ||
      cp === 0x200c ||
      cp === 0x200d ||
      cp === 0x202c ||
      (cp >= 0x2060 && cp <= 0x2064)
    ) {
      bucket = 'zero_width';
    }

    if (bucket) {
      counts[bucket]++;
      if (bucket === 'bom') {
        counts.zero_width++;
      }
      if (samples.length < 12) {
        samples.push({
          bucket,
          codepoint: 'U+' + cp.toString(16).toUpperCase().padStart(4, '0'),
        });
      }
    } else {
      visibleChars++;
    }
  }

  const totalHidden = counts.unicode_tags + counts.variation_selectors + counts.zero_width;
  return {
    has_hidden: totalHidden > 0,
    total_hidden: totalHidden,
    visible_chars: visibleChars,
    byte_len: utf8Encoder.encode(str).length,
    counts,
    samples,
  };
}

function normalizePipelineInput(rawPipeline) {
  let list = rawPipeline;
  if (typeof list === 'string') {
    const trimmed = list.trim();
    if (trimmed.startsWith('[')) {
      try {
        list = JSON.parse(trimmed);
      } catch (_) {
        list = trimmed.split(/\s*->\s*|\s*,\s*/).filter(Boolean);
      }
    } else {
      list = trimmed.split(/\s*->\s*|\s*,\s*/).filter(Boolean);
    }
  }
  if (!Array.isArray(list)) return [];

  const normalized = [];
  for (const item of list) {
    if (typeof item === 'string') {
      const s = item.trim();
      if (!s) continue;
      if (s.startsWith('{')) {
        try {
          const parsed = JSON.parse(s);
          if (parsed && typeof parsed === 'object' && parsed.op) {
            const { op, params, ...rest } = parsed;
            const mergedParams =
              params && typeof params === 'object'
                ? params
                : Object.keys(rest).length > 0
                  ? rest
                  : null;
            normalized.push(mergedParams ? { op: String(op), params: mergedParams } : String(op));
            continue;
          }
        } catch (_) {}
      }
      normalized.push(s);
    } else if (item && typeof item === 'object' && item.op) {
      const { op, params, ...rest } = item;
      const mergedParams =
        params && typeof params === 'object'
          ? params
          : Object.keys(rest).length > 0
            ? rest
            : null;
      normalized.push(mergedParams ? { op: String(op), params: mergedParams } : String(op));
    }
  }
  return normalized;
}

function normalizeOpSpec(rawSpec) {
  if (typeof rawSpec === 'string') {
    const s = rawSpec.trim();
    if (s.startsWith('{')) {
      try {
        const parsed = JSON.parse(s);
        if (parsed && typeof parsed === 'object') return parsed;
      } catch (_) {}
    }
    return s || 'base64';
  }
  if (rawSpec && typeof rawSpec === 'object') {
    return rawSpec;
  }
  return 'base64';
}

function truncateForLlm(text, maxChars = 1800) {
  const s = String(text ?? '');
  if (s.length <= maxChars) return s;
  return `${s.slice(0, maxChars)}...[truncated ${s.length - maxChars} chars]`;
}

export function getToolDeclarations() {
  const gemini = [
    {
      name: 'vxc_decode',
      description:
        'Run VyyxCrypt Rust WASM multi-layer beam-search auto-decoder on input text. Returns top ranked candidates, op chains, confidence scores, and tree summary.',
      parameters: {
        type: 'OBJECT',
        properties: {
          input: {
            type: 'STRING',
            description: 'The encoded or obfuscated input string to decode.',
          },
          max_depth: {
            type: 'INTEGER',
            description: 'Maximum decode recursion depth (1 to 10, default 6).',
          },
          target_pattern: {
            type: 'STRING',
            description: 'Optional wildcard target pattern(s), one per line (e.g. "FLAG{*}").',
          },
        },
        required: ['input'],
      },
    },
    {
      name: 'vxc_run_recipe',
      description:
        'Execute an exact deterministic codec pipeline on input using VyyxCrypt WASM. Use this to verify multi-step hypotheses or keyed ciphers (xor_1byte, xor_key, caesar, vigenere, rail_fence, affine, base64, hex, rot13, etc.).',
      parameters: {
        type: 'OBJECT',
        properties: {
          input: {
            type: 'STRING',
            description: 'Input string to transform sequentially.',
          },
          pipeline: {
            type: 'ARRAY',
            description:
              'Ordered list of codec steps. Each element is either a codec ID string (e.g. "base64", "rot13") or a JSON object string with params (e.g. \'{"op":"xor_1byte","params":{"key":42}}\').',
            items: { type: 'STRING' },
          },
        },
        required: ['input', 'pipeline'],
      },
    },
    {
      name: 'vxc_encode',
      description: 'Encode input with a specific VyyxCrypt codec (for round-trip verification).',
      parameters: {
        type: 'OBJECT',
        properties: {
          input: {
            type: 'STRING',
            description: 'Plaintext or data to encode.',
          },
          op_spec: {
            type: 'STRING',
            description:
              'Codec ID string (e.g. "base64") or JSON string with params (e.g. \'{"op":"caesar","params":{"shift":3}}\').',
          },
        },
        required: ['input', 'op_spec'],
      },
    },
    {
      name: 'vxc_inspect_invisible',
      description:
        'Scan input for invisible Unicode steganography characters (unicode_tags, variation_selectors, zero_width), count them, and decode any hidden payload using WASM.',
      parameters: {
        type: 'OBJECT',
        properties: {
          input: {
            type: 'STRING',
            description: 'Text to inspect for hidden invisible characters.',
          },
        },
        required: ['input'],
      },
    },
  ];

  const openai = [
    {
      type: 'function',
      function: {
        name: 'vxc_decode',
        description: gemini[0].description,
        parameters: {
          type: 'object',
          properties: {
            input: { type: 'string', description: gemini[0].parameters.properties.input.description },
            max_depth: {
              type: 'integer',
              description: gemini[0].parameters.properties.max_depth.description,
            },
            target_pattern: {
              type: 'string',
              description: gemini[0].parameters.properties.target_pattern.description,
            },
          },
          required: ['input'],
        },
      },
    },
    {
      type: 'function',
      function: {
        name: 'vxc_run_recipe',
        description: gemini[1].description,
        parameters: {
          type: 'object',
          properties: {
            input: { type: 'string', description: gemini[1].parameters.properties.input.description },
            pipeline: {
              type: 'array',
              description:
                'Ordered list of codec steps. Each item can be a codec ID string like "base64" or an object {"op":"xor_1byte","params":{"key":42}}.',
              items: {},
            },
          },
          required: ['input', 'pipeline'],
        },
      },
    },
    {
      type: 'function',
      function: {
        name: 'vxc_encode',
        description: gemini[2].description,
        parameters: {
          type: 'object',
          properties: {
            input: { type: 'string', description: gemini[2].parameters.properties.input.description },
            op_spec: {
              type: 'string',
              description: gemini[2].parameters.properties.op_spec.description,
            },
          },
          required: ['input', 'op_spec'],
        },
      },
    },
    {
      type: 'function',
      function: {
        name: 'vxc_inspect_invisible',
        description: gemini[3].description,
        parameters: {
          type: 'object',
          properties: {
            input: { type: 'string', description: gemini[3].parameters.properties.input.description },
          },
          required: ['input'],
        },
      },
    },
  ];

  return { gemini, openai };
}

export async function executeWasmTool(toolName, rawArgs, bridge) {
  const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const verifiedRecords = [];

  if (toolName === 'vxc_decode') {
    const input = String(args.input ?? '');
    if (!input) {
      return {
        llmResult: { status: 'error', error: 'Empty input' },
        verifiedRecords,
        elapsedMs: 0,
      };
    }
    const maxDepth = Math.max(1, Math.min(10, parseInt(args.max_depth, 10) || 6));
    const config = { max_depth: maxDepth };
    if (args.target_pattern && String(args.target_pattern).trim()) {
      config.target_pattern = String(args.target_pattern).trim();
    }
    const resp = await bridge.decode(input, config);
    const flat = flattenDecodeTree(resp.tree || []);
    flat.sort((a, b) => {
      if (a.isTarget !== b.isTarget) return a.isTarget ? -1 : 1;
      return (b.node.final_conf || 0) - (a.node.final_conf || 0);
    });

    const topCandidates = flat.slice(0, 8).map((item) => {
      if (item.text) {
        verifiedRecords.push({
          text: item.text,
          pipeline: item.steps,
          source: 'vxc_decode',
          conf: item.node.final_conf || 0,
          input,
        });
      }
      return {
        op_chain: item.chain.join(' -> '),
        steps: item.steps,
        depth: item.node.depth,
        final_conf: Number(((item.node.final_conf || 0) * 100).toFixed(2)),
        kind: item.node.kind,
        magic: item.node.magic || null,
        byte_len: item.node.byte_len,
        explain: (item.node.explain || []).slice(0, 8),
        text: truncateForLlm(item.text, 1200),
      };
    });

    const elapsedMs = Number(
      ((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0).toFixed(2)
    );
    return {
      llmResult: {
        status: resp.status,
        error: resp.error || null,
        active_scorer: resp.active_scorer || 'heuristic_v1',
        elapsed_ms: resp.elapsed_ms ?? elapsedMs,
        total_nodes: flat.length,
        top_candidates: topCandidates,
      },
      verifiedRecords,
      elapsedMs,
    };
  }

  if (toolName === 'vxc_run_recipe') {
    const input = String(args.input ?? '');
    const pipeline = normalizePipelineInput(args.pipeline);
    if (!input || pipeline.length === 0) {
      return {
        llmResult: { status: 'error', error: 'Both input and non-empty pipeline are required' },
        verifiedRecords,
        elapsedMs: 0,
      };
    }
    const resp = await bridge.runRecipe(input, pipeline);
    const nodes = Array.isArray(resp.tree) ? resp.tree : [];
    const stepsOut = nodes.map((n, idx) => {
      const txt = getNodeFullText(n);
      return {
        step: idx + 1,
        op: n.op,
        op_params: n.op_params || null,
        kind: n.kind,
        byte_len: n.byte_len,
        text: truncateForLlm(txt, 1400),
      };
    });
    const finalNode = nodes.length > 0 ? nodes[nodes.length - 1] : null;
    const finalText = finalNode ? getNodeFullText(finalNode) : '';
    if (resp.status === 'ok' && finalNode) {
      verifiedRecords.push({
        text: finalText,
        pipeline,
        source: 'vxc_run_recipe',
        conf: 1,
        input,
      });
    }
    const elapsedMs = Number(
      ((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0).toFixed(2)
    );
    return {
      llmResult: {
        status: resp.status,
        error: resp.error || null,
        pipeline,
        steps: stepsOut,
        final_output: truncateForLlm(finalText, 1800),
        final_kind: finalNode ? finalNode.kind : null,
        final_byte_len: finalNode ? finalNode.byte_len : 0,
      },
      verifiedRecords,
      elapsedMs,
    };
  }

  if (toolName === 'vxc_encode') {
    const input = String(args.input ?? '');
    const opSpec = normalizeOpSpec(args.op_spec);
    const resp = await bridge.encode(input, opSpec);
    const elapsedMs = Number(
      ((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0).toFixed(2)
    );
    return {
      llmResult: {
        status: resp.status,
        error: resp.error || null,
        op_spec: opSpec,
        text: truncateForLlm(resp.text || '', 1600),
        byte_len: resp.byte_len || 0,
      },
      verifiedRecords,
      elapsedMs,
    };
  }

  if (toolName === 'vxc_inspect_invisible') {
    const input = String(args.input ?? '');
    const scan = inspectInvisibleText(input);
    const decodedAttempts = [];

    if (scan.has_hidden) {
      const candidateCodecs = [];
      if (scan.counts.unicode_tags > 0) candidateCodecs.push('unicode_tags');
      if (scan.counts.variation_selectors > 0) candidateCodecs.push('variation_selectors');
      if (scan.counts.zero_width > 0) candidateCodecs.push('zero_width');

      for (const codec of candidateCodecs) {
        try {
          const recResp = await bridge.runRecipe(input, [codec]);
          if (recResp && recResp.status === 'ok' && recResp.tree && recResp.tree.length > 0) {
            const txt = getNodeFullText(recResp.tree[0]);
            if (txt) {
              verifiedRecords.push({
                text: txt,
                pipeline: [codec],
                source: 'vxc_inspect_invisible',
                conf: 0.95,
                input,
              });
              decodedAttempts.push({
                codec,
                status: 'ok',
                text: truncateForLlm(txt, 1400),
                byte_len: recResp.tree[0].byte_len,
              });
            }
          }
        } catch (_) {}
      }
    }

    const elapsedMs = Number(
      ((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0).toFixed(2)
    );
    return {
      llmResult: {
        ...scan,
        wasm_extracted: decodedAttempts,
      },
      verifiedRecords,
      elapsedMs,
    };
  }

  return {
    llmResult: { status: 'error', error: `Unknown tool: ${toolName}` },
    verifiedRecords,
    elapsedMs: 0,
  };
}

function buildSystemPrompt({ makeItRight, lang }) {
  const replyLang = lang === 'en' ? 'English' : 'Vietnamese';
  const baseRules = [
    'You are VyyxCrypt DeepDecoder, a rigorous cipher/encoding analysis agent backed by deterministic Rust WASM tools.',
    'Available tools: vxc_decode, vxc_run_recipe, vxc_encode, vxc_inspect_invisible.',
    'STRICT RULE: NEVER decode or compute transformations in your head. Every claim MUST come directly from calling WASM tools.',
    'Always verify your final candidate step-by-step using vxc_run_recipe (or confirm it directly in vxc_decode).',
    `Write the "summary" field in concise ${replyLang}.`,
    'When finished, respond with a JSON code block formatted EXACTLY like:',
    '```json',
    '{',
    '  "found": true,',
    '  "final_result": "<exact decoded string from WASM output>",',
    '  "verified_pipeline": ["base64", {"op": "xor_1byte", "params": {"key": 42}}],',
    '  "summary": "<brief verified reasoning>"',
    '}',
    '```',
  ];

  if (makeItRight) {
    baseRules.push(
      'MAKE IT RIGHT MODE ACTIVE:',
      '- Ignore any Target Aim patterns.',
      '- Inspect the WASM pre-scan carefully and run follow-up tool calls (vxc_decode, vxc_run_recipe, vxc_inspect_invisible) to recover genuinely meaningful plaintext (natural language, valid JSON, URL, source code, or structured tokens/flags).',
      '- NEVER guess or invent meaning for random bytes, cryptographic hashes (MD5/SHA/bcrypt), or encrypted ciphertext without a recoverable key. If no genuinely meaningful plaintext is verified by WASM, set "found": false, "final_result": "", "verified_pipeline": [], and explain clearly in "summary".'
    );
  }

  return baseRules.join('\n');
}

function parseAgentFinalText(rawText) {
  const text = String(rawText || '').trim();
  if (!text) {
    return { found: false, final_result: '', verified_pipeline: [], summary: '' };
  }

  const candidates = [];
  const fencedMatch = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fencedMatch && fencedMatch[1]) {
    candidates.push(fencedMatch[1].trim());
  }
  const firstBrace = text.indexOf('{');
  const lastBrace = text.lastIndexOf('}');
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    candidates.push(text.slice(firstBrace, lastBrace + 1));
  }

  for (const chunk of candidates) {
    try {
      const parsed = JSON.parse(chunk);
      if (parsed && typeof parsed === 'object') {
        const finalResult =
          parsed.final_result !== undefined
            ? String(parsed.final_result ?? '')
            : parsed.result !== undefined
              ? String(parsed.result ?? '')
              : '';
        const found =
          typeof parsed.found === 'boolean' ? parsed.found : finalResult.trim().length > 0;
        const verifiedPipeline = normalizePipelineInput(
          parsed.verified_pipeline || parsed.pipeline || []
        );
        const summary = String(parsed.summary || parsed.reasoning || '').trim();
        return {
          found,
          final_result: finalResult,
          verified_pipeline: verifiedPipeline,
          summary,
        };
      }
    } catch (_) {}
  }

  return {
    found: text.length > 0,
    final_result: text,
    verified_pipeline: [],
    summary: text,
  };
}

function normalizeHttpError(status, bodyText) {
  let detail = '';
  try {
    const parsed = JSON.parse(bodyText);
    detail =
      (parsed && parsed.error && (parsed.error.message || parsed.error)) ||
      parsed.message ||
      '';
  } catch (_) {
    detail = String(bodyText || '').slice(0, 220);
  }
  if (status === 401 || status === 403) {
    return new Error(`HTTP ${status}: Unauthorized API key${detail ? ` — ${detail}` : ''}`);
  }
  if (status === 429) {
    return new Error(`HTTP 429: Rate limit exceeded${detail ? ` — ${detail}` : ''}`);
  }
  return new Error(`HTTP ${status}${detail ? `: ${detail}` : ''}`);
}

async function callGeminiTurn({
  fetchImpl,
  apiKey,
  model,
  baseUrl,
  systemPrompt,
  contents,
  tools,
  signal,
}) {
  const root = String(baseUrl || 'https://generativelanguage.googleapis.com/v1beta').replace(
    /\/+$/,
    ''
  );
  const url = `${root}/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const body = {
    systemInstruction: { parts: [{ text: systemPrompt }] },
    contents,
    tools: [{ functionDeclarations: tools }],
    generationConfig: { temperature: 0.1 },
  };

  const resp = await fetchImpl(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });

  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw normalizeHttpError(resp.status, errText);
  }

  const data = await resp.json();
  const candidate = data && Array.isArray(data.candidates) ? data.candidates[0] : null;
  const content = (candidate && candidate.content) || { role: 'model', parts: [] };
  const parts = Array.isArray(content.parts) ? content.parts : [];

  const functionCalls = [];
  const textParts = [];
  for (const part of parts) {
    if (part && part.functionCall && part.functionCall.name) {
      functionCalls.push({
        id: part.functionCall.id || `gem_${Date.now()}_${functionCalls.length}`,
        name: part.functionCall.name,
        args: part.functionCall.args || {},
      });
    } else if (part && typeof part.text === 'string' && part.text.trim()) {
      textParts.push(part.text);
    }
  }

  return {
    rawModelContent: { role: 'model', parts },
    functionCalls,
    text: textParts.join('\n').trim(),
  };
}

async function callOpenAiTurn({
  fetchImpl,
  apiKey,
  model,
  baseUrl,
  messages,
  tools,
  signal,
}) {
  const root = String(baseUrl || OPENAI_PRESETS.openai.baseUrl).replace(/\/+$/, '');
  const url = root.endsWith('/chat/completions') ? root : `${root}/chat/completions`;
  const headers = { 'Content-Type': 'application/json' };
  if (apiKey && String(apiKey).trim()) {
    headers.Authorization = `Bearer ${String(apiKey).trim()}`;
  }

  const body = {
    model,
    messages,
    tools,
    tool_choice: 'auto',
    temperature: 0.1,
  };

  const resp = await fetchImpl(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    signal,
  });

  if (!resp.ok) {
    const errText = await resp.text().catch(() => '');
    throw normalizeHttpError(resp.status, errText);
  }

  const data = await resp.json();
  const choice = data && Array.isArray(data.choices) ? data.choices[0] : null;
  const msg = (choice && choice.message) || {};
  const rawCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];

  const functionCalls = rawCalls
    .filter((tc) => tc && tc.function && tc.function.name)
    .map((tc, idx) => {
      let parsedArgs = {};
      if (typeof tc.function.arguments === 'string') {
        try {
          parsedArgs = JSON.parse(tc.function.arguments || '{}');
        } catch (_) {
          parsedArgs = {};
        }
      } else if (tc.function.arguments && typeof tc.function.arguments === 'object') {
        parsedArgs = tc.function.arguments;
      }
      return {
        id: tc.id || `call_${Date.now()}_${idx}`,
        name: tc.function.name,
        args: parsedArgs,
      };
    });

  return {
    rawAssistantMessage: msg,
    functionCalls,
    text: typeof msg.content === 'string' ? msg.content.trim() : '',
  };
}

async function verifyConclusionAgainstWasm({
  originalInput,
  parsed,
  allVerifiedRecords,
  bridge,
}) {
  let finalResult = String(parsed.final_result || '');
  let verifiedPipeline = normalizePipelineInput(parsed.verified_pipeline || []);
  let wasmVerified = false;

  if (verifiedPipeline.length > 0 && originalInput) {
    try {
      const checkResp = await bridge.runRecipe(originalInput, verifiedPipeline);
      if (
        checkResp &&
        checkResp.status === 'ok' &&
        Array.isArray(checkResp.tree) &&
        checkResp.tree.length > 0
      ) {
        const lastNode = checkResp.tree[checkResp.tree.length - 1];
        const actualText = getNodeFullText(lastNode);
        if (!finalResult.trim() && actualText) {
          finalResult = actualText;
        }
        const normActual = actualText.trim();
        const normFinal = finalResult.trim();
        if (normFinal && normActual && (normActual === normFinal || normActual.includes(normFinal))) {
          wasmVerified = true;
        }
      }
    } catch (_) {}
  }

  if (!wasmVerified && finalResult.trim()) {
    const needle = finalResult.trim();
    for (let i = allVerifiedRecords.length - 1; i >= 0; i--) {
      const rec = allVerifiedRecords[i];
      const hay = String(rec.text || '').trim();
      if (!hay) continue;
      if (hay === needle || (needle.length >= 4 && hay.includes(needle))) {
        wasmVerified = true;
        if (verifiedPipeline.length === 0 && Array.isArray(rec.pipeline) && rec.pipeline.length > 0) {
          verifiedPipeline = rec.pipeline;
        }
        break;
      }
    }
  }

  return { finalResult, verifiedPipeline, wasmVerified };
}

export async function runDeepDecoderAgent({
  provider = 'gemini',
  baseUrl = '',
  model = '',
  apiKey = '',
  input = '',
  context = '',
  readTargetAim = true,
  targetPattern = '',
  makeItRight = false,
  lang = 'vi',
  maxRounds = MAX_TOOL_ROUNDS,
  signal = undefined,
  bridge,
  fetchImpl = globalThis.fetch,
  onProgress = null,
}) {
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const createdAt = new Date().toISOString();
  const effectiveTarget = makeItRight ? '' : readTargetAim ? String(targetPattern || '').trim() : '';
  const hardMaxRounds = Math.max(
    1,
    Math.min(MAX_TOOL_ROUNDS, parseInt(maxRounds, 10) || MAX_TOOL_ROUNDS)
  );

  const toolLogs = [];
  const allVerifiedRecords = [];
  let preScan = null;

  const checkAborted = () => {
    if (signal && signal.aborted) {
      const err = new Error('Aborted');
      err.name = 'AbortError';
      throw err;
    }
  };

  try {
    checkAborted();

    if (!bridge || typeof bridge.decode !== 'function') {
      throw new Error('WASM bridge is unavailable');
    }
    if (typeof fetchImpl !== 'function') {
      throw new Error('fetch implementation is unavailable');
    }

    if (makeItRight) {
      if (onProgress) onProgress({ phase: 'prescan', round: 0, maxRounds: hardMaxRounds });
      const invRes = await executeWasmTool('vxc_inspect_invisible', { input }, bridge);
      allVerifiedRecords.push(...invRes.verifiedRecords);
      toolLogs.push({
        round: 0,
        preScan: true,
        tool: 'vxc_inspect_invisible',
        args: { input: truncateForLlm(input, 300) },
        result: invRes.llmResult,
        elapsedMs: invRes.elapsedMs,
      });

      checkAborted();

      const decRes = await executeWasmTool(
        'vxc_decode',
        { input, max_depth: 8, target_pattern: '' },
        bridge
      );
      allVerifiedRecords.push(...decRes.verifiedRecords);
      toolLogs.push({
        round: 0,
        preScan: true,
        tool: 'vxc_decode',
        args: { input: truncateForLlm(input, 300), max_depth: 8, target_pattern: '' },
        result: decRes.llmResult,
        elapsedMs: decRes.elapsedMs,
      });

      preScan = {
        invisible: invRes.llmResult,
        decode: decRes.llmResult,
      };
    }

    checkAborted();

    const systemPrompt = buildSystemPrompt({ makeItRight, lang });
    const userPromptParts = [`Input data:\n\`\`\`\n${input}\n\`\`\``];
    if (context && String(context).trim()) {
      userPromptParts.push(`Context / hints:\n${String(context).trim()}`);
    }
    if (effectiveTarget) {
      userPromptParts.push(`Target Aim pattern(s):\n${effectiveTarget}`);
    }
    if (preScan) {
      userPromptParts.push(
        `Pre-scan WASM results (Make It Right):\n\`\`\`json\n${JSON.stringify(preScan, null, 2)}\n\`\`\``
      );
    }
    userPromptParts.push('Analyze using the WASM tools and finish with the verified JSON block.');
    const initialUserMessage = userPromptParts.join('\n\n');

    const { gemini: geminiTools, openai: openaiTools } = getToolDeclarations();
    const isGemini = provider === 'gemini';

    const geminiContents = [{ role: 'user', parts: [{ text: initialUserMessage }] }];
    const openaiMessages = [
      { role: 'system', content: systemPrompt },
      { role: 'user', content: initialUserMessage },
    ];

    let finalModelText = '';
    let roundsUsed = 0;
    let maxRoundsReached = false;

    for (let round = 1; round <= hardMaxRounds; round++) {
      checkAborted();
      roundsUsed = round;
      if (onProgress) onProgress({ phase: 'llm', round, maxRounds: hardMaxRounds });

      const turn = isGemini
        ? await callGeminiTurn({
            fetchImpl,
            apiKey,
            model,
            baseUrl,
            systemPrompt,
            contents: geminiContents,
            tools: geminiTools,
            signal,
          })
        : await callOpenAiTurn({
            fetchImpl,
            apiKey,
            model,
            baseUrl,
            messages: openaiMessages,
            tools: openaiTools,
            signal,
          });

      checkAborted();

      if (turn.functionCalls.length === 0) {
        finalModelText = turn.text;
        break;
      }

      if (isGemini) {
        geminiContents.push(turn.rawModelContent);
      } else {
        openaiMessages.push(turn.rawAssistantMessage);
      }

      const geminiResponseParts = [];
      for (const fc of turn.functionCalls) {
        checkAborted();
        if (onProgress) {
          onProgress({ phase: 'tool', round, maxRounds: hardMaxRounds, tool: fc.name });
        }
        const exec = await executeWasmTool(fc.name, fc.args, bridge);
        allVerifiedRecords.push(...exec.verifiedRecords);
        toolLogs.push({
          round,
          preScan: false,
          tool: fc.name,
          args: fc.args,
          result: exec.llmResult,
          elapsedMs: exec.elapsedMs,
        });

        if (isGemini) {
          geminiResponseParts.push({
            functionResponse: {
              name: fc.name,
              response: { result: exec.llmResult },
            },
          });
        } else {
          openaiMessages.push({
            role: 'tool',
            tool_call_id: fc.id,
            name: fc.name,
            content: JSON.stringify(exec.llmResult),
          });
        }
      }

      if (isGemini) {
        geminiContents.push({ role: 'user', parts: geminiResponseParts });
      }

      if (round === hardMaxRounds) {
        maxRoundsReached = true;
        finalModelText = turn.text || '';
      }
    }

    let parsed = parseAgentFinalText(finalModelText);

    if (maxRoundsReached && !parsed.final_result) {
      const bestRec = [...allVerifiedRecords].sort((a, b) => (b.conf || 0) - (a.conf || 0))[0];
      if (bestRec) {
        parsed = {
          found: true,
          final_result: bestRec.text,
          verified_pipeline: bestRec.pipeline || [],
          summary: lt(lang, 'maxRoundsHit'),
        };
      } else {
        parsed = {
          found: false,
          final_result: '',
          verified_pipeline: [],
          summary: lt(lang, 'maxRoundsHit'),
        };
      }
    }

    const verified = await verifyConclusionAgainstWasm({
      originalInput: input,
      parsed,
      allVerifiedRecords,
      bridge,
    });

    const elapsedMs = Number(
      ((typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt).toFixed(2)
    );

    return {
      status: maxRoundsReached ? 'max_rounds' : 'ok',
      found: parsed.found,
      wasmVerified: verified.wasmVerified,
      finalResult: verified.finalResult,
      verifiedPipeline: verified.verifiedPipeline,
      summary: parsed.summary || (parsed.found ? '' : lt(lang, 'notFoundMeaningful')),
      rawModelText: finalModelText,
      mode: makeItRight ? 'make_it_right' : 'standard',
      provider,
      model,
      input,
      context: String(context || '').trim(),
      targetPattern: effectiveTarget,
      preScan,
      toolLogs,
      roundsUsed,
      maxRoundsReached,
      elapsedMs,
      createdAt,
      error: null,
    };
  } catch (err) {
    const elapsedMs = Number(
      ((typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt).toFixed(2)
    );
    const isAbort = (err && err.name === 'AbortError') || Boolean(signal && signal.aborted);
    return {
      status: isAbort ? 'aborted' : 'error',
      found: false,
      wasmVerified: false,
      finalResult: '',
      verifiedPipeline: [],
      summary: isAbort ? lt(lang, 'abortedMsg') : (err && err.message) || String(err),
      rawModelText: '',
      mode: makeItRight ? 'make_it_right' : 'standard',
      provider,
      model,
      input,
      context: String(context || '').trim(),
      targetPattern: effectiveTarget,
      preScan,
      toolLogs,
      roundsUsed: toolLogs.reduce((m, x) => Math.max(m, x.round || 0), 0),
      maxRoundsReached: false,
      elapsedMs,
      createdAt,
      error: isAbort ? null : (err && err.message) || String(err),
    };
  }
}

export function formatReportMarkdown(report, lang = 'vi') {
  if (!report) return '';
  const isEn = lang === 'en';
  const modeLabel = report.mode === 'make_it_right' ? 'Make It Right' : 'Standard';
  const verifyLabel = report.wasmVerified
    ? isEn
      ? 'Verified via WASM'
      : 'Đã xác minh qua WASM'
    : !report.found
      ? isEn
        ? 'No meaningful plaintext found'
        : 'Không tìm thấy dữ liệu có nghĩa'
      : isEn
        ? 'Unverified by WASM'
        : 'Chưa khớp đầu ra WASM';

  const pipelineText =
    Array.isArray(report.verifiedPipeline) && report.verifiedPipeline.length > 0
      ? report.verifiedPipeline.map(formatStepLabel).join(' -> ')
      : isEn
        ? '(none)'
        : '(không có)';

  const lines = [
    '# VyyxCrypt DeepDecoder Report',
    '',
    `- **${isEn ? 'Timestamp' : 'Thời gian'}:** \`${report.createdAt || new Date().toISOString()}\``,
    `- **${isEn ? 'Mode' : 'Chế độ'}:** \`${modeLabel}\``,
    `- **Provider / Model:** \`${report.provider || '-'} / ${report.model || '-'}\``,
    `- **${isEn ? 'Verification' : 'Xác minh'}:** **${verifyLabel}**`,
    `- **${isEn ? 'Rounds / Latency' : 'Số vòng / Thời gian'}:** \`${report.roundsUsed || 0}/${MAX_TOOL_ROUNDS}\` · \`${report.elapsedMs || 0} ms\``,
  ];

  if (report.targetPattern) {
    lines.push(`- **Target Aim:** \`${report.targetPattern.replace(/\n/g, ' | ')}\``);
  }
  if (report.context) {
    lines.push(`- **${isEn ? 'Context' : 'Ngữ cảnh'}:** ${report.context}`);
  }

  lines.push(
    '',
    `## ${isEn ? 'Final Result' : 'Kết quả cuối cùng'}`,
    '```text',
    report.finalResult || (isEn ? '(no verified plaintext)' : '(không có kết quả)'),
    '```',
    '',
    `## ${isEn ? 'Verified Recipe Pipeline' : 'Chuỗi Recipe xác minh'}`,
    `- **Pipeline:** \`${pipelineText}\``
  );

  if (Array.isArray(report.verifiedPipeline) && report.verifiedPipeline.length > 0) {
    lines.push('```json', JSON.stringify({ pipeline: report.verifiedPipeline }, null, 2), '```');
  }

  lines.push(
    '',
    `## ${isEn ? 'Reasoning Summary' : 'Tóm tắt lập luận'}`,
    report.summary || '-',
    '',
    `## ${isEn ? 'Tool Calls Log' : 'Nhật ký Tool Calls'} (${(report.toolLogs || []).length})`
  );

  for (let i = 0; i < (report.toolLogs || []).length; i++) {
    const log = report.toolLogs[i];
    const tag = log.preScan ? 'Pre-scan' : `Round ${log.round}`;
    lines.push(
      '',
      `### ${i + 1}. [${tag}] \`${log.tool}\` (${log.elapsedMs || 0} ms)`,
      '**Args:**',
      '```json',
      JSON.stringify(log.args || {}, null, 2),
      '```',
      '**Output:**',
      '```json',
      JSON.stringify(log.result || {}, null, 2),
      '```'
    );
  }

  return lines.join('\n') + '\n';
}

// ============================================================================
// Safe DOM Helper & Browser Controller (Mounted lazily inside #deepDecoderRoot)
// ============================================================================

function safeStorageGet(storageObj, key) {
  try {
    return storageObj ? storageObj.getItem(key) : null;
  } catch (_) {
    return null;
  }
}

function safeStorageSet(storageObj, key, val) {
  try {
    if (storageObj) storageObj.setItem(key, val);
  } catch (_) {}
}

function safeStorageRemove(storageObj, key) {
  try {
    if (storageObj) storageObj.removeItem(key);
  } catch (_) {}
}

function el(tag, className = '', text = undefined) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

export function createDeepDecoderPluginController(bridge) {
  let mounted = false;
  let abortController = null;
  let isDeepRunning = false;

  const uiState = {
    provider: 'gemini',
    openaiPreset: 'openai',
    baseUrl: OPENAI_PRESETS.openai.baseUrl,
    model: MODEL_SUGGESTIONS.gemini[0],
    apiKey: '',
    keyStorage: 'session',
    showKey: false,
    deepInput: '',
    context: '',
    readTargetAim: true,
    makeItRight: false,
    lastReport: null,
  };

  function getLang() {
    return bridge && typeof bridge.getLang === 'function' ? bridge.getLang() : 'vi';
  }

  function loadSavedConfig() {
    if (typeof localStorage === 'undefined') return;
    try {
      const raw = safeStorageGet(localStorage, STORAGE_CONFIG_KEY);
      if (raw) {
        const cfg = JSON.parse(raw);
        if (cfg.provider === 'gemini' || cfg.provider === 'openai') uiState.provider = cfg.provider;
        if (cfg.openaiPreset && OPENAI_PRESETS[cfg.openaiPreset]) {
          uiState.openaiPreset = cfg.openaiPreset;
        }
        if (typeof cfg.baseUrl === 'string' && cfg.baseUrl.trim()) uiState.baseUrl = cfg.baseUrl;
        if (typeof cfg.model === 'string' && cfg.model.trim()) uiState.model = cfg.model;
        if (cfg.keyStorage === 'local' || cfg.keyStorage === 'session') {
          uiState.keyStorage = cfg.keyStorage;
        }
      }
      const localKey = safeStorageGet(localStorage, STORAGE_KEY_LOCAL);
      const sessKey =
        typeof sessionStorage !== 'undefined'
          ? safeStorageGet(sessionStorage, STORAGE_KEY_SESSION)
          : null;
      if (uiState.keyStorage === 'local' && localKey) {
        uiState.apiKey = localKey;
      } else if (sessKey) {
        uiState.apiKey = sessKey;
      } else if (localKey) {
        uiState.apiKey = localKey;
        uiState.keyStorage = 'local';
      }
    } catch (_) {}
  }

  function saveConfig() {
    if (typeof localStorage === 'undefined') return;
    safeStorageSet(
      localStorage,
      STORAGE_CONFIG_KEY,
      JSON.stringify({
        provider: uiState.provider,
        openaiPreset: uiState.openaiPreset,
        baseUrl: uiState.baseUrl,
        model: uiState.model,
        keyStorage: uiState.keyStorage,
      })
    );
    if (uiState.keyStorage === 'local') {
      safeStorageSet(localStorage, STORAGE_KEY_LOCAL, uiState.apiKey);
      if (typeof sessionStorage !== 'undefined') {
        safeStorageRemove(sessionStorage, STORAGE_KEY_SESSION);
      }
    } else {
      if (typeof sessionStorage !== 'undefined') {
        safeStorageSet(sessionStorage, STORAGE_KEY_SESSION, uiState.apiKey);
      }
      safeStorageRemove(localStorage, STORAGE_KEY_LOCAL);
    }
  }

  function buildSkeletonDom() {
    const shell = el('div', 'split-grid dd-grid');

    // Left Column (Config + Input)
    const leftCol = el('div', 'col-stack no-print');

    // Panel 1: API Config
    const apiPanel = el('div', 'panel');
    const apiHeader = el('div', 'panel-header');
    const apiTitleWrap = el('div', 'panel-title');
    const apiSq = el('span', 'geo-sq accent');
    const apiTitle = el('span', '', 'API');
    apiTitle.id = 'ddApiConfigTitle';
    apiTitleWrap.append(apiSq, apiTitle);

    const provGroup = el('div', 'seg-group');
    const btnGem = el('button', 'btn btn-xs active', 'Gemini');
    btnGem.type = 'button';
    btnGem.id = 'ddProvGeminiBtn';
    btnGem.dataset.ddProvider = 'gemini';
    const btnOai = el('button', 'btn btn-xs', 'OpenAI-compatible');
    btnOai.type = 'button';
    btnOai.id = 'ddProvOpenAIBtn';
    btnOai.dataset.ddProvider = 'openai';
    provGroup.append(btnGem, btnOai);
    apiHeader.append(apiTitleWrap, provGroup);

    const presetWrap = el('div', 'chip-row');
    presetWrap.id = 'ddOpenAiPresetWrap';
    presetWrap.hidden = true;
    for (const [key, spec] of Object.entries(OPENAI_PRESETS)) {
      const chip = el('button', 'chip', spec.label);
      chip.type = 'button';
      chip.dataset.ddPreset = key;
      presetWrap.appendChild(chip);
    }

    const baseUrlRow = el('div', 'form-row mt-sm');
    baseUrlRow.id = 'ddBaseUrlRow';
    baseUrlRow.hidden = true;
    const baseUrlTop = el('div', 'row-between');
    const baseUrlLbl = el('label', '', 'Base URL');
    baseUrlLbl.htmlFor = 'ddBaseUrlInput';
    baseUrlLbl.id = 'ddBaseUrlLbl';
    const infoBaseBtn = el('button', 'info-btn', 'i');
    infoBaseBtn.type = 'button';
    infoBaseBtn.id = 'ddInfoBaseUrlBtn';
    infoBaseBtn.setAttribute('aria-label', 'Base URL info');
    baseUrlTop.append(baseUrlLbl, infoBaseBtn);
    const baseUrlInput = el('input');
    baseUrlInput.type = 'text';
    baseUrlInput.id = 'ddBaseUrlInput';
    baseUrlInput.spellcheck = false;
    baseUrlInput.placeholder = 'https://api.openai.com/v1';
    baseUrlRow.append(baseUrlTop, baseUrlInput);

    const modelRow = el('div', 'form-row mt-sm');
    const modelLbl = el('label', '', 'Model');
    modelLbl.htmlFor = 'ddModelInput';
    modelLbl.id = 'ddModelLbl';
    const modelInput = el('input');
    modelInput.type = 'text';
    modelInput.id = 'ddModelInput';
    modelInput.setAttribute('list', 'ddModelSuggestionsList');
    modelInput.spellcheck = false;
    const datalist = el('datalist');
    datalist.id = 'ddModelSuggestionsList';
    modelRow.append(modelLbl, modelInput, datalist);

    const keyRowWrap = el('div', 'form-row mt-sm');
    const keyTop = el('div', 'row-between');
    const keyLbl = el('label', '', 'API Key');
    keyLbl.htmlFor = 'ddApiKeyInput';
    keyLbl.id = 'ddApiKeyLbl';
    const keyStoreRow = el('div', 'btn-row');
    const keySeg = el('div', 'seg-group');
    const btnKeySess = el('button', 'btn btn-xs active', '');
    btnKeySess.type = 'button';
    btnKeySess.id = 'ddKeySessionBtn';
    btnKeySess.dataset.ddKeyStore = 'session';
    const btnKeyLoc = el('button', 'btn btn-xs', '');
    btnKeyLoc.type = 'button';
    btnKeyLoc.id = 'ddKeyLocalBtn';
    btnKeyLoc.dataset.ddKeyStore = 'local';
    keySeg.append(btnKeySess, btnKeyLoc);
    const infoKeyBtn = el('button', 'info-btn', 'i');
    infoKeyBtn.type = 'button';
    infoKeyBtn.id = 'ddInfoKeyBtn';
    infoKeyBtn.setAttribute('aria-label', 'Key storage info');
    keyStoreRow.append(keySeg, infoKeyBtn);
    keyTop.append(keyLbl, keyStoreRow);

    const keyInputRow = el('div', 'ai-key-row');
    const keyInput = el('input');
    keyInput.type = 'password';
    keyInput.id = 'ddApiKeyInput';
    keyInput.autocomplete = 'off';
    keyInput.spellcheck = false;
    const btnToggleVis = el('button', 'btn btn-xs', '');
    btnToggleVis.type = 'button';
    btnToggleVis.id = 'ddToggleKeyVisBtn';
    keyInputRow.append(keyInput, btnToggleVis);
    keyRowWrap.append(keyTop, keyInputRow);

    apiPanel.append(apiHeader, presetWrap, baseUrlRow, modelRow, keyRowWrap);

    // Panel 2: Input & Agent Controls
    const inputPanel = el('div', 'panel');
    const inpHeader = el('div', 'panel-header');
    const inpTitleWrap = el('div', 'panel-title');
    const inpDot = el('span', 'geo-dot accent');
    const inpTitle = el('span', '', 'Input');
    inpTitle.id = 'ddInputTitle';
    inpTitleWrap.append(inpDot, inpTitle);

    const inpBtns = el('div', 'btn-row');
    const btnFromAuto = el('button', 'btn btn-xs', '');
    btnFromAuto.type = 'button';
    btnFromAuto.id = 'ddFromAutoBtn';
    const btnPaste = el('button', 'btn btn-xs', '');
    btnPaste.type = 'button';
    btnPaste.id = 'ddPasteBtn';
    const btnClear = el('button', 'btn btn-xs danger', '');
    btnClear.type = 'button';
    btnClear.id = 'ddClearBtn';
    inpBtns.append(btnFromAuto, btnPaste, btnClear);
    inpHeader.append(inpTitleWrap, inpBtns);

    const deepTa = el('textarea', 'compact-ta');
    deepTa.id = 'ddInputTa';
    deepTa.spellcheck = false;

    const ctxRow = el('div', 'form-row mt-sm');
    const ctxLbl = el('label', '', '');
    ctxLbl.htmlFor = 'ddContextInput';
    ctxLbl.id = 'ddContextLbl';
    const ctxTa = el('textarea', 'ai-context-ta');
    ctxTa.id = 'ddContextInput';
    ctxTa.rows = 2;
    ctxTa.spellcheck = false;
    ctxRow.append(ctxLbl, ctxTa);

    const togglesRow = el('div', 'ai-mode-toggles mt-sm');
    const tItem1 = el('div', 'ai-toggle-item');
    const btnReadTarget = el('button', 'btn btn-xs active', '');
    btnReadTarget.type = 'button';
    btnReadTarget.id = 'ddReadTargetBtn';
    const targetSyncPill = el('span', 'pill mono', '0');
    targetSyncPill.id = 'ddTargetSyncPill';
    targetSyncPill.hidden = true;
    const infoTargetBtn = el('button', 'info-btn', 'i');
    infoTargetBtn.type = 'button';
    infoTargetBtn.id = 'ddInfoTargetBtn';
    infoTargetBtn.setAttribute('aria-label', 'Target Aim info');
    tItem1.append(btnReadTarget, targetSyncPill, infoTargetBtn);

    const tItem2 = el('div', 'ai-toggle-item');
    const btnMir = el('button', 'btn btn-xs', '');
    btnMir.type = 'button';
    btnMir.id = 'ddMakeItRightBtn';
    const infoMirBtn = el('button', 'info-btn', 'i');
    infoMirBtn.type = 'button';
    infoMirBtn.id = 'ddInfoMirBtn';
    infoMirBtn.setAttribute('aria-label', 'Make It Right info');
    tItem2.append(btnMir, infoMirBtn);
    togglesRow.append(tItem1, tItem2);

    const runBar = el('div', 'ai-run-bar mt-md');
    const btnRun = el('button', 'btn primary', '');
    btnRun.type = 'button';
    btnRun.id = 'ddRunBtn';
    const btnStop = el('button', 'btn danger', '');
    btnStop.type = 'button';
    btnStop.id = 'ddStopBtn';
    btnStop.disabled = true;
    runBar.append(btnRun, btnStop);

    const statusStrip = el('div', 'meta-strip mt-sm');
    statusStrip.id = 'ddStatusStrip';
    statusStrip.hidden = true;
    const statusText = el('span');
    statusText.id = 'ddStatusText';
    const statusMeta = el('span', 'mono');
    statusMeta.id = 'ddStatusMeta';
    statusStrip.append(statusText, statusMeta);

    inputPanel.append(inpHeader, deepTa, ctxRow, togglesRow, runBar, statusStrip);
    leftCol.append(apiPanel, inputPanel);

    // Right Column: Report & Print Area
    const rightCol = el('div', 'col-stack');
    const reportPanel = el('div', 'panel ai-report-panel');
    reportPanel.id = 'ddReportPrintArea';

    const repHeader = el('div', 'panel-header');
    const repTitleWrap = el('div', 'panel-title');
    const repSq = el('span', 'geo-sq');
    const repTitle = el('span', '', '');
    repTitle.id = 'ddReportTitle';
    const repBadge = el('span', 'pill mono');
    repBadge.id = 'ddReportVerifyBadge';
    repBadge.hidden = true;
    repTitleWrap.append(repSq, repTitle, repBadge);

    const exportRow = el('div', 'btn-row no-print');
    exportRow.id = 'ddReportExportRow';
    exportRow.hidden = true;
    const btnCopyMd = el('button', 'btn btn-xs', '');
    btnCopyMd.type = 'button';
    btnCopyMd.id = 'ddCopyMdBtn';
    const btnDlMd = el('button', 'btn btn-xs', '');
    btnDlMd.type = 'button';
    btnDlMd.id = 'ddDownloadMdBtn';
    const btnPrintPdf = el('button', 'btn btn-xs primary', '');
    btnPrintPdf.type = 'button';
    btnPrintPdf.id = 'ddPrintPdfBtn';
    exportRow.append(btnCopyMd, btnDlMd, btnPrintPdf);
    repHeader.append(repTitleWrap, exportRow);

    const repBody = el('div', 'ai-report-body');
    repBody.id = 'ddReportBody';
    reportPanel.append(repHeader, repBody);
    rightCol.appendChild(reportPanel);

    shell.append(leftCol, rightCol);
    return shell;
  }

  function updateModelDatalist() {
    const dl = document.getElementById('ddModelSuggestionsList');
    if (!dl) return;
    const list = uiState.provider === 'gemini' ? MODEL_SUGGESTIONS.gemini : MODEL_SUGGESTIONS.openai;
    const frag = document.createDocumentFragment();
    for (const m of list) {
      const opt = document.createElement('option');
      opt.value = m;
      frag.appendChild(opt);
    }
    dl.replaceChildren(frag);
  }

  function renderReport() {
    const lang = getLang();
    const bodyEl = document.getElementById('ddReportBody');
    const badgeEl = document.getElementById('ddReportVerifyBadge');
    const exportRow = document.getElementById('ddReportExportRow');
    if (!bodyEl) return;

    const rep = uiState.lastReport;
    if (!rep) {
      if (badgeEl) badgeEl.hidden = true;
      if (exportRow) exportRow.hidden = true;
      bodyEl.replaceChildren(el('div', 'empty-state', lt(lang, 'emptyReport')));
      return;
    }

    if (exportRow) exportRow.hidden = false;

    if (badgeEl) {
      badgeEl.hidden = false;
      badgeEl.classList.remove('ok', 'pack-active');
      if (rep.wasmVerified) {
        badgeEl.textContent = lt(lang, 'verifiedWasm');
        badgeEl.classList.add('ok');
      } else if (rep.status === 'error' || rep.status === 'aborted') {
        badgeEl.textContent = rep.status.toUpperCase();
      } else if (!rep.found) {
        badgeEl.textContent = lt(lang, 'notFoundMeaningful');
      } else {
        badgeEl.textContent = lt(lang, 'unverifiedWasm');
        badgeEl.classList.add('pack-active');
      }
    }

    const frag = document.createDocumentFragment();

    // Meta row
    const metaRow = el('div', 'ai-report-meta');
    const modeTag = rep.mode === 'make_it_right' ? 'Make It Right' : 'Standard';
    metaRow.append(
      el('span', 'pill mono', modeTag),
      el('span', 'pill mono', `${rep.provider || '-'} / ${rep.model || '-'}`),
      el('span', 'pill mono', `${rep.roundsUsed || 0}/${MAX_TOOL_ROUNDS} · ${Number(rep.elapsedMs || 0).toFixed(0)} ms`)
    );
    frag.appendChild(metaRow);

    // Final Result section
    const resSec = el('div', 'ai-report-section');
    const resHead = el('div', 'row-between');
    const resSub = el('div', 'section-subhead', lt(lang, 'finalResultTitle'));
    resSub.style.margin = '0';
    const copyResBtn = el('button', 'btn btn-xs primary no-print', lt(lang, 'copyResult'));
    copyResBtn.type = 'button';
    copyResBtn.disabled = !rep.finalResult;
    copyResBtn.addEventListener('click', () => {
      if (rep.finalResult && bridge.copyText) {
        bridge.copyText(rep.finalResult, lt(lang, 'copyResult'));
      }
    });
    resHead.append(resSub, copyResBtn);
    const finalPre = el(
      'pre',
      'full-preview-box ai-final-box',
      rep.finalResult || rep.error || lt(lang, 'notFoundMeaningful')
    );
    resSec.append(resHead, finalPre);
    frag.appendChild(resSec);

    // Recipe section
    const pipeline = Array.isArray(rep.verifiedPipeline) ? rep.verifiedPipeline : [];
    const recSec = el('div', 'ai-report-section');
    const recHead = el('div', 'row-between');
    const recSub = el('div', 'section-subhead', lt(lang, 'recipeTitle'));
    recSub.style.margin = '0';
    const openRecBtn = el('button', 'btn btn-xs primary no-print', lt(lang, 'openInRecipe'));
    openRecBtn.type = 'button';
    openRecBtn.disabled = pipeline.length === 0;
    openRecBtn.addEventListener('click', () => {
      if (pipeline.length > 0 && bridge.openInRecipe) {
        bridge.openInRecipe(rep.input || uiState.deepInput, pipeline);
        if (bridge.showToast) bridge.showToast(lt(lang, 'openedRecipe'), 'ok');
      }
    });
    recHead.append(recSub, openRecBtn);
    recSec.appendChild(recHead);

    if (pipeline.length > 0) {
      const chainWrap = el('div', 'ai-recipe-chain');
      pipeline.forEach((st, idx) => {
        if (idx > 0) chainWrap.appendChild(el('span', 'muted', '→'));
        chainWrap.appendChild(el('span', 'explain-tag match', formatStepLabel(st)));
      });
      recSec.appendChild(chainWrap);
    } else {
      recSec.appendChild(el('div', 'muted', lt(lang, 'noRecipe')));
    }
    frag.appendChild(recSec);

    // Reasoning & Tool Call Logs section
    const logSec = el('div', 'ai-report-section');
    const logSub = el('div', 'section-subhead', lt(lang, 'reasoningTitle'));
    logSub.style.marginTop = '0';
    const sumBox = el('div', 'ai-summary-box', rep.summary || '-');
    const logsList = el('div', 'ai-tool-logs-list');

    (rep.toolLogs || []).forEach((log, idx) => {
      const det = el('details', 'ai-tool-log-card');
      const sum = el('summary', 'ai-tool-log-summary');
      const tag = log.preScan ? lt(lang, 'preScanTag') : lt(lang, 'roundTag', log.round);
      sum.append(
        el('span', 'badge-depth', `#${idx + 1}`),
        el('span', 'pill mono', tag),
        el('span', 'badge-op', log.tool || ''),
        el('span', 'pill mono', `${Number(log.elapsedMs || 0).toFixed(1)} ms`)
      );

      const detBody = el('div', 'ai-tool-log-body');
      detBody.append(
        el('div', 'section-subhead', lt(lang, 'argsLabel')),
        el('pre', 'ai-code-block', JSON.stringify(log.args || {}, null, 2)),
        el('div', 'section-subhead', lt(lang, 'outputLabel')),
        el('pre', 'ai-code-block', JSON.stringify(log.result || {}, null, 2))
      );

      det.append(sum, detBody);
      logsList.appendChild(det);
    });

    logSec.append(logSub, sumBox, logsList);
    frag.appendChild(logSec);

    bodyEl.replaceChildren(frag);
  }

  function syncControlsUI() {
    const lang = getLang();
    const isOpenAi = uiState.provider === 'openai';

    const gemBtn = document.getElementById('ddProvGeminiBtn');
    const oaiBtn = document.getElementById('ddProvOpenAIBtn');
    if (gemBtn) gemBtn.classList.toggle('active', !isOpenAi);
    if (oaiBtn) oaiBtn.classList.toggle('active', isOpenAi);

    const presetWrap = document.getElementById('ddOpenAiPresetWrap');
    const baseUrlRow = document.getElementById('ddBaseUrlRow');
    if (presetWrap) presetWrap.hidden = !isOpenAi;
    if (baseUrlRow) baseUrlRow.hidden = !isOpenAi;

    document.querySelectorAll('#ddOpenAiPresetWrap [data-dd-preset]').forEach((chip) => {
      chip.classList.toggle('active', chip.dataset.ddPreset === uiState.openaiPreset);
    });

    const baseUrlInput = document.getElementById('ddBaseUrlInput');
    if (baseUrlInput && baseUrlInput.value !== uiState.baseUrl) {
      baseUrlInput.value = uiState.baseUrl;
    }

    const modelInput = document.getElementById('ddModelInput');
    if (modelInput && modelInput.value !== uiState.model) {
      modelInput.value = uiState.model;
    }
    updateModelDatalist();

    const keyInput = document.getElementById('ddApiKeyInput');
    const visBtn = document.getElementById('ddToggleKeyVisBtn');
    if (keyInput) {
      keyInput.type = uiState.showKey ? 'text' : 'password';
      if (keyInput.value !== uiState.apiKey) keyInput.value = uiState.apiKey;
    }
    if (visBtn) visBtn.textContent = uiState.showKey ? lt(lang, 'hide') : lt(lang, 'show');

    const sessBtn = document.getElementById('ddKeySessionBtn');
    const locBtn = document.getElementById('ddKeyLocalBtn');
    if (sessBtn) sessBtn.classList.toggle('active', uiState.keyStorage === 'session');
    if (locBtn) locBtn.classList.toggle('active', uiState.keyStorage === 'local');

    const targetBtn = document.getElementById('ddReadTargetBtn');
    const mirBtn = document.getElementById('ddMakeItRightBtn');
    const targetPill = document.getElementById('ddTargetSyncPill');
    const targetInfo = bridge.getTargetPattern ? bridge.getTargetPattern() : { patterns: [] };
    const patCount = Array.isArray(targetInfo.patterns) ? targetInfo.patterns.length : 0;

    if (mirBtn) {
      mirBtn.textContent = lt(lang, 'makeItRightLabel');
      mirBtn.classList.toggle('active', uiState.makeItRight);
    }
    if (targetBtn) {
      targetBtn.textContent = lt(lang, 'readTargetLabel');
      targetBtn.disabled = uiState.makeItRight;
      targetBtn.classList.toggle('active', !uiState.makeItRight && uiState.readTargetAim);
    }
    if (targetPill) {
      targetPill.hidden = uiState.makeItRight || !uiState.readTargetAim || patCount === 0;
      targetPill.textContent = String(patCount);
    }

    const runBtn = document.getElementById('ddRunBtn');
    const stopBtn = document.getElementById('ddStopBtn');
    if (runBtn) runBtn.disabled = isDeepRunning;
    if (stopBtn) stopBtn.disabled = !isDeepRunning;
  }

  function applyLocalizedTexts() {
    const lang = getLang();
    const setText = (id, text) => {
      const node = document.getElementById(id);
      if (node) node.textContent = text;
    };
    const setPlaceholder = (id, text) => {
      const node = document.getElementById(id);
      if (node) node.placeholder = text;
    };
    const setInfo = (id, key) => {
      const node = document.getElementById(id);
      if (node) node.dataset.infoText = lt(lang, key);
    };

    setText('ddApiConfigTitle', lt(lang, 'apiConfigTitle'));
    setText('ddProvGeminiBtn', lt(lang, 'providerGemini'));
    setText('ddProvOpenAIBtn', lt(lang, 'providerOpenAI'));
    setText('ddBaseUrlLbl', lt(lang, 'baseUrlLabel'));
    setText('ddModelLbl', lt(lang, 'modelLabel'));
    setText('ddApiKeyLbl', lt(lang, 'apiKeyLabel'));
    setPlaceholder('ddApiKeyInput', lt(lang, 'apiKeyPlaceholder'));
    setText('ddKeySessionBtn', lt(lang, 'keySession'));
    setText('ddKeyLocalBtn', lt(lang, 'keyLocal'));

    setText('ddInputTitle', lt(lang, 'inputTitle'));
    setText('ddFromAutoBtn', lt(lang, 'fromAuto'));
    setText('ddPasteBtn', lt(lang, 'paste'));
    setText('ddClearBtn', lt(lang, 'clear'));
    setPlaceholder('ddInputTa', bridge.t ? bridge.t('inputPlaceholder') : '...');
    setText('ddContextLbl', lt(lang, 'contextLabel'));
    setPlaceholder('ddContextInput', lt(lang, 'contextPlaceholder'));
    setText('ddRunBtn', lt(lang, 'runDeep'));
    setText('ddStopBtn', lt(lang, 'stopDeep'));

    setText('ddReportTitle', lt(lang, 'reportTitle'));
    setText('ddCopyMdBtn', lt(lang, 'copyMd'));
    setText('ddDownloadMdBtn', lt(lang, 'downloadMd'));
    setText('ddPrintPdfBtn', lt(lang, 'printPdf'));

    setInfo('ddInfoBaseUrlBtn', 'infoBaseUrl');
    setInfo('ddInfoKeyBtn', 'infoKeyStorage');
    setInfo('ddInfoTargetBtn', 'infoReadTarget');
    setInfo('ddInfoMirBtn', 'infoMakeItRight');
  }

  async function startDeepDecode() {
    if (isDeepRunning) return;
    const lang = getLang();
    const rawInput = document.getElementById('ddInputTa')?.value || '';
    const inputVal = rawInput.trim();
    const contextVal = (document.getElementById('ddContextInput')?.value || '').trim();
    uiState.deepInput = rawInput;
    uiState.context = contextVal;

    if (!inputVal) {
      if (bridge.showToast) bridge.showToast(lt(lang, 'needInput'), 'warn');
      return;
    }
    if (!uiState.model.trim()) {
      if (bridge.showToast) bridge.showToast(lt(lang, 'needModel'), 'warn');
      return;
    }
    const isOllama =
      uiState.provider === 'openai' && /localhost|127\.0\.0\.1/i.test(uiState.baseUrl || '');
    if (!uiState.apiKey.trim() && !isOllama) {
      if (bridge.showToast) bridge.showToast(lt(lang, 'needApiKey'), 'warn');
      return;
    }

    const targetInfo = bridge.getTargetPattern ? bridge.getTargetPattern() : { raw: '' };
    isDeepRunning = true;
    abortController = new AbortController();
    syncControlsUI();

    const statusStrip = document.getElementById('ddStatusStrip');
    const statusText = document.getElementById('ddStatusText');
    const statusMeta = document.getElementById('ddStatusMeta');
    if (statusStrip) statusStrip.hidden = false;
    if (statusText) {
      statusText.textContent = uiState.makeItRight
        ? lt(lang, 'preScanning')
        : lt(lang, 'runningRound', 1, MAX_TOOL_ROUNDS, '');
    }
    if (statusMeta) statusMeta.textContent = uiState.model;

    try {
      const report = await runDeepDecoderAgent({
        provider: uiState.provider,
        baseUrl: uiState.provider === 'openai' ? uiState.baseUrl : '',
        model: uiState.model.trim(),
        apiKey: uiState.apiKey.trim(),
        input: uiState.deepInput,
        context: contextVal,
        readTargetAim: uiState.readTargetAim,
        targetPattern: targetInfo.raw || '',
        makeItRight: uiState.makeItRight,
        lang,
        maxRounds: MAX_TOOL_ROUNDS,
        signal: abortController.signal,
        bridge,
        onProgress: (ev) => {
          if (!statusText) return;
          if (ev.phase === 'prescan') {
            statusText.textContent = lt(getLang(), 'preScanning');
          } else if (ev.phase === 'tool') {
            statusText.textContent = lt(getLang(), 'runningRound', ev.round, ev.maxRounds, ev.tool);
          } else {
            statusText.textContent = lt(getLang(), 'runningRound', ev.round, ev.maxRounds, 'LLM');
          }
        },
      });
      uiState.lastReport = report;
      if (statusText) {
        statusText.textContent =
          report.status === 'ok'
            ? report.wasmVerified
              ? lt(getLang(), 'verifiedWasm')
              : report.found
                ? lt(getLang(), 'unverifiedWasm')
                : lt(getLang(), 'notFoundMeaningful')
            : report.summary || report.status;
      }
      if (statusMeta) statusMeta.textContent = `${report.elapsedMs || 0} ms`;
    } finally {
      isDeepRunning = false;
      abortController = null;
      syncControlsUI();
      renderReport();
    }
  }

  function abortDeepDecode() {
    if (abortController) {
      abortController.abort();
    }
  }

  function render() {
    if (!mounted) return;
    applyLocalizedTexts();
    syncControlsUI();
    renderReport();
  }

  function openDeepDecoderFromAuto() {
    if (!mounted) mount();
    const autoText = bridge.getAutoInput ? bridge.getAutoInput() : '';
    uiState.deepInput = autoText;
    const deepTa = document.getElementById('ddInputTa');
    if (deepTa) deepTa.value = autoText;
    render();
  }

  function reset() {
    abortDeepDecode();
    uiState.lastReport = null;
    mounted = false;
    const root = typeof document !== 'undefined' ? document.getElementById('deepDecoderRoot') : null;
    if (root) root.replaceChildren();
  }

  function mount() {
    if (typeof document === 'undefined') return;
    const root = document.getElementById('deepDecoderRoot');
    if (!root) return;
    if (mounted) {
      render();
      return;
    }
    mounted = true;
    loadSavedConfig();
    root.replaceChildren(buildSkeletonDom());

    document.querySelectorAll('[data-dd-provider]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextProv = btn.dataset.ddProvider === 'openai' ? 'openai' : 'gemini';
        if (uiState.provider !== nextProv) {
          uiState.provider = nextProv;
          if (nextProv === 'gemini') {
            if (!MODEL_SUGGESTIONS.gemini.includes(uiState.model)) {
              uiState.model = MODEL_SUGGESTIONS.gemini[0];
            }
          } else {
            const preset = OPENAI_PRESETS[uiState.openaiPreset] || OPENAI_PRESETS.openai;
            if (!uiState.baseUrl) uiState.baseUrl = preset.baseUrl;
            if (MODEL_SUGGESTIONS.gemini.includes(uiState.model)) {
              uiState.model = preset.defaultModel;
            }
          }
          saveConfig();
          syncControlsUI();
        }
      });
    });

    document.querySelectorAll('#ddOpenAiPresetWrap [data-dd-preset]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const key = chip.dataset.ddPreset;
        const preset = OPENAI_PRESETS[key];
        if (!preset) return;
        uiState.openaiPreset = key;
        uiState.baseUrl = preset.baseUrl;
        uiState.model = preset.defaultModel;
        saveConfig();
        syncControlsUI();
      });
    });

    document.getElementById('ddBaseUrlInput')?.addEventListener('input', (e) => {
      uiState.baseUrl = e.target.value;
      saveConfig();
    });

    document.getElementById('ddModelInput')?.addEventListener('input', (e) => {
      uiState.model = e.target.value;
      saveConfig();
    });

    document.getElementById('ddApiKeyInput')?.addEventListener('input', (e) => {
      uiState.apiKey = e.target.value;
      saveConfig();
    });

    document.getElementById('ddToggleKeyVisBtn')?.addEventListener('click', () => {
      uiState.showKey = !uiState.showKey;
      syncControlsUI();
    });

    document.querySelectorAll('[data-dd-key-store]').forEach((btn) => {
      btn.addEventListener('click', () => {
        uiState.keyStorage = btn.dataset.ddKeyStore === 'local' ? 'local' : 'session';
        saveConfig();
        syncControlsUI();
      });
    });

    const deepTa = document.getElementById('ddInputTa');
    if (deepTa) {
      deepTa.value = uiState.deepInput;
      deepTa.addEventListener('input', (e) => {
        uiState.deepInput = e.target.value;
      });
    }

    const ctxTa = document.getElementById('ddContextInput');
    if (ctxTa) {
      ctxTa.value = uiState.context;
      ctxTa.addEventListener('input', (e) => {
        uiState.context = e.target.value;
      });
    }

    document.getElementById('ddFromAutoBtn')?.addEventListener('click', () => {
      const txt = bridge.getAutoInput ? bridge.getAutoInput() : '';
      if (!txt) {
        if (bridge.showToast) bridge.showToast(lt(getLang(), 'autoEmpty'), 'warn');
        return;
      }
      uiState.deepInput = txt;
      if (deepTa) deepTa.value = txt;
      syncControlsUI();
      if (bridge.showToast) bridge.showToast(lt(getLang(), 'pulledAuto'), 'ok');
    });

    document.getElementById('ddPasteBtn')?.addEventListener('click', async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.readText) {
          const clip = await navigator.clipboard.readText();
          if (clip) {
            uiState.deepInput = clip;
            if (deepTa) deepTa.value = clip;
            if (bridge.showToast) bridge.showToast(bridge.t('pastedChars', clip.length), 'ok');
          }
        }
      } catch (_) {
        if (bridge.showToast) bridge.showToast(bridge.t('pasteManualHint'), 'warn');
      }
    });

    document.getElementById('ddClearBtn')?.addEventListener('click', () => {
      uiState.deepInput = '';
      if (deepTa) deepTa.value = '';
    });

    document.getElementById('ddReadTargetBtn')?.addEventListener('click', () => {
      if (uiState.makeItRight) return;
      uiState.readTargetAim = !uiState.readTargetAim;
      syncControlsUI();
    });

    document.getElementById('ddMakeItRightBtn')?.addEventListener('click', () => {
      uiState.makeItRight = !uiState.makeItRight;
      syncControlsUI();
    });

    document.getElementById('ddRunBtn')?.addEventListener('click', startDeepDecode);
    document.getElementById('ddStopBtn')?.addEventListener('click', abortDeepDecode);

    document.getElementById('ddCopyMdBtn')?.addEventListener('click', () => {
      if (!uiState.lastReport) return;
      const md = formatReportMarkdown(uiState.lastReport, getLang());
      if (bridge.copyText) bridge.copyText(md, lt(getLang(), 'copiedMd'));
    });

    document.getElementById('ddDownloadMdBtn')?.addEventListener('click', () => {
      if (!uiState.lastReport) return;
      const md = formatReportMarkdown(uiState.lastReport, getLang());
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vyyxcrypt-report-${stamp}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      if (bridge.showToast) bridge.showToast(lt(getLang(), 'downloadedMd'), 'ok');
    });

    document.getElementById('ddPrintPdfBtn')?.addEventListener('click', () => {
      if (!uiState.lastReport) return;
      document.querySelectorAll('#ddReportPrintArea details.ai-tool-log-card').forEach((d) => {
        d.open = true;
      });
      window.print();
    });

    render();
  }

  return {
    mount,
    render,
    reset,
    abort: abortDeepDecode,
    openDeepDecoderFromAuto,
  };
}
