
import init, {
  version,
  capabilities,
  decode_bytes,
  encode_bytes,
  run_recipe_bytes,
  load_pack_bytes,
  pack_info,
  unload_pack,
  WasmDeepSession,
} from './pkg/vyyxcrypt_wasm.js';

let wasmReady = false;
let initPromise = null;

let activeDeepSession = null;
let activeDeepSessionId = null;
let activeDeepTimer = null;

async function ensureInit() {
  if (wasmReady) return;
  if (!initPromise) {
    initPromise = init('./pkg/vyyxcrypt_wasm_bg.wasm').then(() => {
      wasmReady = true;
    });
  }
  await initPromise;
}

function disposeDeepSessionOnce(sess) {
  if (!sess || sess._vxcDisposed) return;
  sess._vxcDisposed = true;
  if (sess.__wbg_ptr !== 0) {
    try {
      sess.free();
    } catch (_) {
      // Already disposed WASM handle
    }
  }
}

function freeActiveDeepSession() {
  if (activeDeepTimer !== null) {
    clearTimeout(activeDeepTimer);
    activeDeepTimer = null;
  }
  const sess = activeDeepSession;
  activeDeepSession = null;
  activeDeepSessionId = null;
  disposeDeepSessionOnce(sess);
}

function scheduleDeepLayerTick(sessionId) {
  if (activeDeepTimer !== null) {
    clearTimeout(activeDeepTimer);
    activeDeepTimer = null;
  }
  activeDeepTimer = setTimeout(() => {
    activeDeepTimer = null;
    if (!activeDeepSession || activeDeepSessionId !== sessionId) {
      return;
    }
    try {
      const tLayer = performance.now();
      const rawSnap = activeDeepSession.step_layer();
      const snap = JSON.parse(rawSnap);
      const wallMs = Number((performance.now() - tLayer).toFixed(3));
      if (!snap.elapsed_ms || snap.elapsed_ms <= 0) {
        snap.elapsed_ms = wallMs;
      } else {
        snap.layer_wall_ms = wallMs;
      }

      self.postMessage({
        event: 'deep_layer',
        sessionId,
        data: snap,
      });

      if (!activeDeepSession || activeDeepSessionId !== sessionId) {
        return;
      }

      if (snap.done || activeDeepSession.is_done()) {
        const finalResp = JSON.parse(activeDeepSession.final_result_json());
        freeActiveDeepSession();
        self.postMessage({
          event: 'deep_done',
          sessionId,
          data: finalResp,
        });
      } else {
        scheduleDeepLayerTick(sessionId);
      }
    } catch (err) {
      freeActiveDeepSession();
      self.postMessage({
        event: 'deep_error',
        sessionId,
        error: err && err.message ? err.message : String(err),
      });
    }
  }, 0);
}

self.onmessage = async (event) => {
  const { reqId, action, payload } = event.data || {};
  try {
    await ensureInit();
    const t0 = performance.now();
    let rawJson = '{}';

    switch (action) {
      case 'init':
      case 'capabilities': {
        const ver = version();
        const caps = JSON.parse(capabilities());
        caps.version = ver;
        caps.elapsed_ms = Number((performance.now() - t0).toFixed(3));
        self.postMessage({ reqId, action, ok: true, data: caps });
        return;
      }

      case 'decode': {
        const bytes = payload.bytes instanceof Uint8Array
          ? payload.bytes
          : new Uint8Array(payload.bytes || []);
        const configStr = payload.config ? JSON.stringify(payload.config) : undefined;
        rawJson = decode_bytes(bytes, configStr);
        const parsed = JSON.parse(rawJson);
        parsed.elapsed_ms = Number((performance.now() - t0).toFixed(3));
        self.postMessage({ reqId, action, ok: true, data: parsed });
        return;
      }

      case 'encode': {
        const bytes = payload.bytes instanceof Uint8Array
          ? payload.bytes
          : new Uint8Array(payload.bytes || []);
        const opSpec = typeof payload.opSpec === 'string'
          ? payload.opSpec
          : JSON.stringify(payload.opSpec || { op: 'base64' });
        rawJson = encode_bytes(bytes, opSpec);
        const parsed = JSON.parse(rawJson);
        parsed.elapsed_ms = Number((performance.now() - t0).toFixed(3));
        self.postMessage({ reqId, action, ok: true, data: parsed });
        return;
      }

      case 'recipe': {
        const bytes = payload.bytes instanceof Uint8Array
          ? payload.bytes
          : new Uint8Array(payload.bytes || []);
        const recipeStr = typeof payload.recipe === 'string'
          ? payload.recipe
          : JSON.stringify(payload.recipe || { pipeline: [] });
        rawJson = run_recipe_bytes(bytes, recipeStr);
        const parsed = JSON.parse(rawJson);
        parsed.elapsed_ms = Number((performance.now() - t0).toFixed(3));
        self.postMessage({ reqId, action, ok: true, data: parsed });
        return;
      }

      case 'load_pack': {
        const packBytes = payload.packBytes instanceof Uint8Array
          ? payload.packBytes
          : new Uint8Array(payload.packBytes || []);
        rawJson = load_pack_bytes(packBytes);
        const parsed = JSON.parse(rawJson);
        parsed.elapsed_ms = Number((performance.now() - t0).toFixed(3));
        self.postMessage({ reqId, action, ok: true, data: parsed });
        return;
      }

      case 'pack_info': {
        const packId = payload && payload.packId ? String(payload.packId) : undefined;
        rawJson = pack_info(packId);
        const parsed = JSON.parse(rawJson);
        parsed.elapsed_ms = Number((performance.now() - t0).toFixed(3));
        self.postMessage({ reqId, action, ok: true, data: parsed });
        return;
      }

      case 'unload_pack': {
        rawJson = unload_pack(String(payload.packId || ''));
        const parsed = JSON.parse(rawJson);
        parsed.elapsed_ms = Number((performance.now() - t0).toFixed(3));
        self.postMessage({ reqId, action, ok: true, data: parsed });
        return;
      }

      case 'deep_start': {
        freeActiveDeepSession();
        const sessionId = String((payload && payload.sessionId) || `deep_${Date.now()}`);
        const bytes = payload.bytes instanceof Uint8Array
          ? payload.bytes
          : new Uint8Array(payload.bytes || []);
        const configStr = payload.config ? JSON.stringify(payload.config) : undefined;
        try {
          activeDeepSession = new WasmDeepSession(bytes, configStr);
          activeDeepSessionId = sessionId;
          self.postMessage({
            reqId,
            action,
            ok: true,
            data: {
              sessionId,
              started: true,
              elapsed_ms: Number((performance.now() - t0).toFixed(3)),
            },
          });
          scheduleDeepLayerTick(sessionId);
        } catch (err) {
          freeActiveDeepSession();
          throw err;
        }
        return;
      }

      case 'deep_cancel': {
        const cancelledId = activeDeepSessionId || (payload && payload.sessionId) || null;
        freeActiveDeepSession();
        if (cancelledId) {
          self.postMessage({ event: 'deep_cancelled', sessionId: cancelledId });
        }
        self.postMessage({
          reqId,
          action,
          ok: true,
          data: { cancelled: true, sessionId: cancelledId },
        });
        return;
      }

      default:
        throw new Error(`Unknown worker action: ${action}`);
    }
  } catch (err) {
    self.postMessage({
      reqId,
      action,
      ok: false,
      error: err && err.message ? err.message : String(err),
    });
  }
};
