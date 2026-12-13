// VyyxCrypt Official Plugin #1: EXIF & Media Forensics
// 100% offline pure JS (DataView / Uint8Array, zero external dependencies, strict bounds checks).

export const PLUGIN_META = {
  id: 'exif-forensics',
  version: '1.0.0',
  tabId: 'exif',
  tabLabel: 'EXIF',
};

const textDecoderUtf8 = new TextDecoder('utf-8', { fatal: false });
const textDecoderLatin1 = new TextDecoder('latin1');

const IFD0_TAGS = {
  0x010e: 'ImageDescription',
  0x010f: 'Make',
  0x0110: 'Model',
  0x0112: 'Orientation',
  0x0131: 'Software',
  0x0132: 'DateTime',
  0x013b: 'Artist',
  0x8298: 'Copyright',
  0x8769: 'ExifIFDPointer',
  0x8825: 'GPSInfoIFDPointer',
  0x9c9b: 'XPTitle',
  0x9c9c: 'XPComment',
  0x9c9d: 'XPAuthor',
  0x9c9e: 'XPKeywords',
  0x9c9f: 'XPSubject',
};

const EXIF_TAGS = {
  0x829a: 'ExposureTime',
  0x829d: 'FNumber',
  0x8827: 'ISO',
  0x9003: 'DateTimeOriginal',
  0x9004: 'CreateDate',
  0x9286: 'UserComment',
  0xa002: 'ExifImageWidth',
  0xa003: 'ExifImageHeight',
  0xa431: 'BodySerialNumber',
  0xa434: 'LensModel',
};

const GPS_TAGS = {
  0x0001: 'GPSLatitudeRef',
  0x0002: 'GPSLatitude',
  0x0003: 'GPSLongitudeRef',
  0x0004: 'GPSLongitude',
  0x0005: 'GPSAltitudeRef',
  0x0006: 'GPSAltitude',
};

function trimNulls(str) {
  return String(str || '').replace(/\0+$/g, '').trim();
}

function decodeUtf16(bytes, le = true) {
  const len = bytes.length - (bytes.length % 2);
  let out = '';
  for (let i = 0; i < len; i += 2) {
    const code = le
      ? (bytes[i] | (bytes[i + 1] << 8))
      : ((bytes[i] << 8) | bytes[i + 1]);
    if (code === 0) break;
    out += String.fromCharCode(code);
  }
  return out.trim();
}

function decodeUserComment(bytes, le = true) {
  if (bytes.length < 8) return trimNulls(textDecoderUtf8.decode(bytes));
  const prefix = textDecoderLatin1.decode(bytes.subarray(0, 8));
  const payload = bytes.subarray(8);
  if (prefix.startsWith('ASCII')) {
    return trimNulls(textDecoderUtf8.decode(payload));
  }
  if (prefix.startsWith('UNICODE')) {
    return decodeUtf16(payload, le);
  }
  return trimNulls(textDecoderUtf8.decode(bytes));
}

function bytesToHexPreview(bytes, maxLen = 64) {
  const slice = bytes.subarray(0, Math.min(bytes.length, maxLen));
  let hex = '';
  for (let i = 0; i < slice.length; i++) {
    hex += slice[i].toString(16).padStart(2, '0');
  }
  return bytes.length > maxLen ? `${hex}...` : hex;
}

function isMostlyPrintableText(bytes) {
  if (!bytes || bytes.length === 0) return false;
  let printable = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d || b >= 0x80) {
      printable++;
    }
  }
  return printable / bytes.length >= 0.80;
}

async function inflateZlibBytes(compressed) {
  if (typeof DecompressionStream !== 'function' || !compressed || compressed.length === 0) {
    return null;
  }
  for (const algo of ['deflate', 'deflate-raw']) {
    try {
      const ds = new DecompressionStream(algo);
      const writer = ds.writable.getWriter();
      const writePromise = writer.write(compressed).then(() => writer.close());
      const reader = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      const MAX_INFLATED = 2 * 1024 * 1024;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.length > 0) {
          total += value.length;
          if (total > MAX_INFLATED) {
            await reader.cancel().catch(() => {});
            return null;
          }
          chunks.push(value);
        }
      }
      await writePromise.catch(() => {});
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.length;
      }
      return out;
    } catch (_) {
      // Fallback safely to next algorithm or raw hex preview
    }
  }
  return null;
}

function readTiffValue(view, tiffStart, tiffEnd, entryOffset, le) {
  if (entryOffset < tiffStart || entryOffset + 12 > tiffEnd) return null;
  const type = view.getUint16(entryOffset + 2, le);
  const count = view.getUint32(entryOffset + 4, le);
  const typeSizes = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
  const unitSize = typeSizes[type];
  if (!unitSize || count === 0 || count > 65536) return null;

  const byteLen = unitSize * count;
  const valOffset =
    byteLen <= 4
      ? entryOffset + 8
      : tiffStart + view.getUint32(entryOffset + 8, le);

  if (valOffset < tiffStart || valOffset + byteLen > tiffEnd) return null;

  const bytes = new Uint8Array(view.buffer, view.byteOffset + valOffset, byteLen);

  if (type === 2) {
    return trimNulls(textDecoderUtf8.decode(bytes));
  }
  if (type === 1 || type === 7) {
    return bytes;
  }
  if (type === 3) {
    if (count === 1) return view.getUint16(valOffset, le);
    const arr = [];
    for (let i = 0; i < Math.min(count, 16); i++) {
      arr.push(view.getUint16(valOffset + i * 2, le));
    }
    return arr;
  }
  if (type === 4) {
    if (count === 1) return view.getUint32(valOffset, le);
    const arr = [];
    for (let i = 0; i < Math.min(count, 16); i++) {
      arr.push(view.getUint32(valOffset + i * 4, le));
    }
    return arr;
  }
  if (type === 5) {
    const arr = [];
    for (let i = 0; i < Math.min(count, 8); i++) {
      const num = view.getUint32(valOffset + i * 8, le);
      const den = view.getUint32(valOffset + i * 8 + 4, le);
      arr.push(den ? num / den : 0);
    }
    return count === 1 ? arr[0] : arr;
  }
  if (type === 9) {
    return view.getInt32(valOffset, le);
  }
  if (type === 10) {
    const arr = [];
    for (let i = 0; i < Math.min(count, 8); i++) {
      const num = view.getInt32(valOffset + i * 8, le);
      const den = view.getInt32(valOffset + i * 8 + 4, le);
      arr.push(den ? num / den : 0);
    }
    return count === 1 ? arr[0] : arr;
  }
  return null;
}

function parseIfd(view, tiffStart, tiffEnd, ifdRelOffset, le, tagMap) {
  if (!Number.isFinite(ifdRelOffset) || ifdRelOffset < 0) return {};
  const ifdOffset = tiffStart + ifdRelOffset;
  if (ifdOffset < tiffStart || ifdOffset + 2 > tiffEnd) return {};
  const count = view.getUint16(ifdOffset, le);
  const maxEntries = Math.min(count, 256);
  const out = {};
  for (let i = 0; i < maxEntries; i++) {
    const entryOffset = ifdOffset + 2 + i * 12;
    if (entryOffset + 12 > tiffEnd) break;
    const tag = view.getUint16(entryOffset, le);
    const name = tagMap[tag];
    if (!name) continue;
    const val = readTiffValue(view, tiffStart, tiffEnd, entryOffset, le);
    if (val !== null) {
      out[name] = val;
    }
  }
  return out;
}

function dmsToDecimal(dms, ref) {
  if (!Array.isArray(dms) || dms.length < 3) return null;
  let dec = dms[0] + dms[1] / 60 + dms[2] / 3600;
  if (ref === 'S' || ref === 'W') dec = -dec;
  return Number.isFinite(dec) ? dec.toFixed(6) : null;
}

function parseExifSegment(view, start, length, fields) {
  const end = Math.min(start + length, view.byteLength);
  if (start < 0 || end - start < 14) return;
  const header = textDecoderLatin1.decode(
    new Uint8Array(view.buffer, view.byteOffset + start, 6)
  );
  if (header !== 'Exif\0\0') return;

  const tiffStart = start + 6;
  if (tiffStart + 8 > end) return;
  const byteOrder = view.getUint16(tiffStart, false);
  const le = byteOrder === 0x4949;
  if (!le && byteOrder !== 0x4d4d) return;
  if (view.getUint16(tiffStart + 2, le) !== 0x002a) return;

  const ifd0Offset = view.getUint32(tiffStart + 4, le);
  const ifd0 = parseIfd(view, tiffStart, end, ifd0Offset, le, IFD0_TAGS);

  for (const [k, v] of Object.entries(ifd0)) {
    if (k === 'ExifIFDPointer' || k === 'GPSInfoIFDPointer') continue;
    if (k.startsWith('XP') && v instanceof Uint8Array) {
      const str = decodeUtf16(v, true);
      if (str) fields.push({ group: 'EXIF', key: k, value: str, rawText: str });
    } else if (typeof v === 'string' && v) {
      fields.push({ group: 'EXIF', key: k, value: v, rawText: v });
    } else if (typeof v === 'number') {
      fields.push({ group: 'EXIF', key: k, value: String(v), rawText: String(v) });
    }
  }

  if (typeof ifd0.ExifIFDPointer === 'number') {
    const exif = parseIfd(view, tiffStart, end, ifd0.ExifIFDPointer, le, EXIF_TAGS);
    for (const [k, v] of Object.entries(exif)) {
      if (k === 'UserComment' && v instanceof Uint8Array) {
        const str = decodeUserComment(v, le);
        if (str) fields.push({ group: 'EXIF', key: k, value: str, rawText: str });
      } else if (typeof v === 'string' && v) {
        fields.push({ group: 'EXIF', key: k, value: v, rawText: v });
      } else if (typeof v === 'number') {
        const formatted = k === 'FNumber' ? `f/${v.toFixed(1)}` : String(v);
        fields.push({ group: 'EXIF', key: k, value: formatted, rawText: formatted });
      }
    }
  }

  if (typeof ifd0.GPSInfoIFDPointer === 'number') {
    const gps = parseIfd(view, tiffStart, end, ifd0.GPSInfoIFDPointer, le, GPS_TAGS);
    const lat = dmsToDecimal(gps.GPSLatitude, gps.GPSLatitudeRef);
    const lon = dmsToDecimal(gps.GPSLongitude, gps.GPSLongitudeRef);
    if (lat && lon) {
      const coords = `${lat}, ${lon}`;
      fields.push({ group: 'GPS', key: 'Coordinates', value: coords, rawText: coords });
    }
    if (typeof gps.GPSAltitude === 'number' && Number.isFinite(gps.GPSAltitude)) {
      const altRef = gps.GPSAltitudeRef instanceof Uint8Array ? gps.GPSAltitudeRef[0] : gps.GPSAltitudeRef;
      const signedAlt = altRef === 1 ? -gps.GPSAltitude : gps.GPSAltitude;
      const alt = `${signedAlt.toFixed(1)} m`;
      fields.push({ group: 'GPS', key: 'Altitude', value: alt, rawText: alt });
    }
  }
}

function pushTrailingField(trailingBytes, fields, label) {
  if (!trailingBytes || trailingBytes.length === 0) return;
  const printable = isMostlyPrintableText(trailingBytes);
  const textVal = printable
    ? trimNulls(textDecoderUtf8.decode(trailingBytes))
    : bytesToHexPreview(trailingBytes, 64);
  const maxRawHex = Math.min(trailingBytes.length, 65536);
  fields.push({
    group: 'EOF',
    key: `${label} (${trailingBytes.length} B)`,
    value: textVal,
    rawText: printable ? textVal : bytesToHexPreview(trailingBytes, maxRawHex),
  });
}

function parseJpeg(bytes, view, result) {
  result.format = 'JPEG';
  let offset = 2;
  let eoiEnd = -1;

  while (offset + 2 <= bytes.length) {
    if (bytes[offset] !== 0xff) {
      offset++;
      continue;
    }
    while (offset < bytes.length && bytes[offset] === 0xff) offset++;
    if (offset >= bytes.length) break;
    const marker = bytes[offset++];

    if (marker === 0xd9) {
      eoiEnd = offset;
      break;
    }
    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      continue;
    }
    if (offset + 2 > bytes.length) break;
    const segLen = view.getUint16(offset, false);
    if (segLen < 2 || offset + segLen > bytes.length) break;
    const segDataStart = offset + 2;
    const segDataLen = segLen - 2;

    if (marker === 0xe1) {
      const prefix = textDecoderLatin1.decode(
        bytes.subarray(segDataStart, Math.min(segDataStart + 29, segDataStart + segDataLen))
      );
      if (prefix.startsWith('Exif\0\0')) {
        parseExifSegment(view, segDataStart, segDataLen, result.fields);
      } else if (prefix.startsWith('http://ns.adobe.com/xap/1.0/\0') && segDataLen > 29) {
        const xmpBytes = bytes.subarray(segDataStart + 29, segDataStart + segDataLen);
        const xmpText = trimNulls(textDecoderUtf8.decode(xmpBytes));
        if (xmpText) {
          result.fields.push({ group: 'XMP', key: 'XMP Packet', value: xmpText, rawText: xmpText });
        }
      }
    } else if (marker === 0xfe) {
      const comBytes = bytes.subarray(segDataStart, segDataStart + segDataLen);
      const comText = trimNulls(textDecoderUtf8.decode(comBytes));
      if (comText) {
        result.fields.push({ group: 'COM', key: 'JPEG Comment', value: comText, rawText: comText });
      }
    } else if (
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf)
    ) {
      if (segDataLen >= 5) {
        result.height = view.getUint16(segDataStart + 1, false);
        result.width = view.getUint16(segDataStart + 3, false);
      }
    } else if (marker === 0xda) {
      offset += segLen;
      while (offset + 1 < bytes.length) {
        if (bytes[offset] === 0xff) {
          const next = bytes[offset + 1];
          if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
            offset += 2;
            continue;
          }
          if (next === 0xd9) {
            eoiEnd = offset + 2;
            break;
          }
          if (next === 0xff) {
            offset++;
            continue;
          }
        }
        offset++;
      }
      break;
    }

    offset += segLen;
  }

  if (eoiEnd > 0 && eoiEnd < bytes.length) {
    const trailing = bytes.subarray(eoiEnd);
    result.trailingBytes = trailing.length;
    pushTrailingField(trailing, result.fields, 'Trailing after FFD9');
  }
}

async function parsePng(bytes, view, result) {
  result.format = 'PNG';
  let offset = 8;
  let iendEnd = -1;

  while (offset + 12 <= bytes.length) {
    const length = view.getUint32(offset, false);
    const type = textDecoderLatin1.decode(bytes.subarray(offset + 4, offset + 8));
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const chunkEnd = dataEnd + 4;
    if (length > bytes.length || dataEnd > bytes.length || chunkEnd > bytes.length) break;

    if (type === 'IHDR' && length >= 8) {
      result.width = view.getUint32(dataStart, false);
      result.height = view.getUint32(dataStart + 4, false);
    } else if (type === 'tEXt') {
      const chunk = bytes.subarray(dataStart, dataEnd);
      const nul = chunk.indexOf(0);
      if (nul > 0) {
        const key = textDecoderLatin1.decode(chunk.subarray(0, nul));
        const val = trimNulls(textDecoderUtf8.decode(chunk.subarray(nul + 1)));
        if (val) result.fields.push({ group: 'PNG tEXt', key, value: val, rawText: val });
      }
    } else if (type === 'zTXt') {
      const chunk = bytes.subarray(dataStart, dataEnd);
      const nul = chunk.indexOf(0);
      if (nul > 0 && nul + 2 <= chunk.length) {
        const key = textDecoderLatin1.decode(chunk.subarray(0, nul));
        const compressed = chunk.subarray(nul + 2);
        const inflated = await inflateZlibBytes(compressed);
        if (inflated) {
          const val = trimNulls(textDecoderUtf8.decode(inflated));
          if (val) result.fields.push({ group: 'PNG zTXt', key, value: val, rawText: val });
        } else {
          const hex = bytesToHexPreview(compressed, 48);
          result.fields.push({
            group: 'PNG zTXt',
            key,
            value: `[zlib ${compressed.length} B] ${hex}`,
            rawText: hex,
          });
        }
      }
    } else if (type === 'iTXt') {
      const chunk = bytes.subarray(dataStart, dataEnd);
      const nul1 = chunk.indexOf(0);
      if (nul1 > 0 && nul1 + 3 <= chunk.length) {
        const key = textDecoderLatin1.decode(chunk.subarray(0, nul1));
        const compFlag = chunk[nul1 + 1];
        const nul2 = chunk.indexOf(0, nul1 + 3);
        const nul3 = nul2 >= 0 ? chunk.indexOf(0, nul2 + 1) : -1;
        if (nul3 >= 0) {
          const payload = chunk.subarray(nul3 + 1);
          let val = '';
          if (compFlag === 1) {
            const inflated = await inflateZlibBytes(payload);
            val = inflated
              ? trimNulls(textDecoderUtf8.decode(inflated))
              : `[zlib ${payload.length} B] ${bytesToHexPreview(payload, 48)}`;
          } else {
            val = trimNulls(textDecoderUtf8.decode(payload));
          }
          if (val) {
            const grp = key === 'XML:com.adobe.xmp' ? 'XMP' : 'PNG iTXt';
            result.fields.push({ group: grp, key, value: val, rawText: val });
          }
        }
      }
    } else if (type === 'IEND') {
      iendEnd = chunkEnd;
      break;
    }

    offset = chunkEnd;
  }

  if (iendEnd > 0 && iendEnd < bytes.length) {
    const trailing = bytes.subarray(iendEnd);
    result.trailingBytes = trailing.length;
    pushTrailingField(trailing, result.fields, 'Trailing after IEND');
  }
}

function parseWebpDimensions(bytes, view, result) {
  result.format = 'WebP';
  if (bytes.length < 30) return;
  const chunk = textDecoderLatin1.decode(bytes.subarray(12, 16));
  if (chunk === 'VP8X' && bytes.length >= 30) {
    result.width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
    result.height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
  } else if (chunk === 'VP8 ' && bytes.length >= 30) {
    result.width = view.getUint16(26, true) & 0x3fff;
    result.height = view.getUint16(28, true) & 0x3fff;
  } else if (chunk === 'VP8L' && bytes.length >= 25 && bytes[20] === 0x2f) {
    const bits = view.getUint32(21, true);
    result.width = (bits & 0x3fff) + 1;
    result.height = ((bits >> 14) & 0x3fff) + 1;
  }
}

export async function parseImageMetadata(inputBytes) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes || []);
  const result = {
    format: 'Unknown',
    width: null,
    height: null,
    byteLength: bytes.length,
    trailingBytes: 0,
    fields: [],
  };

  if (bytes.length < 4) return result;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    parseJpeg(bytes, view, result);
  } else if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    await parsePng(bytes, view, result);
  } else if (
    bytes.length >= 10 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46
  ) {
    result.format = 'GIF';
    result.width = view.getUint16(6, true);
    result.height = view.getUint16(8, true);
  } else if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    parseWebpDimensions(bytes, view, result);
  }

  return result;
}

function formatByteSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB (${bytes} B)`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB (${bytes} B)`;
}

export function createExifPluginController(host) {
  let lastResult = null;
  let bound = false;

  function renderEmptyState(container, msg) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = msg;
    container.replaceChildren(empty);
  }

  function render() {
    const basicStrip = document.getElementById('exifBasicStrip');
    const listEl = document.getElementById('exifFieldsList');
    const countEl = document.getElementById('exifFieldCount');
    if (!basicStrip || !listEl || !countEl) return;

    if (!lastResult) {
      basicStrip.hidden = true;
      countEl.textContent = '0';
      renderEmptyState(listEl, host.t('empty'));
      return;
    }

    basicStrip.hidden = false;
    const fmtEl = document.getElementById('exifBasicFormat');
    const dimsEl = document.getElementById('exifBasicDims');
    const sizeEl = document.getElementById('exifBasicSize');
    if (fmtEl) fmtEl.textContent = lastResult.format;
    if (dimsEl) {
      dimsEl.textContent =
        lastResult.width && lastResult.height ? `${lastResult.width} x ${lastResult.height}` : '-';
    }
    if (sizeEl) sizeEl.textContent = formatByteSize(lastResult.byteLength);

    const fields = lastResult.fields || [];
    countEl.textContent = String(fields.length);

    if (fields.length === 0) {
      renderEmptyState(listEl, host.t('exifNoFields'));
      return;
    }

    const frag = document.createDocumentFragment();
    for (const field of fields) {
      const card = document.createElement('div');
      card.className = 'exif-field-card' + (field.group === 'EOF' ? ' eof-hit' : '');
      const payload = field.rawText !== undefined ? field.rawText : field.value;

      const head = document.createElement('div');
      head.className = 'exif-field-head';

      const keyWrap = document.createElement('div');
      keyWrap.className = 'exif-field-key';
      const grpBadge = document.createElement('span');
      grpBadge.className = 'exif-group-badge';
      grpBadge.textContent = String(field.group || '');
      const keySpan = document.createElement('span');
      keySpan.textContent = String(field.key || '');
      keyWrap.append(grpBadge, keySpan);

      const btnRow = document.createElement('div');
      btnRow.className = 'btn-row';

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-xs act-exif-copy';
      copyBtn.textContent = 'Copy';
      copyBtn.addEventListener('click', () => {
        host.copyText(payload, host.t('copiedChars', String(payload).length));
      });

      const autoBtn = document.createElement('button');
      autoBtn.type = 'button';
      autoBtn.className = 'btn btn-xs primary act-exif-auto';
      autoBtn.textContent = host.t('exifSendAuto');
      autoBtn.addEventListener('click', () => {
        host.sendToAuto(String(payload));
      });

      btnRow.append(copyBtn, autoBtn);
      head.append(keyWrap, btnRow);

      const valDiv = document.createElement('div');
      valDiv.className = 'exif-field-val';
      valDiv.textContent = String(field.value ?? '');

      card.append(head, valDiv);
      frag.appendChild(card);
    }
    listEl.replaceChildren(frag);
  }

  async function parseBytes(buf) {
    const notice = document.getElementById('exifNoticeBox');
    if (notice) notice.hidden = true;
    try {
      lastResult = await parseImageMetadata(buf);
      render();
    } catch (err) {
      lastResult = null;
      render();
      if (notice) {
        notice.textContent = err && err.message ? err.message : String(err);
        notice.hidden = false;
      }
    }
  }

  async function fetchFromUrl(rawUrl) {
    const notice = document.getElementById('exifNoticeBox');
    const url = String(rawUrl || '').trim();
    if (!url || !/^https?:\/\//i.test(url)) {
      host.showToast(host.t('exifInvalidUrl'), 'warn');
      return;
    }
    if (notice) {
      notice.textContent = host.t('exifFetching');
      notice.hidden = false;
    }
    try {
      const resp = await fetch(url, { mode: 'cors' });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const arr = new Uint8Array(await resp.arrayBuffer());
      await parseBytes(arr);
    } catch (_) {
      if (notice) {
        notice.textContent = host.t('exifCorsHint');
        notice.hidden = false;
      }
      host.showToast(host.t('exifCorsHint'), 'warn');
    }
  }

  function reset() {
    lastResult = null;
    const urlEl = document.getElementById('exifUrlInput');
    const fileEl = document.getElementById('exifFileInput');
    const notice = document.getElementById('exifNoticeBox');
    if (urlEl) urlEl.value = '';
    if (fileEl) fileEl.value = '';
    if (notice) notice.hidden = true;
    render();
  }

  function mount() {
    if (bound) {
      render();
      return;
    }
    bound = true;

    const exifDrop = document.getElementById('exifDropzone');
    const exifFileInput = document.getElementById('exifFileInput');
    const exifFetchBtn = document.getElementById('exifFetchBtn');
    const exifUrlInput = document.getElementById('exifUrlInput');
    const exifClearBtn = document.getElementById('exifClearBtn');

    if (exifDrop && exifFileInput) {
      exifDrop.addEventListener('click', () => exifFileInput.click());
      exifDrop.addEventListener('dragover', (e) => {
        e.preventDefault();
        exifDrop.classList.add('dragover');
      });
      exifDrop.addEventListener('dragleave', () => exifDrop.classList.remove('dragover'));
      exifDrop.addEventListener('drop', async (e) => {
        e.preventDefault();
        exifDrop.classList.remove('dragover');
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (file) {
          const buf = new Uint8Array(await file.arrayBuffer());
          await parseBytes(buf);
        }
      });
      exifFileInput.addEventListener('change', async (e) => {
        const file = e.target.files && e.target.files[0];
        if (file) {
          const buf = new Uint8Array(await file.arrayBuffer());
          await parseBytes(buf);
        }
      });
    }

    if (exifFetchBtn && exifUrlInput) {
      exifFetchBtn.addEventListener('click', () => fetchFromUrl(exifUrlInput.value));
      exifUrlInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          fetchFromUrl(e.target.value);
        }
      });
    }

    if (exifClearBtn) {
      exifClearBtn.addEventListener('click', reset);
    }

    render();
  }

  return { mount, render, reset, parseBytes, fetchFromUrl };
}
