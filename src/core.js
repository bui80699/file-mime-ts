/**
 * Magic-number based MIME detection.
 *
 * The detector deliberately reads only the first 32 bytes of a file. Every
 * signature in the built-in table fits in that window, so we avoid buffering
 * whole files for what is fundamentally a header inspection. Callers that need
 * to sniff a stream can hand us a small prefix and we will not ask for more.
 */

/**
 * @typedef {Object} Signature
 * @property {string} mime
 * @property {number[]} magic
 * @property {number} [offset]
 * @property {number} [mask]
 */

/** @type {Signature[]} */
const SIGNATURES = [
  { mime: 'image/png', magic: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { mime: 'image/jpeg', magic: [0xff, 0xd8, 0xff] },
  { mime: 'image/gif', magic: [0x47, 0x49, 0x46, 0x38, 0x37, 0x61] },
  { mime: 'image/gif', magic: [0x47, 0x49, 0x46, 0x38, 0x39, 0x61] },
  { mime: 'image/bmp', magic: [0x42, 0x4d] },
  { mime: 'image/webp', magic: [0x52, 0x49, 0x46, 0x46], offset: 0 },
  { mime: 'application/pdf', magic: [0x25, 0x50, 0x44, 0x46] },
  { mime: 'application/zip', magic: [0x50, 0x4b, 0x03, 0x04] },
  { mime: 'application/gzip', magic: [0x1f, 0x8b] },
  { mime: 'application/x-7z-compressed', magic: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
  { mime: 'audio/mpeg', magic: [0x49, 0x44, 0x33] },
  { mime: 'audio/ogg', magic: [0x4f, 0x67, 0x67, 0x53] },
  { mime: 'video/mp4', magic: [0x66, 0x74, 0x79, 0x70], offset: 4 },
  { mime: 'application/x-elf', magic: [0x7f, 0x45, 0x4c, 0x46] },
  { mime: 'application/x-msdownload', magic: [0x4d, 0x5a] },
  { mime: 'text/plain', magic: [0xef, 0xbb, 0xbf] },
  { mime: 'application/octet-stream', magic: [] },
];

/**
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @param {number} length
 * @returns {boolean}
 */
function hasEnoughBytes(bytes, offset, length) {
  return bytes.length >= offset + length;
}

/**
 * @param {Uint8Array} bytes
 * @param {Signature} sig
 * @returns {boolean}
 */
function matches(bytes, sig) {
  const offset = sig.offset ?? 0;
  if (!hasEnoughBytes(bytes, offset, sig.magic.length)) {
    return false;
  }
  for (let i = 0; i < sig.magic.length; i += 1) {
    if (bytes[offset + i] !== sig.magic[i]) {
      return false;
    }
  }
  return true;
}

/**
 * @typedef {Object} DetectOptions
 * @property {number} [maxBytes]
 */

/**
 * @param {Uint8Array} bytes
 * @param {DetectOptions} [options]
 * @returns {string}
 */
export function detectMime(bytes, options = {}) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('detectMime expects a Uint8Array');
  }
  const maxBytes = options.maxBytes ?? 32;
  const window = bytes.subarray(0, Math.min(bytes.length, maxBytes));
  for (const sig of SIGNATURES) {
    if (sig.magic.length === 0) {
      continue;
    }
    if (matches(window, sig)) {
      return sig.mime;
    }
  }
  return 'application/octet-stream';
}

export { SIGNATURES };
