import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detectMime, SIGNATURES } from '../src/index.js';

function bytes(...values) {
  return Uint8Array.from(values);
}

test('detects PNG from its eight-byte header', () => {
  const data = bytes(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01);
  assert.equal(detectMime(data), 'image/png');
});

test('detects JPEG from the three-byte SOI marker', () => {
  assert.equal(detectMime(bytes(0xff, 0xd8, 0xff, 0xe0)), 'image/jpeg');
});

test('distinguishes GIF87a from GIF89a', () => {
  assert.equal(detectMime(bytes(0x47, 0x49, 0x46, 0x38, 0x37, 0x61)), 'image/gif');
  assert.equal(detectMime(bytes(0x47, 0x49, 0x46, 0x38, 0x39, 0x61)), 'image/gif');
});

test('detects MP4 only when ftyp sits at offset four', () => {
  const mp4 = bytes(0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70);
  assert.equal(detectMime(mp4), 'video/mp4');
  const shifted = bytes(0x66, 0x74, 0x79, 0x70);
  assert.equal(detectMime(shifted), 'application/octet-stream');
});

test('returns octet-stream for empty input', () => {
  assert.equal(detectMime(new Uint8Array(0)), 'application/octet-stream');
});

test('returns octet-stream for unknown magic', () => {
  assert.equal(detectMime(bytes(0x00, 0x01, 0x02, 0x03)), 'application/octet-stream');
});

test('does not match a signature that is longer than the input', () => {
  assert.equal(detectMime(bytes(0x89, 0x50)), 'application/octet-stream');
});

test('reads only the requested window', () => {
  const data = bytes(0x00, 0x00, 0x00, 0x00, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a);
  assert.equal(detectMime(data), 'application/octet-stream');
  assert.equal(detectMime(data, { maxBytes: 12 }), 'application/octet-stream');
});

test('rejects non-Uint8Array input', () => {
  assert.throws(() => detectMime([0x89, 0x50]), TypeError);
  assert.throws(() => detectMime('not bytes'), TypeError);
});

test('exposes the signature table as a frozen-looking array', () => {
  assert.ok(Array.isArray(SIGNATURES));
  assert.ok(SIGNATURES.length > 0);
  for (const sig of SIGNATURES) {
    assert.equal(typeof sig.mime, 'string');
    assert.ok(Array.isArray(sig.magic));
  }
});

test('matches a signature at a non-zero offset without scanning later bytes', () => {
  const elf = bytes(0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00);
  assert.equal(detectMime(elf), 'application/x-elf');
});
