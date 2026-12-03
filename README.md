# file-mime-ts

Detects a file's MIME type from its magic-number header bytes using a built-in signature table.

```js
import { detectMime } from './src/index.js';

const png = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
console.log(detectMime(png)); // 'image/png'

const unknown = Uint8Array.from([0x00, 0x01, 0x02]);
console.log(detectMime(unknown)); // 'application/octet-stream'
```

The exported API is exactly two names: `detectMime(bytes, options?)` and `SIGNATURES`.
`detectMime` takes a `Uint8Array` and returns a MIME type string. It throws a `TypeError`
for anything else. `options.maxBytes` limits how many leading bytes are inspected and
defaults to 32. `SIGNATURES` is the ordered table the detector walks.

## Why this exists

The common alternative is to install a large file-type package that carries hundreds of
signatures and a full byte-pattern engine. Most callers only need the dozen or so formats
that appear in web uploads and archives. This library keeps that small set inline, reads at
most 32 bytes, and returns `application/octet-stream` when nothing matches. The trade-off is
explicit: fewer formats are recognised, but there are zero dependencies and no filesystem
access, so the same code runs in Node, browsers, and workers.

## The awkward edge

Signatures are checked in table order, so overlapping prefixes resolve to the first match.
For example, a ZIP local file header starts with `PK\x03\x04`, and an empty ZIP is also a
valid ZIP, so anything starting with those bytes is reported as `application/zip` even if a
more specific container format is layered on top. If you need container-aware detection,
that is outside the scope of a header sniffer.
