/**
 * Public entry point for file-mime-ts.
 *
 * The detector is synchronous and works on bytes the caller already has. That
 * keeps the library usable from browsers, workers, and Node without pulling in
 * a filesystem dependency, which would otherwise be the only reason to require
 * a platform.
 */

import { detectMime, SIGNATURES } from './core.js';

export { detectMime, SIGNATURES };
