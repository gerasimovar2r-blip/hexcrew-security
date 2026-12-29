// Finds a secret that a build wrote into its own files.
//
// Some build tools copy the value of a variable into the finished files (Vite writes VITE_API_KEY into
// dist/assets/index-*.js). Whoever can download these files can then read the key. This scanner gets the secrets that a
// build was given and the files that it made, and says which file holds which secret.
//
// It looks for the value in the forms in which a build may store it: as it is, each line of a value with several lines
// (a line of at least 8 characters), written for JSON, written for a web address, in base64 and base64url (also inside
// a longer base64 text), and in hex. A copy in the format gzip, Brotli or Zstandard is unpacked and searched too.
//
//   const scan = createSecretScanner([['API_KEY', value], ...], { chunk?, unpackMax? })
//   await scan.file(path, name?) -> null | { name, form }   name = the file's own name, when the path does not show it
//     form: 'plain' | 'json' | 'url' | 'base64' | 'base64url' | 'hex' | 'gzip' | 'brotli' | 'zstd'
//   scan.buffer(bytes) -> the same for bytes in memory    scan.short -> the secrets that are too short to look for
//
// A result names the secret and never holds its value, and nothing is written to a log.
//
// What it does not find: a value shorter than SCAN_MIN characters (it would match by chance in every large file), a
// value inside an archive of many files (zip, jar, 7z; a .tgz is unpacked and searched) or in another compressed format
// (such as xz), a value in a compressed file that lies inside another one (only the outer one is unpacked), a value in
// a Brotli copy whose name does not end in .br (a Brotli file has no first bytes by which it could be known), and a
// value that the build encrypted or split into parts.
// scan.file() fails, and the caller should not publish the file, when a copy unpacks to more than unpackMax bytes or
// when this version of Node.js cannot unpack its format. Bytes that only look compressed count as a plain file, and a
// damaged copy is searched only as far as Node.js can unpack it.
//
// A file is read in pieces. The end of each piece is put in front of the next one, so a value that is cut in two by the
// border between them is still found.
import fs from 'node:fs';
import zlib from 'node:zlib';

/** Values shorter than this are not looked for in build files (too many chance hits). */
export const SCAN_MIN = 6;
const CHUNK = 1024 * 1024;
/** The most bytes a compressed file may unpack to. */
export const UNPACK_MAX = 200 * 1024 * 1024;
/** The compressed files the scan unpacks: by their first bytes (`magic`) or their name; `open` = the decoder. */
const PACKED = [
  { form: 'gzip', magic: [0x1f, 0x8b], name: /\.(gz|tgz)$/i, open: () => zlib.createGunzip() },
  // needs Node.js 22.15 or newer; an older one cannot unpack it, and then file() fails
  { form: 'zstd', magic: [0x28, 0xb5, 0x2f, 0xfd], name: /\.zst$/i, open: () => /** @type {any} */ (zlib).createZstdDecompress?.() },
  { form: 'brotli', magic: null, name: /\.br$/i, open: () => zlib.createBrotliDecompress() },
];
/** The forms of a hit inside a compressed file. */
export const PACKED_FORMS = Object.freeze(PACKED.map((k) => k.form));
const urlSafe = (b) => b.replace(/\+/g, '-').replace(/\//g, '_');

/**
 * The byte strings a value can be stored as, each with its form: [{ form, bytes }], the plain ones first (what a
 * hit reports when one text has several), none shorter than SCAN_MIN.
 * @param {string} value
 */
export function secretNeedles(value) {
  const v = String(value ?? '');
  /** @type {Map<string, string>} text → form (the first form that names a text keeps it) */
  const out = new Map();
  const add = (text, form) => {
    if (text.length >= SCAN_MIN && !out.has(text)) out.set(text, form);
  };
  add(v, 'plain');
  for (const line of v.split(/\r?\n/)) if (line.trim().length >= 8) add(line.replace(/\r$/, ''), 'plain');
  add(JSON.stringify(v).slice(1, -1), 'json');
  const url = encodeURIComponent(v);
  add(url, 'url');
  add(url.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()), 'url');
  add(url.replace(/%20/g, '+'), 'url');
  const buf = Buffer.from(v, 'utf8');
  const b64 = buf.toString('base64');
  for (const b of [b64, b64.replace(/=+$/, '')]) {
    add(b, 'base64');
    add(urlSafe(b), 'base64url');
  }
  for (let k = 0; k < 3; k++) {
    // the value's bytes after k other bytes: the base64 groups that hold only its bytes are the same in any text
    const full = Buffer.concat([Buffer.alloc(k), buf]).toString('base64').replace(/=+$/, '');
    const end = (k + buf.length) % 3 === 0 ? full.length : Math.floor((k + buf.length) / 3) * 4;
    const core = full.slice(k ? 4 : 0, end);
    if (core.length >= 8) {
      add(core, 'base64');
      add(urlSafe(core), 'base64url');
    }
  }
  const hex = buf.toString('hex');
  add(hex, 'hex');
  add(hex.toUpperCase(), 'hex');
  return [...out].map(([text, form]) => ({ form, bytes: Buffer.from(text, 'utf8') }));
}

/**
 * A scanner for the secrets of one build. entries = [name, value][]: the values that the build was given.
 * unpackMax = the most bytes a compressed file may unpack to (UNPACK_MAX; tests pass less).
 * @param {[string, string][]} entries @param {{ chunk?: number, unpackMax?: number }} [o]
 */
export function createSecretScanner(entries, { chunk = CHUNK, unpackMax = UNPACK_MAX } = {}) {
  /** @type {{ name: string, form: string, bytes: Buffer }[]} */
  const needles = [];
  const short = [];
  const seen = new Set();
  for (const [name, value] of entries ?? []) {
    if (typeof value !== 'string' || !value) continue;
    if (value.length < SCAN_MIN) {
      if (!short.includes(name)) short.push(name);
      continue;
    }
    for (const n of secretNeedles(value)) {
      const key = n.bytes.toString('latin1');
      if (seen.has(key)) continue;
      seen.add(key);
      needles.push({ name, ...n });
    }
  }
  const longest = needles.reduce((m, n) => Math.max(m, n.bytes.length), 0);
  const step = Math.max(1024, Number(chunk) || CHUNK);

  /** The first needle in `buf` → { name, form } | null */
  function buffer(buf) {
    for (const n of needles) if (buf.indexOf(n.bytes) >= 0) return { name: n.name, form: n.form };
    return null;
  }

  /**
   * Scan a stream's bytes in order (the end of one chunk carried into the next) → { hit, head } once it ends or a needle
   * is found; head = its first bytes (the magic of a compressed file). More than `cap` bytes: rejects with `over`.
   * @param {any} src a readable stream @param {number} cap
   * @returns {Promise<{ hit: { name: string, form: string } | null, head: Buffer }>}
   */
  function scanStream(src, cap = Infinity) {
    return new Promise((resolve, reject) => {
      let carry = Buffer.alloc(0);
      let head = Buffer.alloc(0);
      let seen = 0;
      let done = false;
      const end = (/** @type {Function} */ fn, /** @type {any} */ v) => {
        if (done) return;
        done = true;
        fn(v);
      };
      src.on('data', (c) => {
        if (done) return;
        const b = /** @type {Buffer} */ (c);
        if (head.length < 4) head = Buffer.concat([head, b.subarray(0, 4 - head.length)]);
        seen += b.length;
        if (seen > cap) {
          src.destroy();
          const size = cap >= 1024 * 1024 ? `${Math.round(cap / 1024 / 1024)} MB` : `${Math.round(cap / 1024)} KB`;
          end(reject, Object.assign(new Error(`it unpacks to more than ${size}`), { over: true }));
          return;
        }
        const win = carry.length ? Buffer.concat([carry, b]) : b;
        const hit = buffer(win);
        if (hit) {
          src.destroy();
          end(resolve, { hit, head });
          return;
        }
        carry = Buffer.from(win.subarray(Math.max(0, win.length - (longest - 1)))); // a copy: the chunk is the stream's
      });
      src.on('error', (e) => end(reject, e));
      src.on('end', () => end(resolve, { hit: null, head }));
    });
  }

  /**
   * Read a file in chunks → { name, form } | null; a compressed one (by its first bytes, or by `name`, the file's own
   * name) is unpacked and scanned again. Rejects when the file is unreadable or unpacks to more than unpackMax.
   * @param {string} p @param {string} [name]
   */
  async function file(p, name = p) {
    if (!needles.length) return null;
    const { hit, head } = await scanStream(fs.createReadStream(p, { highWaterMark: step }));
    if (hit) return hit;
    const packed = PACKED.find((k) => (k.magic && k.magic.every((b, i) => head[i] === b)) || k.name.test(String(name)));
    if (!packed) return null;
    const unpack = packed.open();
    if (!unpack) throw new Error(`this Node cannot unpack ${packed.form}`);
    const rs = fs.createReadStream(p, { highWaterMark: step });
    rs.on('error', (e) => unpack.destroy(Object.assign(e, { unread: true })));
    rs.pipe(unpack);
    try {
      const inner = await scanStream(unpack, unpackMax);
      return inner.hit ? { name: inner.hit.name, form: packed.form } : null;
    } catch (e) {
      if (/** @type {any} */ (e)?.over || /** @type {any} */ (e)?.unread) throw e; // not searched to the end
      return null; // the bytes do not unpack (not really compressed, or cut short): what did unpack was scanned
    } finally {
      rs.destroy();
      unpack.destroy();
    }
  }

  return { file, buffer, short, size: needles.length };
}
