// THE OLD VERSION, kept only to show the problem. Do not use it.
//
// This is the scanner as it was on 12 October 2026, just before fix 4 of FIXED.md. It reads a compressed file as it is and
// does not unpack it, so it says "nothing found" (null) for a copy that holds a secret. The code is unchanged; only this
// explanation is new. To run the tests on it, in the folder above this one: node secret-scan.test.js old
import fs from 'node:fs';

/** Values shorter than this are not looked for in build files (too many chance hits). */
export const SCAN_MIN = 6;
const CHUNK = 1024 * 1024;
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
 * A scanner for one run's secrets. entries = [name, value][] (the run's own values: what its build could bake in).
 * @param {[string, string][]} entries @param {{ chunk?: number }} [o]
 */
export function createSecretScanner(entries, { chunk = CHUNK } = {}) {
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

  /** Read a file in chunks (the end of one chunk carried into the next) → { name, form } | null; rejects when unreadable. */
  function file(p) {
    if (!needles.length) return Promise.resolve(null);
    return new Promise((resolve, reject) => {
      const rs = fs.createReadStream(p, { highWaterMark: step });
      let carry = Buffer.alloc(0);
      let done = false;
      rs.on('data', (c) => {
        if (done) return;
        const b = /** @type {Buffer} */ (c);
        const win = carry.length ? Buffer.concat([carry, b]) : b;
        const hit = buffer(win);
        if (hit) {
          done = true;
          rs.destroy();
          resolve(hit);
          return;
        }
        carry = Buffer.from(win.subarray(Math.max(0, win.length - (longest - 1)))); // a copy: the chunk is the stream's
      });
      rs.on('error', (e) => {
        if (!done) reject(e);
        done = true;
      });
      rs.on('end', () => {
        if (!done) resolve(null);
        done = true;
      });
    });
  }

  return { file, buffer, short, size: needles.length };
}
