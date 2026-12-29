// Tests of the scanner, with a made-up key. Run them in this folder:
//   node --test                    the current code: all 6 pass
//   node secret-scan.test.js old   the code before fix 4 (before-fix-4/): the 2 tests about compressed copies fail
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { randomBytes } from 'node:crypto';

const old = process.argv[2] === 'old';
const { createSecretScanner, secretNeedles, SCAN_MIN } = await import(old ? './before-fix-4/secret-scan.js' : './secret-scan.js');

// a made-up value with characters that every way of writing it changes (slash, plus, equals, quote, question mark)
const KEY = 'vk~live/8f3K+q=Z9"x?';
const FOUND = (form) => ({ name: 'VITE_API_KEY', form });
const base64 = (s) => Buffer.from(s).toString('base64');
const base64url = (s) => base64(s).replace(/\+/g, '-').replace(/\//g, '_');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-scan-'));
after(() => fs.rmSync(dir, { recursive: true, force: true }));
const put = (name, bytes) => {
  const file = path.join(dir, name);
  fs.writeFileSync(file, bytes);
  return file;
};

test('finds the value in every form in which a build may store it, and never shows the value', () => {
  const scan = createSecretScanner([['VITE_API_KEY', KEY]]);
  const at = (text) => scan.buffer(Buffer.from(text, 'utf8'));
  assert.deepEqual(at(`const k = "x${KEY}y";`), FOUND('plain'));
  assert.deepEqual(at(`{"k":${JSON.stringify(KEY)}}`), FOUND('json'));
  assert.deepEqual(at(`?k=${encodeURIComponent(KEY)}&x=1`), FOUND('url'));
  assert.deepEqual(at(`?k=${encodeURIComponent(KEY).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())}`), FOUND('url'));
  assert.deepEqual(at(`k=${base64(KEY)};`), FOUND('base64'));
  assert.deepEqual(at(`k=${base64(KEY).replace(/=+$/, '')};`), FOUND('base64'));
  assert.notEqual(base64url(KEY), base64(KEY), 'the two base64 forms differ for this value');
  assert.deepEqual(at(`k=${base64url(KEY).replace(/=+$/, '')}`), FOUND('base64url'));
  for (const before of ['a', 'ab', 'abc']) {
    assert.equal(at(base64(`${before}${KEY}tail`)).name, 'VITE_API_KEY', `inside a longer base64 text, after ${before.length} bytes`);
  }
  assert.deepEqual(at(`h=${Buffer.from(KEY).toString('hex')}`), FOUND('hex'));
  assert.deepEqual(at(`H=${Buffer.from(KEY).toString('hex').toUpperCase()}`), FOUND('hex'));
  assert.equal(at('nothing of it here, not even vk live'), null);
  assert.ok(!JSON.stringify(at(KEY)).includes(KEY), 'the result names the secret and the form only');
});

test(`does not look for a value shorter than ${SCAN_MIN} characters, and says which one that is`, () => {
  const scan = createSecretScanner([['PIN', '12345'], ['LONG_ONE', 'abcdef-123']]);
  assert.deepEqual(scan.short, ['PIN']);
  assert.equal(scan.buffer(Buffer.from('build 12345 of 2026')), null);
  assert.equal(scan.buffer(Buffer.from('x abcdef-123 y')).name, 'LONG_ONE');
  assert.equal(createSecretScanner([['PIN', '1234']]).size, 0);
  assert.ok(secretNeedles(KEY).every((n) => n.bytes.length >= SCAN_MIN));
});

test('finds a value in a file that is not text, also when the border between two pieces cuts it', async () => {
  const scan = createSecretScanner([['VITE_API_KEY', KEY]], { chunk: 1024 });
  const value = Buffer.from(KEY);
  for (const cut of [1, 5, value.length - 1]) {
    // the value starts `cut` bytes before the end of the first piece; no byte before it looks like its first byte
    const start = randomBytes(1024 - cut).map((b) => (b === value[0] ? b ^ 0x80 : b));
    const file = put('app.bin', Buffer.concat([start, value, randomBytes(3000)]));
    assert.deepEqual(await scan.file(file), FOUND('plain'), `cut after ${cut} bytes`);
  }
  assert.equal(await scan.file(put('clean.bin', randomBytes(5000))), null);
  await assert.rejects(scan.file(path.join(dir, 'missing')), 'a file that cannot be read is an error, not "clean"');
});

test('unpacks a compressed copy and searches it: gzip, Brotli and Zstandard', async () => {
  const scan = createSecretScanner([['VITE_API_KEY', KEY]]);
  // text around the value: Brotli and Zstandard store a very short text as it is, and then the plain search finds it
  const filler = Array.from({ length: 300 }, (_, i) => `const a${i}=${i};`).join('\n');
  const js = `${filler}const apiKey=${JSON.stringify(KEY)};${filler}`;
  for (const pack of [zlib.gzipSync, zlib.brotliCompressSync, zlib.zstdCompressSync].filter(Boolean)) {
    assert.equal(scan.buffer(pack(js)), null, 'the value cannot be seen in the compressed bytes');
  }
  assert.deepEqual(await scan.file(put('index.js.gz', zlib.gzipSync(js))), FOUND('gzip'));
  assert.deepEqual(await scan.file(put('1', zlib.gzipSync(js))), FOUND('gzip'), 'known by its first bytes');
  assert.deepEqual(await scan.file(put('2', zlib.brotliCompressSync(js)), 'index.js.br'), FOUND('brotli'), 'known by its name');
  if (zlib.zstdCompressSync) assert.deepEqual(await scan.file(put('3', zlib.zstdCompressSync(js))), FOUND('zstd'));
  assert.deepEqual(await scan.file(put('b64.gz', zlib.gzipSync(`k=${base64(KEY)}`))), FOUND('gzip'));
  for (const cut of [1, 7]) {
    // the unpacker gives pieces of 16 KiB: the value stands across the border of the first one
    const text = Buffer.concat([Buffer.alloc(16 * 1024 - cut, 'x'), Buffer.from(KEY), Buffer.alloc(40_000, 'y')]);
    assert.deepEqual(await scan.file(put(`cut${cut}.gz`, zlib.gzipSync(text))), FOUND('gzip'), `cut after ${cut} bytes`);
  }
});

test('a clean copy, and bytes that only look compressed, give null', async () => {
  const scan = createSecretScanner([['VITE_API_KEY', KEY]]);
  assert.equal(await scan.file(put('clean.js.gz', zlib.gzipSync('nothing here'.repeat(1000)))), null);
  assert.equal(await scan.file(put('fake.br', 'not Brotli at all')), null);
  assert.equal(await scan.file(put('short.gz', zlib.gzipSync('nothing here'.repeat(1000)).subarray(0, 12))), null);
});

test('a copy that unpacks to more than the limit is an error, not "clean"', async () => {
  const scan = createSecretScanner([['VITE_API_KEY', KEY]], { unpackMax: 64 * 1024 });
  await assert.rejects(scan.file(put('large.gz', zlib.gzipSync(Buffer.alloc(1024 * 1024, 'z')))), /unpacks to more than 64 KB/);
});
