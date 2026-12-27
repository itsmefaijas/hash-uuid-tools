/* Hashes, UUIDs and random tokens. Browser: window.HT. Node 18+: require('./hashtools.js'). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.HT = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  function C() { return crypto; }
  function toBytes(x) { return typeof x === 'string' ? new TextEncoder().encode(x) : x instanceof Uint8Array ? x : new Uint8Array(x); }
  function hex(b) { var s = ''; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s; }
  function b64(b) { var s = ''; for (var i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); }
  // MD5 (RFC 1321) — for checksums only, not security
  function md5(input) {
    var m = toBytes(input), n = m.length, words = new Uint32Array((((n + 8) >>> 6) + 1) * 16);
    for (var i = 0; i < n; i++) words[i >> 2] |= m[i] << ((i % 4) * 8);
    words[n >> 2] |= 0x80 << ((n % 4) * 8);
    var bits = n * 8; words[words.length - 2] = bits >>> 0; words[words.length - 1] = Math.floor(bits / 4294967296);
    var S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21], K = [];
    for (i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
    var a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (var off = 0; off < words.length; off += 16) {
      var A = a0, B = b0, Cc = c0, D = d0;
      for (i = 0; i < 64; i++) {
        var F, g, r = i >> 4;
        if (r === 0) { F = (B & Cc) | (~B & D); g = i; } else if (r === 1) { F = (D & B) | (~D & Cc); g = (5 * i + 1) % 16; }
        else if (r === 2) { F = B ^ Cc ^ D; g = (3 * i + 5) % 16; } else { F = Cc ^ (B | ~D); g = (7 * i) % 16; }
        F = (F + A + K[i] + words[off + g]) >>> 0; A = D; D = Cc; Cc = B;
        var sh = S[r * 4 + (i % 4)]; B = (B + ((F << sh) | (F >>> (32 - sh)))) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + Cc) >>> 0; d0 = (d0 + D) >>> 0;
    }
    var out = new Uint8Array(16);
    [a0, b0, c0, d0].forEach(function (v, j) { for (var k = 0; k < 4; k++) out[j * 4 + k] = (v >>> (8 * k)) & 255; });
    return out;
  }
  var CRC_T = (function () { var t = new Uint32Array(256); for (var i = 0; i < 256; i++) { var c = i; for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[i] = c >>> 0; } return t; })();
  function crc32(input) { var b = toBytes(input), c = 0xffffffff; for (var i = 0; i < b.length; i++) c = CRC_T[(c ^ b[i]) & 255] ^ (c >>> 8); return ((c ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0'); }
  var SHA = { 'SHA-1': 1, 'SHA-256': 1, 'SHA-384': 1, 'SHA-512': 1 };
  /** resolves {algo: hex} for MD5, CRC32 and the SHA family */
  function all(input) {
    var b = toBytes(input), out = { MD5: hex(md5(b)), CRC32: crc32(b) };
    return Promise.all(Object.keys(SHA).map(function (a) { return C().subtle.digest(a, b).then(function (d) { out[a] = hex(new Uint8Array(d)); }); })).then(function () { return out; });
  }
  function hmac(algo, secret, msg) {
    return C().subtle.importKey('raw', toBytes(secret), { name: 'HMAC', hash: algo }, false, ['sign'])
      .then(function (k) { return C().subtle.sign('HMAC', k, toBytes(msg)); }).then(function (s) { return hex(new Uint8Array(s)); });
  }
  function rand(n) { var a = new Uint8Array(n); C().getRandomValues(a); return a; }
  function fmtUuid(b) { var h = hex(b); return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20); }
  function uuid4() { var b = rand(16); b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80; return fmtUuid(b); }
  /** RFC 9562 UUIDv7: 48-bit Unix ms + random */
  function uuid7(ms) {
    var b = rand(16), t = ms == null ? Date.now() : ms;
    for (var i = 5; i >= 0; i--) { b[i] = t % 256; t = Math.floor(t / 256); }
    b[6] = (b[6] & 0x0f) | 0x70; b[8] = (b[8] & 0x3f) | 0x80; return fmtUuid(b);
  }
  function inspectUuid(s) {
    var m = /^([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})$/i.exec(String(s).trim());
    if (!m) return { ok: false, message: 'Not a UUID (expected 8-4-4-4-12 hex digits)' };
    var v = parseInt(m[3][0], 16), variant = parseInt(m[4][0], 16), info = { ok: true, version: v, variant: variant >= 8 && variant <= 11 ? 'RFC 9562' : 'other' };
    if (/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(s.trim())) info.nil = true;
    if (v === 7) info.time = new Date(parseInt(m[1] + m[2], 16)).toISOString();
    if (v === 1) { var ts = BigInt('0x' + m[3].slice(1) + m[2] + m[1]); info.time = new Date(Number((ts - 122192928000000000n) / 10000n)).toISOString(); }
    return info;
  }
  var SETS = { hex: '0123456789abcdef', alnum: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', base64url: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', digits: '0123456789', readable: 'ABCDEFGHJKMNPQRSTUVWXYZ23456789' };
  /** unbiased random string from a character set */
  function token(len, set) {
    var chars = SETS[set] || set, out = '', lim = 256 - (256 % chars.length);
    while (out.length < len) { var b = rand(len * 2); for (var i = 0; i < b.length && out.length < len; i++) if (b[i] < lim) out += chars[b[i] % chars.length]; }
    return out;
  }
  function entropyBits(len, set) { return Math.round(len * Math.log2((SETS[set] || set).length)); }
  function same(a, b) { return String(a).trim().toLowerCase().replace(/\s+/g, '') === String(b).trim().toLowerCase().replace(/\s+/g, ''); }

  function fromHex(h) { var out = new Uint8Array(h.length / 2); for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16); return out; }
  /** Show a hex digest as lower hex, upper hex or base64. */
  function encode(hexStr, fmt) {
    if (fmt === 'HEX') return hexStr.toUpperCase();
    if (fmt === 'base64') return b64(fromHex(hexStr));
    return hexStr;
  }
  /** Subresource Integrity value for a <script> or <link> tag. */
  function sri(input, algo) {
    algo = algo || 'SHA-384';
    return C().subtle.digest(algo, toBytes(input)).then(function (d) { return algo.replace('-', '').toLowerCase() + '-' + b64(new Uint8Array(d)); });
  }
  var NS = { dns: '6ba7b810-9dad-11d1-80b4-00c04fd430c8', url: '6ba7b811-9dad-11d1-80b4-00c04fd430c8', oid: '6ba7b812-9dad-11d1-80b4-00c04fd430c8', x500: '6ba7b814-9dad-11d1-80b4-00c04fd430c8' };
  /** RFC 9562 UUIDv5: the same namespace and name always give the same UUID. */
  function uuid5(namespace, name) {
    var ns = NS[namespace] || namespace;
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(ns)) return Promise.reject(new Error('The namespace must be dns, url, oid, x500 or a UUID.'));
    var nb = fromHex(ns.replace(/-/g, '').toLowerCase()), m = toBytes(name), all = new Uint8Array(16 + m.length);
    all.set(nb); all.set(m, 16);
    return C().subtle.digest('SHA-1', all).then(function (d) {
      var b = new Uint8Array(d).slice(0, 16); b[6] = (b[6] & 0x0f) | 0x50; b[8] = (b[8] & 0x3f) | 0x80; return fmtUuid(b);
    });
  }
  var CROCK = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  /** ULID: 26 characters, sorts by time, 48-bit ms + 80 random bits. */
  function ulid(ms) {
    var t = ms == null ? Date.now() : ms, s = '';
    for (var i = 0; i < 10; i++) { s = CROCK[t % 32] + s; t = Math.floor(t / 32); }
    var r = rand(16); for (i = 0; i < 16; i++) s += CROCK[r[i] & 31];
    return s;
  }
  function ulidTime(s) {
    s = String(s).trim().toUpperCase(); if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(s)) return null;
    var t = 0; for (var i = 0; i < 10; i++) t = t * 32 + CROCK.indexOf(s[i]);
    return new Date(t).toISOString();
  }
  /** One line in the format sha256sum and shasum print. */
  function checksumLine(hash, name) { return hash + '  ' + name; }
  /** Read lines from a SHA256SUMS / md5sum / shasum file: { hash, name }. Also takes "SHA256 (name) = hash". */
  function parseChecksums(text) {
    var out = [];
    String(text).split(/\r?\n/).forEach(function (l) {
      var m = /^([0-9a-fA-F]{8,128})\s+\*?(.+)$/.exec(l.trim()) || null, b = /^[A-Z0-9-]+ \((.+)\) = ([0-9a-fA-F]{8,128})$/.exec(l.trim());
      if (m) out.push({ hash: m[1].toLowerCase(), name: m[2].trim() }); else if (b) out.push({ hash: b[2].toLowerCase(), name: b[1] });
    });
    return out;
  }
  /** Which algorithm a hex digest length suggests. */
  function guessAlgo(hexStr) { return { 8: 'CRC32', 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256', 96: 'SHA-384', 128: 'SHA-512' }[String(hexStr).replace(/\s+/g, '').length] || null; }

  return { encode: encode, sri: sri, uuid5: uuid5, NS: NS, ulid: ulid, ulidTime: ulidTime, checksumLine: checksumLine, parseChecksums: parseChecksums, guessAlgo: guessAlgo, md5: function (x) { return hex(md5(x)); }, crc32: crc32, all: all, hmac: hmac, uuid4: uuid4, uuid7: uuid7, inspectUuid: inspectUuid, token: token, entropyBits: entropyBits, SETS: SETS, same: same, hex: hex, b64: b64 };
});
