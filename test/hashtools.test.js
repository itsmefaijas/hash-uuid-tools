const test = require('node:test');
const assert = require('node:assert/strict');
const H = require('../hashtools.js');

test('md5 and crc32 known vectors', () => {
  assert.equal(H.md5(''), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(H.md5('The quick brown fox jumps over the lazy dog'), '9e107d9d372bb6826bd81d3542a419d6');
  assert.equal(H.md5('a'.repeat(1000)), require('crypto').createHash('md5').update('a'.repeat(1000)).digest('hex'));
  assert.equal(H.crc32('123456789'), 'cbf43926');
});

test('sha family and hmac', async () => {
  const r = await H.all('abc');
  assert.equal(r['SHA-256'], 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(r['SHA-1'], 'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.equal(await H.hmac('SHA-256', 'key', 'The quick brown fox jumps over the lazy dog'), 'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8');
});

test('uuids', () => {
  const u4 = H.uuid4(), u7 = H.uuid7(Date.UTC(2027, 0, 1));
  assert.equal(H.inspectUuid(u4).version, 4); assert.equal(H.inspectUuid(u4).variant, 'RFC 9562');
  assert.equal(H.inspectUuid(u7).time, '2027-01-01T00:00:00.000Z');
  assert.ok(H.uuid7(1) < H.uuid7(2)); // sortable
  assert.equal(H.inspectUuid('c232ab00-9414-11ec-b3c8-9f6bdeced846').time, '2022-02-22T19:22:22.000Z'); // RFC 9562 v1 example
  assert.equal(H.inspectUuid('nope').ok, false);
});

test('tokens', () => {
  assert.match(H.token(32, 'hex'), /^[0-9a-f]{32}$/);
  assert.equal(H.token(10, 'readable').length, 10);
  assert.equal(H.entropyBits(32, 'hex'), 128);
  assert.ok(H.same('AB CD', 'abcd'));
});

test('formats and SRI', async () => {
  const r = await H.all('abc');
  assert.equal(H.encode(r['SHA-256'], 'base64'), 'ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=');
  assert.equal(H.encode('ab', 'HEX'), 'AB');
  assert.equal(await H.sri('alert(1)'), 'sha384-' + require('crypto').createHash('sha384').update('alert(1)').digest('base64'));
});

test('uuid v5 and ULID', async () => {
  assert.equal(await H.uuid5('dns', 'www.example.com'), '2ed6657d-e927-568b-95e1-2665a8aea6a2');
  assert.equal(H.inspectUuid(await H.uuid5('url', 'x')).version, 5);
  await assert.rejects(H.uuid5('bad', 'x'));
  const u = H.ulid(Date.UTC(2027, 0, 1));
  assert.match(u, /^[0-9A-HJKMNP-TV-Z]{26}$/);
  assert.equal(H.ulidTime(u), '2027-01-01T00:00:00.000Z');
  assert.ok(H.ulid(1000) < H.ulid(2000));
  assert.equal(H.ulidTime('nope'), null);
});

test('checksum files', () => {
  const list = H.parseChecksums('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  app.zip\nd41d8cd98f00b204e9800998ecf8427e *empty.bin\nSHA256 (my file.iso) = ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n# comment');
  assert.deepEqual(list.map(x => x.name), ['app.zip', 'empty.bin', 'my file.iso']);
  assert.equal(list[2].hash, 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789');
  assert.equal(H.checksumLine('aa', 'x.txt'), 'aa  x.txt');
  assert.equal(H.guessAlgo('d41d8cd98f00b204e9800998ecf8427e'), 'MD5');
  assert.equal(H.guessAlgo('abc'), null);
});
