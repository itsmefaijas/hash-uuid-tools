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
