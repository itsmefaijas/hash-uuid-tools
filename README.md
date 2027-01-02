# Hash & UUID Tools

Checksums, HMACs, UUIDs and random tokens, made in your browser. Text and files never leave your device.

**Live demo:** https://itsmefaijas.github.io/hash-uuid-tools/

## Features

- MD5, SHA-1, SHA-256, SHA-384, SHA-512 and CRC32 for text (UTF-8) or any file
- Paste an expected checksum to see which one matches (case and spaces ignored)
- Show digests as hex, HEX or base64; the expected-checksum box also takes base64 and guesses the algorithm from the length
- Subresource Integrity value (`sha384-…`) ready for a script or stylesheet tag
- Many files at once: make a SHA256SUMS file (or SHA-512, SHA-1, MD5) and check files against the publisher's list
- HMAC with SHA-256/384/512/1
- UUID v4 (random) and v7 (time-ordered, RFC 9562), up to 500 at once, upper or lower case
- UUID v5 from names (DNS, URL, OID, X.500 or your own namespace): the same name always gives the same UUID
- ULID (26 characters, sorts by time)
- Inspector: version, variant and creation time for UUID v1 and v7, and for ULIDs
- Random tokens: base64url, hex, letters and digits, easy-to-read, PIN; unbiased and with an entropy estimate

## Use it in code

```js
const HT = require('./hashtools.js');   // Node 18+
await HT.all('abc');                     // { MD5, CRC32, 'SHA-1', 'SHA-256', ... }
HT.uuid7();                              // '019…-…-7…'
HT.token(32, 'base64url');
```

## Run locally

Open `index.html`. Tests: `node --test`.

## Notes

MD5, SHA-1 and CRC32 are for checking downloads only, not for passwords or signatures. Very large files are read into memory.

## License

MIT © Faijas · AutoTechServe
