(function () {
  'use strict';
  var H = window.HT, $ = function (id) { return document.getElementById(id); }, current = null, fileBytes = null, fileName = '', seq = 0;
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function input() { return fileBytes || $('text').value; }
  function hashAll() {
    var id = ++seq;
    $('src').textContent = fileBytes ? 'File: ' + fileName + ' (' + fileBytes.length.toLocaleString() + ' bytes)' : 'Text: ' + new TextEncoder().encode($('text').value).length + ' bytes (UTF-8)';
    H.sri(input()).then(function (v) { if (id === seq) $('sri').textContent = 'integrity="' + v + '" crossorigin="anonymous"'; });
    return H.all(input()).then(function (r) { if (id !== seq) return; current = r; table(); hmac(); });
  }
  function table() {
    var tb = $('hashes'), ex = $('expect').value, hit = null; tb.textContent = '';
    ['MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'CRC32'].forEach(function (a) {
      var shown = a === 'CRC32' ? current[a] : H.encode(current[a], $('fmt').value);
      var tr = el('tr'), v = el('td', 'v', shown); tr.appendChild(el('td', null, a)); tr.appendChild(v);
      if (ex && (H.same(ex, current[a]) || H.same(ex, H.encode(current[a], 'base64')))) { v.className = 'v m'; hit = a; }
      var c = el('td'), b = el('button', null, 'Copy'); b.type = 'button'; b.onclick = function () { if (navigator.clipboard) navigator.clipboard.writeText(shown); }; c.appendChild(b); tr.appendChild(c);
      tb.appendChild(tr);
    });
    var guess = H.guessAlgo(ex);
    $('cmp').textContent = !ex ? '' : hit ? '✔ Matches the ' + hit + ' checksum.' : '✘ Does not match any of these checksums.' + (guess ? ' Its length looks like ' + guess + '.' : '');
    $('cmp').className = !ex ? '' : hit ? 'ok' : 'error';
  }
  function hmac() { if (!$('hKey').value) { $('hOut').textContent = 'Enter a secret key'; return; } H.hmac($('hAlg').value, $('hKey').value, input()).then(function (h) { $('hOut').textContent = h; }); }
  function uuids() {
    var ver = $('uVer').value, n = Math.min(500, Math.max(1, Number($('uN').value) || 1)), out = [];
    $('v5Box').hidden = ver !== '5';
    function show(list) { var t = list.join('\n'); $('uOut').textContent = $('uUpper').checked ? t.toUpperCase() : ver === 'ulid' ? t : t.toLowerCase(); }
    if (ver === '5') {
      var names = $('uNames').value.split(/\r?\n/).filter(function (x) { return x.trim(); }).slice(0, 500);
      return Promise.all(names.map(function (nm) { return H.uuid5($('uNs').value, nm.trim()); })).then(function (l) { show(l.map(function (u, i) { return u + '  ' + names[i].trim(); })); });
    }
    for (var i = 0; i < n; i++) out.push(ver === '7' ? H.uuid7() : ver === 'ulid' ? H.ulid() : H.uuid4());
    show(out);
  }
  function inspect() {
    var v = $('uIn').value.trim(); if (!v) { $('uInfo').textContent = ''; return; }
    var ut = H.ulidTime(v); if (ut && v.length === 26) { $('uInfo').textContent = 'ULID, created ' + ut.replace('T', ' ').replace('.000Z', ' UTC').replace('Z', ' UTC'); return; }
    var r = H.inspectUuid(v);
    $('uInfo').textContent = !r.ok ? r.message : r.nil ? 'Nil UUID (all zeros).' : 'Version ' + r.version + ', variant ' + r.variant + (r.time ? ', created ' + r.time.replace('T', ' ').replace('.000Z', ' UTC') : '');
  }
  function tokens() {
    var len = Math.min(256, Math.max(4, Number($('tLen').value) || 32)), set = $('tSet').value;
    $('tOut').textContent = H.token(len, set); $('tBits').textContent = '≈ ' + H.entropyBits(len, set) + ' bits of randomness';
  }
  function copy(id) { if (navigator.clipboard) navigator.clipboard.writeText($(id).textContent); }
  $('text').addEventListener('input', function () { fileBytes = null; $('file').value = ''; hashAll(); });
  $('file').addEventListener('change', function () {
    var f = $('file').files[0]; if (!f) return;
    $('src').textContent = 'Reading ' + f.name + '…';
    f.arrayBuffer().then(function (buf) { fileBytes = new Uint8Array(buf); fileName = f.name; hashAll(); });
  });
  var multi = [];
  function hashOne(bytes, algo) { return algo === 'MD5' ? Promise.resolve(H.md5(bytes)) : crypto.subtle.digest(algo, bytes).then(function (d) { return H.hex(new Uint8Array(d)); }); }
  function runMulti() {
    var files = Array.prototype.slice.call($('multi').files || []), algo = $('mAlg').value;
    $('mSum').textContent = files.length ? 'Hashing ' + files.length + ' file(s)…' : '';
    return Promise.all(files.map(function (f) { return f.arrayBuffer().then(function (b) { return hashOne(new Uint8Array(b), algo); }).then(function (h) { return { name: f.name, hash: h }; }); }))
      .then(function (list) { multi = list; drawMulti(); });
  }
  function drawMulti() {
    var want = H.parseChecksums($('sums').value), byName = {}, tb = $('mList'), ok = 0, bad = 0, unknown = 0; tb.textContent = '';
    want.forEach(function (w) { byName[w.name.replace(/^.*[\\/]/, '')] = w.hash; });
    multi.forEach(function (m) {
      var tr = el('tr'), w = byName[m.name], st = !want.length ? '' : w == null ? 'not in list' : w === m.hash ? '✔ matches' : '✘ different';
      if (want.length) { if (w == null) unknown++; else if (w === m.hash) ok++; else bad++; }
      tr.appendChild(el('td', null, m.name)); tr.appendChild(el('td', 'v', m.hash)); tr.appendChild(el('td', w == null ? '' : w === m.hash ? 'ok' : 'error', st)); tb.appendChild(tr);
    });
    $('mSum').textContent = !multi.length ? '' : !want.length ? multi.length + ' file(s) hashed.' : ok + ' match, ' + bad + ' different, ' + unknown + ' not in the list.';
    $('mSum').className = want.length && multi.length ? (bad ? 'error' : 'ok') : '';
  }
  function lines() { return multi.map(function (m) { return H.checksumLine(m.hash, m.name); }).join('\n') + (multi.length ? '\n' : ''); }
  $('multi').addEventListener('change', runMulti); $('mAlg').addEventListener('change', runMulti); $('sums').addEventListener('input', drawMulti);
  $('mCopy').addEventListener('click', function () { if (navigator.clipboard) navigator.clipboard.writeText(lines()); });
  $('mDl').addEventListener('click', function () {
    if (!multi.length) return; var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([lines()], { type: 'text/plain' })); a.download = $('mAlg').value.replace('-', '') + 'SUMS'; document.body.appendChild(a); a.click(); a.remove();
  });
  $('fmt').addEventListener('change', function () { if (current) table(); });
  ['uVer', 'uNs'].forEach(function (id) { $(id).addEventListener('change', uuids); }); $('uNames').addEventListener('input', uuids);
  $('expect').addEventListener('input', function () { if (current) table(); });
  ['hAlg', 'hKey'].forEach(function (id) { $(id).addEventListener('input', hmac); $(id).addEventListener('change', hmac); });
  $('uGen').addEventListener('click', uuids); $('uCopy').addEventListener('click', function () { copy('uOut'); });
  $('uIn').addEventListener('input', inspect);
  $('tGen').addEventListener('click', tokens); $('tCopy').addEventListener('click', function () { copy('tOut'); });
  hashAll(); uuids(); tokens();
})();
