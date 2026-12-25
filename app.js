(function () {
  'use strict';
  var H = window.HT, $ = function (id) { return document.getElementById(id); }, current = null, fileBytes = null, fileName = '', seq = 0;
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function input() { return fileBytes || $('text').value; }
  function hashAll() {
    var id = ++seq;
    $('src').textContent = fileBytes ? 'File: ' + fileName + ' (' + fileBytes.length.toLocaleString() + ' bytes)' : 'Text: ' + new TextEncoder().encode($('text').value).length + ' bytes (UTF-8)';
    return H.all(input()).then(function (r) { if (id !== seq) return; current = r; table(); hmac(); });
  }
  function table() {
    var tb = $('hashes'), ex = $('expect').value, hit = null; tb.textContent = '';
    ['MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'CRC32'].forEach(function (a) {
      var tr = el('tr'), v = el('td', 'v', current[a]); tr.appendChild(el('td', null, a)); tr.appendChild(v);
      if (ex && H.same(ex, current[a])) { v.className = 'v m'; hit = a; }
      var c = el('td'), b = el('button', null, 'Copy'); b.type = 'button'; b.onclick = function () { if (navigator.clipboard) navigator.clipboard.writeText(current[a]); }; c.appendChild(b); tr.appendChild(c);
      tb.appendChild(tr);
    });
    $('cmp').textContent = !ex ? '' : hit ? '✔ Matches the ' + hit + ' checksum.' : '✘ Does not match any of these checksums.';
    $('cmp').className = !ex ? '' : hit ? 'ok' : 'error';
  }
  function hmac() { if (!$('hKey').value) { $('hOut').textContent = 'Enter a secret key'; return; } H.hmac($('hAlg').value, $('hKey').value, input()).then(function (h) { $('hOut').textContent = h; }); }
  function uuids() {
    var n = Math.min(500, Math.max(1, Number($('uN').value) || 1)), out = [];
    for (var i = 0; i < n; i++) out.push($('uVer').value === '7' ? H.uuid7() : H.uuid4());
    $('uOut').textContent = ($('uUpper').checked ? out.join('\n').toUpperCase() : out.join('\n'));
  }
  function inspect() {
    var v = $('uIn').value.trim(); if (!v) { $('uInfo').textContent = ''; return; }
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
  $('expect').addEventListener('input', function () { if (current) table(); });
  ['hAlg', 'hKey'].forEach(function (id) { $(id).addEventListener('input', hmac); $(id).addEventListener('change', hmac); });
  $('uGen').addEventListener('click', uuids); $('uCopy').addEventListener('click', function () { copy('uOut'); });
  $('uIn').addEventListener('input', inspect);
  $('tGen').addEventListener('click', tokens); $('tCopy').addEventListener('click', function () { copy('tOut'); });
  hashAll(); uuids(); tokens();
})();
