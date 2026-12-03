// Password lock for game pages. The secret part of a page is AES-GCM encrypted at build time
// (tools/build_site.mjs) with a key derived from the password, so it is not readable in the page source.
// Usage: <script>window.LOCKED = [...payloads]</script> + a form#lock, input#pw, div#err, div#content.
(function () {
  const norm = s => s.toLowerCase().replace(/ё/g, 'е').replace(/[^a-zа-я0-9]/g, '');
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  // A password typed on the English layout (macOS forces it in password fields) is also tried as ЙЦУКЕН.
  const RU = {'q': 'й', 'w': 'ц', 'e': 'у', 'r': 'к', 't': 'е', 'y': 'н', 'u': 'г', 'i': 'ш', 'o': 'щ', 'p': 'з', '[': 'х', ']': 'ъ', 'a': 'ф', 's': 'ы', 'd': 'в', 'f': 'а', 'g': 'п', 'h': 'р', 'j': 'о', 'k': 'л', 'l': 'д', ';': 'ж', "'": 'э', 'z': 'я', 'x': 'ч', 'c': 'с', 'v': 'м', 'b': 'и', 'n': 'т', 'm': 'ь', ',': 'б', '.': 'ю', '`': 'ё', '\\': 'ё'};
  const candidates = s => [...new Set([s, String(s || '').toLowerCase().replace(/./g, c => RU[c] || c)])];

  async function tryOpen(pw, p) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: b64(p.salt), iterations: p.iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(p.iv) }, key, b64(p.ct));
    return new TextDecoder().decode(plain);
  }

  const form = document.getElementById('lock');
  const input = document.getElementById('pw');
  const err = document.getElementById('err');
  const content = document.getElementById('content');
  const KEY = 'unlocked:' + location.pathname;

  function show(html) {
    content.innerHTML = html;
    form.closest('.lock').hidden = true;
    content.hidden = false;
    window.scrollTo(0, 0);
    document.dispatchEvent(new Event('unlocked'));
  }

  async function attempt(raw, quiet) {
    if (!norm(raw)) return false;
    for (const c of candidates(raw)) for (const p of window.LOCKED) {
      try { show(await tryOpen(norm(c), p)); sessionStorage.setItem(KEY, raw); return true; } catch (e) { /* wrong key */ }
    }
    if (!quiet) {
      err.textContent = 'Неверный пароль';
      form.classList.remove('shake'); void form.offsetWidth; form.classList.add('shake');
    }
    return false;
  }

  form.addEventListener('submit', e => { e.preventDefault(); err.textContent = ''; attempt(input.value); });
  const saved = sessionStorage.getItem(KEY);
  if (saved) attempt(saved, true);
})();
