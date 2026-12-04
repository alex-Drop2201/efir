// Shared by board.html (teams send answers, on-phone fallback check) and david.html (David's scoring page).
// Answers are encrypted to David's ECDH public key and posted to a secret ntfy.sh topic.
// The answer key and David's private key sit in K, decrypted only with the reveal password.
(function () {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = u => btoa(String.fromCharCode(...new Uint8Array(u)));
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const norm = s => String(s || '').toLowerCase().replace(/ё/g, 'е');
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const pwNorm = s => s.toLowerCase().replace(/ё/g, 'е').replace(/[^a-zа-я0-9]/g, '');

  // A password typed on the English layout (macOS forces it in password fields) is also tried as ЙЦУКЕН.
  const RU = {'q': 'й', 'w': 'ц', 'e': 'у', 'r': 'к', 't': 'е', 'y': 'н', 'u': 'г', 'i': 'ш', 'o': 'щ', 'p': 'з', '[': 'х', ']': 'ъ', 'a': 'ф', 's': 'ы', 'd': 'в', 'f': 'а', 'g': 'п', 'h': 'р', 'j': 'о', 'k': 'л', 'l': 'д', ';': 'ж', "'": 'э', 'z': 'я', 'x': 'ч', 'c': 'с', 'v': 'м', 'b': 'и', 'n': 'т', 'm': 'ь', ',': 'б', '.': 'ю', '`': 'ё', '\\': 'ё'};
  const candidates = s => [...new Set([s, String(s || '').toLowerCase().replace(/./g, c => RU[c] || c)])];
  async function unlock(pw, locks) {
    for (const c of candidates(pw)) for (const p of locks) {
      try {
        const base = await crypto.subtle.importKey('raw', enc.encode(pwNorm(c)), 'PBKDF2', false, ['deriveKey']);
        const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: unb64(p.salt), iterations: p.iter, hash: 'SHA-256' },
          base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
        return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(p.iv) }, key, unb64(p.ct))));
      } catch (e) { /* wrong password */ }
    }
    return null;
  }

  async function seal(obj, pubJwk) {
    const pub = await crypto.subtle.importKey('jwk', pubJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, eph.privateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, e: b64(await crypto.subtle.exportKey('raw', eph.publicKey)), iv: b64(iv), ct: b64(ct) });
  }

  async function open(text, privJwk) {
    const m = JSON.parse(text);
    const priv = await crypto.subtle.importKey('jwk', privJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
    const eph = await crypto.subtle.importKey('raw', unb64(m.e), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const key = await crypto.subtle.deriveKey({ name: 'ECDH', public: eph }, priv, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, key, unb64(m.ct))));
  }

  async function send(topic, obj, pubJwk) {
    const body = await seal(obj, pubJwk);
    const r = await fetch('https://ntfy.sh/' + topic, { method: 'POST', body });
    if (!r.ok) throw new Error('ntfy ' + r.status);
  }

  // Everything posted before this moment is ignored on every page: test answers, test team progress, test briefing replies
  // (Alex, 2026-12-03, after sending the links to the team: «чтобы система считывала их как новеньких»).
  const RESET_AT = 1796396672;
  // Returns [{id, time, text}] of raw messages posted after `since` (unix seconds).
  async function fetchAll(topic, since) {
    since = Math.max(since || 0, RESET_AT);
    const r = await fetch('https://ntfy.sh/' + topic + '/json?poll=1&since=' + (since ? Math.floor(since) : 'all'), { cache: 'no-store' });
    if (!r.ok) throw new Error('ntfy ' + r.status);
    return (await r.text()).split('\n').filter(Boolean).map(l => JSON.parse(l))
      .filter(m => m.event === 'message' && m.message).map(m => ({ id: m.id, time: m.time, text: m.message }));
  }

  // ---------- auto-check: suggestions only, David confirms
  function words(text, stems) {
    const t = norm(text);
    return stems.filter(s => t.includes(s));
  }
  function check(a, K) {
    const R = K.rules, out = {};
    out.who = a.who === R.culprit ? { s: 'ok', note: 'Совпадает с решением' } : { s: 'no', note: 'В решении: ' + R.culprit };
    for (const part of ['why', 'how']) {
      const hit = words(a[part], R[part]);
      out[part] = hit.length >= 2 ? { s: 'ok', note: 'Нашёл: ' + hit.slice(0, 4).join(', ') }
        : hit.length === 1 ? { s: 'maybe', note: 'Нашёл только: ' + hit[0] + '. Прочитай сам' }
        : { s: 'no', note: 'Ключевых слов нет. Прочитай сам' };
    }
    const seen = new Set();
    out.proofs = (a.proofs || []).map(p => {
      const key = p.claim + ':' + p.src;
      const dup = seen.has(key); seen.add(key);
      let s = (R.ok[p.claim] || []).includes(p.src) ? 'ok' : (R.maybe[p.claim] || []).includes(p.src) ? 'maybe' : 'no';
      let note = s === 'ok' ? 'Эта улика это доказывает' : s === 'maybe' ? 'Может доказывать, смотри объяснение' : 'Эта улика этого не доказывает';
      if (s === 'ok' && !String(p.text || '').trim()) { s = 'maybe'; note = 'Улика верная, но без объяснения'; }
      if (dup) { s = 'maybe'; note = 'То же, что в первом доказательстве'; }
      return { s, note };
    });
    return out;
  }

  const ITEMS = a => [
    { k: 'who', pts: 3, title: '1. Кто', body: esc(a.who) },
    { k: 'why', pts: 2, title: '2. Зачем', body: esc(a.why) },
    { k: 'how', pts: 2, title: '3. Как', body: esc(a.how) },
    ...(a.proofs || []).map((p, i) => ({ k: 'p' + i, pts: 1, title: (4 + i) + '. Доказательство', proof: p })),
  ];
  const tokensOf = (a, d) => d.tokens != null ? Number(d.tokens) : (a.tokens != null ? Number(a.tokens) : 0);
  function score(a, d) {
    let pts = 0;
    for (const it of ITEMS(a)) if (d[it.k] === 1) pts += it.pts;
    return pts + tokensOf(a, d) - (Number(a.hints) || 0);
  }
  function confirmed(a, d) { return ITEMS(a).filter(it => d[it.k] === 0 || d[it.k] === 1).length; }

  const MARK = { ok: '✓ совпадает', maybe: '? проверь', no: '✗ не совпадает' };
  // Renders the check for one answer into el. d = David's decisions {who:1|0, why, how, p0, p1, tokens, final}.
  function render(el, a, K, d, onChange) {
    const c = check(a, K);
    const items = ITEMS(a);
    const autoOf = it => it.k.startsWith('p') ? c.proofs[+it.k.slice(1)] : c[it.k];
    const truth = it => it.proof ? (K.about[it.proof.src] || '') : (K.answers[it.k] || '');
    const draw = () => {
      const all = confirmed(a, d) === items.length;
      el.innerHTML = `<div class="jg">
        <p class="jg-meta">Команда ${esc(a.team)} · сдали в ${esc(a.at)} · улик ${esc(a.found)} из 14</p>
        ${items.map(it => {
          const au = autoOf(it);
          const body = it.proof
            ? `<p><b>${esc(K.sources[it.proof.src] || it.proof.src)}</b> → ${esc(K.claims[it.proof.claim] || it.proof.claim)}</p><p>${esc(it.proof.text) || '<span class="muted">без объяснения</span>'}</p>`
            : `<p>${it.body || '<span class="muted">пусто</span>'}</p>`;
          return `<div class="jg-item">
            <div class="jg-head"><b>${it.title}</b><span class="muted">${it.pts} ${it.pts === 1 ? 'очко' : 'очка'}</span></div>
            <p class="jg-truth"><span>${it.proof ? 'Улика на самом деле доказывает:' : 'Правильно:'}</span> ${esc(truth(it))}</p>
            <div class="jg-ans jg-b-${au.s}"><p class="jg-lab">Ответ команды</p>${body}
            <p class="jg-auto jg-${au.s}">${MARK[au.s]}. ${esc(au.note)}</p></div>
            <div class="jg-btns" role="group" aria-label="${it.title}: решение следователя">
              <button type="button" data-k="${it.k}" data-v="1" aria-pressed="${d[it.k] === 1}" ${d.final ? 'disabled' : ''}>Засчитать</button>
              <button type="button" data-k="${it.k}" data-v="0" aria-pressed="${d[it.k] === 0}" ${d.final ? 'disabled' : ''}>Нет</button>
            </div></div>`;
        }).join('')}
        <div class="jg-item"><div class="jg-head"><b>Жетоны и подсказки</b><span class="muted">считает доска</span></div>
          <div class="jg-row"><span>Осталось жетонов${a.tokens != null && d.tokens != null && d.tokens !== a.tokens ? ' (по доске ' + a.tokens + ')' : ''}</span>
            <span class="jg-step"><button type="button" data-t="-1" aria-label="Меньше жетонов" ${d.final ? 'disabled' : ''}>−</button><output>+${tokensOf(a, d)}</output><button type="button" data-t="1" aria-label="Больше жетонов" ${d.final ? 'disabled' : ''}>+</button></span></div>
          <div class="jg-row"><span>Открыто подсказок</span><b>−${Number(a.hints) || 0}</b></div></div>
        ${d.final ? '' : '<button type="button" class="jg-all">Засчитать всё, где ✓ совпадает</button>'}
        <div class="jg-total"><span>Итого${all ? '' : ' (проверено ' + confirmed(a, d) + ' из ' + items.length + ')'}</span><b>${score(a, d)}</b></div>
        ${d.final ? '<p class="jg-final">Результат подтверждён ✓</p><button type="button" class="jg-undo">Изменить</button>'
          : `<button type="button" class="jg-fin" ${all ? '' : 'disabled'}>${all ? 'Подтвердить результат' : 'Сначала реши все пункты'}</button>`}
        <p class="muted small">Система только подсказывает. Решаешь ты: если смысл верный своими словами, засчитывай.</p></div>`;
      el.querySelectorAll('[data-k]').forEach(b => b.onclick = () => { const v = +b.dataset.v; d[b.dataset.k] = d[b.dataset.k] === v ? null : v; onChange(d); draw(); });
      el.querySelectorAll('[data-t]').forEach(b => b.onclick = () => { d.tokens = Math.max(0, Math.min(3, tokensOf(a, d) + +b.dataset.t)); onChange(d); draw(); });
      const allBtn = el.querySelector('.jg-all');
      if (allBtn) allBtn.onclick = () => { items.forEach(it => { if (autoOf(it).s === 'ok' && d[it.k] == null) d[it.k] = 1; }); onChange(d); draw(); };
      const fin = el.querySelector('.jg-fin'); if (fin) fin.onclick = () => { d.final = true; onChange(d); draw(); };
      const undo = el.querySelector('.jg-undo'); if (undo) undo.onclick = () => { d.final = false; onChange(d); draw(); };
    };
    draw();
  }

  const css = `.jg-meta{color:var(--muted);font-size:13px;margin:0 0 10px}
  .jg-item{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:12px;margin:0 0 10px}
  .jg-item p{margin:0 0 8px;overflow-wrap:anywhere}
  .jg-head{display:flex;justify-content:space-between;gap:8px;margin-bottom:6px}
  .jg-auto{font-size:14px;font-weight:600}
  .jg-ok{color:var(--ok)} .jg-maybe{color:#e6c06b} .jg-no{color:var(--live)}
  .jg-btns{display:grid;grid-template-columns:1fr 1fr;gap:8px}
  .jg-btns button,.jg-step button,.jg-all,.jg-fin,.jg-undo{font:inherit;font-weight:700;min-height:44px;border-radius:10px;border:1px solid var(--line);background:var(--panel2);color:var(--text);cursor:pointer}
  .jg-btns button[data-v="1"][aria-pressed="true"]{background:var(--ok);color:#0c1f14;border-color:var(--ok)}
  .jg-btns button[data-v="0"][aria-pressed="true"]{background:var(--live);color:#fff;border-color:var(--live)}
  .jg-step{display:flex;align-items:center;gap:12px}.jg-step button{width:52px}.jg-step output{font-size:22px;font-weight:800;min-width:2ch;text-align:center;font-variant-numeric:tabular-nums}
  .jg-all,.jg-fin,.jg-undo{width:100%;margin:2px 0 10px}.jg-fin{background:var(--accent);color:#0b1a33;border:0}.jg-fin:disabled{background:var(--panel2);color:var(--muted)}
  .jg-lab{font-size:12px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin:6px 0 4px!important}
  .jg-truth{font-size:13px;line-height:1.4;color:var(--muted);margin:0 0 8px!important}.jg-truth span{font-weight:700}
  .jg-ans{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:4px 12px 10px;margin:0 0 10px}.jg-ans p{margin:0 0 6px}.jg-ans .jg-auto{margin:8px 0 0}
  .jg-ans>p:not(.jg-lab):not(.jg-auto){font-size:17px;line-height:1.4}
  .jg-b-ok{border-color:var(--ok)} .jg-b-maybe{border-color:#e6c06b} .jg-b-no{border-color:var(--live)}
  .jg-row{display:flex;justify-content:space-between;align-items:center;gap:10px;min-height:48px}
  .jg-final{color:var(--ok);font-weight:800;text-align:center;margin:4px 0 8px}
  button:disabled{opacity:.55;cursor:default}
  .jg-total{display:flex;justify-content:space-between;align-items:center;background:var(--panel2);border-radius:12px;padding:12px 14px;margin-bottom:8px}
  .jg-total b{font-size:28px;font-variant-numeric:tabular-nums}`;
  const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  window.Judge = { RESET_AT, unlock, send, fetchAll, open, check, render, score, confirmed, esc, tokensOf };
})();
