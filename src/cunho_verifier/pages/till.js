// The hosted till. One code on screen at a time; the verdict of whoever scans it; then the next code, by itself.
// Nothing here is trusted by the server: the device's cookie says which till this is, and each session's secret,
// given once when the session is made, is what reads its result.
(function () {
  'use strict';
  const texts = JSON.parse(document.getElementById('texts').textContent);
  const el = (id) => document.getElementById(id);
  const raw = crypto.getRandomValues(new Uint8Array(16));
  const page = btoa(String.fromCharCode.apply(null, raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  const FULL = 5000;        // a result at full size, and a line under it
  const STRIP = 60000;      // how long a result stays in the strip
  const ROTATE = 60000;     // a code nobody fetched is replaced after this
  const SILENT = 10000;     // no answer for this long: not available
  const AGAIN = 5000;       // how often it asks while not available, or after a 429
  const LOST = 3000;        // a call with no answer by then is taken as lost

  let session = null;       // {id, secret, born, hints, ours, unlisted, fetched, failed}
  let wantNew = true;       // a new code is to be asked for, without rotate
  let asking = false;
  let polling = false;
  let nextAsk = 0;
  let lastAnswer = Date.now();
  let unavailable = false;
  let stopped = false;
  let results = 0;
  let strip = [];           // {number, outcome, sentence, time, at}
  let fullUntil = 0;
  let lineUntil = 0;

  async function call(path, body) {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), LOST);
    try {
      const answer = await fetch(path, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store', signal: stop.signal,
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      let said = null;
      if (answer.status === 200 || answer.status === 201) { said = await answer.json(); }
      else if (answer.status === 503) { try { said = await answer.json(); } catch (error) { said = null; } }
      // A 502, a 504, or a 503 that is not our own "not ready" or "stopped", was written by the proxy: no answer
      // of ours. Either of ours makes the till say it is not available, and the person uses the alternative the party offers.
      const ours = !(answer.status === 502 || answer.status === 504 ||
        (answer.status === 503 && !(said && (said.detail === 'not_ready' || said.detail === 'service_stopped'))));
      if (ours) { lastAnswer = Date.now(); }
      return { status: answer.status, body: said };
    } catch (error) {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  function showUnavailable() {
    unavailable = true;
    el('notice').textContent = texts.not_available;
    el('notice').hidden = false;
    el('support').hidden = false;
    el('qr').hidden = true;
    el('scan').hidden = true;
    el('asks-as').hidden = true;
    el('told').hidden = true;
  }

  function showAvailable() {
    if (!unavailable) { return; }
    unavailable = false;
    el('notice').hidden = true;
    el('support').hidden = true;
    el('qr').hidden = !session;
    el('scan').hidden = false;
    el('asks-as').hidden = false;
    el('told').hidden = false;
  }

  // The session on screen is over, or is no longer this page's: its code goes at once, so that nobody scans a
  // code whose result this till would never show.
  function noCode(after) {
    session = null;
    wantNew = true;
    nextAsk = Date.now() + after;
    el('qr').hidden = true;
  }

  function line(text) {
    el('line').textContent = text;
    el('line').hidden = false;
    lineUntil = Date.now() + FULL;
  }

  function adopt(made) {
    session = { id: made.id, secret: made.secret, born: Date.now(), hints: 0, ours: 0, unlisted: 0, fetched: false, failed: false };
    wantNew = false;   // the secret is held here, in memory, and nowhere else
    // The code comes as inline SVG without a namespace of its own: parsed as HTML, where nothing in it runs.
    const drawn = new DOMParser().parseFromString(made.qr, 'text/html').body.firstElementChild;
    el('qr').replaceChildren(document.importNode(drawn, true));
    el('fallback').classList.remove('large');
    showAvailable();
    el('qr').hidden = false;
  }

  async function ask(rotate) {
    asking = true;
    const answer = await call('/till/sessions', rotate ? { page: page, rotate: rotate } : { page: page });
    asking = false;
    const now = Date.now();
    if (stopped) { return; }
    if (!answer) {
      // Lost: a plain call is made again after a second (every five while not available); a rotation polls
      // first, and the poll decides.
      nextAsk = now + (unavailable ? AGAIN : 1000);
      return;
    }
    if (answer.status === 201) { adopt(answer.body); return; }
    if (rotate) {
      if (answer.status === 200) {            // the rotation was refused: a wallet has fetched this code
        if (session && session.id === rotate) { session.fetched = true; }
        return;
      }
      if (answer.status === 404) { noCode(1000); return; }   // it was not this till's current code
      if (answer.status === 401) { noCode(AGAIN); showUnavailable(); return; }
      // Refused for now (429), or failed (5xx, by us or by the proxy): the session stays as it is, someone may
      // be using it; it is polled on, and the poll decides what follows.
      nextAsk = now + AGAIN;
      return;
    }
    if (answer.status === 429 && session) {   // the code on screen stays while it lives
      nextAsk = now + AGAIN;
      return;
    }
    // Refused for now with no code to keep, not enrolled (401), not ready (503), or anything else: no code can
    // be shown, and the till says so until one can.
    noCode(AGAIN);
    showUnavailable();
  }

  function sentenceOf(result) {
    const key = 'result_' + (result.outcome === 'accepted' ? 'accepted' : result.code);
    return texts[key] || texts.result_other;
  }

  function showResult(result) {
    results += 1;
    const now = new Date();
    const sentence = sentenceOf(result);
    const claims = result.outcome === 'accepted' && result.claims ? Object.values(result.claims) : [];
    el('result').className = result.outcome;
    el('result-number').textContent = String(results);
    el('result-sentence').textContent = sentence;
    el('result-claims').textContent = claims.join(' · ');
    el('result').hidden = false;
    el('line').hidden = true;
    fullUntil = now.getTime() + FULL;
    // The strip never holds a claim.
    strip.unshift({
      number: results, outcome: result.outcome, sentence: sentence, at: now.getTime(),
      time: now.toLocaleTimeString(texts.lang, { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
    });
    strip = strip.slice(0, 3);
    drawStrip(now.getTime());
  }

  function drawStrip(now) {
    strip = strip.filter((entry) => now - entry.at < STRIP);
    // The newest one is not in the strip while it is shown at full size.
    const shown = strip.filter((entry, index) => !(index === 0 && now < fullUntil));
    el('strip').replaceChildren(...shown.map((entry) => {
      const item = document.createElement('li');
      item.className = entry.outcome;
      for (const [name, value] of [['number', entry.number], ['sentence', entry.sentence], ['time', entry.time]]) {
        const part = document.createElement('span');
        part.className = name;
        part.textContent = String(value);
        item.append(part);
      }
      return item;
    }));
  }

  function stopForOtherWindow() {
    stopped = true;
    session = null;
    el('qr').hidden = true;
    el('scan').hidden = true;
    el('asks-as').hidden = true;
    el('told').hidden = true;
    el('notice').textContent = texts.other_window;
    el('notice').hidden = false;
  }

  async function poll() {
    const mine = session;
    polling = true;
    const answer = await call('/till/poll', { id: mine.id, secret: mine.secret });
    polling = false;
    const now = Date.now();
    if (session !== mine || stopped || !answer) { return; }   // no answer shows nothing: it may be this till's network
    if (answer.status >= 500) { mine.failed = true; return; }
    if (answer.status === 401) { noCode(AGAIN); showUnavailable(); return; }
    if (answer.status === 404) {                              // after a sleep or a long gap: as expired
      if (mine.fetched) { line(texts.ran_out); }
      noCode(0);
      return;
    }
    if (answer.status !== 200) { return; }
    const told = answer.body;
    if (told.state === 'done') {
      showResult(told.result);
      call('/till/ack', { id: mine.id, secret: mine.secret });
      noCode(0);
      if (!asking) { ask(null); }
      return;
    }
    if (told.state === 'replaced') {
      if (told.by === page) { noCode(1000); } else { stopForOtherWindow(); }
      return;
    }
    if (told.state === 'expired') {
      if (mine.fetched) { line(texts.ran_out); }
      noCode(0);
      return;
    }
    showAvailable();
    if (told.state === 'fetched') {
      if (mine.failed) { line(texts.ours); }               // an answer of ours failed in between, and recorded no hint
      mine.fetched = true;
    }
    mine.failed = false;
    if (told.ours > mine.ours) { line(texts.ours); }
    else if (told.unlisted > mine.unlisted) { line(texts.unlisted); }
    else if (told.hints > mine.hints) { line(texts.unfinished); }
    mine.hints = told.hints; mine.ours = told.ours; mine.unlisted = told.unlisted;
    if (told.hints >= 2) { el('fallback').classList.add('large'); }
    if (told.state === 'waiting' && now - mine.born >= ROTATE && !asking && now >= nextAsk) { ask(mine.id); }
  }

  function tick() {
    const now = Date.now();
    if (now >= fullUntil) { el('result').hidden = true; }
    if (now >= lineUntil) { el('line').hidden = true; }
    drawStrip(now);
    if (stopped) { return; }
    if (!unavailable && now - lastAnswer > SILENT) { showUnavailable(); }
    if (wantNew) {
      if (!asking && now >= nextAsk) { ask(null); }
    } else if (session && !polling) {
      poll();
    }
  }

  async function awake() {
    try { if (navigator.wakeLock && document.visibilityState === 'visible') { await navigator.wakeLock.request('screen'); } }
    catch (error) { /* the device's own settings keep it awake, or do not */ }
  }

  document.addEventListener('visibilitychange', awake);
  awake();
  tick();
  setInterval(tick, 1000);
})();
