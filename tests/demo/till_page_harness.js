// The hosted till's page script (src/cunho_verifier/pages/till.js) run against a pretend browser and a pretend
// verifier, one second at a time: the rules of the till that live in the page. Run by test_verifier_till.py with
// node; each scenario throws when a rule does not hold, and its name is printed when it does.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(path.join(__dirname, '../../src/cunho_verifier/pages/till.js'), 'utf8');
const TEXTS = {
  lang: 'pt-PT', not_available: 'NOT AVAILABLE', other_window: 'OTHER WINDOW', ran_out: 'RAN OUT', ours: 'OURS',
  unlisted: 'UNLISTED', unfinished: 'UNFINISHED', result_accepted: 'ACCEPTED', result_claims: 'SHARE ALL',
  result_other: 'OTHER',
};

function element() {
  const classes = new Set();
  return {
    hidden: false, textContent: '', className: '', children: [],
    classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), contains: (c) => classes.has(c) },
    replaceChildren(...nodes) { this.children = nodes; },
    append(node) { this.children.push(node); },
  };
}

// A world: the clock, the page's elements, and the verifier as the scenario scripts it.
function start(serve) {
  const w = { now: 1_000_000, calls: [], timers: [], tick: null, elements: {}, serve: serve };
  w.el = (id) => (w.elements[id] = w.elements[id] || element());
  for (const id of ['notice', 'support', 'line', 'result']) { w.el(id).hidden = true; }
  w.el('texts').textContent = JSON.stringify(TEXTS);
  class FakeDate {
    constructor() { this.at = w.now; }
    getTime() { return this.at; }
    toLocaleTimeString() { return 't' + this.at; }
    static now() { return w.now; }
  }
  const context = {
    Date: FakeDate, JSON, String, Object, Uint8Array, Promise,
    AbortController,
    btoa: (text) => Buffer.from(text, 'binary').toString('base64'),
    crypto: { getRandomValues: (bytes) => bytes.fill(7) },
    navigator: {},
    DOMParser: class { parseFromString(text) { return { body: { firstElementChild: { svg: text } } }; } },
    document: {
      getElementById: w.el, visibilityState: 'visible', addEventListener() {},
      createElement: element, importNode: (node) => node,
    },
    setInterval: (fn) => { w.tick = fn; },
    setTimeout: (fn, ms) => { const timer = { fn, at: w.now + ms }; w.timers.push(timer); return timer; },
    clearTimeout: (timer) => { w.timers = w.timers.filter((held) => held !== timer); },
    fetch: (url, options) => new Promise((resolve, reject) => {
      const body = JSON.parse(options.body);
      w.calls.push({ at: w.now, url, body });
      const said = w.serve(url, body, w);
      if (said === 'hang') { options.signal.addEventListener('abort', () => reject(new Error('aborted'))); return; }
      if (said === 'down') { reject(new Error('refused')); return; }
      resolve({ status: said.status, json: async () => { if (said.body === undefined) { throw new Error('none'); } return said.body; } });
    }),
  };
  vm.runInNewContext(SOURCE, context);
  w.page = w.calls[0] ? w.calls[0].body.page : null;
  return w;
}

const settle = async () => { for (let i = 0; i < 20; i += 1) { await new Promise((done) => setImmediate(done)); } };

async function step(w, seconds = 1) {
  for (let i = 0; i < seconds; i += 1) {
    w.now += 1000;
    for (const timer of w.timers.filter((held) => held.at <= w.now)) {
      w.timers = w.timers.filter((held) => held !== timer);
      timer.fn();
    }
    await settle();
    w.tick();
    await settle();
  }
}

const asks = (w, since = 0) => w.calls.filter((call) => call.url === '/till/sessions' && call.at >= since);
const polls = (w, since = 0) => w.calls.filter((call) => call.url === '/till/poll' && call.at >= since);

// A verifier that gives codes s1, s2, ... and says of each what the scenario set in `states`.
function verifier(states = {}) {
  let made = 0;
  const serve = (url, body) => {
    if (serve.all) { return serve.all; }
    if (url === '/till/sessions') {
      if (serve.sessions) { return typeof serve.sessions === 'function' ? serve.sessions(body) : serve.sessions; }
      made += 1;
      return { status: 201, body: { id: 's' + made, secret: 'k' + made, qr: '<svg>' + made + '</svg>' } };
    }
    if (url === '/till/poll') {
      if (serve.poll) { return serve.poll; }
      return { status: 200, body: states[body.id] || { state: 'waiting', hints: 0, ours: 0, unlisted: 0 } };
    }
    return { status: 204 };
  };
  return serve;
}

const fetched = (more = {}) => ({ state: 'fetched', hints: 0, ours: 0, unlisted: 0, ...more });
const code = (w) => (w.el('qr').hidden ? null : w.el('qr').children[0].svg);

const scenarios = {
  async 'a code by itself, its result at full size, then the strip, and never a claim in the strip'() {
    const states = {};
    const w = start(verifier(states));
    await settle();
    assert.equal(code(w), '<svg>1</svg>');
    assert.equal(w.page.length, 22);
    await step(w, 3);
    assert.deepEqual(polls(w).map((call) => call.body), Array(3).fill({ id: 's1', secret: 'k1' }));
    states.s1 = { state: 'done', result: { outcome: 'accepted', claims: { institution: 'Universidade' } } };
    await step(w);
    assert.equal(w.el('result').hidden, false);
    assert.equal(w.el('result').className, 'accepted');
    assert.equal(w.el('result-sentence').textContent, 'ACCEPTED');
    assert.equal(w.el('result-claims').textContent, 'Universidade');
    assert.equal(w.el('result-number').textContent, '1');
    assert.ok(w.calls.some((call) => call.url === '/till/ack' && call.body.id === 's1'), 'acknowledged');
    assert.equal(code(w), '<svg>2</svg>', 'the next code at once, with no tap');
    assert.equal(w.el('strip').children.length, 0, 'not in the strip while at full size');
    states.s2 = { state: 'done', result: { outcome: 'refused', code: 'claims' } };
    await step(w);
    assert.equal(w.el('result-number').textContent, '2', 'two results in a row are seen as two');
    assert.equal(w.el('result-sentence').textContent, 'SHARE ALL');
    assert.equal(w.el('result-claims').textContent, '', 'a refusal shows no claim');
    assert.equal(w.el('strip').children.length, 1);
    states.s3 = { state: 'done', result: { outcome: 'try_again', code: 'a code with no sentence' } };
    await step(w);
    assert.equal(w.el('result-sentence').textContent, 'OTHER', 'never a raw code');
    await step(w, 5);
    assert.equal(w.el('result').hidden, true, 'full size for five seconds');
    const strip = w.el('strip').children;
    assert.deepEqual(strip.map((item) => item.className), ['try_again', 'refused', 'accepted']);
    const words = strip.map((item) => item.children.map((part) => part.textContent).join('|')).join('|');
    assert.ok(!words.includes('Universidade'), 'the strip never holds a claim');
    await step(w, 60);
    assert.equal(w.el('strip').children.length, 0, 'and nothing older than a minute');
  },

  async 'a code nobody fetched is rotated after a minute, and one somebody fetched is kept'() {
    const states = {};
    const serve = verifier(states);
    const w = start(serve);
    await settle();
    await step(w, 59);
    assert.equal(asks(w).length, 1);
    await step(w, 2);
    assert.deepEqual(asks(w)[1].body, { page: w.page, rotate: 's1' });
    assert.equal(code(w), '<svg>2</svg>');
    // The next rotation is refused: a wallet fetched the code a moment before.
    serve.sessions = { status: 200, body: { state: 'fetched' } };
    states.s2 = fetched();
    await step(w, 61);
    const rotations = asks(w).filter((call) => call.body.rotate === 's2');
    assert.ok(rotations.length <= 1, 'a fetched code is not asked away again and again');
    assert.equal(code(w), '<svg>2</svg>');
    assert.ok(polls(w, w.now - 3000).every((call) => call.body.id === 's2'), 'and it is polled on');
  },

  async 'a rotation that fails leaves the session as it is, and its result is still shown'() {
    for (const failure of [{ status: 502 }, { status: 500 }, { status: 429 }, 'hang', 'down']) {
      const states = {};
      const serve = verifier(states);
      const w = start(serve);
      await settle();
      await step(w, 59);
      serve.sessions = failure;
      await step(w, 3);
      assert.ok(asks(w).some((call) => call.body.rotate === 's1'), 'the rotation was asked');
      assert.equal(code(w), '<svg>1</svg>', 'the code stays');
      assert.ok(polls(w, w.now - 1000).length >= 1, 'and is polled');
      assert.ok(!asks(w).slice(1).some((call) => !call.body.rotate), 'no plain call ends it');
      states.s1 = { state: 'done', result: { outcome: 'accepted', claims: {} } };
      serve.sessions = null;
      await step(w);
      assert.equal(w.el('result-sentence').textContent, 'ACCEPTED', JSON.stringify(failure));
    }
  },

  async 'a lost reply is repaired without a tap'() {
    const serve = verifier();
    serve.sessions = 'hang';
    const w = start(serve);
    await settle();
    await step(w, 3);   // no answer within three seconds
    serve.sessions = null;
    await step(w, 2);
    assert.equal(code(w), '<svg>1</svg>');
    assert.equal(w.el('notice').hidden, true, 'ten seconds had not passed');
  },

  async 'replaced by this page it asks again; by another window it stops'() {
    const states = {};
    const w = start(verifier(states));
    await settle();
    states.s1 = { state: 'replaced', by: w.page, hints: 0, ours: 0, unlisted: 0 };
    await step(w);
    assert.equal(code(w), null, 'a code that is over is not left on screen');
    await step(w, 2);
    assert.equal(code(w), '<svg>2</svg>');
    states.s2 = { state: 'replaced', by: 'another page', hints: 0, ours: 0, unlisted: 0 };
    await step(w);
    assert.equal(w.el('notice').textContent, 'OTHER WINDOW');
    assert.equal(code(w), null);
    assert.equal(w.el('told').hidden, true);
    const before = w.calls.length;
    await step(w, 30);
    assert.equal(w.calls.length, before, 'and calls nothing more');
  },

  async 'not enrolled or not ready: not available, asked again every five seconds, back by itself'() {
    for (const refusal of [{ status: 401 }, { status: 503, body: { detail: 'not_ready' } }, { status: 500 }, { status: 403 }, { status: 429 }]) {
      const serve = verifier();
      serve.sessions = refusal;
      const w = start(serve);
      await settle();
      assert.equal(w.el('notice').textContent, 'NOT AVAILABLE', JSON.stringify(refusal));
      assert.equal(w.el('notice').hidden, false);
      assert.equal(w.el('support').hidden, false);
      assert.equal(w.el('told').hidden, true, 'the notice goes with the code');
      assert.equal(code(w), null);
      await step(w, 20);
      assert.equal(asks(w).length, 5, 'at 0, 5, 10, 15 and 20 seconds');
      serve.sessions = null;
      await step(w, 5);
      assert.equal(code(w), '<svg>1</svg>');
      assert.equal(w.el('notice').hidden, true);
      assert.equal(w.el('support').hidden, true);
      assert.equal(w.el('told').hidden, false, 'and comes back with it');
    }
  },

  async 'a till that was revoked while showing a code'() {
    const serve = verifier();
    const w = start(serve);
    await settle();
    serve.all = { status: 401 };
    await step(w);
    assert.equal(code(w), null);
    assert.equal(w.el('notice').textContent, 'NOT AVAILABLE');
  },

  async 'no answer for ten seconds: not available, and then one call every five seconds'() {
    for (const silence of ['down', 'hang', { status: 502 }, { status: 504 }, { status: 503 }]) {
      const serve = verifier();
      const w = start(serve);
      await settle();
      serve.all = silence;
      await step(w, 9);
      assert.equal(w.el('notice').hidden, true, 'not yet');
      await step(w, 3);
      assert.equal(w.el('notice').hidden, false, JSON.stringify(silence));
      assert.equal(code(w), null);
      // A session it still holds is polled; once it has none, it asks every five seconds, not every second.
      serve.all = null;
      serve.poll = { status: 404 };
      serve.sessions = silence;
      await step(w, 2);
      const since = w.now;
      await step(w, 30);
      const made = asks(w, since).length;
      // (a call that hangs takes three seconds to give up, and the five are counted from there)
      assert.ok(made >= 3 && made <= 7, 'about one every five seconds, never one a second: was ' + made);
      serve.poll = null;
      serve.sessions = null;
      await step(w, 6);
      assert.equal(code(w) !== null, true, 'back by itself');
      assert.equal(w.el('notice').hidden, true);
    }
  },

  async 'the hint lines, the fallback line after two hints, and our own failure'() {
    const states = {};
    const serve = verifier(states);
    const w = start(serve);
    await settle();
    states.s1 = fetched({ hints: 1, ours: 1 });
    await step(w);
    assert.equal(w.el('line').textContent, 'OURS');
    assert.equal(w.el('line').hidden, false);
    assert.equal(w.el('fallback').classList.contains('large'), false);
    await step(w, 5);
    assert.equal(w.el('line').hidden, true, 'for five seconds');
    states.s1 = fetched({ hints: 2, ours: 1, unlisted: 1 });
    await step(w);
    assert.equal(w.el('line').textContent, 'UNLISTED');
    assert.equal(w.el('fallback').classList.contains('large'), true, 'two hints on one code');
    states.s1 = fetched({ hints: 3, ours: 1, unlisted: 1 });
    await step(w);
    assert.equal(w.el('line').textContent, 'UNFINISHED');
    assert.equal(w.el('result').hidden, true, 'a hint is no result');
    // An answer of ours failed in between and left no hint: said when a later poll succeeds.
    await step(w, 6);
    serve.poll = { status: 500 };
    await step(w);
    assert.equal(w.el('line').hidden, true);
    serve.poll = null;
    await step(w);
    assert.equal(w.el('line').textContent, 'OURS');
    // The code changes: the fallback line is as it was.
    states.s1 = { state: 'done', result: { outcome: 'accepted', claims: {} } };
    await step(w);
    assert.equal(w.el('fallback').classList.contains('large'), false);
  },

  async 'a code that ran out, or that the verifier no longer knows'() {
    for (const [over, wasFetched] of [[{ status: 404 }, true], [{ status: 404 }, false], [null, true]]) {
      const states = {};
      const serve = verifier(states);
      const w = start(serve);
      await settle();
      if (wasFetched) { states.s1 = fetched(); }
      await step(w);
      if (over) { serve.poll = over; } else { states.s1 = { state: 'expired', hints: 0, ours: 0, unlisted: 0 }; }
      await step(w);
      serve.poll = null;
      assert.equal(w.el('line').hidden, !wasFetched);
      if (wasFetched) { assert.equal(w.el('line').textContent, 'RAN OUT'); }
      await step(w);
      assert.equal(code(w), '<svg>2</svg>');
      assert.deepEqual(asks(w)[1].body, { page: w.page }, 'asked without rotate');
    }
  },

  async 'refused a new code while one is on screen: the one on screen stays'() {
    const states = {};
    const serve = verifier(states);
    const w = start(serve);
    await settle();
    await step(w, 59);
    serve.sessions = { status: 429 };
    await step(w, 12);
    assert.equal(code(w), '<svg>1</svg>');
    assert.equal(w.el('notice').hidden, true);
    assert.ok(asks(w).length <= 4, 'and it asks again every five seconds, not every second');
  },
};

(async () => {
  const only = process.argv[2];
  for (const [name, run] of Object.entries(scenarios)) {
    if (only && !name.includes(only)) { continue; }
    await run();
    console.log('ok: ' + name);
  }
})().catch((error) => { console.error(error); process.exit(1); });
