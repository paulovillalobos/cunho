// Enrolment of this device as a till. The code is in the fragment of the address, so it reached no server with
// the page; it is posted once, here, and then taken out of the address bar.
(async function () {
  'use strict';
  const texts = JSON.parse(document.getElementById('texts').textContent);
  const show = (id, text) => { const el = document.getElementById(id); if (text !== undefined) el.textContent = text; el.hidden = false; };
  const code = location.hash.slice(1);
  history.replaceState(null, '', location.pathname);
  let answer = null;
  try {
    answer = await fetch('/till/enrol', {
      method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: code }),
    });
  } catch (error) { answer = null; }
  if (answer && answer.status === 200) {
    const said = await answer.json();
    show('say');
    show('digits', String(said.confirm).replace(/(\d{3})(\d{3})/, '$1 $2'));
    show('then');
  } else {
    show('failed', answer && answer.status === 409 ? texts.enrol_used : texts.enrol_failed);
  }
})();
