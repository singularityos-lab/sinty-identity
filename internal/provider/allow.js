(function () {
  'use strict';
  const flow = document.querySelector('main').dataset.flow;
  const $ = (id) => document.getElementById(id);
  const messages = {
    expired: 'This request has expired. Go back to the application and try again.',
    not_administrator: 'Only an administrator can allow an application.',
  };

  async function answer(allow) {
    $('message').textContent = '';
    const r = await fetch('/allow', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sinty-Request': '1' },
      body: JSON.stringify({ flow, allow }),
      credentials: 'same-origin',
    });
    const body = await r.json().catch(() => ({}));
    if (r.status === 200) location.assign(body.next);
    else $('message').textContent = messages[body.error] || 'The answer was not saved.';
  }

  if (!$('allow')) return;
  $('allow').addEventListener('click', () => answer(true));
  $('refuse').addEventListener('click', () => answer(false));
})();
