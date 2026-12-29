(function () {
  'use strict';
  const main = document.querySelector('main');
  const { flow, kind, host } = main.dataset;
  const fresh = kind === 'new';
  const $ = (id) => document.getElementById(id);
  const say = (text) => { $('message').textContent = text; };
  const messages = {
    name: 'Choose another user name: 3 to 32 lowercase letters, digits, dots and dashes, starting with a letter.',
    mail: 'Enter a whole mail address.',
    taken: 'That user name is taken.',
    later: 'Too many codes for this address. Wait an hour and try again.',
    busy: 'Too many requests at once. Try again in a while.',
    code: 'That code is not right. After five wrong codes you have to ask for a new one.',
    password: 'Choose a longer password, at least 10 characters.',
    otp: 'The code of the new authenticator is not right. Check that the clock of the device is right.',
    proof: 'That does not match this account.',
    locked: 'Too many attempts. Wait a little and try again.',
    expired: 'This request has expired. Start again.',
  };
  let request = '';

  async function post(path, body) {
    say('');
    const r = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Sinty-Request': '1' },
      body: JSON.stringify(body),
      credentials: 'same-origin',
    }).catch(() => null);
    const out = r ? await r.json().catch(() => ({})) : {};
    if (r && r.status === 200) return out;
    say(messages[out.error] || 'It did not work. Try again.');
    return null;
  }

  function show(id) {
    for (const part of ['start', 'confirm', 'secure', 'done']) $(part).hidden = part !== id;
    $(id).querySelector('sinty-entry')?.focus();
  }

  const lost = () => (fresh ? 'new' : document.querySelector('input[name=lost]:checked').value);

  function choose() {
    for (const node of document.querySelectorAll('[data-for]')) node.hidden = !node.dataset.for.split(' ').includes(lost());
  }

  for (const node of document.querySelectorAll('input[name=lost]')) node.addEventListener('change', choose);

  function press(button, work) {
    let busy = false;
    const go = async () => {
      if (busy) return;
      busy = true;
      try { await work(); } finally { busy = false; }
    };
    $(button).addEventListener('click', go);
    $(button).closest('form')?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); go(); }
    });
  }

  press('send', async () => {
    const out = fresh
      ? await post('/account/new', { name: $('name').value, mail: $('mail').value })
      : await post('/account/recover', { who: $('who').value });
    if (!out) return;
    request = out.request;
    show('confirm');
  });

  press('check', async () => {
    const out = await post('/account/confirm', { request, code: $('code').value });
    if (!out) return;
    $('lead').textContent = `${out.name} at ${host}`;
    $('picture').src = out.picture;
    $('address').href = out.address;
    $('seed').textContent = out.seed;
    show('secure');
    choose();
  });

  const digits = (text) => /^\s*\d{6}\s*$/.test(text);
  const backup = (text) => /^\s*([a-z2-7]{4}[- ]?){4}\s*$/i.test(text);

  press('finish', async () => {
    let out;
    if (fresh) {
      out = await post('/account/finish', { request, flow, password: $('new-password').value, otp: $('new-otp').value });
    } else {
      const what = lost();
      const have = { password: $('have-otp').value, authenticator: $('have-password').value, both: $('have-backup').value }[what];
      const body = { request, flow, lost: what, newPassword: $('new-password').value, newOTP: $('new-otp').value };
      if (what === 'password' && digits(have)) body.otp = have;
      else if (what === 'authenticator' && !backup(have)) body.password = have;
      else body.backup = have;
      out = await post('/account/recover/finish', body);
    }
    if (!out) return;
    $('codes').textContent = out.codes.join('\n');
    show('done');
    $('save').addEventListener('click', () => {
      const link = document.createElement('a');
      link.download = `${host}-backup-codes.txt`;
      link.href = URL.createObjectURL(new Blob([out.codes.join('\n') + '\n'], { type: 'text/plain' }));
      link.click();
    });
    $('continue').addEventListener('click', () => {
      if (out.next) location.assign(out.next);
      else $('over').hidden = false;
    });
  });
  choose();
})();
