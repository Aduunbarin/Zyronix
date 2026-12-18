const el = id => document.getElementById(id);
const orgs = '/v1/organizations';
let session, challenge, membership, expiry;
let generation = 0;

function clearSession() {
  generation++;
  clearTimeout(expiry);
  session = challenge = membership = null;
  for (const id of ['account', 'message', 'org', 'records']) el(id).replaceChildren();
  for (const form of document.forms) form.reset();
  el('workspace').hidden = el('exchange').hidden = true;
  el('login').hidden = false;
}

async function api(path, body, method = 'POST') {
  const version = generation;
  const headers = {};
  if (body) {
    headers['Content-Type'] = 'application/json';
    if (session) headers['X-Nexus-CSRF'] = session.csrf_token;
  }
  const response = await fetch(path, {
    method: body ? method : 'GET', headers, body: JSON.stringify(body),
    mode: 'same-origin', redirect: 'error', cache: 'no-store',
  });
  const data = await response.json();
  if (version !== generation) throw Error('Sign in again.');
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) clearSession();
    if (response.status === 401 && path === '/v1/session') return null;
    if ([404, 409].includes(response.status)) el('records').replaceChildren();
    throw Error(data.error.message);
  }
  return data;
}

async function collection(path) {
  const items = [];
  let cursor = '';
  do {
    const page = await api(path + (cursor ? '?after=' + encodeURIComponent(cursor) : ''));
    items.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor);
  return items;
}

async function run(action) {
  const main = document.querySelector('main');
  if (main.inert) return;
  main.inert = true;
  el('notice').textContent = 'Working…';
  try {
    el('notice').textContent = await action() || '';
  } catch (error) {
    el('notice').textContent = error.message;
  } finally {
    main.inert = false;
  }
}

function submit(id, action) {
  el(id).onsubmit = event => {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.target));
    run(() => action(fields));
  };
}

async function openSession(data) {
  session = data;
  expiry = setTimeout(() => {
    clearSession();
    el('notice').textContent = 'Session expired. Sign in again.';
  }, Math.max(0, data.expires_at * 1000 - Date.now()));
  el('account').textContent = data.account;
  el('login').hidden = true;
  el('workspace').hidden = false;
  await memberships();
}

async function memberships(selected) {
  const list = await collection(orgs);
  el('org').replaceChildren(...list.map(o => new Option(o.name + ' · ' + o.role + ' · ' + o.id, o.id)));
  if (selected) el('org').value = selected;
  await refresh();
}

async function refresh() {
  el('records').replaceChildren();
  el('register').reset();
  el('registry').hidden = true;
  if (!el('org').value) return;
  const path = orgs + '/' + el('org').value;
  membership = await api(path);
  const records = await collection(path + '/agents');
  el('editor').hidden = !['owner', 'editor'].includes(membership.role);
  el('registry').hidden = false;
  if (!records.length) el('records').textContent = 'No agents registered yet.';
  for (const record of records) render(record, path + '/agents/' + record.agent_id);
}

function render(record, path) {
  const card = document.createElement('article');
  const add = (tag, label) => {
    const node = document.createElement(tag);
    node.textContent = label;
    card.append(node);
    return node;
  };
  add('small', record.state + ' · v' + record.version);
  add('h3', record.name);
  if (record.description) add('p', record.description);
  add('code', record.agent_id);
  add('p', 'Owner · ' + record.owner_account);
  add('p', 'Declared runtime · ' + record.declared_runtime_account);
  const history = add('button', 'View history');
  history.className = 'quiet';
  const versions = add('ol', '');
  history.onclick = () => run(async () => {
    versions.replaceChildren();
    for (const item of await collection(path + '/versions')) {
      const li = document.createElement('li');
      li.textContent = ['v' + item.version, item.change, new Date(item.recorded_at * 1000).toISOString(),
        item.changed_by, item.name, item.declared_runtime_account].join(' · ');
      versions.append(li);
    }
  });
  if (record.state === 'active' && (membership.role === 'owner' ||
      (membership.role === 'editor' && record.owner_account === session.account))) {
    add('button', 'Revoke record').onclick = () => run(async () => {
      if (!confirm('Permanently revoke this registry record? ' + record.name + ' · ' + record.agent_id)) return;
      await api(path + '/revoke', {expected_version: record.version});
      await refresh();
      return 'Registry record revoked. Stellar permissions are unchanged.';
    });
  }
  el('records').append(card);
}

submit('challenge', async ({account}) => {
  el('exchange').hidden = true;
  el('exchange').reset();
  challenge = await api('/v1/auth/challenge', {account});
  el('message').textContent = challenge.message;
  el('exchange').hidden = false;
});
submit('exchange', async ({signature}) => {
  const data = await api('/v1/auth/exchange', {challenge_id: challenge.challenge_id, signature});
  clearSession();
  await openSession(data);
});
submit('newOrg', async ({title}) => {
  const org = await api(orgs, {name: title.trim()});
  el('newOrg').reset();
  await memberships(org.id);
});
submit('register', async ({title, description, runtime}) => {
  await api(orgs + '/' + el('org').value + '/agents', {
    name: title.trim(), description: description.trim(), declared_runtime_account: runtime,
  });
  await refresh();
  return 'Agent registered.';
});
el('logout').onclick = () => run(async () => {
  await api('/v1/session/logout', {});
  clearSession();
  return 'Signed out.';
});
el('org').onchange = () => run(refresh);
el('reload').onclick = () => run(() => memberships(el('org').value));
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
run(async () => {
  const data = await api('/v1/session');
  if (data) await openSession(data);
});
