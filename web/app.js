'use strict';

const $ = id => document.getElementById(id);
const dialog = document.querySelector('dialog');
let selected = '', token = '', state, loading = false;
let active = true;
for (const event of ['pointerdown','keydown','scroll']) {
  document.addEventListener(event, () => {active = true;}, {passive:true});
}
let pocket = false, signedIn = false;
let generation = 0, noticeTimer;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function button(text, fn, cls) {
  const b = el('button', text, cls);
  b.type = 'button';
  b.onclick = fn;
  return b;
}

function notify(message) {
  $('notice').textContent = message;
  $('notice').hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { $('notice').hidden = true; }, 4000);
}

async function api(path, method = 'GET', body) {
  const activity = active;
  active = false;
  const response = await fetch('/admin/' + path, {
    method, redirect: 'error', cache: 'no-store', credentials: 'same-origin',
    signal: AbortSignal.timeout(10000),
    headers: {...(pocket ? {'X-Relay':'console','X-Relay-Active':activity ? '1' : '0'} : {Authorization: 'Bearer ' + token}), 'Content-Type': 'application/json'},
    body: JSON.stringify(body)
  });
  const result = await response.json().catch(() => null);
  if (!response.ok || !result) {
    const err = new Error(result?.error || 'Request failed (' + response.status + ')');
    err.status = response.status;
    throw err;
  }
  return result;
}

function signOut(message = '') {
  token = '';
  signedIn = false;
  generation++;
  state = undefined;
  loading = false;
  dialog.close();
  $('fields').replaceChildren();
  $('modal').onsubmit = null;
  $('login').hidden = false;
  $('console').hidden = $('session').hidden = $('notice').hidden = true;
  $('login-error').textContent = message;
  $('content').replaceChildren();
  $('secret').value = '';
  $('secret').focus();
}

async function refresh(force = false) {
  if ((!token && !signedIn) || (!force && (loading || dialog.open || document.hidden))) return;
  const current = ++generation;
  loading = true;
  try {
    const data = await api('state');
    if (generation !== current) return;
    for (const key of ['events','rules','clients']) data[key] ||= [];
    const first = !state;
    const changed = JSON.stringify(data) !== JSON.stringify(state);
    state = data;
    $('demo').hidden = !data.demo;
    if (first) {
      $('login').hidden = true;
      $('console').hidden = $('session').hidden = false;
      show();
    } else if (changed) render();
    $('sync').hidden = true;
  } catch (e) {
    if (generation !== current) return;
    if (!state || e.status === 401) signOut(e.message);
    else $('sync').hidden = false;
  } finally {
    if (generation === current) loading = false;
  }
}

$('login').onsubmit = async e => {
  e.preventDefault();
  if (pocket) return location.assign('/auth/login');
  token = $('secret').value.trim();
  $('secret').value = '';
  if (!token) return;
  const submit = $('login').querySelector('button');
  submit.disabled = true;
  $('login-error').textContent = '';
  await refresh(true);
  submit.disabled = false;
};
const sessionHeaders = {'X-Relay':'console'};
async function initLogin() {
  const button = $('login').querySelector('button');
  try {
    const response = await fetch('/auth/mode',{headers:sessionHeaders});
    if (!response.ok) throw new Error();
    const mode = await response.json();
    pocket = mode.oidc;
    signedIn = mode.authenticated;
    $('secret').disabled = $('token-label').hidden = pocket;
    button.textContent = pocket ? 'Sign in with Pocket ID' : 'Sign in';
    $('auth-hint').textContent = pocket ? '' : 'Your admin token stays in memory until you refresh or sign out.';
    button.disabled = false;
    if (signedIn) await refresh(true);
  } catch {
    $('login-error').textContent = 'Could not load sign-in options. Refresh to retry.';
  }
}
async function endSession(everywhere) {
  const r = await fetch(everywhere ? '/auth/revoke' : '/auth/logout',{method:'POST',headers:sessionHeaders});
  if (!r.ok && (everywhere || r.status !== 401)) throw new Error('Sign-out failed. Try again.');
  signOut();
}
$('logout').onclick = () => {
  if (!pocket) return signOut();
  openForm('Sign out?', 'Sign out', () => endSession(false), false,
    button('Sign out on all devices', () => $('modal').attempt(() => endSession(true)), 'link'));
};
initLogin();
setInterval(() => refresh(), 3000);

function show(id = '') {
  selected = id;
  render();
  scrollTo(0, 0);
}

const operation = r => JSON.stringify([r.method, r.path, r.entity || '']);
const words = text => text.replaceAll('_', ' ');
const plural = (n, word) => n + ' ' + word + (n === 1 ? '' : 's');

// Sensors are the common case, so only other domains are spelled out.
function requestLabel(r) {
  if (r.path === '/api/') return 'Check connection';
  const state = r.path.startsWith('/api/states/');
  if (!state && !isService(r.path)) return r.path;
  const [domain, name] = (state ? r.path.slice('/api/states/'.length) : r.entity).split('.');
  const verb = state ? (r.method === 'GET' ? 'Read' : 'Update') : words(r.path.split('/').pop());
  return verb[0].toUpperCase() + verb.slice(1) + ' ' + words(name || '') + (domain === 'sensor' ? '' : ' (' + words(domain) + ')');
}

// One entry per operation, whether it was requested, has a rule, or both.
function operations(c) {
  const found = new Map(), rejected = [];
  const entry = r => {
    const key = operation(r);
    if (!found.has(key)) found.set(key, {request:r, events:[]});
    return found.get(key);
  };
  for (const r of state.rules.filter(r => r.client === c.id)) entry(r)[r.action] = r;
  for (const e of state.events.filter(e => e.client === c.id)) {
    if (supported(e)) entry(e).events.push(e);
    else rejected.push(e);
  }
  const target = o => o.request.entity || o.request.path;
  const list = [...found.values()].sort((a, b) => target(a).localeCompare(target(b)) || operation(a.request).localeCompare(operation(b.request)));
  return {list, rejected};
}
const allowed = o => Boolean(o.allow && !o.deny);

function line(...items) {
  const row = el('div', null, 'line');
  row.append(...items);
  return row;
}

function render() {
  const root = $('content');
  const focused = root.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  root.replaceChildren();
  const c = state.clients.find(c => c.id === selected);
  if (c) renderClient(root, c);
  else renderClients(root);
  if (focused) [...root.querySelectorAll('[data-key]')].find(n => n.dataset.key === focused)?.focus({preventScroll:true});
}

function renderClients(root) {
  root.append(line(el('h1', 'Clients'), button('Add', newClient, 'link')));
  if (!state.clients.length) root.append(el('p', 'Add a client for each app that needs Home Assistant.', 'empty'));
  const list = el('div', null, 'list');
  for (const c of state.clients) {
    const item = button('', () => show(c.id), 'row');
    item.dataset.key = c.id;
    item.append(el('span', c.name, 'label'),
      el('span', c.learning ? 'Learning' : operations(c).list.filter(allowed).length + ' allowed', 'hint'));
    list.append(item);
  }
  if (state.clients.length) root.append(list);
  const former = state.events.filter(e => !state.clients.some(c => c.id === e.client));
  if (former.length) root.append(button('Removed clients', () => showHistory('Removed clients', former, true), 'link quiet'));
}

function renderClient(root, c) {
  const {list, rejected} = operations(c);
  const back = button('‹', () => show(), 'icon');
  back.setAttribute('aria-label', 'All clients');
  const more = button('⋯', () => clientMenu(c), 'icon');
  more.setAttribute('aria-label', 'Client options');
  root.append(line(back, el('h1', c.name), more));
  if (c.learning) root.append(line(el('p', 'Sensor reads pass until ' + clock(c.until) + '. Switch on what to keep.'),
    button('Stop', async () => {
      try { await editClient(c, {learning:false}); } catch (e) { notify(e.message); }
    }, 'link')));
  if (list.length) {
    const box = el('div', null, 'list');
    for (const o of list) {
      const label = requestLabel(o.request), key = operation(o.request);
      const row = el('div', null, 'row');
      const info = button(label, () => showOperation(o), 'label');
      info.dataset.key = 'info' + key;
      const toggle = button('', async () => {
        toggle.disabled = true;
        await choose(o, !allowed(o));
        toggle.disabled = false;
      }, 'switch');
      toggle.dataset.key = 'switch' + key;
      toggle.setAttribute('role', 'switch');
      toggle.setAttribute('aria-checked', allowed(o));
      toggle.setAttribute('aria-label', 'Allow: ' + label);
      row.append(info, toggle);
      box.append(row);
    }
    root.append(box);
  } else root.append(el('p', 'Requests from this client will appear here.', 'empty'));
  if (rejected.length) root.append(button(plural(rejected.length, 'unsupported request') + ' blocked',
    () => showHistory('Unsupported requests', rejected), 'link quiet'));
}

const clock = time => new Date(time).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'});

function historyList(events, named) {
  const list = el('div', null, 'history');
  for (const e of events.slice(0, 20)) {
    const what = named ? (e.name || 'Former client') + ' · ' + requestLabel(e) + ' · ' : '';
    list.append(el('p', new Date(e.time).toLocaleString([], {dateStyle:'short', timeStyle:'medium'}) + ' · ' + what +
      (e.status || 'Pending') + ' · ' + e.reason + (e.source ? ' · ' + e.source : ''), 'hint'));
  }
  if (events.length > 20) list.append(el('p', plural(events.length - 20, 'older request') + ' not shown', 'hint'));
  return list;
}

function showHistory(title, events, named = false) {
  openSheet(title, historyList(events, named));
}

function showOperation(o) {
  const {method, path, entity} = o.request;
  const nodes = [el('p', method + ' ' + path + (entity ? ' → ' + entity : ''), 'mono'),
    o.events.length ? historyList(o.events) : el('p', 'No recent requests.', 'hint')];
  if (o.allow || o.deny) nodes.push(button('Forget this choice', () => $('modal').attempt(async () => {
    // Drop the allow first so access never widens in between.
    for (const rule of [o.allow, o.deny]) if (rule) await api('rules/' + encodeURIComponent(rule.id), 'DELETE');
    dialog.close();
    await refresh(true);
  }), 'link'));
  openSheet(requestLabel(o.request), ...nodes);
}

function clientMenu(c) {
  const items = [button('Add permission', () => newRule(c)), button('Rename', () => rename(c))];
  if (!c.learning && state.learningEnabled) items.push(button('Start learning', () => startLearning(c)));
  items.push(button('Replace token', () => rotate(c)), button('Remove client', () => remove(c), 'danger'));
  const menu = el('div', null, 'menu');
  menu.append(...items);
  openSheet(c.name, menu);
}

async function choose(o, allow) {
  if (!allow || o.request.method !== 'POST') {
    try { await saveChoice(o, allow); } catch (e) { notify(e.message); await refresh(true); }
    return;
  }
  openForm(requestLabel(o.request) + '?', 'Allow', async () => {
    await saveChoice(o, true);
    dialog.close();
  }, false, el('p', 'This changes Home Assistant and can trigger automations or grouped devices.'));
}
// Add the new rule before removing its opposite. Deny wins while both exist.
async function saveChoice(o, allow) {
  const {method, path, entity = ''} = o.request;
  const action = allow ? 'allow' : 'deny', old = allow ? o.deny : o.allow;
  if (!o[action]) await api('rules', 'POST', {client:selected, method, path, entity, action});
  if (old) await api('rules/' + encodeURIComponent(old.id), 'DELETE');
  await refresh(true);
}

async function editClient(c,patch) {
  await api('clients/'+c.id,'PATCH',patch);
  dialog.close();
  await refresh(true);
}
function startLearning(c) {
  openForm('Start learning?', 'Start', () => editClient(c,{learning:true}), false,
    el('p', 'For 30 minutes, sensor reads pass unless switched off. Writes still need your approval.'));
}
function rename(c) {
  openForm('Rename client','Save', () => editClient(c,{name:input.value.trim()}));
  const input = field('Name', c.name);
}

function openForm(title, submit, handler, danger = false, ...content) {
  $('modal-title').textContent = title;
  $('modal-error').textContent = '';
  $('fields').replaceChildren(...content);
  $('cancel').hidden = false;
  $('cancel').textContent = submit ? 'Cancel' : 'Close';
  $('submit').hidden = !submit;
  $('submit').classList.toggle('danger', danger);
  $('submit').textContent = submit;
  $('modal').attempt = async action => {
    $('submit').disabled = $('cancel').disabled = true;
    $('modal-error').textContent = '';
    try {
      await action();
    } catch (err) {
      $('modal-error').textContent = err.message;
    } finally {
      $('submit').disabled = $('cancel').disabled = false;
    }
  };
  $('modal').onsubmit = e => {
    e.preventDefault();
    if (submit) $('modal').attempt(handler);
  };
  if (!dialog.open) dialog.showModal();
}
const openSheet = (title, ...content) => openForm(title, '', null, false, ...content);
$('cancel').onclick = () => dialog.close();
dialog.onclick = e => { if (e.target === dialog && $('submit').hidden) dialog.close(); };
dialog.oncancel = e => { if ($('submit').disabled) e.preventDefault(); };
dialog.onclose = () => {
  if (dialog.open) return;
  $('fields').replaceChildren();
  $('modal').onsubmit = null;
};

function field(label, value, options) {
  const input = el(options ? 'select' : 'input');
  if (options) for (const [id, name] of options) input.add(new Option(name, id));
  input.required = true;
  input.spellcheck = false;
  if (value) input.value = value;
  const wrapper = el('label', label);
  wrapper.append(input);
  $('fields').append(wrapper);
  if ($('fields').querySelectorAll('input,select').length === 1) input.focus();
  return input;
}

function rotate(c) {
  openForm('Replace token?', 'Replace', async () => {
    await revealToken(await api('rotate/'+c.id, 'POST'));
  }, true, el('p','The current token stops working immediately. Permissions stay.'));
}

async function revealToken(result) {
    openForm('Copy this token', 'Done', () => dialog.close());
    $('cancel').hidden = true;
    $('fields').append(el('p', 'It is shown only once. Use it as the access token in your app.'));
    const secret = field('Token', result.token);
    secret.readOnly = true;
    secret.className = 'mono';
    secret.onfocus = () => secret.select();
    const copy = button('Copy', async () => {
      try {
        await navigator.clipboard.writeText(secret.value);
        copy.textContent = 'Copied';
      } catch {
        secret.focus();
        secret.select();
        copy.textContent = 'Selected — copy manually';
      }
    });
    $('fields').append(copy);
    secret.focus();
    await refresh(true);
    if (state) show(result.id);
}

function newClient() {
  openForm('New client', 'Create', async () => {
    await revealToken(await api('clients','POST',{name:name.value.trim(), learning:false}));
  });
  const name = field('Name');
  name.maxLength = 100;
  name.placeholder = 'Weather station';
}

const entityPattern = /^[a-z0-9_]{1,100}\.[a-z0-9_]{1,100}$/;
const isService = path => /^\/api\/services\/[a-z0-9_]+\/[a-z0-9_]+$/.test(path);
function supported({method, path, entity}) {
  if (method === 'GET' && path === '/api/') return true;
  if (method === 'POST' && isService(path)) return entityPattern.test(entity);
  return ['GET', 'POST'].includes(method) && path.startsWith('/api/states/') &&
    entityPattern.test(path.slice('/api/states/'.length));
}

function newRule(c) {
  openForm('Add permission', 'Allow', async () => {
    const body = getRule();
    if (!supported(body)) throw new Error('Enter one entity ID, for example sensor.outdoor.');
    const known = operations(c).list.find(o => operation(o.request) === operation(body));
    await saveChoice(known || {request:body}, true);
    dialog.close();
  });
  const kind = field('Action','status',[
    ['status','Check connection'],['read','Read an entity'],['update','Update a sensor'],
    ['turn_on','Turn on'],['turn_off','Turn off']
  ]);
  const entity = field('Entity ID','');
  const help = el('p');
  function getRule() {
    const op = kind.value;
    const target = entity.value.trim();
    const rule = {method:'GET',path:'/api/',entity:''};
    if (op === 'status') return rule;
    if (op !== 'read') rule.method = 'POST';
    if (op.startsWith('turn_')) {
      rule.path = '/api/services/' + target.split('.')[0] + '/' + op;
      rule.entity = target;
    } else rule.path = '/api/states/' + target;
    return rule;
  }
  function update() {
    const op = kind.value;
    entity.parentElement.hidden = entity.disabled = op === 'status';
    entity.placeholder = op.startsWith('turn_') ? 'light.kitchen' : 'sensor.outdoor';
    help.textContent = {
      status:'', read:'',
      update:'Works for sensor.* only. Can trigger automations.'
    }[op] ?? 'Works for light.*, switch.* and input_boolean.*. Can trigger automations or grouped devices.';
  }
  kind.oninput = update;
  update();
  $('fields').append(help);
}
function remove(c) {
  openForm('Remove ' + c.name + '?', 'Remove', async () => {
    await api('clients/' + encodeURIComponent(c.id), 'DELETE');
    dialog.close();
    await refresh(true);
  }, true, el('p', 'Its token stops working and its permissions are deleted.'));
}
