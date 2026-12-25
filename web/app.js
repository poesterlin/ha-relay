'use strict';

const $ = id => document.getElementById(id);
const dialog = document.querySelector('dialog');
let selected = '', view = 'traffic', token = '', state, loading = false;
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

function sync(text, live = false) {
  $('sync').textContent = text;
  $('sync').classList.toggle('live', live);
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
    sync('Live', true);
  } catch (e) {
    if (generation !== current) return;
    if (!state || e.status === 401) signOut(e.message);
    else sync('Stale data');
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
    $('auth-hint').textContent = pocket ? 'Only approved Pocket ID accounts can manage Relay.' : 'Your admin token stays in memory until you refresh or sign out.';
    button.disabled = false;
    if (signedIn) await refresh(true);
  } catch {
    $('login-error').textContent = 'Could not load sign-in options. Refresh to retry.';
  }
}
$('logout').onclick = async () => {
  if (pocket) {
    try {
      const r = await fetch('/auth/logout',{method:'POST',headers:sessionHeaders});
      if (!r.ok && r.status !== 401) throw new Error();
    } catch { notify('Sign-out failed. Try again.'); return; }
  }
  signOut();
};
initLogin();
setInterval(() => refresh(), 3000);

function show(id = '', tab = 'traffic') {
  selected = id;
  view = tab;
  render();
}

function operation(r) {
  return JSON.stringify([r.method, r.path, r.entity]);
}

function requestLabel(r) {
  if (r.path === '/api/') return 'Check connection';
  if (r.path.startsWith('/api/states/')) return (r.method === 'GET' ? 'Read ' : 'Update ') + r.path.slice(12);
  if (isService(r.path)) return r.path.split('/').slice(-2).join('.') + ' · ' + r.entity;
  return r.path;
}

function render() {
  const root = $('content');
  const current = state.clients.find(c => c.id === selected);
  const expanded = new Set([...root.querySelectorAll('details[open]')].map(d => d.dataset.key));
  root.replaceChildren();
  function line(...items) {
    const row = el('div', null, 'line');
    row.append(...items);
    return row;
  }
  function mode(c) {
    return el('span', c.learning ? 'Learning' : 'Locked', 'badge ' + (c.learning ? 'learning' : 'allow'));
  }
  function history(events, key, archived = false) {
    const details = el('details');
    details.dataset.key = key;
    details.open = expanded.has(key);
    details.append(el('summary', archived ? 'Archived activity' : events.length + (events.length === 1 ? ' request' : ' requests') +
      ' · Last ' + new Date(events[0].time).toLocaleTimeString() + ' · ' + (events[0].status || 'Pending')));
    for (const e of events) {
      const row = el('p', new Date(e.time).toLocaleString() + ' · ' + (e.status || 'Pending') + ' · ' + e.reason, 'hint');
      if (e.source) row.append(' · ' + e.source);
      if (archived) row.prepend(el('strong', (e.name || 'Former client') + ' · ' + requestLabel(e) + ' — '));
      details.append(row);
    }
    return details;
  }
  if (!current) {
    root.append(line(el('h1', 'Clients'), button('+ New client', newClient, 'primary')));
    if (!state.clients.length) {
      const box = el('div', null, 'card welcome');
      box.append(el('h2','Connect your first app'), el('p','Give it a name and a Relay token. Review its requests, then lock in the permissions you choose.'));
      root.append(box);
    }
    for (const c of state.clients) {
      const events = state.events.filter(e => e.client === c.id);
      const item = button('', () => show(c.id), 'client-card');
      const info = el('div');
      info.append(el('strong', c.name), el('div', events.length ? 'Last request ' + new Date(events[0].time).toLocaleString() : 'No requests yet', 'hint'));
      item.append(info, mode(c), el('span','›'));
      root.append(item);
    }
    const archived = state.events.filter(e => !state.clients.some(c => c.id === e.client));
    if (archived.length) root.append(history(archived, 'archive', true));
    if (pocket) root.append(button('Sign out all sessions', () => {
      openForm('Sign out everywhere?', 'End all sessions', async () => {
        const r = await fetch('/auth/revoke',{method:'POST',headers:sessionHeaders});
        if (!r.ok) throw new Error('Could not end sessions');
        signOut();
      }, true);
      $('fields').append(el('p','Everyone will need to sign in again. Client tokens keep working.'));
      dialog.showModal();
    }, 'link'));
    return;
  }
  const c = current;
  const rules = state.rules.filter(r => r.client === c.id);
  const groups = new Map();
  for (const e of state.events.filter(e => e.client === c.id)) {
    const key = operation(e) + (e.status === 400 && e.decision === 'deny' ? e.reason : '');
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(e);
  }
  const allows = rules.filter(r => r.action === 'allow' && !rules.some(d => d.action === 'deny' && operation(d) === operation(r))).length;
  root.append(button('‹ All clients', () => show(), 'link'), line(el('h1', c.name), mode(c)));
  const panel = el('div', null, 'panel ' + (c.learning ? 'learning' : 'locked'));
  panel.append(el('p', c.learning ? 'Learning until ' + new Date(c.until).toLocaleTimeString() + '. Sensor reads and status checks pass unless denied. Writes need your approval.' :
    'Only saved permissions pass. Everything else is blocked.'));
  if (c.learning || state.learningEnabled) panel.append(button(c.learning ? 'Lock in rules (' + allows + ')' : 'Resume learning', () => changeMode(c, allows), c.learning ? 'primary' : ''));
  root.append(panel);
  const nav = el('nav');
  for (const [id,label] of [['traffic','Requests'],['rules','Rules (' + rules.length + ')'],['settings','Settings']]) {
    const b = button(label, () => show(c.id, id));
    if (view === id) b.setAttribute('aria-current','page');
    nav.append(b);
  }
  root.append(nav);
  if (view === 'settings') {
    root.append(line(button('Rename', () => rename(c)), button('Rotate token', () => rotate(c)), button('Revoke token', () => remove(c,true), 'danger')));
    return;
  }
  if (view === 'rules') {
    root.append(line(el('p', c.learning ? 'Denies apply immediately.' : 'Deny overrides allow.'), button('+ Add rule', () => newRule({client:c.id}))));
    for (const r of rules) {
      const info = el('div');
      info.append(el('strong',requestLabel(r)),el('div',r.method + ' ' + r.path,'hint mono'));
      root.append(line(info, el('span',r.action,'badge '+r.action), button('Remove', () => remove(r,false))));
    }
    return;
  }
  if (!groups.size) root.append(el('p','Waiting for requests. Use this client’s Relay token in the app’s access token field.', 'welcome'));
  for (const [key,events] of groups) {
    const e = events[0];
    const box = el('article');
    const deny = rules.find(r => operation(r) === operation(e) && r.action === 'deny');
    const allow = rules.find(r => operation(r) === operation(e) && r.action === 'allow');
    const controls = el('div',null,'choices');
    if (!supported(e) || (e.status === 400 && e.decision === 'deny')) controls.append(el('span', e.reason,'hint deny'));
    else if (deny || allow) {
      controls.append(el('span', deny ? 'Denied' : 'Allowed', 'badge ' + (deny ? 'deny' : 'allow')),
        button('Undo', () => remove(deny || allow,false),'link'));
    } else {
      controls.append(button('Allow', () => saveChoice(e,'allow'),'allow'), button('Deny', () => saveChoice(e,'deny'),'deny'));
    }
    const info = el('div');
    info.append(el('strong',requestLabel(e)),el('div',e.method + ' ' + e.path,'hint mono'));
    box.append(line(info,controls),history(events,key));
    root.append(box);
  }
  root.append(el('footer','Latest 500 requests across all clients · Select a count for details'));
}

function saveChoice(e,action) {
  if (e.method !== 'POST' || action !== 'allow') return commitChoice(e,action);
  openForm('Allow this action?', 'Allow action', async () => {
    if (await commitChoice(e,action)) dialog.close();
  });
  $('fields').append(el('strong', requestLabel(e)),el('p', 'Only this target will be allowed. Actions can trigger automations or affect grouped devices. The original request will not be replayed.'));
  dialog.showModal();
}
async function commitChoice(e,action) {
  try {
    const {client,method,path,entity} = e;
    await api('rules','POST',{client,method,path,entity,action});
    await refresh(true);
    return true;
  } catch (err) { if (dialog.open) throw err; notify(err.message); }
}

async function editClient(c,patch) {
  await api('clients/'+c.id,'PATCH',patch);
  dialog.close();
  await refresh(true);
}
function changeMode(c,count) {
  openForm(c.learning ? 'Lock ' + c.name + '?' : 'Resume learning?', c.learning ? 'Lock client' : 'Resume learning',
    () => editClient(c,{learning:!c.learning}), !c.learning);
  $('fields').append(el('p', c.learning ? (count ? count + ' allowed operations will stay available. All other requests will be blocked.' : 'No permissions selected. All requests will be blocked.') :
    'For 30 minutes the client may check status and read sensors. Explicit denies still apply. Writes require an allow rule.'));
  dialog.showModal();
}
function rename(c) {
  openForm('Rename client','Save name', () => editClient(c,{name:input.value.trim()}));
  const input = field('Client name', c.name);
  dialog.showModal();
}

function openForm(title, submit, handler, danger = false) {
  $('modal-title').textContent = title;
  $('modal-error').textContent = '';
  $('fields').replaceChildren();
  $('cancel').hidden = false;
  $('submit').classList.toggle('danger', danger);
  $('submit').textContent = submit;
  $('modal').onsubmit = async e => {
    e.preventDefault();
    $('submit').disabled = $('cancel').disabled = true;
    $('modal-error').textContent = '';
    try {
      await handler();
    } catch (err) {
      $('modal-error').textContent = err.message;
    } finally {
      $('submit').disabled = $('cancel').disabled = false;
    }
  };
}
$('cancel').onclick = () => dialog.close();
dialog.oncancel = e => { if ($('submit').disabled) e.preventDefault(); };
dialog.onclose = () => {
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
  return input;
}

function rotate(c) {
  openForm('Rotate token?', 'Replace token', async () => {
    await revealToken(await api('rotate/'+c.id, 'POST'));
  },true);
  $('fields').append(el('p','The old token for '+c.name+' will stop working immediately. All rules stay in place.'));
  dialog.showModal();
}

async function revealToken(result) {
    openForm('Save your client token', 'Done', () => dialog.close());
    $('cancel').hidden = true;
    $('fields').append(el('p', 'Use this token with the Relay URL. It works only through Relay. Keep your Home Assistant token on the server. Copy this client token now, it is shown only once.'));
    const secret = field('Relay token', result.token);
    secret.readOnly = true;
    secret.className = 'mono';
    secret.onfocus = () => secret.select();
    const copy = button('Copy token', async () => {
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
  openForm('New client', 'Create token', async () => {
    await revealToken(await api('clients','POST',{name:name.value.trim(), learning:mode?.value === 'learn'}));
  });
  const name = field('Client name');
  name.maxLength = 100;
  name.placeholder = 'Weather station';
  const mode = state.learningEnabled ? field('Starting access','locked', [['locked','Locked · only approved requests'],['learn','Learn sensor reads for 30 minutes']]) : null;
  $('fields').append(el('p', 'Writes always need approval. Review blocked requests to grant access.', 'hint'));
  dialog.showModal();
}

const entityPattern = /^[a-z0-9_]{1,100}\.[a-z0-9_]{1,100}$/;
const isService = path => /^\/api\/services\/[a-z0-9_]+\/[a-z0-9_]+$/.test(path);
function supported({method, path, entity}) {
  if (method === 'GET' && path === '/api/') return true;
  if (method === 'POST' && isService(path)) return entityPattern.test(entity);
  return ['GET', 'POST'].includes(method) && path.startsWith('/api/states/') &&
    entityPattern.test(path.slice('/api/states/'.length));
}

function newRule(request = {}) {
  const c = state.clients.find(item => item.id === request.client);
  if (!c) return;
  openForm('Add rule for ' + c.name, 'Save rule', async () => {
    const body = getRule();
    if (!supported(body)) throw new Error('Enter one entity ID, for example sensor.outdoor.');
    await api('rules', 'POST', body);
    dialog.close();
    notify('Rule saved.');
    await refresh(true);
  });
  const action = field('Decision','allow',[['allow','Allow'],['deny','Deny']]);
  const operation = field('Operation','status',[
    ['status','Check connection'],['read','Read an entity'],['update','Update a sensor'],
    ['turn_on','Turn on'],['turn_off','Turn off']
  ]);
  const entity = field('Entity ID','');
  const help = el('p','','hint');
  function getRule() {
    const op = operation.value;
    const target = entity.value.trim();
    const rule = {client:c.id,action:action.value,method:'GET',path:'/api/',entity:''};
    if (op === 'status') return rule;
    if (op !== 'read') rule.method = 'POST';
    if (op.startsWith('turn_')) {
      rule.path = '/api/services/' + target.split('.')[0] + '/' + op;
      rule.entity = target;
    } else rule.path = '/api/states/' + target;
    return rule;
  }
  function update() {
    const op = operation.value;
    entity.parentElement.hidden = entity.disabled = op === 'status';
    entity.placeholder = op.startsWith('turn_') ? 'light.kitchen' : 'sensor.outdoor';
    help.textContent = {
      status:'Checks whether Home Assistant is responding.',
      read:'Returns the state and basic display attributes for one entity.',
      update:'Only sensor.* entities. State changes can trigger automations.'
    }[op] || 'Use light.*, switch.* or input_boolean.*. Grouped devices may affect multiple targets.';
    const rule = getRule();
    if (state.rules.some(r => r.client === c.id && r.action !== action.value &&
      r.method === rule.method && r.path === rule.path && r.entity === rule.entity)) {
      help.textContent += ' An opposite rule exists. Deny takes priority.';
    }
  }
  for (const input of [action,operation,entity]) input.oninput = update;
  update();
  $('fields').append(help);
  dialog.showModal();
}
function remove(record, client) {
  const verb = client ? 'Revoke client' : 'Remove rule';
  openForm(verb + '?', verb, async () => {
    await api((client ? 'clients/' : 'rules/') + encodeURIComponent(record.id), 'DELETE');
    dialog.close();
    notify(client ? 'Client revoked.' : 'Rule removed.');
    await refresh(true);
  }, true);
  $('fields').append(el('p', client ? record.name + ' will lose access and all its rules. Its token cannot be recovered.' :
    [state.clients.find(c => c.id === record.client)?.name || record.client, '·', record.action, record.method,
      record.path, record.entity].join(' ').trim() + (record.action === 'deny' ?
      '. Removing a deny rule may activate an existing allow rule.' : '. Access under this rule will end.')));
  dialog.showModal();
}
