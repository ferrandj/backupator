'use strict';
// Backupator web interface (no framework, no external resources).

const $ = (sel, root = document) => root.querySelector(sel);

/** Build DOM safely: h('div', {class: 'x', onclick}, 'text', child, [children]) */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v; // CSSOM: allowed by the strict Content-Security-Policy
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** Replace the content of an element (arrays are flattened, empty values skipped). */
function fill(el, ...children) {
  el.replaceChildren(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false)
    .map((c) => (c instanceof Node ? c : document.createTextNode(String(c)))));
}

async function api(method, path, body) {
  const opt = { method, headers: { 'X-Backupator': '1' } };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  let data = {};
  try { data = await r.json(); } catch { /* empty */ }
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove('show'), 3500);
}

const REGION = { eu: 'Europe', us: 'États-Unis' };
const PROVIDER_NAME = { pcloud: 'pCloud', gdrive: 'Google Drive', proton: 'Proton Drive' };
const fmtBytes = (n) => {
  if (!n) return '0 o';
  const u = ['o', 'Ko', 'Mo', 'Go', 'To'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i && n < 10 ? 1 : 0).replace('.', ',')} ${u[i]}`;
};
const fmtDate = (s) => (s ? new Date(s).toLocaleString('fr-FR', { dateStyle: 'medium', timeStyle: 'short' }) : '—');
const fmtDur = (s) => (s < 60 ? `${Math.round(s)} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);
const STATUS = { success: 'Réussi', warning: 'Avec avertissements', failed: 'Échec', cancelled: 'Annulé', retry: 'Échec, nouvel essai prévu', interrupted: 'Interrompue, reprend toute seule' };
// a backup that stopped before the end: the next run continues where it stopped
const RESUMABLE = new Set(['failed', 'cancelled', 'retry', 'interrupted']);
const fmtTime = (iso) => new Date(iso).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
const KIND = { backup: 'Sauvegarde', restore: 'Restauration', check: 'Vérification' };
const PHASE = { scan: 'Analyse des fichiers', index: 'Lecture de l’index', backup: 'Chiffrement et envoi', upload: 'Fin des envois', snapshot: 'Enregistrement', prepare: 'Préparation', restore: 'Restauration des fichiers', finish: 'Finalisation', snapshots: 'Lecture des sauvegardes', packs: 'Vérification des paquets', read: 'Lecture complète', done: 'Terminé' };

let S = { settings: null, status: null, tab: 'jobs', restore: { job: null, snaps: [], snap: null, path: '', include: new Set() }, push: { reg: null, sub: null, installPrompt: null } };

// ------------------------------------------------------------------------------------------------ dialog

function openDialog(title, body, buttons) {
  const d = $('#dialog');
  const f = $('#dialog-form');
  fill(f, h('h2', {}, title), body, h('div', { class: 'actions' }, buttons));
  if (!d.open) d.showModal();
  return d;
}
const closeDialog = () => $('#dialog').close();

function confirmBox(title, text, okLabel = 'Confirmer') {
  return new Promise((resolve) => {
    openDialog(title, h('p', {}, text), [
      h('button', { type: 'button', onclick: () => { closeDialog(); resolve(false); } }, 'Annuler'),
      h('button', { type: 'button', class: 'primary', onclick: () => { closeDialog(); resolve(true); } }, okLabel),
    ]);
  });
}

async function withBusy(btn, fn) {
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = '…';
  try { return await fn(); } catch (e) { toast(e.message); throw e; } finally { btn.disabled = false; btn.textContent = label; }
}

function download(filename, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: filename });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

/** Small folder picker for paths inside the container. */
function folderPicker(input) {
  const list = h('div', { class: 'browser' });
  const wrap = h('div', {}, list);
  async function go(p) {
    try {
      const r = await api('GET', `/api/browse?path=${encodeURIComponent(p)}`);
      input.value = r.path;
      fill(list,
        r.parent ? h('div', {}, h('a', { onclick: () => go(r.parent) }, '⬆ dossier parent')) : null,
        r.dirs.length ? r.dirs.map((d) => h('div', {}, '📁 ', h('a', { onclick: () => go(`${r.path.replace(/\/$/, '')}/${d}`) }, d))) : h('div', { class: 'muted' }, 'Aucun sous-dossier'),
      );
    } catch (e) { fill(list, h('div', { class: 'muted' }, e.message)); }
  }
  go(input.value || '/');
  return wrap;
}

/** Browse a storage account (pCloud, Google Drive, Proton Drive) and pick or create the folder of a backup. */
function remoteFolderPicker(accountId, provider, input) {
  const list = h('div', { class: 'browser' });
  const status = h('div', { class: 'help' });
  const name = h('input', { type: 'text', placeholder: 'Nom du nouveau dossier', class: 'new-folder' });
  let here = '/';
  const create = h('button', { type: 'button', class: 'small-btn', onclick: (e) => withBusy(e.target, async () => {
    const n = name.value.trim();
    if (!n) { name.focus(); return; }
    const r = await api('POST', `/api/accounts/${accountId}/folders`, { path: `${here.replace(/\/$/, '')}/${n}` });
    name.value = '';
    show(r);
    toast(`Dossier créé : ${r.path}`);
  }) }, 'Créer');
  name.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); create.click(); } });
  function show(r) {
    here = r.path;
    input.value = r.path;
    input.dispatchEvent(new Event('input'));
    fill(list,
      r.parent ? h('div', {}, h('a', { onclick: () => go(r.parent) }, '⬆ dossier parent')) : null,
      r.dirs.length ? r.dirs.map((d) => h('div', {}, '📁 ', h('a', { onclick: () => go(`${r.path.replace(/\/$/, '')}/${d}`) }, d))) : h('div', { class: 'muted' }, r.exists ? 'Aucun sous-dossier' : 'Ce dossier n’existe pas encore'),
    );
    fill(status,
      h('strong', {}, r.path), ' ',
      r.has_backup ? h('span', { class: 'badge success' }, 'contient une sauvegarde Backupator') : null,
      !r.exists ? h('span', { class: 'muted' }, ' — il sera créé à la première sauvegarde.') : null,
      provider === 'gdrive' ? h('div', { class: 'small muted' }, 'Google Drive ne montre à Backupator que les dossiers qu’il a créés lui-même.') : null);
  }
  async function go(p) {
    fill(list, h('div', { class: 'muted' }, 'Chargement…'));
    try { show(await api('GET', `/api/accounts/${accountId}/folders?path=${encodeURIComponent(p)}`)); } catch (e) { fill(list, h('div', { class: 'muted' }, e.message)); }
  }
  go(input.value.trim() || '/');
  return h('div', { class: 'remote-picker' }, status, list, h('div', { class: 'row' }, h('div', { style: 'flex:1' }, name), create));
}

// ------------------------------------------------------------------------------------------------ data refresh

async function refreshSettings() {
  S.settings = await api('GET', '/api/settings');
  render();
}

async function refreshStatus() {
  try {
    const before = S.status && S.status.current ? S.status.current.task.id : null;
    S.status = await api('GET', '/api/status');
    $('#version').textContent = `version ${S.status.version}`;
    renderActivity();
    const now = S.status.current ? S.status.current.task.id : null;
    if (before !== now) {
      await refreshSettings();
      if (S.tab === 'history') renderHistory();
    }
  } catch { /* server restarting */ }
}

// ------------------------------------------------------------------------------------------------ activity

function renderActivity() {
  const box = $('#activity');
  const st = S.status;
  const pending = (st && st.pending) || [];
  if (!st || (!st.current && !st.queue.length && !pending.length)) { box.hidden = true; return; }
  box.hidden = false;
  box.className = 'card';
  const c = st.current;
  const parts = [];
  if (c) {
    const p = c.progress;
    const pct = p.bytes_total ? Math.min(100, (100 * p.bytes_done) / p.bytes_total) : (p.files_total ? (100 * p.files_done) / p.files_total : 0);
    parts.push(
      h('div', { class: 'row spread' },
        h('h3', {}, `${KIND[c.task.kind.type]} en cours : ${c.task.job_name}`),
        h('button', { type: 'button', class: 'danger', onclick: async () => { if (await confirmBox('Annuler ?', 'Ce qui est déjà fait est conservé : une sauvegarde reprend sans renvoyer les données, une restauration reprend là où elle s’est arrêtée.', 'Annuler la tâche')) { await api('POST', `/api/tasks/${c.task.id}/cancel`); toast('Annulation demandée'); } } }, 'Annuler')),
      h('div', { class: 'progress' }, h('div', { style: `width:${pct.toFixed(1)}%` })),
      h('div', { class: 'small muted' },
        `${PHASE[p.phase] || p.phase} · ${p.files_done}/${p.files_total} fichiers · ${fmtBytes(p.bytes_done)} / ${fmtBytes(p.bytes_total)} · ${c.task.kind.type === 'restore' ? 'téléchargé' : 'envoyé'} ${fmtBytes(p.transferred)} · depuis ${fmtDate(c.started)}`),
      p.resumed_files ? h('div', { class: 'small ok' }, `Reprise : ${p.resumed_files} fichier${p.resumed_files > 1 ? 's' : ''} déjà enregistré${p.resumed_files > 1 ? 's' : ''} lors de l’essai précédent, ni relu${p.resumed_files > 1 ? 's' : ''} ni renvoyé${p.resumed_files > 1 ? 's' : ''}.`) : null,
      p.current ? h('div', { class: 'small muted mono' }, p.current) : null,
    );
  }
  if (pending.length) {
    parts.push(h('div', { class: 'small', style: 'margin-top:8px' }, 'Reprise automatique prévue : ',
      pending.map((p) => h('span', { class: 'badge retry', style: 'margin-right:6px', title: p.reason }, `${KIND[p.kind.type]} ${p.job_name} à ${fmtTime(p.at)} `,
        h('a', { onclick: () => api('DELETE', `/api/jobs/${p.job_id}/retry`).then(() => { refreshStatus(); refreshSettings(); }), title: 'Ne pas réessayer automatiquement' }, '✕')))));
  }
  if (st.queue.length) {
    parts.push(h('div', { class: 'small', style: 'margin-top:8px' }, 'En attente : ',
      st.queue.map((t) => h('span', { class: 'badge', style: 'margin-right:6px' }, `${KIND[t.kind.type]} ${t.job_name} `, h('a', { onclick: () => api('POST', `/api/tasks/${t.id}/cancel`).then(refreshStatus), title: 'Retirer' }, '✕')))));
  }
  fill(box, ...parts);
}

// ------------------------------------------------------------------------------------------------ jobs

function destText(d) {
  if (PROVIDER_NAME[d.type]) {
    const a = S.settings.accounts.find((x) => x.id === d.account_id);
    return `${PROVIDER_NAME[d.type]} ${a ? `(${a.email || a.name})` : '(compte supprimé)'} ${d.folder}`;
  }
  return `Dossier ${d.path}`;
}

function deleteJobBtn(job) {
  return h('button', { type: 'button', class: 'danger', onclick: async () => { if (await confirmBox('Supprimer la tâche ?', `La tâche « ${job.name} » est retirée de cette application. Les sauvegardes déjà faites restent à leur destination et restent restaurables avec la clé.`, 'Supprimer')) { await api('DELETE', `/api/jobs/${job.id}`); refreshSettings(); } } }, 'Supprimer');
}

const MISSING = {
  name: 'un nom (unique)',
  source: 'le dossier à sauvegarder',
  source_not_found: 'le dossier à sauvegarder (introuvable dans le conteneur : est-il monté ?)',
  destination: 'la destination (compte et dossier)',
  key: 'la clé de chiffrement',
  schedule: 'la planification (expression cron invalide)',
  excludes: 'les exclusions (motif invalide)',
  compression: 'la compression',
};

// A backup saved while being prepared: nothing runs until « Démarrer ».
function draftCard(job, parts, problem) {
  const missing = parts.length ? parts.map((p) => MISSING[p] || problem || p).join(', ') : '';
  const dest = job.destination.type === 'local' ? job.destination.path : job.destination.account_id ? destText(job.destination) : '';
  return h('div', { class: 'card draft' },
    h('div', { class: 'row spread' },
      h('div', {},
        h('h3', {}, job.name, ' ', h('span', { class: 'badge draft' }, 'en préparation')),
        h('div', { class: 'small muted mono' }, `${job.source || '(dossier à choisir)'} → ${dest || '(destination à choisir)'}`)),
      h('span', { class: 'badge' }, 'pas démarrée')),
    h('div', { class: 'small', style: 'margin:8px 0' }, 'Rien n’est lancé ni planifié tant qu’elle n’est pas démarrée.',
      job.schedule ? ` Une fois démarrée : ${describeSchedule(job.schedule)}.` : ' Une fois démarrée : manuelle (pas de planification).'),
    missing ? h('div', { class: 'small missing' }, h('b', {}, 'À compléter avant de démarrer : '), missing) : h('div', { class: 'small ok' }, 'Prête à démarrer.'),
    h('div', { class: 'row', style: 'margin-top:10px' },
      h('button', { type: 'button', class: 'primary', disabled: !!missing, title: missing ? 'Complétez-la d’abord (Modifier)' : '', onclick: (e) => withBusy(e.target, async () => {
        if (!await confirmBox('Démarrer la sauvegarde ?', `« ${job.name} » est activée : une première sauvegarde est lancée maintenant${job.schedule && job.enabled ? `, puis ${describeSchedule(job.schedule)}` : ''}.`, 'Démarrer')) return;
        await api('POST', `/api/jobs/${job.id}/start`);
        toast('Démarrée : première sauvegarde lancée');
        refreshSettings();
        refreshStatus();
      }) }, 'Démarrer'),
      h('button', { type: 'button', onclick: () => jobForm(job) }, missing ? 'Compléter' : 'Modifier'),
      h('button', { type: 'button', onclick: () => { S.restore.job = job.id; switchTab('restore'); } }, 'Restaurer…'),
      deleteJobBtn(job)));
}

function renderJobs() {
  const root = $('#tab-jobs');
  const s = S.settings;
  const alerts = [];
  for (const k of s.keys.filter((k) => !k.exported)) {
    alerts.push(h('div', { class: 'alert bad' }, h('b', {}, 'Clé non sauvegardée : '), `« ${k.name} ». Sans elle, aucune restauration n’est possible (même par vous). `, h('a', { onclick: () => switchTab('keys') }, 'Télécharger la clé')));
  }
  if (s.keys.length && !s.key_password_set) {
    alerts.push(h('div', { class: 'alert warning' }, h('b', {}, 'Téléchargement des clés non protégé : '), 'choisissez le mot de passe qui sera demandé avant tout téléchargement. ', h('a', { onclick: keyPasswordForm }, 'Choisir un mot de passe')));
  }
  const cards = s.jobs.map(({ job, last, next_run, last_success, missing, problem, retry }) => job.draft ? draftCard(job, missing || [], problem) : jobCard(job, last, next_run, last_success, retry));
  fill(root,
    ...alerts,
    h('div', { class: 'row spread' }, h('h2', {}, 'Sauvegardes'), h('button', { type: 'button', class: 'primary', onclick: () => jobForm(null) }, '+ Nouvelle sauvegarde')),
    cards.length ? cards : h('div', { class: 'card empty' },
      s.keys.length ? null : h('p', {}, '1. Créez une clé de chiffrement (onglet Clés) et téléchargez-la.'),
      s.accounts.length ? null : h('p', {}, '2. Connectez votre compte pCloud (onglet Providers).'),
      h('p', {}, 'Puis créez une sauvegarde : un dossier, une destination, une planification. Enregistrez-la (même incomplète), puis cliquez sur « Démarrer » quand elle est prête.')),
  );
}

function jobCard(job, last, next_run, last_success, retry) {
  const running = S.status && ((S.status.current && S.status.current.task.job_id === job.id && S.status.current.task.kind.type === 'backup') || S.status.queue.some((t) => t.job_id === job.id && t.kind.type === 'backup'));
  const resumable = !running && last && RESUMABLE.has(last.status);
  return h('div', { class: 'card' },
    h('div', { class: 'row spread' },
      h('div', {},
        h('h3', {}, job.name, ' ', job.enabled ? null : h('span', { class: 'badge' }, 'désactivée')),
        h('div', { class: 'small muted mono' }, `${job.source} → ${destText(job.destination)}`)),
      last ? h('span', { class: `badge ${last.status}` }, STATUS[last.status] || last.status) : h('span', { class: 'badge' }, 'jamais lancée')),
    h('div', { class: 'small', style: 'margin:8px 0' },
      job.schedule ? `Planifiée : ${describeSchedule(job.schedule)}${S.status ? ` (heure du NAS, ${S.status.timezone})` : ''}` : 'Manuelle (pas de planification)',
      next_run ? ` · prochaine : ${fmtDate(next_run)}` : '',
      last_success ? ` · dernière réussie : ${fmtDate(last_success)}` : ''),
    last && last.message ? h('div', { class: 'small muted' }, `Dernier résultat (${fmtDate(last.finished)}) : ${last.message}`) : null,
    retry ? h('div', { class: 'small resume' }, `⏳ Nouvel essai automatique à ${fmtTime(retry.at)} (essai ${retry.attempt + 1}). `,
      h('a', { onclick: () => api('DELETE', `/api/jobs/${job.id}/retry`).then(() => { toast('Essai automatique annulé'); refreshSettings(); refreshStatus(); }) }, 'Ne pas réessayer')) : null,
    resumable ? h('div', { class: 'small resume' }, 'Interrompue avant la fin : « Reprendre » continue là où elle s’est arrêtée (ce qui est déjà envoyé n’est ni relu ni renvoyé).') : null,
    h('div', { class: 'row', style: 'margin-top:10px' },
      h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => { await api('POST', `/api/jobs/${job.id}/run`); toast(resumable ? 'Reprise lancée' : 'Sauvegarde lancée'); refreshStatus(); refreshSettings(); }) }, resumable ? 'Reprendre' : 'Sauvegarder maintenant'),
      h('button', { type: 'button', onclick: () => { S.restore.job = job.id; switchTab('restore'); } }, 'Restaurer…'),
      h('button', { type: 'button', onclick: () => jobForm(job) }, 'Modifier'),
      h('button', { type: 'button', onclick: () => checkForm(job) }, 'Vérifier'),
      deleteJobBtn(job)));
}

const PRESETS = [
  ['manual', 'Manuelle uniquement'],
  ['daily', 'Tous les jours à…'],
  ['weekly', 'Chaque semaine le…'],
  ['hours', 'Toutes les N heures'],
  ['custom', 'Personnalisée (cron)'],
];
const DAYS = ['dimanche', 'lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi'];

function parseSchedule(expr) {
  if (!expr) return { kind: 'manual', time: '03:00', day: 1, hours: 6, cron: '' };
  let m = expr.match(/^(\d+) (\d+) \* \* \*$/);
  if (m) return { kind: 'daily', time: `${m[2].padStart(2, '0')}:${m[1].padStart(2, '0')}`, day: 1, hours: 6, cron: expr };
  m = expr.match(/^(\d+) (\d+) \* \* (\d)$/);
  if (m) return { kind: 'weekly', time: `${m[2].padStart(2, '0')}:${m[1].padStart(2, '0')}`, day: +m[3], hours: 6, cron: expr };
  m = expr.match(/^0 \*\/(\d+) \* \* \*$/);
  if (m) return { kind: 'hours', time: '03:00', day: 1, hours: +m[1], cron: expr };
  return { kind: 'custom', time: '03:00', day: 1, hours: 6, cron: expr };
}

function describeSchedule(expr) {
  const sc = parseSchedule(expr);
  if (sc.kind === 'daily') return `tous les jours à ${sc.time}`;
  if (sc.kind === 'weekly') return `chaque ${DAYS[sc.day]} à ${sc.time}`;
  if (sc.kind === 'hours') return `toutes les ${sc.hours} heures`;
  return `cron « ${expr} »`;
}

function buildSchedule(f) {
  const kind = f.kind.value;
  const [hh, mm] = (f.time.value || '03:00').split(':').map((x) => parseInt(x, 10));
  if (kind === 'manual') return '';
  if (kind === 'daily') return `${mm} ${hh} * * *`;
  if (kind === 'weekly') return `${mm} ${hh} * * ${f.day.value}`;
  if (kind === 'hours') return `0 */${f.hours.value} * * *`;
  return f.cron.value.trim();
}

function jobForm(job) {
  const s = S.settings;
  // a new backup, or one still being prepared, is saved without starting anything
  const draft = !job || !!job.draft;
  const j = job || { name: '', source: '/sources', destination: { type: 'pcloud', account_id: s.accounts[0] ? s.accounts[0].id : '', folder: '/Backupator/' }, key_id: s.keys[0] ? s.keys[0].id : '', schedule: '30 2 * * *', enabled: true, compression: 6, excludes: ['@eaDir', '#recycle', '.DS_Store', 'Thumbs.db', '*.tmp'] };
  const sc = parseSchedule(j.schedule);
  const f = {
    name: h('input', { type: 'text', value: j.name, placeholder: 'Photos', required: !draft }),
    source: h('input', { type: 'text', value: j.source }),
    dtype: h('select', {}, h('option', { value: 'pcloud' }, 'pCloud'), h('option', { value: 'gdrive' }, 'Google Drive'), h('option', { value: 'proton' }, 'Proton Drive (bêta)'), h('option', { value: 'local' }, 'Dossier (disque USB, autre partage…)')),
    account: h('select', {}),
    folder: h('input', { type: 'text', value: j.destination.folder || '/Backupator/' }),
    lpath: h('input', { type: 'text', value: j.destination.path || '/backups/' }),
    key: h('select', {}, s.keys.map((k) => h('option', { value: k.id }, `${k.name} (${k.id})`))),
    kind: h('select', {}, PRESETS.map(([v, l]) => h('option', { value: v }, l))),
    time: h('input', { type: 'time', value: sc.time }),
    day: h('select', {}, DAYS.map((d, i) => h('option', { value: i }, d))),
    hours: h('select', {}, [1, 2, 3, 4, 6, 8, 12].map((n) => h('option', { value: n }, `${n} h`))),
    cron: h('input', { type: 'text', value: sc.cron, placeholder: 'minute heure jour mois jour-semaine, ex. 30 2 * * *' }),
    compression: h('select', {}, [[0, 'Aucune'], [3, 'Rapide (zstd 3)'], [6, 'Équilibrée (zstd 6, recommandé)'], [12, 'Forte (zstd 12)'], [19, 'Maximale (zstd 19, lente)']].map(([v, l]) => h('option', { value: v }, l))),
    excludes: h('textarea', {}, (j.excludes || []).join('\n')),
    enabled: h('input', { type: 'checkbox', checked: j.enabled }),
  };
  f.dtype.value = j.destination.type;
  const accountsOf = (type) => s.accounts.filter((a) => (a.provider || 'pcloud') === type);
  const providerName = (type) => PROVIDER_NAME[type] || type;
  const accountLabel = h('label', {});
  const folderLabel = h('label', {});
  const noAccount = h('div', { class: 'help' });
  // Lists the accounts of the chosen provider, keeping the selection when it still applies.
  const fillAccounts = () => {
    const type = f.dtype.value;
    const list = accountsOf(type);
    const keep = f.account.value || j.destination.account_id;
    fill(f.account, list.map((a) => h('option', { value: a.id }, REGION[a.region] ? `${a.name} (${REGION[a.region]})` : a.name)));
    f.account.value = list.some((a) => a.id === keep) ? keep : (list[0] ? list[0].id : '');
    f.account.hidden = !list.length;
    noAccount.hidden = !!list.length;
    accountLabel.textContent = `Compte ${providerName(type)}`;
    folderLabel.textContent = `Dossier dans ${providerName(type)}`;
    noAccount.textContent = `Aucun compte ${providerName(type)} : ajoutez-en un dans l’onglet Providers.`;
  };
  // a key created since it was saved (or none chosen yet): offer the first one, as for a new backup
  f.key.value = s.keys.some((k) => k.id === j.key_id) ? j.key_id : (s.keys[0] ? s.keys[0].id : '');
  f.kind.value = sc.kind;
  f.day.value = sc.day;
  f.hours.value = sc.hours;
  f.compression.value = [0, 3, 6, 12, 19].includes(j.compression) ? j.compression : 6;
  const remotePicker = h('div', {});
  const browseBtn = h('button', { type: 'button', class: 'browse-remote', onclick: () => {
    if (!f.account.value) { toast('Choisissez d’abord un compte'); return; }
    fill(remotePicker, remoteFolderPicker(f.account.value, f.dtype.value, f.folder));
  } }, 'Parcourir');
  f.account.addEventListener('change', () => fill(remotePicker));
  f.dtype.addEventListener('change', () => fill(remotePicker));
  const pcloudBox = h('div', {}, accountLabel, f.account, noAccount, folderLabel, h('div', { class: 'row' }, h('div', { style: 'flex:1' }, f.folder), browseBtn), remotePicker, h('div', { class: 'help' }, 'Un dossier par sauvegarde, par ex. /Backupator/Photos : tapez-le ou choisissez-le avec Parcourir. Il est créé s’il n’existe pas. Il peut déjà contenir une sauvegarde faite avec la même clé (sur un autre NAS par exemple).'));
  const localPicker = h('div', {});
  const localBox = h('div', {}, h('label', {}, 'Dossier de destination (dans le conteneur)'),
    h('div', { class: 'row' }, h('div', { style: 'flex:1' }, f.lpath), h('button', { type: 'button', onclick: () => fill(localPicker, folderPicker(f.lpath)) }, 'Parcourir')), localPicker);
  const schedBox = h('div', {});
  const srcPicker = h('div', {});
  const sync = () => {
    pcloudBox.hidden = f.dtype.value === 'local';
    if (f.dtype.value !== 'local') fillAccounts();
    localBox.hidden = f.dtype.value !== 'local';
    const k = f.kind.value;
    fill(schedBox,
      k === 'daily' || k === 'weekly' ? h('div', { class: 'grid2' }, k === 'weekly' ? h('div', {}, h('label', {}, 'Jour'), f.day) : null, h('div', {}, h('label', {}, 'Heure'), f.time)) : null,
      k === 'hours' ? h('div', {}, h('label', {}, 'Intervalle'), f.hours) : null,
      k === 'custom' ? h('div', {}, h('label', {}, 'Expression cron'), f.cron, h('div', { class: 'help' }, 'Heure du conteneur (variable TZ). Ex. « 0 1 * * 1-5 » = 1 h du lundi au vendredi.')) : null,
    );
  };
  f.dtype.onchange = sync;
  f.kind.onchange = sync;
  sync();
  const body = () => ({
    name: f.name.value,
    source: f.source.value,
    destination: f.dtype.value === 'local' ? { type: 'local', path: f.lpath.value } : { type: f.dtype.value, account_id: f.account.value, folder: f.folder.value },
    key_id: f.key.value,
    schedule: buildSchedule(f),
    enabled: f.enabled.checked,
    compression: parseInt(f.compression.value, 10),
    excludes: f.excludes.value.split('\n'),
    draft,
  });
  const testBtn = h('button', { type: 'button', onclick: (e) => withBusy(e.target, async () => {
    const r = await api('POST', '/api/destinations/test', { destination: body().destination });
    toast(`Destination OK (${r.where})${r.existing_backup ? ' — contient déjà une sauvegarde' : ''}`);
  }) }, 'Tester la destination');
  openDialog(job ? `Modifier « ${job.name} »` : 'Nouvelle sauvegarde', h('div', {},
    h('label', {}, 'Nom'), f.name,
    h('label', {}, 'Dossier à sauvegarder (dans le conteneur)'), h('div', { class: 'row' }, h('div', { style: 'flex:1' }, f.source), h('button', { type: 'button', onclick: () => fill(srcPicker, folderPicker(f.source)) }, 'Parcourir')), srcPicker,
    h('div', { class: 'help' }, 'Les dossiers du NAS montés dans le conteneur, par ex. /sources/photos (voir docker-compose.yml).'),
    h('label', {}, 'Destination'), f.dtype, pcloudBox, localBox,
    h('label', {}, 'Clé de chiffrement'), s.keys.length ? f.key : h('div', { class: 'help' }, 'Aucune clé : créez-en une dans l’onglet Clés.'),
    h('label', {}, 'Planification'), f.kind, schedBox,
    h('label', {}, 'Compression'), f.compression,
    h('label', {}, 'Exclusions (une par ligne)'), f.excludes,
    h('div', { class: 'help' }, 'Motifs relatifs au dossier : « @eaDir » exclut ce nom partout, « cache/** » un sous-dossier, « *.tmp » une extension.'),
    h('label', { class: 'inline' }, f.enabled, 'Planification active'),
    draft
      ? h('div', { class: 'alert info save-note' }, h('b', {}, 'Enregistrer ne lance rien. '), 'La sauvegarde reste « en préparation » : vous pouvez l’enregistrer même incomplète et la compléter plus tard. Rien n’est sauvegardé ni planifié avant que vous cliquiez sur « Démarrer » dans la liste.')
      : h('div', { class: 'help save-note' }, 'Enregistrer ne lance pas de sauvegarde : les changements s’appliquent à la prochaine (planifiée ou « Sauvegarder maintenant »).')),
  [
    testBtn,
    h('button', { type: 'button', onclick: closeDialog }, 'Annuler'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
      if (job) await api('PUT', `/api/jobs/${job.id}`, body());
      else await api('POST', '/api/jobs', body());
      closeDialog();
      toast(draft ? 'Enregistrée, en préparation : rien n’est lancé' : 'Enregistré');
      refreshSettings();
    }) }, 'Enregistrer'),
  ]);
}

function checkForm(job) {
  const deep = h('input', { type: 'checkbox' });
  openDialog(`Vérifier « ${job.name} »`, h('div', {},
    h('p', {}, 'Vérifie que chaque sauvegarde est lisible et que toutes les données dont elle a besoin sont présentes à la destination.'),
    h('label', { class: 'inline' }, deep, 'Vérification complète : télécharge et déchiffre tout (long, utilise de la bande passante)')),
  [h('button', { type: 'button', onclick: closeDialog }, 'Annuler'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => { await api('POST', `/api/jobs/${job.id}/check`, { deep: deep.checked }); closeDialog(); toast('Vérification lancée'); refreshStatus(); }) }, 'Vérifier')]);
}

// ------------------------------------------------------------------------------------------------ restore

async function loadSnapshots() {
  const R = S.restore;
  R.snaps = [];
  R.snap = null;
  R.loading = true;
  renderRestore();
  try {
    const r = await api('GET', `/api/jobs/${R.job}/snapshots`);
    R.snaps = r.snapshots;
    R.where = r.where;
    R.error = null;
  } catch (e) { R.error = e.message; }
  R.loading = false;
  renderRestore();
}

async function openSnapshot(snap, path) {
  const R = S.restore;
  R.snap = snap;
  R.path = path || '';
  R.entries = null;
  renderRestore();
  try {
    const r = await api('GET', `/api/jobs/${R.job}/snapshots/${encodeURIComponent(snap.name)}/ls?path=${encodeURIComponent(R.path)}`);
    R.entries = r.entries;
  } catch (e) { R.entries = []; toast(e.message); }
  renderRestore();
}

function renderRestore() {
  const root = $('#tab-restore');
  const s = S.settings;
  const R = S.restore;
  if (!s.jobs.length) {
    fill(root, h('h2', {}, 'Restaurer'), h('div', { class: 'card' },
      h('p', {}, 'Aucune sauvegarde configurée.'),
      h('p', { class: 'muted' }, 'Pour restaurer sur une nouvelle machine : importez la clé (onglet Clés), connectez pCloud, puis créez une sauvegarde pointant vers le même dossier pCloud et enregistrez-la sans la démarrer. Ses sauvegardes apparaîtront ici.')));
    return;
  }
  if (!R.job || !s.jobs.find((j) => j.job.id === R.job)) R.job = s.jobs[0].job.id;
  const sel = h('select', { onchange: (e) => { R.job = e.target.value; R.include = new Set(); loadSnapshots(); } }, s.jobs.map(({ job }) => h('option', { value: job.id }, job.name)));
  sel.value = R.job;
  const parts = [h('h2', {}, 'Restaurer'), h('div', { class: 'card' }, h('label', {}, 'Sauvegarde'), sel, R.where ? h('div', { class: 'help' }, R.where) : null)];
  if (R.loading) parts.push(h('div', { class: 'card empty' }, 'Lecture des sauvegardes…'));
  else if (R.error) parts.push(h('div', { class: 'alert bad' }, R.error));
  else if (!R.snaps.length) parts.push(h('div', { class: 'card empty' }, 'Aucune sauvegarde terminée pour l’instant.'));
  else {
    parts.push(h('div', { class: 'card' }, h('h3', {}, '1. Choisissez une version'),
      h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Date'), h('th', {}, 'Fichiers'), h('th', {}, 'Taille'), h('th', {}, 'Nouvelles données'), h('th', {}, 'Durée'))),
        h('tbody', {}, R.snaps.map((sn) => h('tr', { class: `clickable ${R.snap && R.snap.name === sn.name ? 'selected' : ''}`, onclick: () => { R.include = new Set(); openSnapshot(sn, ''); } },
          h('td', {}, fmtDate(sn.time), sn.warnings.length ? h('span', { class: 'badge warning', title: sn.warnings.join('\n') }, ` ${sn.warnings.length} avert.`) : null),
          h('td', {}, sn.stats.files), h('td', {}, fmtBytes(sn.stats.bytes)), h('td', {}, fmtBytes(sn.stats.new_bytes)), h('td', {}, fmtDur(sn.stats.duration_secs))))))));
  }
  if (R.snap) {
    const crumbs = [h('a', { onclick: () => openSnapshot(R.snap, '') }, 'racine')];
    let acc = '';
    for (const p of R.path ? R.path.split('/') : []) {
      acc = acc ? `${acc}/${p}` : p;
      const target = acc;
      crumbs.push(' / ', h('a', { onclick: () => openSnapshot(R.snap, target) }, p));
    }
    const list = R.entries === null ? h('div', { class: 'muted' }, 'Chargement…') : h('div', { class: 'browser' },
      R.entries.length ? R.entries.map((e) => {
        const cb = h('input', { type: 'checkbox', checked: R.include.has(e.path), onchange: (ev) => { if (ev.target.checked) R.include.add(e.path); else R.include.delete(e.path); renderRestore(); } });
        return h('div', {}, cb, e.kind === 'Dir' ? h('a', { onclick: () => openSnapshot(R.snap, e.path) }, `📁 ${e.name}`) : h('span', {}, e.kind === 'Symlink' ? `🔗 ${e.name}` : `📄 ${e.name}`),
          h('span', { class: 'muted small', style: 'margin-left:auto' }, e.kind === 'Dir' ? `${e.files} fichiers · ${fmtBytes(e.size)}` : fmtBytes(e.size)));
      }) : h('div', { class: 'muted' }, 'Dossier vide'));
    const job = s.jobs.find((j) => j.job.id === R.job).job;
    const target = h('input', { type: 'text', id: 'restore-target', value: R.target || `/restore/${job.name.replace(/[^\p{L}\p{N}_-]+/gu, '-')}-${R.snap.name.slice(0, 15)}` });
    target.oninput = () => { R.target = target.value; };
    const overwrite = h('input', { type: 'checkbox' });
    const picker = h('div', {});
    parts.push(h('div', { class: 'card' },
      h('h3', {}, '2. Que restaurer ?'),
      h('div', { class: 'small', style: 'margin-bottom:6px' }, crumbs),
      list,
      h('div', { class: 'help' }, R.include.size ? `Sélection : ${[...R.include].join(', ')}` : 'Rien de coché = toute la sauvegarde.'),
      h('h3', { style: 'margin-top:16px' }, '3. Où ?'),
      h('div', { class: 'row' }, h('div', { style: 'flex:1' }, target), h('button', { type: 'button', onclick: () => fill(picker, folderPicker(target)) }, 'Parcourir')), picker,
      h('div', { class: 'help' }, 'Un dossier vide (il est créé). Si la restauration est interrompue (coupure, redémarrage…), relancez-la à l’identique : elle reprend là où elle s’était arrêtée, sans retélécharger ce qui est déjà là.'),
      h('label', { class: 'inline' }, overwrite, 'Autoriser un dossier non vide (les fichiers différents sont remplacés)'),
      h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
        await api('POST', `/api/jobs/${R.job}/restore`, { snapshot: R.snap.name, target: target.value, include: [...R.include], overwrite: overwrite.checked });
        toast('Restauration lancée');
        refreshStatus();
      }) }, 'Restaurer'))));
  }
  // A list arriving while the destination is being typed redraws the panel: keep the focus and the cursor there.
  const typing = document.activeElement && document.activeElement.id === 'restore-target' ? document.activeElement : null;
  fill(root, ...parts);
  const again = typing && $('#restore-target');
  if (again) {
    again.focus();
    again.setSelectionRange(typing.selectionStart, typing.selectionEnd);
  }
}

// ------------------------------------------------------------------------------------------------ keys

function exportForm(k) {
  const pass = h('input', { type: 'password', autocomplete: 'new-password' });
  const pass2 = h('input', { type: 'password', autocomplete: 'new-password' });
  const isSet = S.settings.key_password_set;
  const dl = h('input', { type: 'password', id: 'dl-password', autocomplete: isSet ? 'current-password' : 'new-password' });
  const dl2 = h('input', { type: 'password', id: 'dl-password2', autocomplete: 'new-password' });
  openDialog(`Télécharger la clé « ${k.name} »`, h('div', {},
    h('p', {}, 'Gardez ce fichier en lieu sûr, HORS du NAS (gestionnaire de mots de passe, clé USB dans un tiroir, impression papier…). Avec lui et l’accès à pCloud, vous pouvez tout restaurer depuis n’importe quelle machine. Sans lui, personne ne peut rien restaurer.'),
    h('h3', {}, isSet ? '1. Autoriser le téléchargement' : '1. Choisir un mot de passe de téléchargement'),
    isSet ? [h('label', {}, 'Mot de passe de téléchargement'), dl]
      : [h('div', { class: 'help' }, 'Il sera demandé à chaque téléchargement d’une clé depuis cette page. Les sauvegardes automatiques n’en ont pas besoin.'),
        h('label', {}, 'Nouveau mot de passe (10 caractères minimum)'), dl, h('label', {}, 'Confirmer'), dl2],
    h('h3', {}, '2. Protéger le fichier téléchargé'),
    h('label', {}, 'Phrase de passe (facultative mais recommandée)'), pass,
    h('label', {}, 'Confirmer la phrase de passe'), pass2,
    h('div', { class: 'help' }, 'Avec une phrase de passe, le fichier est lui-même chiffré (Argon2id + XChaCha20-Poly1305) : il faudra la phrase pour l’importer. Ne l’oubliez pas.')),
  [h('button', { type: 'button', onclick: closeDialog }, 'Fermer'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
      if (pass.value !== pass2.value) throw new Error('Les deux phrases de passe sont différentes');
      if (!isSet) {
        if (dl.value !== dl2.value) throw new Error('Les deux mots de passe de téléchargement sont différents');
        await keyPasswordCall('/api/key-password', { new: dl.value });
        await refreshSettings();
      }
      let r;
      try {
        r = await keyPasswordCall(`/api/keys/${k.id}/export`, { password: dl.value, passphrase: pass.value });
      } catch (err) {
        // chosen, but the download failed: the form now asks for the password just chosen
        if (!isSet) exportForm(k);
        throw err;
      }
      download(r.filename, r.text);
      closeDialog();
      refreshSettings();
    }) }, 'Télécharger')]);
}

const KEY_PASSWORD_ERRORS = {
  'wrong download password': 'Mot de passe de téléchargement incorrect',
  'choose a download password first': 'Choisissez d’abord un mot de passe de téléchargement (rechargez la page)',
  'the download password must have at least 10 characters': 'Le mot de passe de téléchargement doit avoir au moins 10 caractères',
  'another password is being checked, try again': 'Un autre mot de passe est en cours de vérification, réessayez',
};
async function keyPasswordCall(url, body) {
  try { return await api('POST', url, body); } catch (e) { throw new Error(KEY_PASSWORD_ERRORS[e.message] || e.message); }
}

// Choose or change the password asked before a key is downloaded.
function keyPasswordForm() {
  const isSet = S.settings.key_password_set;
  const cur = h('input', { type: 'password', autocomplete: 'current-password' });
  const a = h('input', { type: 'password', autocomplete: 'new-password' });
  const b = h('input', { type: 'password', autocomplete: 'new-password' });
  openDialog('Mot de passe de téléchargement', h('div', {},
    h('p', {}, 'Il est demandé à chaque téléchargement d’une clé. Il ne protège pas les fichiers de clé déjà téléchargés, et les sauvegardes automatiques n’en ont pas besoin.'),
    isSet ? [h('label', {}, 'Mot de passe actuel'), cur] : null,
    h('label', {}, 'Nouveau mot de passe (10 caractères minimum)'), a,
    h('label', {}, 'Confirmer'), b,
    isSet ? h('div', { class: 'help' }, 'Oublié ? Supprimez le fichier « key-password » du dossier de données de Backupator sur le NAS, puis choisissez-en un nouveau ici.') : null),
  [h('button', { type: 'button', onclick: closeDialog }, 'Annuler'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
      if (a.value !== b.value) throw new Error('Les deux mots de passe sont différents');
      await keyPasswordCall('/api/key-password', { current: cur.value, new: a.value });
      closeDialog();
      toast('Mot de passe de téléchargement enregistré');
      refreshSettings();
    }) }, 'Enregistrer')]);
}

function importForm() {
  const name = h('input', { type: 'text', placeholder: 'facultatif' });
  const text = h('textarea', { placeholder: '-----BEGIN BACKUPATOR KEY-----…' });
  const file = h('input', { type: 'file', accept: '.txt,.key,text/plain', onchange: async (e) => { if (e.target.files[0]) text.value = await e.target.files[0].text(); } });
  const pass = h('input', { type: 'password', autocomplete: 'off' });
  openDialog('Importer une clé', h('div', {},
    h('p', { class: 'muted' }, 'Pour restaurer sur ce NAS des sauvegardes faites ailleurs, ou pour continuer à sauvegarder avec la même clé.'),
    h('label', {}, 'Fichier de clé'), file,
    h('label', {}, 'ou contenu du fichier'), text,
    h('label', {}, 'Phrase de passe (si la clé est protégée)'), pass,
    h('label', {}, 'Nom'), name),
  [h('button', { type: 'button', onclick: closeDialog }, 'Annuler'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
      await api('POST', '/api/keys/import', { name: name.value, text: text.value, passphrase: pass.value });
      closeDialog();
      toast('Clé importée');
      refreshSettings();
    }) }, 'Importer')]);
}

function renderKeys() {
  const s = S.settings;
  const name = h('input', { type: 'text', placeholder: 'Nom de la nouvelle clé (ex. NAS maison)' });
  fill($('#tab-keys'),
    h('h2', {}, 'Clés de chiffrement'),
    h('div', { class: 'card small muted' },
      'Chaque sauvegarde est chiffrée sur le NAS avant l’envoi : ML-KEM-1024 (standard post-quantique FIPS 203) combiné à X25519, puis XChaCha20-Poly1305 (clés de 256 bits), après compression zstd. pCloud ne voit que des données opaques. Une même clé peut servir à plusieurs sauvegardes.'),
    s.keys.map((k) => h('div', { class: 'card' }, h('div', { class: 'row spread' },
      h('div', {}, h('h3', {}, k.name), h('div', { class: 'small muted' }, `Identifiant ${k.id} · créée le ${fmtDate(k.created)}`),
        k.exported ? h('span', { class: 'badge success' }, 'copie téléchargée') : h('span', { class: 'badge failed' }, 'pas encore téléchargée')),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: k.exported ? '' : 'primary', onclick: () => exportForm(k) }, 'Télécharger'),
        h('button', { type: 'button', class: 'danger', onclick: async () => { if (await confirmBox('Supprimer la clé de ce NAS ?', 'Les sauvegardes faites avec cette clé ne seront plus restaurables qu’avec une copie de la clé. Assurez-vous d’en avoir une.', 'Supprimer')) { try { await api('DELETE', `/api/keys/${k.id}`); refreshSettings(); } catch (e) { toast(e.message); } } } }, 'Supprimer'))))),
    h('div', { class: 'card row spread', id: 'key-password' },
      h('div', {}, h('h3', {}, 'Mot de passe de téléchargement'),
        h('div', { class: 'small muted' }, s.key_password_set ? 'Demandé avant tout téléchargement d’une clé.' : 'Pas encore choisi : choisissez-le maintenant, avant que quelqu’un d’autre ne le fasse.')),
      h('button', { type: 'button', class: s.key_password_set ? '' : 'primary', onclick: keyPasswordForm }, s.key_password_set ? 'Changer' : 'Choisir')),
    h('div', { class: 'card' }, h('div', { class: 'row' }, h('div', { style: 'flex:1' }, name),
      h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => { const r = await api('POST', '/api/keys', { name: name.value }); await refreshSettings(); exportForm(r.key); }) }, 'Créer une clé'),
      h('button', { type: 'button', onclick: importForm }, 'Importer une clé'))),
  );
}

// ------------------------------------------------------------------------------------------------ accounts

// Storage providers. Each one: how it looks in the grid and how to connect an account.
const PROVIDERS = [
  { id: 'pcloud', name: 'pCloud', logo: '/pcloud.svg', text: 'Stockage en ligne suisse, serveurs en Europe ou aux États-Unis.', connect: connectPcloud },
  { id: 'gdrive', name: 'Google Drive', logo: '/gdrive.svg', text: 'Le stockage de votre compte Google (15 Go offerts, ou Google One).', connect: connectGdrive },
  { id: 'proton', name: 'Proton Drive', beta: true, logo: '/proton.svg', text: 'Stockage chiffré suisse de Proton. Bêta : via rclone, client non officiel.', connect: connectProton },
];

function renderAccounts() {
  const s = S.settings;
  const provider = (a) => PROVIDERS.find((p) => p.id === (a.provider || 'pcloud'));
  fill($('#tab-accounts'),
    h('h2', {}, 'Comptes connectés'),
    s.accounts.length ? s.accounts.map((a) => h('div', { class: 'card row spread' },
      h('div', { class: 'row' },
        h('img', { src: provider(a).logo, alt: '', class: 'provider-logo small' }),
        h('div', {}, h('h3', {}, `${provider(a).name} · ${a.name}`), h('div', { class: 'small muted' }, [a.email, REGION[a.region], `ajouté le ${fmtDate(a.added)}`].filter(Boolean).join(' · ')))),
      h('button', { type: 'button', class: 'danger', onclick: async () => { try { await api('DELETE', `/api/accounts/${a.id}`); refreshSettings(); } catch (e) { toast(e.message); } } }, 'Retirer')))
      : h('p', { class: 'muted' }, 'Aucun compte pour l’instant : choisissez un provider ci-dessous.'),
    h('h2', {}, 'Ajouter un provider'),
    h('div', { class: 'providers' }, PROVIDERS.map((p) => h('button', { type: 'button', class: 'provider', 'data-provider': p.id, onclick: () => p.connect() },
      h('img', { src: p.logo, alt: '', class: 'provider-logo' }),
      h('strong', {}, p.name, p.beta ? h('span', { class: 'badge warning beta' }, 'bêta') : null),
      h('span', { class: 'small muted' }, p.text)))),
  );
}

function connectPcloud() {
  const f = {
    name: h('input', { type: 'text', placeholder: 'facultatif' }),
    region: h('select', {}, h('option', { value: 'auto' }, 'Détection automatique'), h('option', { value: 'eu' }, 'Europe (eapi.pcloud.com)'), h('option', { value: 'us' }, 'États-Unis (api.pcloud.com)')),
    user: h('input', { type: 'text', autocomplete: 'username', placeholder: 'e-mail du compte pCloud' }),
    pass: h('input', { type: 'password', autocomplete: 'current-password' }),
    token: h('input', { type: 'text', placeholder: 'facultatif : jeton OAuth au lieu du mot de passe' }),
  };
  const connected = (r) => {
    closeDialog();
    toast(`Connecté : ${r.account.email} (${fmtBytes(r.used)} utilisés sur ${fmtBytes(r.quota)})`);
    refreshSettings();
  };
  openDialog('Connecter pCloud', h('div', {},
    h('div', { class: 'row provider-head' }, h('img', { src: '/pcloud.svg', alt: '', class: 'provider-logo' }),
      h('div', { class: 'help' }, 'Le mot de passe n’est jamais enregistré : il est envoyé une seule fois à pCloud dans une connexion chiffrée (TLS), et seul le jeton de session obtenu est conservé dans /data. Double authentification : le code vous sera demandé à l’étape suivante.')),
    h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'E-mail'), f.user), h('div', {}, h('label', {}, 'Mot de passe'), f.pass)),
    h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'Région du compte'), f.region), h('div', {}, h('label', {}, 'Nom'), f.name)),
    h('label', {}, 'Jeton OAuth'), f.token), [
    h('button', { type: 'button', onclick: closeDialog }, 'Annuler'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
      const r = await api('POST', '/api/accounts/pcloud', { name: f.name.value, region: f.region.value, username: f.user.value, password: f.pass.value, token: f.token.value });
      f.pass.value = '';
      if (r.tfa) pcloudCode(r.tfa); else connected(r);
    }) }, 'Se connecter'),
  ]);
  f.user.focus();

  function pcloudCode(tfa) {
    const code = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '123456', class: 'code-input' });
    const recovery = h('input', { type: 'checkbox' });
    const info = h('div', { class: 'help' });
    const explain = (phone) => {
      info.textContent = tfa.method === 'app'
        ? 'Entrez le code à 6 chiffres affiché par votre application d’authentification.'
        : phone ? `pCloud vous a envoyé un code par SMS au ${phone}.`
          : tfa.has_devices ? 'pCloud vous a envoyé un code en notification sur vos appareils connectés (application pCloud).'
            : 'Entrez le code que pCloud vous a envoyé.';
    };
    explain(tfa.phone);
    const send = (via) => async (e) => withBusy(e.target, async () => {
      const r = await api('POST', '/api/accounts/pcloud/tfa/send', { challenge: tfa.challenge, via });
      if (r.phone) explain(r.phone); else toast('Code renvoyé.');
      code.focus();
    });
    const submit = (e) => withBusy(e.target, async () => {
      connected(await api('POST', '/api/accounts/pcloud/tfa', { challenge: tfa.challenge, code: code.value, recovery: recovery.checked }));
    });
    code.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit({ target: e.target }); });
    openDialog('Double authentification pCloud', h('div', {},
      h('div', { class: 'row provider-head' }, h('img', { src: '/pcloud.svg', alt: '', class: 'provider-logo' }), info),
      h('label', {}, 'Code de sécurité'), code,
      h('label', { class: 'inline' }, recovery, ' C’est un code de récupération (8 caractères)'),
      tfa.method === 'app' ? null : h('div', { class: 'row' },
        h('button', { type: 'button', class: 'small-btn', onclick: send('sms') }, 'Recevoir par SMS'),
        tfa.has_devices ? h('button', { type: 'button', class: 'small-btn', onclick: send('notification') }, 'Renvoyer la notification') : null)), [
      h('button', { type: 'button', onclick: closeDialog }, 'Annuler'),
      h('button', { type: 'button', class: 'primary', onclick: submit }, 'Valider'),
    ]);
    code.focus();
  }
}

function connectGdrive() {
  const f = {
    name: h('input', { type: 'text', placeholder: 'facultatif' }),
    id: h('input', { type: 'text', placeholder: '…apps.googleusercontent.com', autocomplete: 'off' }),
    secret: h('input', { type: 'password', placeholder: 'GOCSPX-…', autocomplete: 'off' }),
  };
  const steps = h('ol', { class: 'help steps' },
    h('li', {}, 'Sur console.cloud.google.com, créez un projet puis activez « Google Drive API ».'),
    h('li', {}, 'Écran de consentement OAuth : type « Externe », ajoutez votre adresse, puis « Publier l’application » (sinon Google déconnecte Backupator au bout de 7 jours).'),
    h('li', {}, 'Identifiants → Créer un ID client OAuth → type « TV et appareils à entrée limitée ». Copiez l’ID client et le code secret ici.'));
  openDialog('Connecter Google Drive', h('div', {},
    h('div', { class: 'row provider-head' }, h('img', { src: '/gdrive.svg', alt: '', class: 'provider-logo' }),
      h('div', { class: 'help' }, 'Backupator utilise votre propre client OAuth Google et n’a accès qu’aux fichiers qu’il crée lui-même (droit « drive.file »). Aucun mot de passe : vous autorisez l’accès sur la page de Google, et seul le jeton de renouvellement est conservé dans /data.')),
    steps,
    h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'ID client'), f.id), h('div', {}, h('label', {}, 'Code secret du client'), f.secret)),
    h('label', {}, 'Nom'), f.name), [
    h('button', { type: 'button', onclick: closeDialog }, 'Annuler'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
      const r = await api('POST', '/api/accounts/gdrive', { name: f.name.value, client_id: f.id.value.trim(), client_secret: f.secret.value.trim() });
      approve(r.login);
    }) }, 'Continuer'),
  ]);
  f.id.focus();

  function approve(login) {
    const status = h('div', { class: 'help' }, 'En attente de votre autorisation…');
    let stopped = false;
    const done = () => { stopped = true; };
    openDialog('Autoriser Backupator sur Google', h('div', {},
      h('div', { class: 'row provider-head' }, h('img', { src: '/gdrive.svg', alt: '', class: 'provider-logo' }),
        h('div', { class: 'help' }, 'Ouvrez la page ci-dessous (sur n’importe quel appareil), connectez-vous au compte Google voulu et saisissez ce code :')),
      h('div', { class: 'user-code', 'data-code': login.user_code }, login.user_code),
      h('div', { class: 'row' },
        h('a', { href: login.verification_url, target: '_blank', rel: 'noopener', class: 'btn' }, login.verification_url),
        h('button', { type: 'button', class: 'small-btn', onclick: () => copyText(login.user_code) }, 'Copier le code')),
      status), [
      h('button', { type: 'button', onclick: () => { done(); closeDialog(); } }, 'Annuler'),
    ]);
    const poll = async () => {
      if (stopped || !$('#dialog').open) return;
      try {
        const r = await api('POST', '/api/accounts/gdrive/poll', { login: login.id });
        if (r.waiting) { setTimeout(poll, Math.max(1, login.interval || 5) * 1000); return; }
        done();
        closeDialog();
        toast(`Connecté : ${r.account.email} (${fmtBytes(r.used)} utilisés sur ${fmtBytes(r.quota)})`);
        refreshSettings();
      } catch (e) {
        done();
        status.textContent = e.message;
        status.classList.add('error');
      }
    };
    setTimeout(poll, Math.max(1, login.interval || 5) * 1000);
  }
}

function connectProton() {
  const f = {
    name: h('input', { type: 'text', placeholder: 'facultatif' }),
    user: h('input', { type: 'text', autocomplete: 'username', placeholder: 'adresse du compte Proton' }),
    pass: h('input', { type: 'password', autocomplete: 'current-password' }),
    code: h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', placeholder: '123456 (si activée)', class: 'code-input' }),
    mailbox: h('input', { type: 'password', autocomplete: 'off', placeholder: 'seulement pour les comptes à deux mots de passe' }),
  };
  const clear = () => { f.pass.value = ''; f.mailbox.value = ''; f.code.value = ''; };
  openDialog('Connecter Proton Drive (bêta)', h('div', {},
    h('div', { class: 'alert warning' },
      h('strong', {}, 'Bêta. '),
      'Proton ne propose pas encore d’accès officiel pour les applications tierces : Backupator passe par rclone et son client Proton non officiel. ',
      'Vos données restent chiffrées par Backupator avant l’envoi, et chaque fichier envoyé est relu et comparé ; mais un changement chez Proton peut interrompre les sauvegardes du jour au lendemain. ',
      'Gardez une deuxième destination (pCloud, Google Drive, disque) pour ce qui compte.'),
    h('div', { class: 'row provider-head' }, h('img', { src: '/proton.svg', alt: '', class: 'provider-logo' }),
      h('div', { class: 'help' }, 'Le mot de passe sert une seule fois à ouvrir une session, puis il est effacé : seule la session Proton est conservée, dans /data/proton (fichier lisible par le seul conteneur). Double authentification : saisissez le code du moment. Après plusieurs essais ratés, Proton peut bloquer les connexions pendant une heure.')),
    h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'E-mail'), f.user), h('div', {}, h('label', {}, 'Mot de passe'), f.pass)),
    h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'Code de double authentification'), f.code), h('div', {}, h('label', {}, 'Nom'), f.name)),
    h('details', {}, h('summary', {}, 'Compte à deux mots de passe'), h('label', {}, 'Mot de passe de la boîte mail'), f.mailbox)), [
    h('button', { type: 'button', onclick: () => { clear(); closeDialog(); } }, 'Annuler'),
    h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
      const body = { name: f.name.value, username: f.user.value, password: f.pass.value, code: f.code.value, mailbox_password: f.mailbox.value };
      try {
        const r = await api('POST', '/api/accounts/proton', body);
        clear();
        closeDialog();
        toast(`Connecté : ${r.account.email}${r.quota ? ` (${fmtBytes(r.used)} utilisés sur ${fmtBytes(r.quota)})` : ''}`);
        refreshSettings();
      } finally {
        // a 2FA code is valid once: ask for a fresh one after a failure
        f.code.value = '';
      }
    }) }, 'Se connecter'),
  ]);
  f.user.focus();
}

// ------------------------------------------------------------------------------------------------ history

async function renderHistory() {
  const root = $('#tab-history');
  let runs = [];
  try { runs = (await api('GET', '/api/history')).runs; } catch (e) { toast(e.message); }
  fill(root, h('h2', {}, 'Historique'), runs.length ? h('div', { class: 'card' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Fin'), h('th', {}, 'Tâche'), h('th', {}, 'Sauvegarde'), h('th', {}, 'Résultat'))),
    h('tbody', {}, runs.map((r) => h('tr', {},
      h('td', { class: 'small' }, fmtDate(r.finished)),
      h('td', {}, KIND[r.kind] || r.kind, h('div', { class: 'small muted' }, r.trigger === 'schedule' ? 'planifiée' : 'manuelle')),
      h('td', {}, r.job_name),
      h('td', {}, h('span', { class: `badge ${r.status}` }, STATUS[r.status] || r.status), h('div', { class: 'small' }, r.message),
        r.warnings && r.warnings.length ? h('details', {}, h('summary', {}, `${r.warnings.length} message(s)`), h('div', { class: 'small mono' }, r.warnings.map((w) => h('div', {}, w)))) : null)))))) : h('div', { class: 'card empty' }, 'Rien pour l’instant.'));
}

// ------------------------------------------------------------------------------------------------ MCP

/** Copy text, also on plain http (no clipboard API there): select it in a hidden field. */
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); } catch {
    const t = h('textarea', {}, text); document.body.append(t); t.select(); document.execCommand('copy'); t.remove();
  }
  toast('Copié');
}

function codeBlock(text) {
  return h('div', { class: 'code' }, h('pre', {}, text), h('button', { type: 'button', class: 'small-btn', onclick: () => copyText(text) }, 'Copier'));
}

function renderMcp() {
  const s = S.settings;
  const url = `${location.origin}/mcp`;
  const token = S.newMcpToken ? S.newMcpToken.secret : '<votre-jeton>';
  const name = h('input', { type: 'text', placeholder: 'Nom du jeton (ex. Claude téléphone)' });
  fill($('#tab-mcp'),
    h('h2', {}, 'Accès MCP (Claude et autres assistants)'),
    h('div', { class: 'card' },
      h('p', {}, 'Le serveur MCP permet à un assistant IA de tout gérer : sauvegardes, planifications, restaurations, vérifications, clés, comptes pCloud, historique. Il fait exactement ce que fait cette interface, avec les mêmes vérifications.'),
      h('label', {}, 'Adresse du serveur MCP'), codeBlock(url),
      h('div', { class: 'help' }, 'Pour Claude sur le web, le téléphone ou Claude Desktop, cette adresse doit être joignable depuis Internet en HTTPS (proxy inverse du NAS, tunnel…). Claude Code sur votre réseau peut utiliser l’adresse locale.')),
    S.newMcpToken ? h('div', { class: 'alert warn' },
      h('strong', {}, `Jeton « ${S.newMcpToken.token.name} » créé. Copiez-le maintenant : il ne sera plus jamais affiché.`),
      codeBlock(S.newMcpToken.secret)) : null,
    h('div', { class: 'card' },
      h('h3', {}, 'Jetons'),
      s.mcp_tokens.length ? s.mcp_tokens.map((t) => h('div', { class: 'row spread token-row' },
        h('div', {}, h('strong', {}, t.name), h('div', { class: 'small muted' }, `créé le ${fmtDate(t.created)}`)),
        h('button', { type: 'button', class: 'danger', onclick: async () => {
          if (!await confirmBox('Révoquer ce jeton ?', `Les assistants qui utilisent « ${t.name} » perdront l’accès immédiatement.`, 'Révoquer')) return;
          try { await api('DELETE', `/api/mcp/tokens/${t.id}`); if (S.newMcpToken && S.newMcpToken.token.id === t.id) S.newMcpToken = null; refreshSettings(); } catch (e) { toast(e.message); }
        } }, 'Révoquer')))
        : h('p', { class: 'muted' }, 'Aucun jeton : le serveur MCP refuse toutes les connexions.'),
      h('div', { class: 'row' }, h('div', { style: 'flex:1' }, name), h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
        S.newMcpToken = await api('POST', '/api/mcp/tokens', { name: name.value });
        await refreshSettings();
      }) }, 'Créer un jeton'))),
    h('div', { class: 'card' },
      h('h3', {}, 'Claude (web, téléphone, Desktop)'),
      h('ol', { class: 'steps' },
        h('li', {}, 'Sur claude.ai : Paramètres → Connecteurs → Ajouter un connecteur personnalisé.'),
        h('li', {}, 'Nom : Backupator. URL : l’adresse ci-dessus (en HTTPS, joignable depuis Internet).'),
        h('li', {}, 'Connexion : « Aucune » (No sign-in), puis dans « En-têtes de requête » ajoutez :'),
      ),
      codeBlock(`Authorization: Bearer ${token}`),
      h('div', { class: 'help' }, 'Ou choisissez « Clé API » envoyée comme « Authorization: Bearer » et collez seulement le jeton. Le connecteur ajouté sur le web est ensuite disponible dans l’application mobile et dans Claude Desktop.'),
      h('h3', { style: 'margin-top:16px' }, 'Claude Code'),
      codeBlock(`claude mcp add --transport http backupator ${url} --header "Authorization: Bearer ${token}"`),
      h('h3', { style: 'margin-top:16px' }, 'Autres clients (fichier de configuration)'),
      codeBlock(JSON.stringify({ mcpServers: { backupator: { command: 'npx', args: ['-y', 'mcp-remote', url, '--header', `Authorization: Bearer ${token}`] } } }, null, 2)),
      h('div', { class: 'help' }, 'Les en-têtes X-API-Key et X-Auth-Token sont aussi acceptés. Le mot de passe facultatif de l’interface ne s’applique pas au MCP : le jeton suffit, gardez-le secret.')),
  );
}

// ------------------------------------------------------------------------------------------------ notifications (web app)

const PUSH_ID = 'bkp-push-id';
const pushSupported = () => window.isSecureContext && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
const isInstalled = () => window.matchMedia('(display-mode: standalone)').matches;

function b64ToBytes(s) {
  const t = (s + '='.repeat((4 - (s.length % 4)) % 4)).replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
}
function bytesToB64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function defaultDeviceName() {
  const ua = navigator.userAgent;
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iPhone' : /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Appareil';
  const br = /SamsungBrowser/.test(ua) ? 'Samsung Internet' : /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'navigateur';
  return `${os} · ${br}`;
}

// Registers the service worker (it shows the notifications) and finds this device's subscription, if any.
async function initPush() {
  if (!pushSupported()) return;
  try {
    S.push.reg = await navigator.serviceWorker.register('/sw.js');
    S.push.sub = await S.push.reg.pushManager.getSubscription();
  } catch (e) {
    S.push.error = e.message;
  }
  if (S.tab === 'notifications') render();
}

// This device, as the NAS knows it (null when not subscribed here).
function myDevice() {
  const id = localStorage.getItem(PUSH_ID);
  return S.push.sub && id ? (S.settings.push.devices.find((d) => d.id === id) || null) : null;
}

async function enablePush(name) {
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') throw new Error('Notifications refusées : autorisez-les pour ce site (voir plus bas).');
  const key = S.settings.push.key;
  if (!key) throw new Error('Le NAS ne peut pas créer sa clé de notifications (dossier /data en lecture seule ?).');
  const reg = S.push.reg || await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  // made for another Backupator (another key): replace it
  if (sub && sub.options && sub.options.applicationServerKey && bytesToB64(sub.options.applicationServerKey) !== key) {
    await sub.unsubscribe();
    sub = null;
  }
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToBytes(key) });
  const r = await api('POST', '/api/push/devices', { ...sub.toJSON(), name });
  localStorage.setItem(PUSH_ID, r.device.id);
  S.push.sub = sub;
}

async function disablePush() {
  const me = myDevice();
  if (S.push.sub) await S.push.sub.unsubscribe().catch(() => {});
  S.push.sub = null;
  if (me) await api('DELETE', `/api/push/devices/${me.id}`);
  localStorage.removeItem(PUSH_ID);
}

async function testPush(deviceId) {
  const r = await api('POST', '/api/push/test', deviceId ? { device_id: deviceId } : {});
  const bad = r.results.filter((x) => !x.ok);
  if (bad.length) toast(`Non envoyée à ${bad.map((x) => `${x.name} (${x.error})`).join(', ')}`);
  else toast(r.results.length > 1 ? `Notification de test envoyée à ${r.results.length} appareils` : 'Notification de test envoyée');
  await refreshSettings();
}

function renderNotifications() {
  const root = $('#tab-notifications');
  const devices = S.settings.push.devices;
  const me = myDevice();
  const here = [];
  if (!window.isSecureContext) {
    here.push(h('div', { class: 'alert bad' }, h('b', {}, 'Les notifications demandent une adresse https. '),
      'Ouvrez Backupator par son adresse sécurisée (par exemple celle de votre tunnel Cloudflare, https://…), pas par http://adresse-du-NAS:port.'));
  } else if (!pushSupported()) {
    here.push(h('div', { class: 'alert bad' }, 'Ce navigateur ne reçoit pas de notifications push. Sur Android, utilisez Chrome, Samsung Internet ou Firefox. Sur iPhone (iOS 16.4 ou plus), ajoutez d’abord Backupator à l’écran d’accueil puis ouvrez-le depuis l’icône.'));
  } else if (Notification.permission === 'denied') {
    here.push(h('div', { class: 'alert bad' }, h('b', {}, 'Les notifications sont bloquées pour ce site. '),
      'Android : appui long sur l’icône Backupator → Infos sur l’appli → Notifications → autoriser. Dans Chrome : ⋮ → Paramètres → Paramètres des sites → Notifications → autoriser ce site. Puis revenez ici.'));
  } else if (me) {
    here.push(h('p', { class: 'ok-line' }, `✅ Cet appareil (« ${me.name} ») reçoit les notifications, même quand l’app est fermée.`),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, () => testPush(me.id)) }, 'Envoyer une notification de test'),
        h('button', { type: 'button', onclick: (e) => withBusy(e.target, async () => { await disablePush(); toast('Notifications désactivées sur cet appareil'); await refreshSettings(); }) }, 'Désactiver sur cet appareil')));
  } else {
    const name = h('input', { type: 'text', value: defaultDeviceName(), maxlength: 60, placeholder: 'Nom de cet appareil (ex. Téléphone de Jérémie)' });
    here.push(h('p', {}, 'Recevez une notification à la fin de chaque sauvegarde : réussie, avec des avertissements ou en échec. Elle arrive même quand l’app et le navigateur sont fermés.'),
      h('label', {}, 'Nom de cet appareil'), name,
      h('div', { class: 'row', style: 'margin-top:10px' },
        h('button', { type: 'button', class: 'primary', onclick: (e) => withBusy(e.target, async () => {
          await enablePush(name.value);
          await refreshSettings();
          toast('Notifications activées : envoi d’une notification de test…');
          await testPush(localStorage.getItem(PUSH_ID));
        }) }, 'Activer les notifications sur cet appareil')));
  }
  const install = isInstalled()
    ? h('p', { class: 'small ok' }, '✅ Backupator est installé comme une application sur cet appareil.')
    : S.push.installPrompt
      ? h('div', {}, h('button', { type: 'button', onclick: async () => { const p = S.push.installPrompt; S.push.installPrompt = null; p.prompt(); await p.userChoice.catch(() => {}); render(); } }, '📲 Installer l’application'),
        h('div', { class: 'help' }, 'Une icône Backupator sur l’écran d’accueil, qui s’ouvre en plein écran comme une app.'))
      : h('div', { class: 'help' }, 'Pour l’avoir comme une application : dans Chrome, menu ⋮ → « Installer l’application » (ou « Ajouter à l’écran d’accueil »).');
  const deviceCard = (d) => {
    const cb = (field, label) => h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: d[field], onchange: (e) => withBusy(e.target, async () => { await api('PUT', `/api/push/devices/${d.id}`, { [field]: e.target.checked }); await refreshSettings(); }) }), label);
    return h('div', { class: 'card device' },
      h('div', { class: 'row spread' },
        h('div', {}, h('h3', {}, d.name, ' ', me && me.id === d.id ? h('span', { class: 'badge success' }, 'cet appareil') : null),
          h('div', { class: 'small muted' }, `${d.service} · ajouté le ${fmtDate(d.created)}`)),
        h('div', { class: 'row' },
          h('button', { type: 'button', onclick: (e) => withBusy(e.target, () => testPush(d.id)) }, 'Tester'),
          h('button', { type: 'button', class: 'danger', onclick: async () => {
            if (!await confirmBox('Retirer cet appareil ?', `« ${d.name} » ne recevra plus de notifications.`, 'Retirer')) return;
            if (me && me.id === d.id) await disablePush(); else await api('DELETE', `/api/push/devices/${d.id}`);
            await refreshSettings();
          } }, 'Retirer'))),
      h('div', { class: 'row' }, cb('on_success', 'Réussites'), cb('on_failure', 'Échecs et avertissements')),
      d.last_error ? h('div', { class: 'small missing' }, `Dernier envoi en erreur : ${d.last_error}`) : d.last_ok ? h('div', { class: 'small muted' }, `Dernière notification remise au service : ${fmtDate(d.last_ok)}`) : null);
  };
  fill(root,
    h('h2', {}, 'Notifications'),
    h('div', { class: 'card' }, h('h3', {}, 'Sur cet appareil'), ...here, h('div', { style: 'margin-top:12px' }, install)),
    h('h3', {}, 'Appareils qui reçoivent les notifications'),
    devices.length ? devices.map(deviceCard) : h('div', { class: 'card empty' }, h('p', {}, 'Aucun appareil pour l’instant.')),
    devices.length > 1 ? h('button', { type: 'button', onclick: (e) => withBusy(e.target, () => testPush(null)) }, 'Tester sur tous les appareils') : null,
    h('div', { class: 'help', style: 'margin-top:14px' },
      'Chaque notification est chiffrée pour l’appareil qui la reçoit : le service de notifications (celui de Google sur Android) la transporte sans pouvoir la lire. ',
      'Si rien n’arrive quand l’app est fermée : Paramètres Android → Applications → Chrome → Batterie → « Sans restriction ».'),
  );
}

// ------------------------------------------------------------------------------------------------ tabs

function switchTab(t) {
  S.tab = t;
  for (const b of document.querySelectorAll('#tabs button')) b.classList.toggle('active', b.dataset.tab === t);
  for (const sec of document.querySelectorAll('.tab')) sec.hidden = sec.id !== `tab-${t}`;
  if (t === 'restore') loadSnapshots();
  else render();
  if (t === 'history') renderHistory();
}

function render() {
  if (!S.settings) return;
  if (S.tab === 'jobs') renderJobs();
  if (S.tab === 'restore') renderRestore();
  if (S.tab === 'keys') renderKeys();
  if (S.tab === 'accounts') renderAccounts();
  if (S.tab === 'mcp') renderMcp();
  if (S.tab === 'notifications') renderNotifications();
}

// the browser offers to install the app: keep the offer for the button of the Notifications tab
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); S.push.installPrompt = e; if (S.tab === 'notifications') render(); });
window.addEventListener('appinstalled', () => { S.push.installPrompt = null; if (S.tab === 'notifications') render(); });

document.addEventListener('DOMContentLoaded', async () => {
  for (const b of document.querySelectorAll('#tabs button')) b.addEventListener('click', () => switchTab(b.dataset.tab));
  try { await refreshSettings(); } catch (e) { fill($('#alerts'), h('div', { class: 'alert bad' }, e.message)); }
  // a notification opens the app on a given tab (?tab=history)
  const wanted = new URLSearchParams(location.search).get('tab');
  if (wanted && [...document.querySelectorAll('#tabs button')].some((b) => b.dataset.tab === wanted)) switchTab(wanted);
  initPush();
  await refreshStatus();
  setInterval(refreshStatus, 1500);
  setInterval(() => { if (S.tab === 'jobs' && !$('#dialog').open) refreshSettings().catch(() => {}); }, 15000);
});
