// @ts-check
// The web interface against the real binary: key, job, backup, browse, restore, history, phone layout.
const { test, expect } = require('@playwright/test');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const BIN = process.env.BACKUPATOR_BIN || path.join(__dirname, '..', 'target', 'debug', 'backupator');

async function startApp(env = {}, reuse = null) {
  const dir = reuse || fs.mkdtempSync(path.join(os.tmpdir(), 'bkp-e2e-'));
  // PORT=0: the app takes a free port and logs it, so parallel tests never talk to each other's app
  const proc = spawn(BIN, ['serve'], { env: { ...process.env, DATA_DIR: path.join(dir, 'data'), PORT: '0', TZ: 'Europe/Paris', ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  const port = await new Promise((resolve, reject) => {
    const seen = (d) => {
      log += d;
      const m = /listening on http:\/\/[^:]+:(\d+)/.exec(log);
      if (m) resolve(Number(m[1]));
    };
    proc.stdout.on('data', seen);
    proc.stderr.on('data', seen);
    proc.on('exit', () => reject(new Error(`the app stopped: ${log}`)));
    setTimeout(() => reject(new Error(`the app did not start: ${log}`)), 15000);
  });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(`${base}/healthz`)).ok) break; } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 50));
  }
  return { dir, base, proc, log: () => log };
}

/** Type the restore destination once the folder list has loaded (a list arriving later redraws the panel). */
async function fillRestoreTarget(page, value) {
  await expect(page.locator('#tab-restore .browser')).toBeVisible();
  const input = page.locator('#restore-target');
  await input.fill(value);
  await expect(input).toHaveValue(value);
}

function makeSource(dir) {
  const src = path.join(dir, 'sources', 'photos');
  fs.mkdirSync(path.join(src, '2025', 'été'), { recursive: true });
  fs.writeFileSync(path.join(src, 'readme.txt'), 'bonjour');
  fs.writeFileSync(path.join(src, '2025', 'été', 'plage.jpg'), crypto.randomBytes(2_500_000));
  fs.writeFileSync(path.join(src, '2025', 'notes.txt'), 'notes '.repeat(10000));
  return src;
}

function hashTree(root) {
  const out = {};
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else out[path.relative(root, p)] = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    }
  };
  walk(root);
  return out;
}

// A tiny pCloud for the two-factor login screens (the Rust tests cover the protocol in depth).
function miniPcloud() {
  const http = require('http');
  const seen = { sms: 0, folders: new Set(['/', '/Backupator', '/Backupator/Anciennes']), files: new Set(['/Backupator/Anciennes/config']) };
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => {
      const q = Object.fromEntries(new URLSearchParams(body || req.url.split('?')[1] || ''));
      const method = req.url.split('?')[0].slice(1);
      const send = (v) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(v)); };
      if (method === 'userinfo' && q.auth === 'tok') return send({ result: 0, email: 'tfa@example.com', quota: 10e9, usedquota: 1e9 });
      if (method === 'userinfo' && q.username === 'plain@example.com') return send({ result: 0, auth: 'tok', email: 'plain@example.com', quota: 10e9, usedquota: 1e9 });
      if (method === 'listfolder') {
        const p = q.path === '/' ? '/' : q.path.replace(/\/$/, '');
        if (!seen.folders.has(p)) return send({ result: 2005, error: 'Directory does not exist.' });
        const kids = (set, isfolder) => [...set].filter((x) => x !== '/' && x.slice(0, x.lastIndexOf('/')) === (p === '/' ? '' : p)).map((x) => ({ name: x.slice(x.lastIndexOf('/') + 1), isfolder }));
        return send({ result: 0, metadata: { name: p, isfolder: true, contents: [...kids(seen.folders, true), ...kids(seen.files, false)] } });
      }
      if (method === 'createfolderifnotexists') { seen.folders.add(q.path); return send({ result: 0, metadata: { name: q.path, isfolder: true } }); }
      if (method === 'userinfo') return send({ result: 1022, error: "Please provide 'code'." });
      if (method === 'login') return send({ result: 2297, token: 'login-tok', tfatype: 1, hasdevices: true });
      if (method === 'tfa_sendcodeviasms') { seen.sms++; return send({ result: 0, phonedata: { countrycode: 33, msisdn: '6*****78' } }); }
      if (method === 'tfa_login') return send(q.code === '654321' ? { result: 0, auth: 'tok' } : { result: 2012, error: 'Invalid code' });
      return send({ result: 2001, error: 'Invalid method' });
    });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, seen, url: `http://127.0.0.1:${srv.address().port}` })));
}

// A tiny Google (OAuth device flow + account information) for the Google Drive connection screens.
function miniGoogle() {
  const http = require('http');
  const seen = { polls: 0, approved: false };
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => {
      const q = Object.fromEntries(new URLSearchParams(body));
      const url = req.url.split('?')[0];
      const send = (status, v) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(v)); };
      if (url === '/device/code') {
        if (q.client_id !== 'cid.apps.googleusercontent.com') return send(401, { error: 'invalid_client' });
        return send(200, { device_code: 'dev', user_code: 'QWER-TYUI', verification_url: 'https://www.google.com/device', expires_in: 600, interval: 1 });
      }
      if (url === '/token' && q.grant_type === 'refresh_token') return send(200, { access_token: 'acc', expires_in: 3600 });
      if (url === '/token') { seen.polls++; return seen.approved ? send(200, { access_token: 'acc', refresh_token: 'ref', expires_in: 3600 }) : send(428, { error: 'authorization_pending' }); }
      if (url === '/drive/v3/about' && req.headers.authorization === 'Bearer acc') return send(200, { user: { emailAddress: 'someone@gmail.com' }, storageQuota: { limit: '16106127360', usage: '1073741824' } });
      return send(404, { error: { code: 404, message: 'not found' } });
    });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, seen, url: `http://127.0.0.1:${srv.address().port}` })));
}

test.describe('Backupator UI', () => {
  let app;
  test.afterEach(() => { if (app) app.proc.kill(); });

  test('pCloud with two-factor authentication: code step, SMS, wrong then right code', async ({ page }) => {
    const pc = await miniPcloud();
    app = await startApp();
    try {
      await page.goto(app.base);
      await page.getByRole('button', { name: 'Providers' }).click();
      await page.locator('.provider[data-provider="pcloud"]').click();
      const dialog = page.locator('#dialog');
      // point the form at the mini server (the region list only offers the real ones)
      await dialog.locator('select').evaluate((sel, url) => { const o = document.createElement('option'); o.value = url; o.textContent = 'test'; sel.append(o); sel.value = url; }, pc.url);
      await dialog.getByPlaceholder('e-mail du compte pCloud').fill('tfa@example.com');
      await dialog.locator('input[type=password]').fill('secret');
      await dialog.getByRole('button', { name: 'Se connecter' }).click();
      await expect(dialog.getByRole('heading', { name: 'Double authentification pCloud' })).toBeVisible();
      await expect(dialog).toContainText('notification');
      await dialog.getByRole('button', { name: 'Recevoir par SMS' }).click();
      await expect(dialog).toContainText('+33 6*****78');
      expect(pc.seen.sms).toBe(1);
      const code = dialog.getByPlaceholder('123456');
      await code.fill('111111');
      await dialog.getByRole('button', { name: 'Valider' }).click();
      await expect(page.locator('#toast')).toContainText('incorrect security code');
      await code.fill('654 321');
      await dialog.getByRole('button', { name: 'Valider' }).click();
      await expect(dialog).toBeHidden();
      await expect(page.locator('#tab-accounts')).toContainText('tfa@example.com');
    } finally {
      pc.srv.close();
    }
  });

  test('Google Drive: client, code to enter at Google, account, then a job on it', async ({ page }) => {
    const g = await miniGoogle();
    app = await startApp();
    try {
      // point the connection at the mini server (the form only knows the real Google)
      await page.route('**/api/accounts/gdrive', (route) => route.continue({ postData: JSON.stringify({ ...route.request().postDataJSON(), api: g.url }) }));
      await page.goto(app.base);
      await page.getByRole('button', { name: 'Providers' }).click();
      await page.locator('.provider[data-provider="gdrive"]').click();
      const dialog = page.locator('#dialog');
      await expect(dialog.getByRole('heading', { name: 'Connecter Google Drive' })).toBeVisible();
      await expect(dialog).toContainText('TV et appareils à entrée limitée');
      await dialog.getByPlaceholder('…apps.googleusercontent.com').fill('wrong');
      await dialog.getByPlaceholder('GOCSPX-…').fill('secret');
      await dialog.getByRole('button', { name: 'Continuer' }).click();
      await expect(page.locator('#toast')).toBeVisible();
      await dialog.getByPlaceholder('…apps.googleusercontent.com').fill(' cid.apps.googleusercontent.com ');
      await dialog.getByRole('button', { name: 'Continuer' }).click();
      await expect(dialog.locator('.user-code')).toHaveText('QWER-TYUI');
      await expect(dialog.getByRole('link', { name: 'https://www.google.com/device' })).toBeVisible();
      await expect.poll(() => g.seen.polls).toBeGreaterThan(1);
      await expect(dialog).toBeVisible();
      g.seen.approved = true;
      await expect(dialog).toBeHidden({ timeout: 10000 });
      await expect(page.locator('#toast')).toContainText('someone@gmail.com');
      await expect(page.locator('#tab-accounts')).toContainText('Google Drive · someone@gmail.com');
      // the secrets never come back to the browser
      const settings = await (await page.request.get(`${app.base}/api/settings`)).text();
      expect(settings).not.toContain('secret');
      expect(settings).not.toContain('"ref"');
      // a job: the destination list offers Google Drive, with only the Google account
      expect((await page.request.post(`${app.base}/api/keys`, { data: { name: 'k' }, headers: { 'X-Backupator': '1' } })).ok()).toBeTruthy();
      await page.reload();
      await page.click('#tabs button[data-tab=jobs]');
      await page.click('text=+ Nouvelle sauvegarde');
      await dialog.locator('input[placeholder=Photos]').fill('Docs');
      const docs = path.join(app.dir, 'docs');
      fs.mkdirSync(docs);
      await dialog.locator('input[type=text]').nth(1).fill(docs);
      await dialog.locator('select').first().selectOption('pcloud');
      await expect(dialog).toContainText('Aucun compte pCloud');
      await dialog.locator('select').first().selectOption('gdrive');
      await expect(dialog.getByText('Compte Google Drive', { exact: true })).toBeVisible();
      await expect(dialog.locator('select').nth(1).locator('option')).toHaveText(['someone@gmail.com']);
      await dialog.locator('button.primary').click();
      await expect(dialog).toBeHidden();
      await expect(page.locator('#tab-jobs')).toContainText(`${docs} → Google Drive (someone@gmail.com) /Backupator`);
    } finally {
      g.srv.close();
    }
  });

  test('Proton Drive (beta): warning, 2FA code, error then success; the password never stays in the form', async ({ page }) => {
    app = await startApp();
    const sent = [];
    // no Proton account in tests: answer in place of the server (its logic is covered by the Rust tests)
    await page.route('**/api/accounts/proton', (route) => {
      const body = route.request().postDataJSON();
      sent.push(body);
      if (sent.length === 1) return route.fulfill({ status: 400, contentType: 'application/json', body: JSON.stringify({ error: 'Proton asks for the two-factor code (or it was wrong or expired): enter the current code' }) });
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ account: { id: 'p1', provider: 'proton', name: 'me@proton.me', email: 'me@proton.me', added: new Date().toISOString() }, used: 1e9, quota: 5e9 }) });
    });
    await page.goto(app.base);
    await page.getByRole('button', { name: 'Providers' }).click();
    const tile = page.locator('.provider[data-provider="proton"]');
    await expect(tile).toContainText('bêta');
    await tile.click();
    const dialog = page.locator('#dialog');
    await expect(dialog.getByRole('heading', { name: 'Connecter Proton Drive (bêta)' })).toBeVisible();
    await expect(dialog.locator('.alert')).toContainText('client Proton non officiel');
    await dialog.getByPlaceholder('adresse du compte Proton').fill('me@proton.me');
    await dialog.locator('input[type=password]').first().fill('s3cret-pass');
    await dialog.getByRole('button', { name: 'Se connecter' }).click();
    await expect(page.locator('#toast')).toContainText('two-factor code');
    expect(sent[0]).toMatchObject({ username: 'me@proton.me', password: 's3cret-pass', code: '' });
    await dialog.getByPlaceholder('123456 (si activée)').fill('654321');
    await dialog.getByRole('button', { name: 'Se connecter' }).click();
    await expect(dialog).toBeHidden();
    expect(sent[1]).toMatchObject({ code: '654321' });
    await expect(page.locator('#toast')).toContainText('Connecté : me@proton.me');
    // reopening the form: nothing typed before is still there
    await page.locator('.provider[data-provider="proton"]').click();
    await expect(dialog.locator('input[type=password]').first()).toHaveValue('');
  });

  test('choosing the folder of a backup by browsing the storage, and creating one', async ({ page }) => {
    const pc = await miniPcloud();
    app = await startApp();
    try {
      await page.goto(app.base);
      await page.getByRole('button', { name: 'Providers' }).click();
      await page.locator('.provider[data-provider="pcloud"]').click();
      const dialog = page.locator('#dialog');
      await dialog.locator('select').evaluate((sel, url) => { const o = document.createElement('option'); o.value = url; o.textContent = 'test'; sel.append(o); sel.value = url; }, pc.url);
      await dialog.getByPlaceholder('e-mail du compte pCloud').fill('plain@example.com');
      await dialog.locator('input[type=password]').fill('secret');
      await dialog.getByRole('button', { name: 'Se connecter' }).click();
      await expect(dialog).toBeHidden();
      expect((await page.request.post(`${app.base}/api/keys`, { data: { name: 'k' }, headers: { 'X-Backupator': '1' } })).ok()).toBeTruthy();
      await page.reload();
      await page.click('#tabs button[data-tab=jobs]');
      await page.click('text=+ Nouvelle sauvegarde');
      const docs = path.join(app.dir, 'docs');
      fs.mkdirSync(docs);
      await dialog.locator('input[placeholder=Photos]').fill('Docs');
      await dialog.locator('input[type=text]').nth(1).fill(docs);
      const folder = dialog.locator('input[type=text]').nth(2);
      await expect(folder).toHaveValue('/Backupator/');
      await dialog.locator('button.browse-remote').click();
      const picker = dialog.locator('.remote-picker');
      await expect(picker).toContainText('/Backupator');
      await expect(picker.getByText('Anciennes')).toBeVisible();
      // a folder with a backup is marked
      await picker.getByText('Anciennes').click();
      await expect(picker).toContainText('contient une sauvegarde Backupator');
      await expect(folder).toHaveValue('/Backupator/Anciennes');
      await picker.getByText('dossier parent').click();
      await expect(folder).toHaveValue('/Backupator');
      // create a folder and land in it
      await picker.getByPlaceholder('Nom du nouveau dossier').fill('Documents');
      await picker.getByRole('button', { name: 'Créer' }).click();
      await expect(folder).toHaveValue('/Backupator/Documents');
      expect(pc.seen.folders.has('/Backupator/Documents')).toBe(true);
      await expect(picker).toContainText('Aucun sous-dossier');
      // a folder that does not exist yet is announced, not refused
      await folder.fill('/Backupator/Plus tard');
      await dialog.locator('button.browse-remote').click();
      await expect(picker).toContainText('il sera créé à la première sauvegarde');
      await dialog.locator('button.primary').click();
      await expect(dialog).toBeHidden();
      await expect(page.locator('#tab-jobs')).toContainText('→ pCloud (tfa@example.com) /Backupator/Plus tard');
    } finally {
      pc.srv.close();
    }
  });

  test('MCP tab: create a token, use it, revoke it', async ({ page }) => {
    app = await startApp();
    await page.goto(app.base);
    await page.getByRole('button', { name: 'MCP' }).click();
    await expect(page.getByText('Aucun jeton')).toBeVisible();
    await page.getByPlaceholder('Nom du jeton (ex. Claude téléphone)').fill('Claude téléphone');
    await page.getByRole('button', { name: 'Créer un jeton' }).click();
    const shown = page.locator('.alert .code pre');
    await expect(shown).toHaveText(/^bkp_[0-9a-f]{64}$/);
    const token = (await shown.textContent()).trim();
    // the setup snippets carry the address and the token
    await expect(page.locator('.code pre', { hasText: 'claude mcp add' })).toContainText(`${app.base}/mcp`);
    await expect(page.locator('.code pre', { hasText: 'claude mcp add' })).toContainText(token);
    // the token works for an MCP client
    const call = (t) => fetch(`${app.base}/mcp`, { method: 'POST', headers: { Authorization: `Bearer ${t}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) });
    const r = await call(token);
    expect(r.status).toBe(200);
    expect((await r.json()).result.tools.length).toBeGreaterThan(15);
    // after a reload it is never shown again
    await page.reload();
    await page.getByRole('button', { name: 'MCP' }).click();
    await expect(page.getByText('Claude téléphone')).toBeVisible();
    await expect(page.locator('body')).not.toContainText(token);
    // revoke
    await page.getByRole('button', { name: 'Révoquer' }).click();
    await page.locator('#dialog').getByRole('button', { name: 'Révoquer' }).click();
    await expect(page.getByText('Aucun jeton')).toBeVisible();
    expect((await call(token)).status).toBe(401);
  });

  test('providers tab: clicking the pCloud logo opens its connection form', async ({ page }) => {
    app = await startApp();
    await page.goto(app.base);
    await page.getByRole('button', { name: 'Providers' }).click();
    const tile = page.locator('.provider[data-provider="pcloud"]');
    await expect(tile).toBeVisible();
    // the logo is really served and drawn
    expect(await tile.locator('img').evaluate((img) => img.complete && img.naturalWidth > 0)).toBe(true);
    await tile.click();
    const dialog = page.locator('#dialog');
    await expect(dialog.getByRole('heading', { name: 'Connecter pCloud' })).toBeVisible();
    await expect(dialog.getByPlaceholder('e-mail du compte pCloud')).toBeFocused();
    await dialog.getByRole('button', { name: 'Annuler' }).click();
    await expect(dialog).toBeHidden();
  });

  test('a backup can be saved incomplete, completed later, and only starts with « Démarrer »', async ({ page }) => {
    app = await startApp();
    const errors = [];
    page.on('pageerror', (e) => errors.push(String(e)));
    await page.goto(app.base);
    await page.click('text=+ Nouvelle sauvegarde');
    const d = page.locator('dialog');
    await expect(d.locator('.save-note')).toContainText('Rien n’est sauvegardé ni planifié avant que vous cliquiez sur « Démarrer »');
    // no name, no key, no account, a folder not mounted yet: saved anyway
    await d.locator('input[type=text]').nth(1).fill(path.join(app.dir, 'pas-encore-monte'));
    await d.locator('button.primary').click();
    await expect(d).toBeHidden();
    await expect(page.locator('#toast')).toContainText('en préparation : rien n’est lancé');
    const card = page.locator('#tab-jobs .card.draft');
    await expect(card.locator('h3')).toContainText('Nouvelle sauvegarde');
    await expect(card).toContainText('À compléter avant de démarrer : le dossier à sauvegarder (introuvable dans le conteneur : est-il monté ?), la destination (compte et dossier), la clé de chiffrement');
    await expect(card.getByRole('button', { name: 'Démarrer' })).toBeDisabled();

    // completed later
    expect((await page.request.post(`${app.base}/api/keys`, { data: { name: 'k' }, headers: { 'X-Backupator': '1' } })).ok()).toBeTruthy();
    const src = makeSource(app.dir);
    await page.reload();
    await card.getByRole('button', { name: 'Compléter' }).click();
    await expect(d.locator('input[placeholder=Photos]')).toHaveValue('Nouvelle sauvegarde');
    await d.locator('input[placeholder=Photos]').fill('Papiers');
    await d.locator('input[type=text]').nth(1).fill(src);
    await d.locator('select').first().selectOption('local');
    await d.locator('input[type=text]').nth(3).fill(path.join(app.dir, 'dest'));
    await d.locator('button.primary').click();
    await expect(d).toBeHidden();
    await expect(card).toContainText('Prête à démarrer.');
    expect(fs.existsSync(path.join(app.dir, 'dest'))).toBe(false);

    // the confirmation can be cancelled: still nothing
    await card.getByRole('button', { name: 'Démarrer' }).click();
    await d.getByRole('button', { name: 'Annuler' }).click();
    await expect(card).toBeVisible();
    await card.getByRole('button', { name: 'Démarrer' }).click();
    await d.getByRole('button', { name: 'Démarrer' }).click();
    await expect(page.locator('#tab-jobs .card.draft')).toHaveCount(0);
    await expect(page.locator('#tab-jobs .badge.success')).toBeVisible({ timeout: 30_000 });
    // once started, editing says saving does not run it
    await page.locator('#tab-jobs').getByRole('button', { name: 'Modifier' }).click();
    await expect(d.locator('.save-note')).toContainText('Enregistrer ne lance pas de sauvegarde');
    expect(errors).toEqual([]);
  });

  test.describe('web app and notifications', () => {
    test('installable web app: manifest, service worker, and a push message becomes a notification', async ({ page, context }) => {
      app = await startApp();
      await context.grantPermissions(['notifications'], { origin: app.base });
      await page.goto(app.base);
      // Chromium sees a valid web app manifest with installable icons
      const manifest = await (await page.request.get(`${app.base}/manifest.webmanifest`)).json();
      expect(manifest.display).toBe('standalone');
      expect(manifest.icons.map((i) => i.purpose)).toEqual(['any', 'any', 'maskable']);
      const cdp = await context.newCDPSession(page);
      const regs = [];
      cdp.on('ServiceWorker.workerRegistrationUpdated', (e) => regs.push(...e.registrations));
      await cdp.send('ServiceWorker.enable');
      // the page registers the service worker by itself
      await expect.poll(async () => page.evaluate(async () => !!(await navigator.serviceWorker.getRegistration())?.active), { timeout: 10_000 }).toBe(true);
      await expect.poll(() => regs.find((r) => r.scopeURL === `${app.base}/` && !r.isDeleted)).toBeTruthy();
      const reg = regs.find((r) => r.scopeURL === `${app.base}/` && !r.isDeleted);
      // a message as the NAS sends it (after decryption by the browser) becomes a notification
      const msg = { title: '❌ Échec de la sauvegarde : Photos', body: 'pCloud injoignable', tag: 'j1-backup', url: '/?tab=history', status: 'failed' };
      await cdp.send('ServiceWorker.deliverPushMessage', { origin: app.base, registrationId: reg.registrationId, data: JSON.stringify(msg) });
      await expect.poll(async () => page.evaluate(async () => (await (await navigator.serviceWorker.ready).getNotifications()).map((n) => ({ title: n.title, body: n.body, tag: n.tag, badge: n.badge, icon: n.icon, sticky: n.requireInteraction, url: n.data.url }))), { timeout: 10_000 }).toHaveLength(1);
      const [n] = await page.evaluate(async () => (await (await navigator.serviceWorker.ready).getNotifications()).map((n) => ({ title: n.title, body: n.body, tag: n.tag, badge: n.badge, icon: n.icon, sticky: n.requireInteraction, url: n.data.url })));
      expect(n).toEqual({ title: msg.title, body: msg.body, tag: 'j1-backup', badge: `${app.base}/badge.png`, icon: `${app.base}/icon-192.png`, sticky: true, url: '/?tab=history' });
      // the link of a notification opens the right tab
      await page.goto(`${app.base}/?tab=history`);
      await expect(page.locator('#tabs button[data-tab=history]')).toHaveClass(/active/);
    });

    test('Notifications tab: subscribe this phone, choose what it receives, remove it', async ({ page, context }) => {
      app = await startApp();
      const errors = [];
      page.on('pageerror', (e) => errors.push(String(e)));
      await context.grantPermissions(['notifications'], { origin: app.base });
      // headless Chromium has no Google push service: the subscription is simulated, the rest is real
      const ecdh = crypto.createECDH('prime256v1');
      ecdh.generateKeys();
      const fake = { endpoint: 'https://fcm.googleapis.com/fcm/send/e2e-fake', keys: { p256dh: ecdh.getPublicKey().toString('base64url'), auth: crypto.randomBytes(16).toString('base64url') } };
      await page.addInitScript((fake) => {
        let current = null;
        const make = (options) => ({ endpoint: fake.endpoint, options, toJSON: () => ({ endpoint: fake.endpoint, expirationTime: null, keys: fake.keys }), unsubscribe: async () => { current = null; return true; } });
        PushManager.prototype.getSubscription = async function () { return current; };
        PushManager.prototype.subscribe = async function (options) { window.__subscribedWith = options; current = make(options); return current; };
      }, fake);
      // the test notification is not really sent to Google from here
      let tests = 0;
      await page.route('**/api/push/test', (r) => { tests += 1; r.fulfill({ json: { results: [{ id: 'x', name: 'Pixel de test', ok: true, error: null }] } }); });
      await page.goto(app.base);
      await page.getByRole('button', { name: 'Notifications' }).click();
      const tab = page.locator('#tab-notifications');
      await expect(tab).toContainText('Aucun appareil pour l’instant.');
      await tab.locator('input[type=text]').fill('Pixel de test');
      await tab.getByRole('button', { name: 'Activer les notifications sur cet appareil' }).click();
      await expect(tab).toContainText('✅ Cet appareil (« Pixel de test ») reçoit les notifications');
      await expect(page.locator('#toast')).toContainText('Notification de test envoyée');
      expect(tests).toBe(1);
      // subscribed with the NAS's own key
      const settings = await (await page.request.get(`${app.base}/api/settings`)).json();
      const used = await page.evaluate(() => btoa(String.fromCharCode(...new Uint8Array(window.__subscribedWith.applicationServerKey))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
      expect(used).toBe(settings.push.key);
      expect(await page.evaluate(() => window.__subscribedWith.userVisibleOnly)).toBe(true);
      const card = tab.locator('.card.device');
      await expect(card).toHaveCount(1);
      await expect(card).toContainText('Google (Android, Chrome)');
      await expect(card.locator('.badge')).toHaveText('cet appareil');
      // only failures
      await card.getByLabel('Réussites').uncheck();
      await expect.poll(async () => (await (await page.request.get(`${app.base}/api/settings`)).json()).push.devices[0].on_success).toBe(false);
      await page.reload();
      await page.getByRole('button', { name: 'Notifications' }).click();
      await expect(card.getByLabel('Réussites')).not.toBeChecked();
      await expect(card.getByLabel('Échecs et avertissements')).toBeChecked();
      // remove it
      await card.getByRole('button', { name: 'Retirer' }).click();
      await page.locator('#dialog').getByRole('button', { name: 'Retirer' }).click();
      await expect(tab).toContainText('Aucun appareil pour l’instant.');
      await expect(tab.getByRole('button', { name: 'Activer les notifications sur cet appareil' })).toBeVisible();
      expect(errors).toEqual([]);
    });
  });

  // calls the API the way the page does
  const call = async (base, method, url, body) => {
    const r = await fetch(base + url, { method, headers: { 'content-type': 'application/json', 'x-backupator': '1' }, body: body ? JSON.stringify(body) : undefined });
    const v = await r.json();
    if (!r.ok) throw new Error(`${method} ${url}: ${JSON.stringify(v)}`);
    return v;
  };
  const newJob = async (a, src, compression = 3) => {
    const key = (await call(a.base, 'POST', '/api/keys', { name: 'k' })).key.id;
    return (await call(a.base, 'POST', '/api/jobs', { name: 'Photos', source: src, key_id: key, compression, destination: { type: 'local', path: path.join(a.dir, 'dest') } })).job.id;
  };

  test('a failed backup is tried again by itself, and « Reprendre » continues it', async ({ page }) => {
    app = await startApp();
    const src = makeSource(app.dir);
    const job = await newJob(app, src);
    // the folder disappears (disk not mounted): the backup fails, a new attempt is planned
    fs.renameSync(src, src + '-away');
    await call(app.base, 'POST', `/api/jobs/${job}/run`);
    await page.goto(app.base);
    const card = page.locator('#tab-jobs .card', { hasText: 'Photos' });
    await expect(card.locator('.badge.retry')).toHaveText('Échec, nouvel essai prévu', { timeout: 20_000 });
    await expect(card).toContainText('⏳ Nouvel essai automatique à');
    await expect(card).toContainText('continue là où elle s’est arrêtée');
    await expect(page.locator('#activity')).toContainText('Reprise automatique prévue');
    // the user calls the automatic attempt off, then resumes by hand once the folder is back
    await card.getByText('Ne pas réessayer').click();
    await expect(card).not.toContainText('⏳ Nouvel essai automatique');
    expect((await call(app.base, 'GET', '/api/status')).pending).toEqual([]);
    fs.renameSync(src + '-away', src);
    await card.getByRole('button', { name: 'Reprendre' }).click();
    await expect(card.locator('.badge.success')).toBeVisible({ timeout: 30_000 });
    await expect(card.getByRole('button', { name: 'Sauvegarder maintenant' })).toBeVisible();
  });

  test('updating the container in the middle of a backup: it stops cleanly and continues by itself', async ({ page }) => {
    app = await startApp();
    const src = path.join(app.dir, 'sources', 'big');
    fs.mkdirSync(src, { recursive: true });
    for (let i = 0; i < 40; i++) fs.writeFileSync(path.join(src, `f${i}.bin`), crypto.randomBytes(1_500_000));
    // slow compression: long enough to be stopped half way
    const job = await newJob(app, src, 19);
    await call(app.base, 'POST', `/api/jobs/${job}/run`);
    await expect.poll(async () => { const c = (await call(app.base, 'GET', '/api/status')).current; return c ? c.progress.files_done : 0; }, { timeout: 60_000 }).toBeGreaterThan(10);
    // docker stop / update: SIGTERM
    const exited = new Promise((r) => app.proc.on('exit', (code) => r(code)));
    app.proc.kill('SIGTERM');
    expect(await exited).toBe(0);
    expect(app.log()).toContain('it continues at the next start');
    expect(fs.existsSync(path.join(app.dir, 'data', 'resume.json'))).toBe(true);

    // the new container starts on the same data: the backup continues where it was, and is not an « Échec »
    app = await startApp({}, app.dir);
    await page.goto(app.base);
    const card = page.locator('#tab-jobs .card', { hasText: 'Photos' });
    await expect(card.locator('.badge.success')).toBeVisible({ timeout: 60_000 });
    const runs = (await call(app.base, 'GET', '/api/history')).runs;
    expect(runs.map((r) => `${r.trigger}:${r.status}`)).toEqual(['resume:success', 'manual:interrupted']);
    expect(runs[0].details.files_resumed).toBeGreaterThan(5);
    await page.click('#tabs button[data-tab=history]');
    await expect(page.locator('#tab-history .badge.interrupted')).toHaveText('Interrompue, reprend toute seule');
  });

  test('first backup and full restore from the browser', async ({ page }) => {
    app = await startApp();
    const errors = [];
    page.on('pageerror', (e) => errors.push(String(e)));
    page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    const src = makeSource(app.dir);
    await page.goto(app.base);
    await expect(page.getByRole('heading', { name: 'Sauvegardes' })).toBeVisible();

    // a key, downloaded
    await page.click('#tabs button[data-tab=keys]');
    await page.fill('input[placeholder^="Nom de la nouvelle clé"]', 'NAS maison');
    await page.click('text=Créer une clé');
    await expect(page.locator('dialog[open]')).toBeVisible();
    // the download password is chosen on the first download
    await page.fill('#dl-password', 'mot de passe 1');
    await page.fill('#dl-password2', 'mot de passe 1');
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('dialog button.primary')]);
    const keyText = fs.readFileSync(await dl.path(), 'utf8');
    expect(keyText).toContain('BEGIN BACKUPATOR KEY');
    await expect(page.locator('#tab-keys').getByText('copie téléchargée')).toBeVisible();
    // then asked every time
    await page.locator('#tab-keys').getByRole('button', { name: 'Télécharger' }).click();
    await expect(page.locator('#dl-password2')).toHaveCount(0);
    await page.fill('#dl-password', 'mot de passe 1');
    const [again] = await Promise.all([page.waitForEvent('download'), page.click('dialog button.primary')]);
    expect(fs.readFileSync(await again.path(), 'utf8')).toBe(keyText);

    // a job to a local folder
    await page.click('#tabs button[data-tab=jobs]');
    await page.click('text=+ Nouvelle sauvegarde');
    const d = page.locator('dialog');
    await d.locator('input[placeholder=Photos]').fill('Photos');
    await d.locator('input[type=text]').nth(1).fill(src);
    await d.locator('select').first().selectOption('local');
    await d.locator('input[type=text]').nth(3).fill(path.join(app.dir, 'dest'));
    await d.getByText('Tester la destination').click();
    await expect(page.locator('#toast')).toContainText('Destination OK');
    await expect(d.locator('.save-note')).toContainText('Enregistrer ne lance rien');
    await d.locator('button.primary').click();
    await expect(page.locator('#tab-jobs h3', { hasText: 'Photos' })).toBeVisible();
    // saved, ready, but nothing started
    await expect(page.locator('#tab-jobs .badge.draft')).toHaveText('en préparation');
    await expect(page.locator('#tab-jobs')).toContainText('Prête à démarrer.');
    await expect(page.locator('#tab-jobs')).toContainText('Une fois démarrée : tous les jours à 02:30');
    expect(fs.existsSync(path.join(app.dir, 'dest', 'config'))).toBe(false);
    await expect(page.getByText('Sauvegarder maintenant')).toHaveCount(0);

    await page.locator('#tab-jobs').getByRole('button', { name: 'Démarrer' }).click();
    await expect(d).toContainText('une première sauvegarde est lancée maintenant, puis tous les jours à 02:30');
    await d.getByRole('button', { name: 'Démarrer' }).click();
    await expect(page.locator('#tab-jobs .badge.draft')).toHaveCount(0);
    await expect(page.locator('#tab-jobs')).toContainText('Planifiée : tous les jours à 02:30');
    await expect(page.locator('#tab-jobs .badge.success')).toBeVisible({ timeout: 30_000 });
    await expect(page.locator('#tab-jobs')).toContainText('3 fichiers');
    await expect(page.getByText('Sauvegarder maintenant')).toBeVisible();

    // restore everything, browsing into the snapshot first
    await page.click('text=Restaurer…');
    await page.locator('tr.clickable').first().click();
    await page.click('text=📁 2025');
    await expect(page.getByText('📄 notes.txt')).toBeVisible();
    await page.click('text=racine');
    const target = path.join(app.dir, 'restore', 'all');
    await fillRestoreTarget(page, target);
    await page.click('#tab-restore button.primary');
    await page.click('#tabs button[data-tab=history]');
    await expect(page.locator('#tab-history td').filter({ hasText: 'Restauration' })).toBeVisible({ timeout: 30_000 });
    await expect(page.locator('#tab-history .badge.success').first()).toBeVisible();
    expect(hashTree(target)).toEqual(hashTree(src));

    // only one folder
    await page.click('#tabs button[data-tab=restore]');
    await page.locator('tr.clickable').first().click();
    await page.click('text=📁 2025');
    await page.locator('.browser div', { hasText: 'été' }).locator('input[type=checkbox]').check();
    const part = path.join(app.dir, 'restore', 'part');
    await fillRestoreTarget(page, part);
    await page.click('#tab-restore button.primary');
    await expect.poll(() => fs.existsSync(path.join(part, '2025', 'été', 'plage.jpg')), { timeout: 30_000 }).toBe(true);
    expect(fs.existsSync(path.join(part, 'readme.txt'))).toBe(false);

    expect(errors).toEqual([]);
  });

  test('importing a key elsewhere and restoring an existing backup', async ({ page }) => {
    // NAS 1 makes a backup
    const first = await startApp();
    app = first;
    const src = makeSource(first.dir);
    const h = { 'X-Backupator': '1', 'Content-Type': 'application/json' };
    const key = (await (await fetch(`${first.base}/api/keys`, { method: 'POST', headers: h, body: '{"name":"k"}' })).json()).key;
    await fetch(`${first.base}/api/key-password`, { method: 'POST', headers: h, body: '{"new":"mot de passe 1"}' });
    const text = (await (await fetch(`${first.base}/api/keys/${key.id}/export`, { method: 'POST', headers: h, body: '{"password":"mot de passe 1","passphrase":"phrase secrète"}' })).json()).text;
    const dest = path.join(first.dir, 'dest');
    const job = (await (await fetch(`${first.base}/api/jobs`, { method: 'POST', headers: h, body: JSON.stringify({ name: 'Photos', source: src, key_id: key.id, destination: { type: 'local', path: dest } }) })).json()).job;
    await fetch(`${first.base}/api/jobs/${job.id}/run`, { method: 'POST', headers: h });
    await expect.poll(async () => (await (await fetch(`${first.base}/api/history`)).json()).runs.length, { timeout: 30_000 }).toBe(1);
    const firstRun = (await (await fetch(`${first.base}/api/history`)).json()).runs[0];
    expect(firstRun.status, firstRun.message).toBe('success');
    first.proc.kill();

    // NAS 2: import the protected key, point a job at the same destination, restore
    app = await startApp();
    await page.goto(app.base);
    await page.click('#tabs button[data-tab=keys]');
    await page.click('text=Importer une clé');
    await page.locator('dialog textarea').fill(text);
    await page.locator('dialog input[type=password]').fill('mauvaise');
    await page.locator('dialog button.primary').click();
    await expect(page.locator('#toast')).toContainText('wrong passphrase');
    await page.locator('dialog input[type=password]').fill('phrase secrète');
    await page.locator('dialog button.primary').click();
    await expect(page.locator('#tab-keys h3', { hasText: 'k' })).toBeVisible();

    const other = path.join(app.dir, 'empty-source');
    fs.mkdirSync(other);
    await page.click('#tabs button[data-tab=jobs]');
    await page.click('text=+ Nouvelle sauvegarde');
    const d = page.locator('dialog');
    await d.locator('input[placeholder=Photos]').fill('Photos (ancien NAS)');
    await d.locator('input[type=text]').nth(1).fill(other);
    await d.locator('select').first().selectOption('local');
    await d.locator('input[type=text]').nth(3).fill(dest);
    await d.locator('select:has(option[value=manual])').selectOption('manual');
    await d.getByText('Tester la destination').click();
    await expect(page.locator('#toast')).toContainText('contient déjà une sauvegarde');
    await d.locator('button.primary').click();
    await page.click('text=Restaurer…');
    await page.locator('tr.clickable').first().click();
    const target = path.join(app.dir, 'restored');
    await fillRestoreTarget(page, target);
    await page.click('#tab-restore button.primary');
    await expect.poll(() => fs.existsSync(target) && JSON.stringify(hashTree(target)) === JSON.stringify(hashTree(src)), { timeout: 30_000 }).toBe(true);
  });

  test('phone layout and password protection', async ({ browser }) => {
    app = await startApp({ AUTH_USER: 'admin', AUTH_PASSWORD: 'pw' });
    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, httpCredentials: { username: 'admin', password: 'pw' } });
    const page = await ctx.newPage();
    await page.goto(app.base);
    await expect(page.getByRole('heading', { name: 'Sauvegardes' })).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    expect(overflow).toBe(false);
    const anon = await fetch(`${app.base}/api/settings`);
    expect(anon.status).toBe(401);
    await ctx.close();
  });
});
