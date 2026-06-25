const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const path = require('path');
const fs   = require('fs');

// ── Data paths ────────────────────────────────────────────────────────────────
const userDataPath = app.getPath('userData');
const accountsFile = path.join(userDataPath, 'accounts.json');
const contactsFile = path.join(userDataPath, 'contacts.json');
const groupsFile   = path.join(userDataPath, 'groups.json');
const messagesDir  = path.join(userDataPath, 'messages');
const inboxDir     = path.join(userDataPath, 'inbox');   // shared delivery dir

function ensureDir(dir) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}
function readJSON(file, fallback = {}) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch { return fallback; }
}
function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2), 'utf8');
}

// ── Windows registry ──────────────────────────────────────────────────────────
const windows = new Set();

function broadcastToAll(channel, ...args) {
  for (const w of windows) {
    if (!w.isDestroyed()) w.webContents.send(channel, ...args);
  }
}

// ── Inbox watcher ─────────────────────────────────────────────────────────────
//
//  Layout:  inbox/<recipient-fingerprint>/<msgid>.json
//  Envelope: { id, fromFingerprint, fromPublicKey, fromName, pgp, timestamp }
//
//  When a new file appears in any inbox/<fp>/ subdir, we push it to all
//  renderer windows and let them decide if it's addressed to their account.

const inboxWatchers = new Map(); // fp -> FSWatcher

function watchInboxFor(fp) {
  if (inboxWatchers.has(fp)) return;
  const dir = path.join(inboxDir, fp);
  ensureDir(dir);

  const watcher = fs.watch(dir, (event, filename) => {
    if (event !== 'rename' || !filename || !filename.endsWith('.json')) return;
    const file = path.join(dir, filename);
    // Small delay so the write is fully flushed
    setTimeout(() => {
      if (!fs.existsSync(file)) return;
      try {
        const envelope = JSON.parse(fs.readFileSync(file, 'utf8'));
        broadcastToAll('inbox:message', fp, envelope);
        // Delete after delivery so it doesn't re-fire
        fs.unlinkSync(file);
      } catch { /* ignore partial writes */ }
    }, 80);
  });

  inboxWatchers.set(fp, watcher);
}

// ── Window factory ────────────────────────────────────────────────────────────
function createWindow() {
  const win = new BrowserWindow({
    width:  1280,
    height: 800,
    minWidth:  900,
    minHeight: 600,
    frame: false,
    titleBarStyle: 'hidden',
    trafficLightPosition: { x: 16, y: 16 },
    backgroundColor: '#1e1f22',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  windows.add(win);
  win.on('closed', () => windows.delete(win));
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  return win;
}

app.whenReady().then(() => {
  ensureDir(messagesDir);
  ensureDir(inboxDir);
  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });

// ── IPC: Window controls ──────────────────────────────────────────────────────
ipcMain.on('window-minimize', (e) => BrowserWindow.fromWebContents(e.sender)?.minimize());
ipcMain.on('window-maximize', (e) => {
  const w = BrowserWindow.fromWebContents(e.sender);
  if (w) w.isMaximized() ? w.unmaximize() : w.maximize();
});
ipcMain.on('window-close', (e) => BrowserWindow.fromWebContents(e.sender)?.close());

// ── IPC: Accounts ─────────────────────────────────────────────────────────────
ipcMain.handle('accounts:list', () => readJSON(accountsFile, []));

ipcMain.handle('accounts:save', (_e, account) => {
  const accounts = readJSON(accountsFile, []);
  const idx = accounts.findIndex(a => a.id === account.id);
  if (idx >= 0) accounts[idx] = account; else accounts.push(account);
  writeJSON(accountsFile, accounts);
  return { ok: true };
});

ipcMain.handle('accounts:delete', (_e, id) => {
  let accounts = readJSON(accountsFile, []);
  accounts = accounts.filter(a => a.id !== id);
  writeJSON(accountsFile, accounts);
  return { ok: true };
});

// ── IPC: Contacts ─────────────────────────────────────────────────────────────
ipcMain.handle('contacts:list', (_e, accountId) => {
  const all = readJSON(contactsFile, {});
  return all[accountId] || [];
});

ipcMain.handle('contacts:save', (_e, accountId, contact) => {
  const all = readJSON(contactsFile, {});
  if (!all[accountId]) all[accountId] = [];
  const idx = all[accountId].findIndex(c => c.id === contact.id);
  if (idx >= 0) all[accountId][idx] = contact; else all[accountId].push(contact);
  writeJSON(contactsFile, all);
  return { ok: true };
});

ipcMain.handle('contacts:delete', (_e, accountId, contactId) => {
  const all = readJSON(contactsFile, {});
  if (all[accountId]) all[accountId] = all[accountId].filter(c => c.id !== contactId);
  writeJSON(contactsFile, all);
  return { ok: true };
});

// ── IPC: Groups ───────────────────────────────────────────────────────────────
ipcMain.handle('groups:list', (_e, accountId) => {
  const all = readJSON(groupsFile, {});
  return all[accountId] || [];
});

ipcMain.handle('groups:save', (_e, accountId, group) => {
  const all = readJSON(groupsFile, {});
  if (!all[accountId]) all[accountId] = [];
  const idx = all[accountId].findIndex(g => g.id === group.id);
  if (idx >= 0) all[accountId][idx] = group; else all[accountId].push(group);
  writeJSON(groupsFile, all);
  return { ok: true };
});

ipcMain.handle('groups:delete', (_e, accountId, groupId) => {
  const all = readJSON(groupsFile, {});
  if (all[accountId]) all[accountId] = all[accountId].filter(g => g.id !== groupId);
  writeJSON(groupsFile, all);
  return { ok: true };
});

// ── IPC: Messages ─────────────────────────────────────────────────────────────
function msgFile(accountId, contactId) {
  const dir = path.join(messagesDir, accountId);
  ensureDir(dir);
  return path.join(dir, `${contactId}.json`);
}

ipcMain.handle('messages:list',  (_e, accountId, contactId) => readJSON(msgFile(accountId, contactId), []));

ipcMain.handle('messages:save', (_e, accountId, contactId, message) => {
  const msgs = readJSON(msgFile(accountId, contactId), []);
  msgs.push(message);
  writeJSON(msgFile(accountId, contactId), msgs);
  return { ok: true };
});

ipcMain.handle('messages:clear', (_e, accountId, contactId) => {
  writeJSON(msgFile(accountId, contactId), []);
  return { ok: true };
});

// ── IPC: Inbox delivery ───────────────────────────────────────────────────────
//
//  Called by sender's renderer after encrypting.
//  Drops envelope file into recipient's inbox folder and starts watching it.

ipcMain.handle('inbox:send', (_e, recipientFingerprint, envelope) => {
  const dir = path.join(inboxDir, recipientFingerprint);
  ensureDir(dir);
  const file = path.join(dir, `${envelope.id}.json`);
  writeJSON(file, envelope);
  return { ok: true };
});

//  Called by renderer on login so we start watching that account's inbox.
ipcMain.handle('inbox:watch', (_e, fingerprint) => {
  watchInboxFor(fingerprint);
  return { ok: true };
});

// ── IPC: File dialogs ─────────────────────────────────────────────────────────
ipcMain.handle('dialog:saveText', async (e, defaultName, content) => {
  const win = BrowserWindow.fromWebContents(e.sender);
  const { filePath } = await dialog.showSaveDialog(win, {
    defaultPath: defaultName,
    filters: [{ name: 'Text / Key Files', extensions: ['txt', 'asc', 'key', 'json'] }],
  });
  if (filePath) { fs.writeFileSync(filePath, content, 'utf8'); return { ok: true, filePath }; }
  return { ok: false };
});

ipcMain.handle('dialog:openText', async (e) => {
  const win = BrowserWindow.fromWebContents(e.sender);
  const { filePaths } = await dialog.showOpenDialog(win, {
    filters: [{ name: 'Key Files', extensions: ['txt', 'asc', 'key', 'json', '*'] }],
    properties: ['openFile'],
  });
  if (filePaths?.[0]) {
    const content = fs.readFileSync(filePaths[0], 'utf8');
    return { ok: true, content };
  }
  return { ok: false };
});
