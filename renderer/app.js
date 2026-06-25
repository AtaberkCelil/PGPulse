/* =============================================================================
   PGPulse — Renderer App Logic
   OpenPGP.js is loaded as a local script (openpgp.min.js)
   All crypto: key generation, encryption, decryption, signing, verification
============================================================================= */

'use strict';

const api = window.electronAPI;

// ── State ──────────────────────────────────────────────────────────────────────
const state = {
  currentAccount: null,   // { id, name, email, publicKey, privateKey, passphrase }
  contacts:       [],     // [{ id, name, publicKey, fingerprint }]
  activeContactId: null,
  messages:       {},     // contactId -> [{ id, from, to, text, pgp, timestamp, mine }]
};

// ── Helpers ────────────────────────────────────────────────────────────────────
function uid() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
}

function avatarLetter(name) {
  return (name || '?')[0].toUpperCase();
}

function avatarColor(str) {
  if (!str) return '#5865f2';
  const palette = [
    '#5865f2','#57f287','#fee75c','#eb459e','#ed4245',
    '#1abc9c','#e67e22','#9b59b6','#3498db','#e91e63',
  ];
  let hash = 0;
  for (const c of str) hash = (hash * 31 + c.charCodeAt(0)) & 0xffffffff;
  return palette[Math.abs(hash) % palette.length];
}

function renderAvatar(el, entity) {
  if (!el) return;
  if (entity?.avatar) {
    el.style.backgroundImage = `url('${entity.avatar}')`;
    el.style.backgroundColor = 'transparent';
    el.textContent = '';
  } else {
    el.style.backgroundImage = 'none';
    el.style.backgroundColor = avatarColor(entity?.id);
    el.textContent = avatarLetter(entity?.name);
  }
}

function readAsBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}

function formatTime(ts) {
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function formatFullDate(ts) {
  const d = new Date(ts);
  return d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })
    + ' at ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function formatFingerprint(fp) {
  return fp.toUpperCase().match(/.{1,4}/g)?.join(' ') || fp;
}

function showStatus(el, type, msg) {
  el.className = `status-msg ${type}`;
  el.textContent = msg;
}

function hideStatus(el) {
  el.className = 'status-msg hidden';
  el.textContent = '';
}

let toastTimer;
function showToast(msg, type = '') {
  const toast = document.getElementById('toast');
  toast.textContent = msg;
  toast.className = `toast${type ? ' ' + type : ''}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toast.className = 'toast hidden'; }, 2800);
}

async function copyToClipboard(text, label = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label} to clipboard`, 'success');
  } catch {
    showToast('Copy failed', 'error');
  }
}

// ── OpenPGP Helpers ────────────────────────────────────────────────────────────
async function generateKeypair(name, email, passphrase) {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: 'rsa',
    rsaBits: 4096,
    userIDs: [{ name, email }],
    passphrase: passphrase || undefined,
  });
  return { privateKey, publicKey };
}

async function getFingerprint(armoredPubKey) {
  try {
    const key = await openpgp.readKey({ armoredKey: armoredPubKey });
    return key.getFingerprint();
  } catch { return ''; }
}

async function encryptAndSign(plaintext, recipientPubArmoredList, senderPrivArmored, passphrase) {
  // Support both single string and array
  const armoredList = Array.isArray(recipientPubArmoredList) ? recipientPubArmoredList : [recipientPubArmoredList];
  
  const recipientKeys = await Promise.all(
    armoredList.map(armored => openpgp.readKey({ armoredKey: armored }))
  );
  
  const senderPubKey = await openpgp.readKey({
    armoredKey: (await openpgp.readPrivateKey({ armoredKey: senderPrivArmored }))
      .toPublic().armor(),
  });

  let senderPrivKey = await openpgp.readPrivateKey({ armoredKey: senderPrivArmored });
  if (passphrase) {
    senderPrivKey = await openpgp.decryptKey({ privateKey: senderPrivKey, passphrase });
  }

  const message = await openpgp.createMessage({ text: plaintext });
  const encrypted = await openpgp.encrypt({
    message,
    encryptionKeys: [...recipientKeys, senderPubKey], // encrypt to all recipients + sender
    signingKeys: senderPrivKey,
  });
  return encrypted;
}

async function decryptAndVerify(armoredMsg, recipientPrivArmored, passphrase, senderPubArmored) {
  let recipientPrivKey = await openpgp.readPrivateKey({ armoredKey: recipientPrivArmored });
  if (passphrase) {
    recipientPrivKey = await openpgp.decryptKey({ privateKey: recipientPrivKey, passphrase });
  }
  const message = await openpgp.readMessage({ armoredMessage: armoredMsg });

  const verificationKeys = [];
  if (senderPubArmored) {
    try { verificationKeys.push(await openpgp.readKey({ armoredKey: senderPubArmored })); }
    catch { /* ignore */ }
  }

  const result = await openpgp.decrypt({
    message,
    decryptionKeys: recipientPrivKey,
    verificationKeys: verificationKeys.length ? verificationKeys : undefined,
  });

  let verified = false;
  if (verificationKeys.length) {
    try {
      await Promise.all(result.signatures.map(s => s.verified));
      verified = true;
    } catch { verified = false; }
  }

  return { plaintext: result.data, verified };
}

async function validatePublicKey(armored) {
  const key = await openpgp.readKey({ armoredKey: armored });
  return key;
}

// ── Overlay helpers ────────────────────────────────────────────────────────────
function showOverlay(id) {
  document.getElementById(id).classList.add('active');
}
function hideOverlay(id) {
  document.getElementById(id).classList.remove('active');
}

// ── Onboarding ─────────────────────────────────────────────────────────────────
function showOnboardStep(id) {
  document.querySelectorAll('.onboard-step').forEach(s => s.classList.remove('active'));
  document.getElementById(id).classList.add('active');
}

async function loadSavedAccounts() {
  const accounts = await api.listAccounts();
  const sec = document.getElementById('saved-accounts-section');
  const list = document.getElementById('saved-accounts-list');
  list.innerHTML = '';
  if (!accounts.length) { sec.classList.add('hidden'); return; }
  sec.classList.remove('hidden');
  accounts.forEach(acc => {
    const item = document.createElement('div');
    item.className = 'saved-account-item';
    item.innerHTML = `
      <div class="sa-avatar"></div>
      <div class="sa-info">
        <div class="sa-name">${escHtml(acc.name)}</div>
        <div class="sa-email">${escHtml(acc.email)}</div>
      </div>
      <button class="sa-delete" data-id="${acc.id}" title="Remove account">✕</button>
    `;
    renderAvatar(item.querySelector('.sa-avatar'), acc);
    item.querySelector('.sa-delete').addEventListener('click', async (e) => {
      e.stopPropagation();
      await api.deleteAccount(acc.id);
      await loadSavedAccounts();
    });
    item.addEventListener('click', () => loadAccount(acc));
    list.appendChild(item);
  });
}

async function loadAccount(acc) {
  state.currentAccount = acc;
  hideOverlay('onboarding-overlay');
  document.getElementById('app').classList.remove('hidden');
  setupUserPanel();
  await loadContacts();
  await loadGroups();
  addGuildBubble(acc);

  // Start watching our inbox and handle delivery
  await api.inboxWatch(acc.fingerprint);
  api.onInboxMessage(handleInboxEnvelope);
}

// ── Inbox delivery handler ─────────────────────────────────────────────────────
async function handleInboxEnvelope(recipientFp, envelope) {
  // Only process if this is our fingerprint
  if (!state.currentAccount || state.currentAccount.fingerprint !== recipientFp) return;

  const acc = state.currentAccount;

  // Find which contact sent this (match by fingerprint)
  const contact = state.contacts.find(c => c.fingerprint === envelope.fromFingerprint);

  if (!contact) {
    // Unknown sender — show Discord-style DM request panel
    state.pendingDmRequest = envelope;
    const panel = document.getElementById('dm-request-panel');
    const dmrName = envelope.fromName || 'Unknown';
    const dmrFp   = envelope.fromFingerprint || '';
    document.getElementById('dmr-name').textContent = dmrName;
    document.getElementById('dmr-fp').textContent   = dmrFp.slice(0, 24) + '…';
    const dmrAvatar = document.getElementById('dmr-avatar');
    dmrAvatar.style.backgroundColor = avatarColor(dmrFp);
    dmrAvatar.textContent = avatarLetter(dmrName);
    panel.classList.remove('hidden');
    // Auto-dismiss after 30s
    setTimeout(() => panel.classList.add('hidden'), 30000);
    return;
  }

  // Determine if it's a DM or Group
  const isGroup = !!envelope.groupId;
  const targetId = isGroup ? envelope.groupId : contact.id;

  if (isGroup && !state.groups.find(g => g.id === targetId)) {
    // We received a group message but we don't know this group?
    // In a real app we'd auto-join or fetch metadata, here we drop or treat as unknown.
    return;
  }

  try {
    const { plaintext, verified } = await decryptAndVerify(
      envelope.pgp,
      acc.privateKey,
      acc.passphrase,
      contact.publicKey
    );

    let parsedPayload;
    try {
      parsedPayload = JSON.parse(plaintext);
    } catch {
      // Backwards compatibility if they sent just plain text before
      parsedPayload = { text: plaintext };
    }

    const message = {
      id: envelope.id,
      from: contact.id,
      to: isGroup ? targetId : acc.id,
      groupId: isGroup ? targetId : undefined,
      text: parsedPayload.text || '',
      attachment: parsedPayload.attachment,
      pgp: envelope.pgp,
      timestamp: envelope.timestamp,
      mine: false,
      verified,
    };

    // Save to history
    await api.saveMessage(acc.id, targetId, message);
    if (!state.messages[targetId]) state.messages[targetId] = [];
    state.messages[targetId].push(message);

    // If this is the active chat, re-render immediately
    if ((isGroup && state.activeGroupId === targetId) || (!isGroup && state.activeContactId === targetId)) {
      renderMessages(targetId);
    } else {
      // Show notification badge on contact/group in sidebar
      showToast(`💬 New message in ${isGroup ? 'group' : contact.name}`, 'success');
      if (!isGroup) markContactUnread(targetId);
      // TODO: badge for group
    }
  } catch (err) {
    showToast(`Decryption failed from ${contact.name}: ` + err.message, 'error');
  }
}

function markContactUnread(contactId) {
  const item = document.querySelector(`.contact-item[data-id="${contactId}"]`);
  if (!item) return;
  if (!item.querySelector('.contact-unread')) {
    const badge = document.createElement('span');
    badge.className = 'contact-unread';
    badge.textContent = '●';
    item.appendChild(badge);
  }
}

function setupUserPanel() {
  const acc = state.currentAccount;
  renderAvatar(document.getElementById('up-avatar'), acc);
  document.getElementById('up-name').textContent = acc.name;
}

function addGuildBubble(acc) {
  const container = document.getElementById('guild-account-bubbles');
  container.innerHTML = '';
  const b = document.createElement('div');
  b.className = 'guild-account-bubble active';
  renderAvatar(b, acc);
  b.title = acc.name;
  container.appendChild(b);
}

// ── DM Request panel ───────────────────────────────────────────────────────────
document.getElementById('dmr-btn-dismiss').addEventListener('click', () => {
  state.pendingDmRequest = null;
  document.getElementById('dm-request-panel').classList.add('hidden');
});

document.getElementById('dmr-btn-accept').addEventListener('click', async () => {
  const env = state.pendingDmRequest;
  if (!env || !env.fromPublicKey) return;
  const acc = state.currentAccount;
  // Pre-fill the add-contact form with sender info
  document.getElementById('inp-contact-name').value   = env.fromName || '';
  document.getElementById('inp-contact-pubkey').value = env.fromPublicKey;
  document.getElementById('dm-request-panel').classList.add('hidden');
  state.pendingDmRequest = null;
  showOverlay('modal-add-contact');
});

// ── Groups ─────────────────────────────────────────────────────────────────
async function loadGroups() {
  const acc = state.currentAccount;
  const groups = await api.listGroups(acc.id);
  state.groups = groups;
  renderGroupsList();
}

function renderGroupsList() {
  const list = document.getElementById('groups-list');
  list.innerHTML = '';
  if (!state.groups.length) {
    list.innerHTML = '<div class="contacts-empty groups-empty">No groups yet.</div>';
    return;
  }
  state.groups.forEach(g => {
    const item = document.createElement('div');
    item.className = 'group-chat-item' + (g.id === state.activeGroupId ? ' active' : '');
    item.dataset.id = g.id;
    const initials = (g.name || '?').slice(0, 2).toUpperCase();
    const col      = avatarColor(g.id);
    item.innerHTML = `
      <div class="group-chat-icon" style="background:${col}">${initials}</div>
      <div>
        <div class="group-chat-name">${escHtml(g.name)}</div>
        <div class="group-chat-members">${g.members.length} members</div>
      </div>
    `;
    item.addEventListener('click', () => openGroupChat(g.id));
    list.appendChild(item);
  });
}

function openGroupChat(groupId) {
  state.activeGroupId  = groupId;
  state.activeContactId = null;
  const group = state.groups.find(g => g.id === groupId);
  if (!group) return;

  document.getElementById('chat-empty').classList.add('hidden');
  document.getElementById('chat-active').classList.remove('hidden');

  const hdrAvatar = document.getElementById('chat-hdr-avatar');
  hdrAvatar.style.backgroundImage = 'none';
  hdrAvatar.style.backgroundColor = avatarColor(group.id);
  hdrAvatar.textContent = (group.name || '?').slice(0, 2).toUpperCase();
  document.getElementById('chat-hdr-name').textContent = group.name;
  document.getElementById('chat-hdr-fp').textContent   = `${group.members.length} members`;

  const cwAvatar = document.getElementById('cw-avatar');
  cwAvatar.style.backgroundImage = 'none';
  cwAvatar.style.backgroundColor = avatarColor(group.id);
  cwAvatar.textContent = (group.name || '?').slice(0, 2).toUpperCase();
  document.getElementById('cw-name').textContent = group.name;

  if (!state.messages[groupId]) state.messages[groupId] = [];
  renderMessages(groupId);

  document.getElementById('msg-input').focus();
  renderGroupsList();
}

document.getElementById('btn-open-create-group').addEventListener('click', () => {
  // Populate member checklist from contacts
  const memberList = document.getElementById('group-member-list');
  memberList.innerHTML = '';
  if (!state.contacts.length) {
    memberList.innerHTML = '<div style="color:var(--text-3);font-size:12px">No contacts yet. Add contacts first.</div>';
  } else {
    state.contacts.forEach(c => {
      const item = document.createElement('label');
      item.className = 'group-member-item';
      item.innerHTML = `
        <input type="checkbox" value="${c.id}" />
        <div class="group-member-avatar"></div>
        <span class="group-member-name">${escHtml(c.name)}</span>
      `;
      renderAvatar(item.querySelector('.group-member-avatar'), c);
      memberList.appendChild(item);
    });
  }
  document.getElementById('inp-group-name').value = '';
  document.getElementById('group-status').className = 'status-msg hidden';
  showOverlay('modal-create-group');
});

document.getElementById('close-modal-create-group').addEventListener('click', () => hideOverlay('modal-create-group'));
document.getElementById('btn-cancel-create-group').addEventListener('click', () => hideOverlay('modal-create-group'));

document.getElementById('btn-do-create-group').addEventListener('click', async () => {
  const name = document.getElementById('inp-group-name').value.trim();
  if (!name) { return showStatus('group-status', 'Enter a group name', 'error'); }

  const checked = [...document.querySelectorAll('#group-member-list input[type="checkbox"]:checked')];
  if (!checked.length) { return showStatus('group-status', 'Select at least one member', 'error'); }

  const memberIds = checked.map(cb => cb.value);
  const members   = state.contacts.filter(c => memberIds.includes(c.id));

  const group = {
    id: uid(),
    name,
    members: members.map(m => ({ id: m.id, name: m.name, publicKey: m.publicKey, fingerprint: m.fingerprint })),
    createdAt: Date.now(),
  };

  await api.saveGroup(state.currentAccount.id, group);
  state.groups.push(group);
  renderGroupsList();
  hideOverlay('modal-create-group');
  showToast(`Group "${name}" created!`, 'success');
});

// ── Contact PFP + Nickname ───────────────────────────────────────────────────────
document.getElementById('chat-hdr-avatar').addEventListener('click', () => {
  if (!state.activeContactId) return;
  document.getElementById('inp-contact-avatar').click();
});

document.getElementById('inp-contact-avatar').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file || !state.activeContactId) return;
  const base64 = await readAsBase64(file);
  const contact = state.contacts.find(c => c.id === state.activeContactId);
  if (!contact) return;
  contact.avatar = base64;
  await api.saveContact(state.currentAccount.id, contact);
  renderContactsList();
  // Re-open to re-render header avatars
  openChat(state.activeContactId);
  showToast('Contact avatar updated!', 'success');
  e.target.value = '';
});

document.getElementById('chat-hdr-name').addEventListener('click', async () => {
  if (!state.activeContactId) return;
  const contact = state.contacts.find(c => c.id === state.activeContactId);
  if (!contact) return;
  const current = contact.nickname || contact.name;
  const newNick = prompt(`Set nickname for ${contact.name}:`, current);
  if (newNick === null) return; // cancelled
  contact.nickname = newNick.trim() || contact.name;
  await api.saveContact(state.currentAccount.id, contact);
  document.getElementById('chat-hdr-name').textContent = contact.nickname;
  renderContactsList();
  showToast('Nickname updated!', 'success');
});

// ── GIF Picker ─────────────────────────────────────────────────────────────────
const GIPHY_KEY = 'GlVGYHqc3SyCE3sgFKPKFiql8ExVmMZ3'; // public beta key
const gifPicker = document.getElementById('gif-picker');
const gifResults = document.getElementById('gif-results');
const gifSearchInput = document.getElementById('gif-search-input');
const btnGif = document.getElementById('btn-gif');

if (btnGif) {
  btnGif.addEventListener('click', (e) => {
    e.stopPropagation();
    document.getElementById('emoji-picker').classList.add('hidden');
    gifPicker.classList.toggle('hidden');
    if (!gifPicker.classList.contains('hidden')) {
      gifSearchInput.focus();
      fetchGifs('trending');
    }
  });
}

document.addEventListener('click', (e) => {
  if (!e.target.closest('.gif-picker') && !e.target.closest('#btn-gif')) {
    gifPicker.classList.add('hidden');
  }
});

let gifSearchTimer;
if (gifSearchInput) {
  gifSearchInput.addEventListener('input', () => {
    clearTimeout(gifSearchTimer);
    gifSearchTimer = setTimeout(() => {
      const q = gifSearchInput.value.trim();
      fetchGifs(q || 'trending');
    }, 400);
  });
}

async function fetchGifs(query) {
  gifResults.innerHTML = '<div class="gif-loading">Loading...</div>';
  try {
    const endpoint = query === 'trending'
      ? `https://api.giphy.com/v1/gifs/trending?api_key=${GIPHY_KEY}&limit=12&rating=g`
      : `https://api.giphy.com/v1/gifs/search?api_key=${GIPHY_KEY}&q=${encodeURIComponent(query)}&limit=12&rating=g`;
    const res  = await fetch(endpoint);
    const result = await res.json();
    gifResults.innerHTML = '';
    (result.data || []).forEach(item => {
      if (!item.images) return;
      const gif = item.images.original?.url;
      const preview = item.images.fixed_height_small?.url || gif;
      if (!gif) return;
      const el = document.createElement('div');
      el.className = 'gif-result-item';
      el.innerHTML = `<img src="${preview}" alt="gif" loading="lazy" />`;
      el.addEventListener('click', () => sendGif(gif));
      gifResults.appendChild(el);
    });
    if (!gifResults.children.length) gifResults.innerHTML = '<div class="gif-loading">No results.</div>';
  } catch (err) {
    gifResults.innerHTML = '<div class="gif-loading">Failed to load GIFs.</div>';
  }
}

async function sendGif(url) {
  gifPicker.classList.add('hidden');
  if (!state.activeContactId && !state.activeGroupId) return;

  pendingAttachment = {
    name:    'image.gif',
    type:    'image/gif',
    size:    0,
    data:    url,
    isGif:   true,
  };

  previewArea.classList.remove('hidden');
  previewArea.innerHTML = `
    <div class="attach-preview-item">
      <img src="${url}" alt="GIF" style="object-fit:cover;width:100%;height:100%" />
      <button class="btn-remove-attach" id="btn-remove-attach">✕</button>
    </div>
  `;
  document.getElementById('btn-remove-attach').addEventListener('click', () => {
    pendingAttachment = null;
    previewArea.classList.add('hidden');
    previewArea.innerHTML = '';
  });
  document.getElementById('msg-input').focus();
}
document.getElementById('create-avatar-preview').addEventListener('click', () => document.getElementById('inp-create-avatar').click());
document.getElementById('inp-create-avatar').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  tempCreateAvatar = await readAsBase64(file);
  const preview = document.getElementById('create-avatar-preview');
  preview.style.backgroundImage = `url(${tempCreateAvatar})`;
  preview.classList.add('has-image');
});

document.getElementById('btn-goto-create').addEventListener('click', () => {
  tempCreateAvatar = null;
  document.getElementById('create-avatar-preview').style.backgroundImage = '';
  document.getElementById('create-avatar-preview').classList.remove('has-image');
  document.getElementById('inp-create-avatar').value = '';
  showOnboardStep('step-create');
});
document.getElementById('btn-back-from-create').addEventListener('click', () => showOnboardStep('step-welcome'));

document.getElementById('btn-do-create').addEventListener('click', async () => {
  const name = document.getElementById('inp-create-name').value.trim();
  const email = document.getElementById('inp-create-email').value.trim();
  const pass = document.getElementById('inp-create-pass').value;
  const pass2 = document.getElementById('inp-create-pass2').value;
  const statusEl = document.getElementById('create-status');

  if (!name || !email) return showStatus(statusEl, 'error', 'Name and email are required.');
  if (pass !== pass2) return showStatus(statusEl, 'error', 'Passphrases do not match.');
  if (pass.length < 8) return showStatus(statusEl, 'error', 'Passphrase must be at least 8 characters.');

  hideStatus(statusEl);
  showOnboardStep('step-generating');

  try {
    const { privateKey, publicKey } = await generateKeypair(name, email, pass);
    const fp = await getFingerprint(publicKey);
    const account = {
      id: uid(),
      name, email,
      publicKey, privateKey,
      passphrase: pass,
      fingerprint: fp,
      avatar: tempCreateAvatar,
      createdAt: Date.now(),
    };
    await api.saveAccount(account);
    await loadAccount(account);
  } catch (err) {
    showOnboardStep('step-create');
    showStatus(statusEl, 'error', 'Key generation failed: ' + err.message);
  }
});

// ── Import account ─────────────────────────────────────────────────────────────
let tempImportAvatar = null;
document.getElementById('import-avatar-preview').addEventListener('click', () => document.getElementById('inp-import-avatar').click());
document.getElementById('inp-import-avatar').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  tempImportAvatar = await readAsBase64(file);
  const preview = document.getElementById('import-avatar-preview');
  preview.style.backgroundImage = `url(${tempImportAvatar})`;
  preview.classList.add('has-image');
});

document.getElementById('btn-goto-import').addEventListener('click', () => {
  tempImportAvatar = null;
  document.getElementById('import-avatar-preview').style.backgroundImage = '';
  document.getElementById('import-avatar-preview').classList.remove('has-image');
  document.getElementById('inp-import-avatar').value = '';
  showOnboardStep('step-import');
});
document.getElementById('btn-back-from-import').addEventListener('click', () => showOnboardStep('step-welcome'));

document.getElementById('btn-import-from-file').addEventListener('click', async () => {
  const result = await api.openTextFile();
  if (result.ok) document.getElementById('inp-import-key').value = result.content;
});

document.getElementById('btn-do-import').addEventListener('click', async () => {
  const name = document.getElementById('inp-import-name').value.trim();
  const privKeyArmored = document.getElementById('inp-import-key').value.trim();
  const pass = document.getElementById('inp-import-pass').value;
  const statusEl = document.getElementById('import-status');

  if (!name) return showStatus(statusEl, 'error', 'Display name is required.');
  if (!privKeyArmored) return showStatus(statusEl, 'error', 'Private key is required.');

  try {
    let privKey = await openpgp.readPrivateKey({ armoredKey: privKeyArmored });
    if (pass) privKey = await openpgp.decryptKey({ privateKey: privKey, passphrase: pass });

    const pubKey = privKey.toPublic().armor();
    const fp = await getFingerprint(pubKey);
    const uids = privKey.getUserIDs();
    const email = (uids[0] || '').match(/<(.+)>/)?.[1] || '';

    const account = {
      id: uid(),
      name, email,
      publicKey: pubKey,
      privateKey: privKeyArmored,
      passphrase: pass,
      fingerprint: fp,
      avatar: tempImportAvatar,
      createdAt: Date.now(),
    };
    await api.saveAccount(account);
    await loadAccount(account);
  } catch (err) {
    showStatus(statusEl, 'error', 'Import failed: ' + err.message);
  }
});

// ── Contacts ───────────────────────────────────────────────────────────────────
async function loadContacts() {
  state.contacts = await api.listContacts(state.currentAccount.id);
  renderContactsList();
}

function renderContactsList() {
  const list = document.getElementById('contacts-list');
  list.innerHTML = '';
  if (!state.contacts.length) {
    list.innerHTML = '<div class="contacts-empty">No contacts yet.<br/>Add one with ＋ above.</div>';
    return;
  }
  state.contacts.forEach(c => {
    const item = document.createElement('div');
    item.className = 'contact-item' + (c.id === state.activeContactId ? ' active' : '');
    item.dataset.id = c.id;
    item.innerHTML = `
      <div class="contact-avatar"></div>
      <span class="contact-name">${escHtml(c.nickname || c.name)}</span>
    `;
    renderAvatar(item.querySelector('.contact-avatar'), c);
    item.addEventListener('click', () => openChat(c.id));
    list.appendChild(item);
  });
}

// Add contact modal
function openAddContactModal() {
  document.getElementById('inp-contact-name').value = '';
  document.getElementById('inp-contact-pubkey').value = '';
  hideStatus(document.getElementById('contact-status'));
  showOverlay('modal-add-contact');
}

['btn-open-add-contact', 'btn-empty-add-contact'].forEach(id => {
  const el = document.getElementById(id);
  if (el) el.addEventListener('click', openAddContactModal);
});

document.getElementById('btn-guild-add-account').addEventListener('click', () => {
  hideOverlay(''); // just open onboarding? Actually open add contact for now
  openAddContactModal();
});

document.getElementById('close-modal-contact').addEventListener('click', () => hideOverlay('modal-add-contact'));
document.getElementById('btn-cancel-contact').addEventListener('click', () => hideOverlay('modal-add-contact'));

document.getElementById('btn-contact-key-file').addEventListener('click', async () => {
  const r = await api.openTextFile();
  if (r.ok) document.getElementById('inp-contact-pubkey').value = r.content;
});

document.getElementById('btn-do-add-contact').addEventListener('click', async () => {
  const name = document.getElementById('inp-contact-name').value.trim();
  const pubKeyArmored = document.getElementById('inp-contact-pubkey').value.trim();
  const statusEl = document.getElementById('contact-status');

  if (!name) return showStatus(statusEl, 'error', 'Contact name is required.');
  if (!pubKeyArmored) return showStatus(statusEl, 'error', 'Public key is required.');

  try {
    await validatePublicKey(pubKeyArmored);
    const fp = await getFingerprint(pubKeyArmored);
    const contact = {
      id: uid(),
      name,
      publicKey: pubKeyArmored,
      fingerprint: fp,
      addedAt: Date.now(),
    };
    await api.saveContact(state.currentAccount.id, contact);
    state.contacts.push(contact);
    renderContactsList();
    hideOverlay('modal-add-contact');
    showToast(`${name} added`, 'success');
    openChat(contact.id);
  } catch (err) {
    showStatus(statusEl, 'error', 'Invalid public key: ' + err.message);
  }
});

// ── Chat ───────────────────────────────────────────────────────────────────────
async function openChat(contactId) {
  state.activeContactId = contactId;
  renderContactsList();

  const contact = state.contacts.find(c => c.id === contactId);
  if (!contact) return;

  document.getElementById('chat-empty').classList.add('hidden');
  document.getElementById('chat-active').classList.remove('hidden');

  // Header
  const target = contact;
  document.getElementById('chat-hdr-avatar').style.backgroundImage = `url(${target.avatar || ''})`;
  document.getElementById('chat-hdr-avatar').style.backgroundColor = target.avatar ? 'transparent' : avatarColor(target.fingerprint || target.id);
  document.getElementById('chat-hdr-avatar').textContent = target.avatar ? '' : avatarLetter(target.name);
  
  document.getElementById('chat-hdr-name').textContent = contact.nickname || contact.name;
  document.getElementById('chat-hdr-fp').textContent = formatFingerprint(contact.fingerprint).slice(0, 24) + '…';

  // Welcome section
  const cwAvatar = document.getElementById('cw-avatar');
  renderAvatar(cwAvatar, contact);
  document.getElementById('cw-name').textContent = contact.nickname || contact.name;

  // Load messages
  const msgs = await api.listMessages(state.currentAccount.id, contactId);
  state.messages[contactId] = msgs;
  renderMessages(contactId);

  // Focus input
  // Clear unread badge when opening chat
  const badge = document.querySelector(`.contact-item[data-id="${contactId}"] .contact-unread`);
  if (badge) badge.remove();

  document.getElementById('msg-input').focus();
}

function renderMessages(contactId) {
  const container = document.getElementById('messages-container');
  // Clear everything except the welcome block
  const welcome = document.getElementById('chat-welcome');
  container.innerHTML = '';
  container.appendChild(welcome);

  const msgs = state.messages[contactId] || [];
  let lastAuthor = null;
  let lastTimestamp = 0;

  msgs.forEach((msg, idx) => {
    const sameAuthor = msg.from === lastAuthor;
    const closeInTime = (msg.timestamp - lastTimestamp) < 5 * 60 * 1000;
    const grouped = sameAuthor && closeInTime;

    const row = document.createElement('div');
    row.className = 'msg-group';

    const contact = state.contacts.find(c => c.id === contactId);
    const senderObj = msg.mine ? state.currentAccount : contact;
    const senderName = senderObj?.name || 'Unknown';

    let attachmentHtml = '';
    if (msg.attachment) {
      if (msg.attachment.type.startsWith('image/')) {
        attachmentHtml = `<div class="msg-attachment"><img src="${msg.attachment.data}" alt="${escHtml(msg.attachment.name)}"></div>`;
      } else {
        const sizeMb = (msg.attachment.size / (1024 * 1024)).toFixed(2);
        attachmentHtml = `
          <div class="msg-attachment msg-attachment-file">
            <div class="file-icon">📄</div>
            <div class="file-info">
              <div class="file-name">${escHtml(msg.attachment.name)}</div>
              <div class="file-size">${sizeMb} MB</div>
            </div>
            <button class="btn-download" data-file-idx="${idx}">Download</button>
          </div>
        `;
      }
    }

    if (grouped) {
      row.innerHTML = `
        <div class="msg-row" data-idx="${idx}">
          <div class="msg-avatar placeholder" style="width:38px;flex-shrink:0"></div>
          <div class="msg-body">
            ${msg.text ? `<div class="msg-text">${escHtml(msg.text)}</div>` : ''}
            ${attachmentHtml}
            ${msg.mine ? `<span class="msg-badge encrypted">🔒 sent encrypted</span>` : `<span class="msg-badge incoming">🔓 decrypted</span>`}
            ${msg.verified ? `<span class="msg-badge signed">✓ signature verified</span>` : ''}
          </div>
          <div class="msg-actions">
            <button class="msg-action-btn" data-action="detail" data-idx="${idx}" title="View PGP details">🔍</button>
            <button class="msg-action-btn" data-action="copy" data-idx="${idx}" title="Copy text">📋</button>
          </div>
        </div>
      `;
    } else {
      row.innerHTML = `
        <div class="msg-row" data-idx="${idx}">
          <div class="msg-avatar render-target-avatar"></div>
          <div class="msg-body">
            <div class="msg-meta">
              <span class="msg-author">${escHtml(senderName)}</span>
              <span class="msg-time">${formatFullDate(msg.timestamp)}</span>
            </div>
            ${msg.text ? `<div class="msg-text">${escHtml(msg.text)}</div>` : ''}
            ${attachmentHtml}
            ${msg.mine ? `<span class="msg-badge encrypted">🔒 sent encrypted</span>` : `<span class="msg-badge incoming">🔓 decrypted</span>`}
            ${msg.verified ? `<span class="msg-badge signed">✓ signature verified</span>` : ''}
          </div>
          <div class="msg-actions">
            <button class="msg-action-btn" data-action="detail" data-idx="${idx}" title="View PGP details">🔍</button>
            <button class="msg-action-btn" data-action="copy" data-idx="${idx}" title="Copy text">📋</button>
          </div>
        </div>
      `;
      renderAvatar(row.querySelector('.render-target-avatar'), senderObj);
    }

    row.querySelectorAll('[data-action]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const i = parseInt(btn.dataset.idx);
        const m = msgs[i];
        if (btn.dataset.action === 'detail') openMsgDetail(m);
        if (btn.dataset.action === 'copy') copyToClipboard(m.text || 'Attached File', 'Message copied');
      });
    });

    row.querySelectorAll('.btn-download').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const i = parseInt(btn.dataset.fileIdx);
        const m = msgs[i];
        if (m && m.attachment) {
          const a = document.createElement('a');
          a.href = m.attachment.data;
          a.download = m.attachment.name;
          a.click();
        }
      });
    });

    container.appendChild(row);
    lastAuthor = msg.from;
    lastTimestamp = msg.timestamp;
  });

  // Scroll to bottom
  container.scrollTop = container.scrollHeight;
}

function openMsgDetail(msg) {
  document.getElementById('disp-msg-plain').value = msg.text;
  document.getElementById('disp-msg-pgp').value = msg.pgp || '(not stored)';
  // Activate plain tab
  document.querySelectorAll('#modal-msg-detail .tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('#modal-msg-detail .tab-content').forEach(t => t.classList.remove('active'));
  document.querySelector('#modal-msg-detail [data-tab="tab-msg-plain"]').classList.add('active');
  document.getElementById('tab-msg-plain').classList.add('active');
  showOverlay('modal-msg-detail');
}

// Send message & attachments
let pendingAttachment = null;
const previewArea = document.getElementById('attachment-preview-area');

document.getElementById('btn-attach-file').addEventListener('click', () => {
  document.getElementById('inp-attach-file').click();
});

document.getElementById('inp-attach-file').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  
  if (file.size > 25 * 1024 * 1024) {
    return showToast('File exceeds 25MB limit', 'error');
  }

  const base64 = await readAsBase64(file);
  pendingAttachment = {
    name: file.name,
    type: file.type,
    size: file.size,
    data: base64
  };

  previewArea.classList.remove('hidden');
  
  let previewHtml = '';
  if (file.type.startsWith('image/')) {
    previewHtml = `<img src="${base64}" alt="Preview">`;
  } else {
    previewHtml = `<div class="file-icon">📄</div>`;
  }

  previewArea.innerHTML = `
    <div class="attach-preview-item">
      ${previewHtml}
      <button class="btn-remove-attach" id="btn-remove-attach">✕</button>
    </div>
  `;

  document.getElementById('btn-remove-attach').addEventListener('click', () => {
    pendingAttachment = null;
    previewArea.classList.add('hidden');
    previewArea.innerHTML = '';
    document.getElementById('inp-attach-file').value = '';
  });
});

// Emoji Picker
const EMOJIS = ['😀','😃','😄','😁','😆','😅','😂','🤣','🥲','☺️','😊','😇','🙂','🙃','😉','😌','😍','🥰','😘','😗','😙','😚','😋','😛','😝','😜','🤪','🤨','🧐','🤓','😎','🥸','🤩','🥳','😏','😒','😞','😔','😟','😕','🙁','☹️','😣','😖','😫','😩','🥺','😢','😭','😤','😠','😡','🤬','🤯','😳','🥵','🥶','😱','😨','😰','😥','😓','🤗','🤔','🤭','🤫','🤥','😶','😐','😑','😬','🙄','😯','😦','😧','😮','😲','🥱','😴','🤤','😪','😵','🤐','🥴','🤢','🤮','🤧','😷','🤒','🤕','🤑','🤠','😈','👿','👹','👺','🤡','💩','👻','💀','👽','👾','🤖','🎃','😺','😸','😹','😻','😼','😽','🙀','😿','😾'];
const emojiPicker = document.getElementById('emoji-picker');
EMOJIS.forEach(e => {
  const span = document.createElement('span');
  span.className = 'emoji-item';
  span.textContent = e;
  span.addEventListener('click', () => {
    const input = document.getElementById('msg-input');
    input.value += e;
    input.focus();
    emojiPicker.classList.add('hidden');
  });
  emojiPicker.appendChild(span);
});

document.getElementById('btn-emoji').addEventListener('click', (e) => {
  e.stopPropagation();
  emojiPicker.classList.toggle('hidden');
});
document.addEventListener('click', (e) => {
  if (!e.target.closest('.emoji-picker') && !e.target.closest('#btn-emoji')) {
    emojiPicker.classList.add('hidden');
  }
});

document.getElementById('btn-send').addEventListener('click', sendMessage);
document.getElementById('msg-input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    sendMessage();
  }
});

// Auto-resize textarea
document.getElementById('msg-input').addEventListener('input', function() {
  this.style.height = 'auto';
  this.style.height = Math.min(this.scrollHeight, 180) + 'px';
});

async function sendMessage() {
  const input = document.getElementById('msg-input');
  const text = input.value.trim();
  
  if (!text && !pendingAttachment) return;
  if (!state.activeContactId && !state.activeGroupId) return;

  const isGroup = !!state.activeGroupId;
  const targetId = isGroup ? state.activeGroupId : state.activeContactId;
  const acc = state.currentAccount;
  
  let recipientKeys = [];
  let recipientFingerprints = [];

  if (isGroup) {
    const group = state.groups.find(g => g.id === targetId);
    if (!group) return;
    recipientKeys = group.members.map(m => m.publicKey);
    recipientFingerprints = group.members.map(m => m.fingerprint);
  } else {
    const contact = state.contacts.find(c => c.id === targetId);
    if (!contact) return;
    recipientKeys = [contact.publicKey];
    recipientFingerprints = [contact.fingerprint];
  }

  // Package text and attachment into a single payload
  const payload = {
    text: text || '',
    attachment: pendingAttachment
  };

  try {
    const pgpMsg = await encryptAndSign(
      JSON.stringify(payload),
      recipientKeys,
      acc.privateKey,
      acc.passphrase
    );

    const msgId = uid();
    const message = {
      id: msgId,
      from: acc.id,
      to: isGroup ? undefined : targetId,
      groupId: isGroup ? targetId : undefined,
      text: payload.text,
      attachment: payload.attachment,
      pgp: pgpMsg,
      timestamp: Date.now(),
      mine: true,
      verified: true,
    };

    // Save to our own history
    await api.saveMessage(acc.id, targetId, message);
    if (!state.messages[targetId]) state.messages[targetId] = [];
    state.messages[targetId].push(message);
    renderMessages(targetId);

    // ── Deliver to all recipients' inboxes ───────────────────────────────────
    const envelope = {
      id: msgId,
      fromFingerprint: acc.fingerprint,
      fromPublicKey:   acc.publicKey,
      fromName:        acc.name,
      groupId:         isGroup ? targetId : undefined,
      pgp:             pgpMsg,
      timestamp:       message.timestamp,
    };

    // Broadcast to everyone in parallel
    await Promise.all(recipientFingerprints.map(fp => api.inboxSend(fp, envelope)));

    input.value = '';
    input.style.height = 'auto';
    pendingAttachment = null;
    previewArea.classList.add('hidden');
    previewArea.innerHTML = '';
    document.getElementById('inp-attach-file').value = '';
  } catch (err) {
    showToast('Encryption failed: ' + err.message, 'error');
  }
}

// ── My Keys modal ──────────────────────────────────────────────────────────────
function openMyKeysModal() {
  const acc = state.currentAccount;
  document.getElementById('disp-pubkey').value = acc.publicKey;
  document.getElementById('disp-privkey').value = acc.privateKey;
  document.getElementById('disp-fingerprint').textContent = formatFingerprint(acc.fingerprint);

  // Reset tabs
  document.querySelectorAll('#modal-my-keys .tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('#modal-my-keys .tab-content').forEach(t => t.classList.remove('active'));
  document.querySelector('#modal-my-keys [data-tab="tab-pubkey"]').classList.add('active');
  document.getElementById('tab-pubkey').classList.add('active');

  showOverlay('modal-my-keys');
}

['btn-up-mykeys', 'dd-my-keys'].forEach(id => {
  document.getElementById(id)?.addEventListener('click', () => {
    hideServerDropdown();
    openMyKeysModal();
  });
});

document.getElementById('close-modal-keys').addEventListener('click', () => hideOverlay('modal-my-keys'));
document.getElementById('btn-copy-pubkey').addEventListener('click', () =>
  copyToClipboard(state.currentAccount.publicKey, 'Public key'));
document.getElementById('btn-copy-privkey').addEventListener('click', () =>
  copyToClipboard(state.currentAccount.privateKey, 'Private key'));
document.getElementById('btn-copy-fingerprint').addEventListener('click', () =>
  copyToClipboard(state.currentAccount.fingerprint, 'Fingerprint'));

document.getElementById('btn-export-pubkey').addEventListener('click', async () => {
  const acc = state.currentAccount;
  await api.saveTextFile(`${acc.name}_public_key.asc`, acc.publicKey);
});
document.getElementById('btn-export-privkey').addEventListener('click', async () => {
  const acc = state.currentAccount;
  await api.saveTextFile(`${acc.name}_private_key.asc`, acc.privateKey);
});

// ── Contact key modal ──────────────────────────────────────────────────────────
document.getElementById('btn-view-contact-key').addEventListener('click', () => {
  const contact = state.contacts.find(c => c.id === state.activeContactId);
  if (!contact) return;
  document.getElementById('contact-key-title').textContent = `${contact.name}'s Key`;
  document.getElementById('disp-contact-pubkey').value = contact.publicKey;
  document.getElementById('disp-contact-fingerprint').textContent = formatFingerprint(contact.fingerprint);
  showOverlay('modal-contact-key');
});
document.getElementById('close-modal-contact-key').addEventListener('click', () => hideOverlay('modal-contact-key'));
document.getElementById('btn-copy-contact-pubkey').addEventListener('click', () => {
  const contact = state.contacts.find(c => c.id === state.activeContactId);
  if (contact) copyToClipboard(contact.publicKey, 'Contact key');
});

// ── Message detail modal ───────────────────────────────────────────────────────
document.getElementById('close-modal-msg').addEventListener('click', () => hideOverlay('modal-msg-detail'));
document.getElementById('btn-copy-pgp').addEventListener('click', () =>
  copyToClipboard(document.getElementById('disp-msg-pgp').value, 'PGP block'));

// ── Delete contact ─────────────────────────────────────────────────────────────
document.getElementById('btn-delete-contact').addEventListener('click', async () => {
  if (!state.activeContactId) return;
  const contact = state.contacts.find(c => c.id === state.activeContactId);
  if (!contact) return;
  const ok = confirm(`Delete contact "${contact.name}"? This also deletes your message history.`);
  if (!ok) return;
  await api.deleteContact(state.currentAccount.id, state.activeContactId);
  await api.clearMessages(state.currentAccount.id, state.activeContactId);
  state.contacts = state.contacts.filter(c => c.id !== state.activeContactId);
  state.activeContactId = null;
  document.getElementById('chat-active').classList.add('hidden');
  document.getElementById('chat-empty').classList.remove('hidden');
  renderContactsList();
  showToast(`${contact.name} removed`, 'success');
});

// ── Server dropdown ────────────────────────────────────────────────────────────
function hideServerDropdown() {
  document.getElementById('server-dropdown').classList.add('hidden');
}
document.getElementById('btn-server-menu').addEventListener('click', (e) => {
  e.stopPropagation();
  document.getElementById('server-dropdown').classList.toggle('hidden');
});
document.addEventListener('click', hideServerDropdown);

// Export account
document.getElementById('dd-export').addEventListener('click', async () => {
  hideServerDropdown();
  const acc = state.currentAccount;
  const bundle = JSON.stringify({
    name: acc.name,
    email: acc.email,
    publicKey: acc.publicKey,
    privateKey: acc.privateKey,
    fingerprint: acc.fingerprint,
    exportedAt: new Date().toISOString(),
  }, null, 2);
  await api.saveTextFile(`${acc.name}_pgpulse_account.json`, bundle);
});

// Sign out
document.getElementById('dd-signout').addEventListener('click', () => {
  hideServerDropdown();
  state.currentAccount = null;
  state.contacts = [];
  state.groups = [];
  state.activeContactId = null;
  state.activeGroupId = null;
  state.messages = {};
  document.getElementById('app').classList.add('hidden');
  document.getElementById('chat-active').classList.add('hidden');
  document.getElementById('chat-empty').classList.remove('hidden');
  document.querySelectorAll('.onboard-step').forEach(s => s.classList.remove('active'));
  document.getElementById('step-welcome').classList.add('active');
  showOnboardStep('step-welcome');
  loadSavedAccounts();
  showOverlay('onboarding-overlay');
});

// ── Tabs (generic) ─────────────────────────────────────────────────────────────
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    const targetId = tab.dataset.tab;
    const parent = tab.closest('.modal-card, .onboard-card');
    if (!parent) return;
    parent.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    parent.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    tab.classList.add('active');
    document.getElementById(targetId)?.classList.add('active');
  });
});

// ── Receive / decrypt incoming message (paste from clipboard or file) ──────────
// This allows pasting a PGP block the contact sent you via external channel
document.addEventListener('keydown', async (e) => {
  if (e.ctrlKey && e.key === 'v' && state.activeContactId &&
      document.activeElement.id !== 'msg-input' &&
      !document.activeElement.closest('.modal-card')) {
    // Ignore — let normal paste work
  }
});

// Right-click "Receive Message" could go here, but for now:
// Expose a function so devtools can test: window.receiveMsg(armoredText)
window.receiveMsg = async function(armoredMsg) {
  if (!state.activeContactId) {
    showToast('Select a contact first', 'error');
    return;
  }
  const contact = state.contacts.find(c => c.id === state.activeContactId);
  if (!contact) return;
  const acc = state.currentAccount;
  try {
    const { plaintext, verified } = await decryptAndVerify(
      armoredMsg,
      acc.privateKey,
      acc.passphrase,
      contact.publicKey
    );
    const message = {
      id: uid(),
      from: contact.id,
      to: acc.id,
      text: plaintext,
      pgp: armoredMsg,
      timestamp: Date.now(),
      mine: false,
      verified,
    };
    await api.saveMessage(acc.id, state.activeContactId, message);
    if (!state.messages[state.activeContactId]) state.messages[state.activeContactId] = [];
    state.messages[state.activeContactId].push(message);
    renderMessages(state.activeContactId);
    showToast(`Message from ${contact.name} received`, 'success');
  } catch (err) {
    showToast('Decryption failed: ' + err.message, 'error');
  }
};

// Manual receive still available via devtools: window.receiveMsg(armoredText)
// Real-time delivery now handled automatically via handleInboxEnvelope()

// ── Title bar controls ─────────────────────────────────────────────────────────
document.getElementById('tb-minimize').addEventListener('click', () => api.minimize());
document.getElementById('tb-maximize').addEventListener('click', () => api.maximize());
document.getElementById('tb-close').addEventListener('click', () => api.close());

// ── Escape closes topmost overlay ─────────────────────────────────────────────
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  const modals = ['modal-msg-detail', 'modal-contact-key', 'modal-my-keys', 'modal-add-contact'];
  for (const id of modals) {
    const el = document.getElementById(id);
    if (el.classList.contains('active')) { hideOverlay(id); return; }
  }
});

// ── XSS protection ────────────────────────────────────────────────────────────
function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ── Boot ───────────────────────────────────────────────────────────────────────
(async function init() {
  // Show onboarding
  showOverlay('onboarding-overlay');
  showOnboardStep('step-welcome');
  await loadSavedAccounts();
})();
