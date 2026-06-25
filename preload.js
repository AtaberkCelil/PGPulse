const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
  // Window controls
  minimize:  () => ipcRenderer.send('window-minimize'),
  maximize:  () => ipcRenderer.send('window-maximize'),
  close:     () => ipcRenderer.send('window-close'),

  // Accounts
  listAccounts:  ()        => ipcRenderer.invoke('accounts:list'),
  saveAccount:   (account) => ipcRenderer.invoke('accounts:save', account),
  deleteAccount: (id)      => ipcRenderer.invoke('accounts:delete', id),

  // Contacts
  listContacts:  (accountId)            => ipcRenderer.invoke('contacts:list', accountId),
  saveContact:   (accountId, contact)   => ipcRenderer.invoke('contacts:save', accountId, contact),
  deleteContact: (accountId, contactId) => ipcRenderer.invoke('contacts:delete', accountId, contactId),

  // Groups
  listGroups:  (accountId)          => ipcRenderer.invoke('groups:list', accountId),
  saveGroup:   (accountId, group)   => ipcRenderer.invoke('groups:save', accountId, group),
  deleteGroup: (accountId, groupId) => ipcRenderer.invoke('groups:delete', accountId, groupId),

  // Messages (local history)
  listMessages:  (accountId, contactId)           => ipcRenderer.invoke('messages:list', accountId, contactId),
  saveMessage:   (accountId, contactId, message)  => ipcRenderer.invoke('messages:save', accountId, contactId, message),
  clearMessages: (accountId, contactId)           => ipcRenderer.invoke('messages:clear', accountId, contactId),

  // Inbox delivery
  inboxSend:  (recipientFingerprint, envelope) => ipcRenderer.invoke('inbox:send', recipientFingerprint, envelope),
  inboxWatch: (fingerprint)                    => ipcRenderer.invoke('inbox:watch', fingerprint),

  // Called by main when an incoming envelope arrives for this account's fingerprint
  onInboxMessage: (callback) => {
    ipcRenderer.on('inbox:message', (_event, recipientFp, envelope) => callback(recipientFp, envelope));
  },

  // File dialogs
  saveTextFile: (defaultName, content) => ipcRenderer.invoke('dialog:saveText', defaultName, content),
  openTextFile: ()                     => ipcRenderer.invoke('dialog:openText'),
});
