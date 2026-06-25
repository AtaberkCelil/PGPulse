# PGPulse

**PGPulse** is a decentralized, locally-hosted, real-time secure messaging application. It relies strictly on PGP (Pretty Good Privacy) to encrypt every message end-to-end. There is no central database or backend server—messages are exchanged securely via local file system multiplexing, making it highly secure and completely private.

![PGPulse](https://raw.githubusercontent.com/AtaberkCelil/PGPulse/main/docs/screenshot.png) <!-- Placeholder if you want to add screenshots later -->

## Features

- **End-to-End PGP Encryption**: Every direct message and group chat is fully encrypted and signed using `openpgp.js`. Only the recipients' private keys can decrypt the payload.
- **Group Chats**: Create encrypted groups where messages are multiplexed and encrypted to all members seamlessly.
- **Zero-Knowledge Architecture**: No central servers. Your keys, contacts, and messages never leave your device unencrypted.
- **Discord-like UI**: A beautiful, modern interface with dark mode, sidebars, active statuses, and rich message rendering.
- **Attachments & GIFs**: Send secure file attachments up to 25MB. Fully integrated with Giphy for trending and searchable GIFs.
- **Custom Nicknames & PFPs**: Assign local nicknames and upload custom profile pictures for your contacts.
- **Message Requests**: Unrecognized senders appear in a Discord-style request panel, allowing you to vet new contacts before accepting their messages.

## Tech Stack
- **Electron**: Cross-platform desktop application framework.
- **Vanilla JS / HTML / CSS**: Lightweight frontend with no bulky frameworks.
- **OpenPGP.js**: Cryptographic backbone.

## Getting Started

1. Clone the repository:
   ```bash
   git clone https://github.com/AtaberkCelil/PGPulse.git
   cd PGPulse
   ```
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the application:
   ```bash
   npm start
   ```

## Usage
- **Key Generation**: Upon first launch, you will generate a new 2048-bit RSA PGP keypair. You can export your private/public keys at any time from the account dropdown.
- **Adding Contacts**: Add friends by importing their raw armored public key. 
- **Messaging**: All messages and attachments are automatically encrypted and signed. Your private key remains locked behind your passphrase in memory for the duration of the session.

---
*Built for unparalleled local privacy.*
