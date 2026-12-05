# mdrelay

Self-hosted, Git-backed Markdown sync relay — **zero database**, offline-first for Obsidian (Desktop + iOS) and AI agents, with **client-side Ed25519 actor signing** and **automatic 3-way Git merging**.

## Why mdrelay?
- **No database layer (no CouchDB):** Your server's disk *is* a plain directory of Markdown files + a normal Git repo. AI agents, CLI tools, `rg`, and web dashboards read and write files directly.
- **Per-actor Ed25519 signing & attribution:** Every device (`laptop`, `iphone`), teammate, and AI agent (`agent:claude`) holds its own Ed25519 keypair and signs every request. `mdrelay` verifies the signature, enforces per-actor path ACLs, and commits directly to Git under that actor's identity with cryptographic commit trailers.
- **3-way line merge on concurrent offline edits:** Clients send `If-Match: <baseSha256>`. When edits touch different lines, `mdrelay` resolves them automatically via `git merge-file`. Same-line collisions save a timestamped conflict copy so nothing is ever lost.
- **Works on Obsidian Desktop & iOS:** Pure-JS plugin using Obsidian's `requestUrl` and `@noble/ed25519` — no `isomorphic-git`, no external iOS sync app, no iOS Files mount headaches. Shows *"Last: `<actor>`"* right in Obsidian's status bar and includes a note history modal.

## Layout
- [`server/`](./server) — Single-binary Go server + `keygen` CLI (zero external Go dependencies).
- [`plugin/`](./plugin) — Obsidian Desktop & iOS plugin TypeScript source (builds `main.js`).
- `manifest.json`, `versions.json`, `styles.css` — Root Obsidian plugin metadata for BRAT and Community Plugins.

## Installing the Obsidian Plugin (Desktop & iOS)
- **Via BRAT (recommended during beta):** Install **BRAT** from Obsidian Community Plugins → **Add Beta plugin** → paste `https://github.com/timmcgeegit/mdrelay`.
- **Manual:** Download `manifest.json`, `main.js`, and `styles.css` from the latest GitHub Release into `<vault>/.obsidian/plugins/mdrelay/`.

## Self-Hosting the Server
```bash
# 1. Build server binary (or run via server/Dockerfile behind Tailscale / Caddy / Nginx)
cd server && go build -o mdrelay .

# 2. Generate Ed25519 keys for each device / agent
./mdrelay keygen --actor laptop --name "Laptop" --url https://mdrelay.example.com --vault vault
./mdrelay keygen --actor iphone --name "iPhone" --url https://mdrelay.example.com --vault vault

# 3. Add the printed actor blocks to mdrelay.json and start the server
./mdrelay serve --config /path/to/mdrelay.json
```
Paste the `mdrelay://...` setup token from step 2 into **Settings → mdrelay → Quick setup token** on each device.
