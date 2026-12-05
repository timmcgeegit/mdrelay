import {
  App,
  Modal,
  Notice,
  Plugin,
  PluginSettingTab,
  Setting,
  TAbstractFile,
  TFile,
} from "obsidian";
import { base64UrlToString } from "./crypto";
import {
  DEFAULT_SETTINGS,
  HistoryEntry,
  MDRelaySettings,
  MDRelaySyncEngine,
  shouldSyncPath,
} from "./sync";

function formatRelativeTime(isoDate?: string): string {
  if (!isoDate) return "";
  const ms = Date.parse(isoDate);
  if (Number.isNaN(ms)) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

class HistoryModal extends Modal {
  constructor(
    app: App,
    private filePath: string,
    private entries: HistoryEntry[]
  ) {
    super(app);
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h3", { text: `mdrelay history: ${this.filePath}` });

    if (this.entries.length === 0) {
      contentEl.createEl("p", { text: "No Git history recorded yet for this file." });
      return;
    }

    const list = contentEl.createDiv({ cls: "mdrelay-history-list" });
    for (const e of this.entries) {
      const item = list.createDiv({ cls: "mdrelay-history-item" });
      const meta = item.createDiv({ cls: "mdrelay-history-meta" });
      const left = meta.createSpan();
      left.createSpan({ cls: "mdrelay-history-actor", text: e.actor || e.author });
      if (e.signed) {
        left.createSpan({ cls: "mdrelay-history-badge", text: "signed" });
      }
      meta.createSpan({ text: `${formatRelativeTime(e.date)} · ${e.commit.slice(0, 7)}` });
      item.createDiv({ text: e.subject });
    }
  }
}

export default class MDRelayPlugin extends Plugin {
  settings: MDRelaySettings = { ...DEFAULT_SETTINGS };
  engine!: MDRelaySyncEngine;
  statusEl: HTMLElement | null = null;
  private debounceTimer: number | null = null;
  private pollTimer: number | null = null;

  async onload() {
    await this.loadSettings();
    this.engine = new MDRelaySyncEngine(
      this.app,
      () => this.settings,
      () => this.saveSettings()
    );

    this.addRibbonIcon("refresh-cw", "mdrelay: Sync now", () => {
      void this.triggerSync(true);
    });

    this.statusEl = this.addStatusBarItem();
    this.statusEl.addClass("mdrelay-status");
    this.statusEl.onClickEvent(() => {
      void this.triggerSync(true);
    });
    this.updateStatusBar();

    this.addCommand({
      id: "sync-now",
      name: "Sync now",
      callback: () => {
        void this.triggerSync(true);
      },
    });

    this.addCommand({
      id: "show-history",
      name: "Show note history and actor attribution",
      callback: async () => {
        const file = this.app.workspace.getActiveFile();
        if (!file) {
          new Notice("Open a note first to view its mdrelay history.");
          return;
        }
        try {
          const hist = await this.engine.fetchHistory(file.path, 25);
          new HistoryModal(this.app, file.path, hist).open();
        } catch (err) {
          new Notice(`mdrelay history failed: ${(err as Error).message}`);
        }
      },
    });

    this.addSettingTab(new MDRelaySettingTab(this.app, this));

    // Update status bar attribution when switching notes
    this.registerEvent(
      this.app.workspace.on("active-leaf-change", () => this.updateStatusBar())
    );

    // Watch vault mutations for debounced auto-sync
    const onMutate = (f: TAbstractFile) => {
      if (this.engine.suppressLocalEvents) return;
      if (!this.settings.autoSyncOnSave) return;
      if (!shouldSyncPath(f.path, this.settings)) return;
      this.scheduleDebouncedSync();
    };
    this.registerEvent(this.app.vault.on("modify", onMutate));
    this.registerEvent(this.app.vault.on("create", onMutate));
    this.registerEvent(this.app.vault.on("delete", onMutate));
    this.registerEvent(this.app.vault.on("rename", onMutate));

    // Initial sync after layout is ready
    this.app.workspace.onLayoutReady(() => {
      if (this.settings.serverUrl && this.settings.privateKey) {
        void this.triggerSync(false);
      }
      this.restartPollTimer();
    });
  }

  onunload() {
    if (this.debounceTimer !== null) window.clearTimeout(this.debounceTimer);
    if (this.pollTimer !== null) window.clearInterval(this.pollTimer);
  }

  restartPollTimer() {
    if (this.pollTimer !== null) {
      window.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    const sec = Math.max(0, this.settings.pollIntervalSec);
    if (sec > 0) {
      this.pollTimer = window.setInterval(() => {
        if (this.settings.serverUrl && this.settings.privateKey && !this.engine.syncing) {
          void this.triggerSync(false);
        }
      }, sec * 1000);
    }
  }

  private scheduleDebouncedSync() {
    if (this.debounceTimer !== null) window.clearTimeout(this.debounceTimer);
    this.debounceTimer = window.setTimeout(() => {
      this.debounceTimer = null;
      void this.triggerSync(false);
    }, 3000);
  }

  async triggerSync(verbose: boolean) {
    if (!this.settings.serverUrl || !this.settings.privateKey) {
      if (verbose) new Notice("mdrelay: Configure server URL & setup token in Settings first.");
      this.updateStatusBar("Not configured");
      return;
    }
    this.updateStatusBar("Syncing…");
    try {
      const res = await this.engine.syncNow();
      if (res.offline) {
        this.updateStatusBar("Offline");
        if (verbose) new Notice("mdrelay: Server unreachable (working offline).");
        return;
      }
      if (res.error) {
        this.updateStatusBar("Error");
        new Notice(`mdrelay: ${res.error}`, 6000);
        return;
      }
      this.updateStatusBar();
      const total =
        res.uploaded + res.downloaded + res.deletedLocal + res.deletedRemote + res.merged;
      if (verbose || res.merged > 0 || res.conflicts.length > 0) {
        const parts: string[] = [];
        if (res.uploaded) parts.push(`↑${res.uploaded}`);
        if (res.downloaded) parts.push(`↓${res.downloaded}`);
        if (res.merged) parts.push(`⇄${res.merged} merged`);
        if (res.deletedLocal + res.deletedRemote) {
          parts.push(`✕${res.deletedLocal + res.deletedRemote}`);
        }
        if (res.conflicts.length) parts.push(`⚠${res.conflicts.length} conflict`);
        new Notice(`mdrelay: ${total === 0 ? "Up to date" : parts.join(" · ")}`, 3500);
      }
    } catch (err) {
      this.updateStatusBar("Error");
      if (verbose) new Notice(`mdrelay sync error: ${(err as Error).message}`, 6000);
    }
  }

  updateStatusBar(overrideState?: string) {
    if (!this.statusEl) return;
    let label = overrideState
      ? `mdrelay: ${overrideState}`
      : this.engine?.lastOffline
      ? "mdrelay: Offline"
      : this.engine?.lastSyncedAt
      ? "mdrelay: Synced"
      : "mdrelay";

    const active: TFile | null = this.app.workspace.getActiveFile();
    if (active && this.engine?.remoteMeta) {
      const meta = this.engine.remoteMeta.get(active.path);
      if (meta?.lastActor) {
        const rel = formatRelativeTime(meta.lastCommitAt);
        label += ` · Last: ${meta.lastActor}${rel ? " (" + rel + ")" : ""}`;
      }
    }
    this.statusEl.setText(label);
  }

  async loadSettings() {
    const saved = await this.loadData();
    this.settings = {
      ...DEFAULT_SETTINGS,
      ...(saved ?? {}),
      syncedHashes: { ...(saved?.syncedHashes ?? {}) },
    };
  }

  async saveSettings() {
    await this.saveData(this.settings);
  }

  applySetupToken(token: string): void {
    const trimmed = token.trim();
    if (!trimmed.startsWith("mdrelay://")) {
      throw new Error("Setup token must start with mdrelay://");
    }
    const raw = base64UrlToString(trimmed.slice("mdrelay://".length));
    const parsed = JSON.parse(raw) as {
      url?: string;
      vault?: string;
      actor?: string;
      privateKey?: string;
    };
    if (!parsed.url || !parsed.vault || !parsed.actor || !parsed.privateKey) {
      throw new Error("Setup token is missing required fields");
    }
    this.settings.serverUrl = parsed.url.replace(/\/+$/, "");
    this.settings.vaultId = parsed.vault;
    this.settings.actorId = parsed.actor;
    this.settings.privateKey = parsed.privateKey;
  }
}

class MDRelaySettingTab extends PluginSettingTab {
  constructor(app: App, private plugin: MDRelayPlugin) {
    super(app, plugin);
  }

  display(): void {
    const { containerEl } = this;
    containerEl.empty();

    new Setting(containerEl).setName("Connection").setHeading();

    let tokenDraft = "";
    new Setting(containerEl)
      .setName("Quick setup token")
      .setDesc("Paste the mdrelay:// token from `mdrelay keygen` to auto-fill all fields.")
      .addText((t) =>
        t.setPlaceholder("mdrelay://...").onChange((v) => {
          tokenDraft = v;
        })
      )
      .addButton((btn) =>
        btn
          .setButtonText("Apply")
          .setCta()
          .onClick(async () => {
            try {
              this.plugin.applySetupToken(tokenDraft);
              await this.plugin.saveSettings();
              new Notice(`mdrelay configured as ${this.plugin.settings.actorId}`);
              this.display();
            } catch (err) {
              new Notice(`Invalid setup token: ${(err as Error).message}`);
            }
          })
      );

    new Setting(containerEl)
      .setName("Server URL")
      .setDesc("Base URL of your mdrelay server (e.g. https://mdrelay.example.com).")
      .addText((t) =>
        t
          .setPlaceholder("https://mdrelay.example.com")
          .setValue(this.plugin.settings.serverUrl)
          .onChange(async (v) => {
            this.plugin.settings.serverUrl = v.trim().replace(/\/+$/, "");
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Vault ID")
      .setDesc("Vault identifier configured on your mdrelay server.")
      .addText((t) =>
        t
          .setPlaceholder("vault")
          .setValue(this.plugin.settings.vaultId)
          .onChange(async (v) => {
            this.plugin.settings.vaultId = v.trim();
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Actor ID")
      .setDesc("Unique identity for this device (e.g. laptop, iphone).")
      .addText((t) =>
        t
          .setPlaceholder("iphone")
          .setValue(this.plugin.settings.actorId)
          .onChange(async (v) => {
            this.plugin.settings.actorId = v.trim();
            await this.plugin.saveSettings();
          })
      );

    new Setting(containerEl)
      .setName("Ed25519 private key")
      .setDesc("Base64 32-byte seed. Never synced off this device.")
      .addText((t) => {
        t.inputEl.type = "password";
        t.setValue(this.plugin.settings.privateKey).onChange(async (v) => {
          this.plugin.settings.privateKey = v.trim();
          await this.plugin.saveSettings();
        });
      });

    new Setting(containerEl).setName("Sync behavior").setHeading();

    new Setting(containerEl)
      .setName("Sync Obsidian settings")
      .setDesc("Syncs .obsidian JSON settings, themes, and snippets (skips workspace files and private keys).")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.syncConfig).onChange(async (v) => {
          this.plugin.settings.syncConfig = v;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Sync installed community plugins")
      .setDesc("Syncs other plugins in .obsidian/plugins/ (excludes mdrelay and competing sync plugins).")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.syncPlugins).onChange(async (v) => {
          this.plugin.settings.syncPlugins = v;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Auto-sync after edits")
      .setDesc("Debounces about 3 seconds after saving a note.")
      .addToggle((t) =>
        t.setValue(this.plugin.settings.autoSyncOnSave).onChange(async (v) => {
          this.plugin.settings.autoSyncOnSave = v;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Background poll interval")
      .setDesc("Seconds between checking the server while open (0 to disable).")
      .addText((t) =>
        t.setValue(String(this.plugin.settings.pollIntervalSec)).onChange(async (v) => {
          const n = parseInt(v, 10);
          if (!Number.isNaN(n) && n >= 0) {
            this.plugin.settings.pollIntervalSec = n;
            await this.plugin.saveSettings();
            this.plugin.restartPollTimer();
          }
        })
      );

    new Setting(containerEl)
      .setName("Manual sync")
      .addButton((btn) =>
        btn
          .setButtonText("Sync now")
          .setCta()
          .onClick(() => {
            void this.plugin.triggerSync(true);
          })
      );
  }
}
