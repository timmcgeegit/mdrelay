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
  MDRelayMount,
  MDRelaySettings,
  MDRelaySyncEngine,
  isConnectionConfigured,
  normalizeMountPrefix,
  resolveMountConnection,
  resolveSyncTarget,
  validateMounts,
} from "./sync";

interface ParsedSetupToken {
  url: string;
  vault: string;
  actor: string;
  privateKey: string;
}

function parseSetupToken(token: string): ParsedSetupToken {
  const trimmed = token.trim();
  if (!trimmed.startsWith("mdrelay://")) {
    throw new Error("Setup token must start with mdrelay://");
  }
  const raw = base64UrlToString(trimmed.slice("mdrelay://".length));
  const parsed = JSON.parse(raw) as Partial<ParsedSetupToken>;
  if (!parsed.url || !parsed.vault || !parsed.actor || !parsed.privateKey) {
    throw new Error("Setup token is missing required fields");
  }
  return {
    url: parsed.url.trim().replace(/\/+$/, ""),
    vault: parsed.vault.trim(),
    actor: parsed.actor.trim(),
    privateKey: parsed.privateKey.trim(),
  };
}

function generateMountId(existing: readonly MDRelayMount[]): string {
  const used = new Set(existing.map((m) => m.id));
  let idx = existing.length + 1;
  while (used.has(`mount-${idx}`)) {
    idx++;
  }
  return `mount-${idx}`;
}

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
    private entries: HistoryEntry[],
    private vaultLabel?: string
  ) {
    super(app);
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    const title = this.vaultLabel
      ? `mdrelay history: ${this.filePath} (${this.vaultLabel})`
      : `mdrelay history: ${this.filePath}`;
    contentEl.createEl("h3", { text: title });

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
  settings: MDRelaySettings = { ...DEFAULT_SETTINGS, mounts: [] };
  engine!: MDRelaySyncEngine;
  statusEl: HTMLElement | null = null;
  private debounceTimer: number | null = null;
  private pollTimer: number | null = null;
  private pendingUpserts: Set<string> = new Set();
  private pendingDeletes: Set<string> = new Set();
  private pendingFullSync = false;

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
          const target = resolveSyncTarget(file.path, this.settings);
          const hist = await this.engine.fetchHistory(file.path, 25);
          const vaultLabel = target?.kind === "mount" ? target.connection.vaultId : undefined;
          new HistoryModal(this.app, file.path, hist, vaultLabel).open();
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

    // Watch vault mutations for debounced auto-sync (routed per target, incl. cross-boundary renames)
    const onUpsert = (f: TAbstractFile) => {
      if (this.engine.suppressLocalEvents) return;
      if (!this.settings.autoSyncOnSave) return;
      if (f instanceof TFile) {
        if (!resolveSyncTarget(f.path, this.settings)) return;
        this.pendingDeletes.delete(f.path);
        this.pendingUpserts.add(f.path);
        this.scheduleDebouncedSync();
      }
    };

    const onDelete = (f: TAbstractFile) => {
      if (this.engine.suppressLocalEvents) return;
      if (!this.settings.autoSyncOnSave) return;
      if (f instanceof TFile) {
        if (!resolveSyncTarget(f.path, this.settings)) return;
        this.pendingUpserts.delete(f.path);
        this.pendingDeletes.add(f.path);
        this.scheduleDebouncedSync();
      } else {
        this.pendingFullSync = true;
        this.scheduleDebouncedSync();
      }
    };

    const onRename = (f: TAbstractFile, oldPath: string) => {
      if (this.engine.suppressLocalEvents) return;
      if (!this.settings.autoSyncOnSave) return;
      if (f instanceof TFile) {
        const oldTarget = resolveSyncTarget(oldPath, this.settings);
        const newTarget = resolveSyncTarget(f.path, this.settings);
        if (!oldTarget && !newTarget) return;
        if (oldTarget) {
          this.pendingUpserts.delete(oldPath);
          this.pendingDeletes.add(oldPath);
        }
        if (newTarget) {
          this.pendingDeletes.delete(f.path);
          this.pendingUpserts.add(f.path);
        }
        this.scheduleDebouncedSync();
      } else {
        // Folder renamed (possibly across mount/root boundary) -> full sync
        this.pendingFullSync = true;
        this.scheduleDebouncedSync();
      }
    };

    this.registerEvent(this.app.vault.on("modify", onUpsert));
    this.registerEvent(this.app.vault.on("create", onUpsert));
    this.registerEvent(this.app.vault.on("delete", onDelete));
    this.registerEvent(this.app.vault.on("rename", onRename));

    // Initial sync after layout is ready
    this.app.workspace.onLayoutReady(() => {
      if (this.engine.hasConfiguredTarget()) {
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
        if (this.engine.hasConfiguredTarget() && !this.engine.syncing) {
          void this.triggerSync(false);
        }
      }, sec * 1000);
    }
  }

  private scheduleDebouncedSync(delayMs = 3000) {
    if (this.debounceTimer !== null) window.clearTimeout(this.debounceTimer);
    this.debounceTimer = window.setTimeout(() => {
      this.debounceTimer = null;
      void this.flushPendingSync();
    }, delayMs);
  }

  private async flushPendingSync() {
    if (this.engine.syncing) {
      this.scheduleDebouncedSync(1500);
      return;
    }
    if (this.pendingFullSync) {
      this.pendingFullSync = false;
      this.pendingUpserts.clear();
      this.pendingDeletes.clear();
      await this.triggerSync(false);
      return;
    }
    const upserts = Array.from(this.pendingUpserts);
    const deletes = Array.from(this.pendingDeletes);
    this.pendingUpserts.clear();
    this.pendingDeletes.clear();
    if (upserts.length === 0 && deletes.length === 0) return;

    await this.triggerPathSync(upserts, deletes);
  }

  private async triggerPathSync(upserts: string[], deletes: string[]) {
    if (!this.engine.hasConfiguredTarget()) {
      this.updateStatusBar("Not configured");
      return;
    }
    this.updateStatusBar("Syncing…");
    try {
      const res = await this.engine.syncPaths({ upserts, deletes });
      if (res.offline) {
        this.updateStatusBar("Offline");
        return;
      }
      if (res.error) {
        this.updateStatusBar("Error");
        new Notice(`mdrelay: ${res.error}`, 6000);
        return;
      }
      this.updateStatusBar();
      if (res.merged > 0 || res.conflicts.length > 0) {
        const parts: string[] = [];
        if (res.uploaded) parts.push(`↑${res.uploaded}`);
        if (res.downloaded) parts.push(`↓${res.downloaded}`);
        if (res.merged) parts.push(`⇄${res.merged} merged`);
        if (res.deletedLocal + res.deletedRemote) {
          parts.push(`✕${res.deletedLocal + res.deletedRemote}`);
        }
        if (res.conflicts.length) parts.push(`⚠${res.conflicts.length} conflict`);
        new Notice(`mdrelay: ${parts.join(" · ")}`, 3500);
      }
    } catch (err) {
      this.updateStatusBar("Error");
      new Notice(`mdrelay sync error: ${(err as Error).message}`, 6000);
    }
  }

  async triggerSync(verbose: boolean) {
    if (!this.engine.hasConfiguredTarget()) {
      if (verbose) new Notice("mdrelay: Configure server URL & setup token in Settings first.");
      this.updateStatusBar("Not configured");
      return;
    }
    this.pendingFullSync = false;
    this.pendingUpserts.clear();
    this.pendingDeletes.clear();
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
    const rawMounts = Array.isArray(saved?.mounts) ? saved.mounts : [];
    const mounts: MDRelayMount[] = rawMounts.map((m: Partial<MDRelayMount>, idx: number) => ({
      id: typeof m.id === "string" && m.id.trim() ? m.id.trim() : `mount-${idx + 1}`,
      vaultId: typeof m.vaultId === "string" ? m.vaultId.trim() : "",
      localPrefix: typeof m.localPrefix === "string" ? normalizeMountPrefix(m.localPrefix) : "",
      enabled: Boolean(m.enabled),
      serverUrl:
        typeof m.serverUrl === "string" && m.serverUrl.trim()
          ? m.serverUrl.trim().replace(/\/+$/, "")
          : undefined,
      actorId: typeof m.actorId === "string" && m.actorId.trim() ? m.actorId.trim() : undefined,
      privateKey:
        typeof m.privateKey === "string" && m.privateKey.trim() ? m.privateKey.trim() : undefined,
      syncedHashes: { ...(m.syncedHashes ?? {}) },
    }));

    this.settings = {
      ...DEFAULT_SETTINGS,
      ...(saved ?? {}),
      syncedHashes: { ...(saved?.syncedHashes ?? {}) },
      mounts,
    };
  }

  async saveSettings() {
    await this.saveData(this.settings);
  }

  applySetupToken(token: string): void {
    const parsed = parseSetupToken(token);
    this.settings.serverUrl = parsed.url;
    this.settings.vaultId = parsed.vault;
    this.settings.actorId = parsed.actor;
    this.settings.privateKey = parsed.privateKey;
  }

  applyMountSetupToken(mount: MDRelayMount, token: string): void {
    const parsed = parseSetupToken(token);
    mount.serverUrl = parsed.url;
    mount.vaultId = parsed.vault;
    mount.actorId = parsed.actor;
    mount.privateKey = parsed.privateKey;
  }
}

class MDRelaySettingTab extends PluginSettingTab {
  constructor(app: App, private plugin: MDRelayPlugin) {
    super(app, plugin);
  }

  private getMounts(): MDRelayMount[] {
    if (!Array.isArray(this.plugin.settings.mounts)) {
      this.plugin.settings.mounts = [];
    }
    return this.plugin.settings.mounts;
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

    new Setting(containerEl).setName("Mounted Spaces / Vaults").setHeading();

    new Setting(containerEl)
      .setName("Mounted vaults")
      .setDesc(
        "Sync additional mdrelay vaults into subfolders (e.g. spaces/family). Enabled mount folders are automatically excluded from root vault sync and never sync .obsidian."
      )
      .addButton((btn) =>
        btn
          .setButtonText("Add mount")
          .setCta()
          .onClick(async () => {
            const mounts = this.getMounts();
            mounts.push({
              id: generateMountId(mounts),
              vaultId: "",
              localPrefix: "",
              enabled: true,
              syncedHashes: {},
            });
            await this.plugin.saveSettings();
            this.display();
          })
      );

    const mounts = this.getMounts();
    const mountErrorEls = new Map<string, HTMLElement>();
    const mountHeaderSettings = new Map<string, Setting>();

    const refreshAllMountValidation = () => {
      const validationMap = validateMounts(mounts, { enabledOnly: false });
      for (const m of mounts) {
        const header = mountHeaderSettings.get(m.id);
        if (header) {
          const prefixLabel = m.localPrefix || "(unset folder)";
          const vaultLabel = m.vaultId || "(unset vault)";
          header.setName(`${prefixLabel} → ${vaultLabel}`);
        }
        const errEl = mountErrorEls.get(m.id);
        if (!errEl) continue;
        const errs = [...(validationMap.get(m.id) ?? [])];
        if (m.enabled && errs.length === 0) {
          const conn = resolveMountConnection(m, this.plugin.settings);
          if (!isConnectionConfigured(conn)) {
            errs.push(
              "Connection incomplete: configure main connection settings or set a mount token override."
            );
          }
        }
        errEl.empty();
        if (errs.length > 0) {
          errEl.style.display = "block";
          for (const msg of errs) {
            errEl.createDiv({ text: `⚠ ${msg}` });
          }
        } else {
          errEl.style.display = "none";
        }
      }
    };

    for (const mount of mounts) {
      const card = containerEl.createDiv({ cls: "mdrelay-mount-card" });

      const header = new Setting(card)
        .setName(
          `${mount.localPrefix || "(unset folder)"} → ${mount.vaultId || "(unset vault)"}`
        )
        .addToggle((t) =>
          t
            .setTooltip("Enable or disable this mount")
            .setValue(mount.enabled)
            .onChange(async (v) => {
              mount.enabled = v;
              if (!v) {
                this.plugin.engine.clearTargetMeta(mount.id);
              }
              await this.plugin.saveSettings();
              refreshAllMountValidation();
            })
        )
        .addButton((btn) =>
          btn
            .setButtonText("Remove")
            .setWarning()
            .onClick(async () => {
              const idx = mounts.indexOf(mount);
              if (idx >= 0) {
                mounts.splice(idx, 1);
                this.plugin.engine.clearTargetMeta(mount.id);
                await this.plugin.saveSettings();
                this.display();
              }
            })
        );
      mountHeaderSettings.set(mount.id, header);

      const errEl = card.createDiv({ cls: "mdrelay-mount-error" });
      mountErrorEls.set(mount.id, errEl);

      new Setting(card)
        .setName("Local folder prefix")
        .setDesc("Vault-relative path without leading/trailing slashes (e.g. spaces/family).")
        .addText((t) =>
          t
            .setPlaceholder("spaces/family")
            .setValue(mount.localPrefix)
            .onChange(async (v) => {
              mount.localPrefix = normalizeMountPrefix(v);
              this.plugin.engine.clearTargetMeta(mount.id);
              await this.plugin.saveSettings();
              refreshAllMountValidation();
            })
        );

      new Setting(card)
        .setName("Remote Vault ID")
        .setDesc("Server vault ID configured in mdrelay.json (e.g. space-family).")
        .addText((t) =>
          t
            .setPlaceholder("space-family")
            .setValue(mount.vaultId)
            .onChange(async (v) => {
              mount.vaultId = v.trim();
              this.plugin.engine.clearTargetMeta(mount.id);
              await this.plugin.saveSettings();
              refreshAllMountValidation();
            })
        );

      let mountTokenDraft = "";
      new Setting(card)
        .setName("Quick setup token override (optional)")
        .setDesc(
          "Paste an mdrelay:// token to override server URL, vault ID, actor ID, and key for this mount."
        )
        .addText((t) =>
          t.setPlaceholder("mdrelay://...").onChange((v) => {
            mountTokenDraft = v;
          })
        )
        .addButton((btn) =>
          btn.setButtonText("Apply").onClick(async () => {
            try {
              this.plugin.applyMountSetupToken(mount, mountTokenDraft);
              await this.plugin.saveSettings();
              new Notice(`Mount configured for vault ${mount.vaultId} as ${mount.actorId}`);
              this.display();
            } catch (err) {
              new Notice(`Invalid setup token: ${(err as Error).message}`);
            }
          })
        );

      const hasOverrides = Boolean(mount.serverUrl || mount.actorId || mount.privateKey);
      const details = card.createEl("details", { cls: "mdrelay-mount-overrides" });
      if (hasOverrides) {
        details.open = true;
      }
      details.createEl("summary", {
        text: hasOverrides
          ? "Connection overrides (active)"
          : "Connection overrides (optional — defaults to main connection)",
      });

      new Setting(details)
        .setName("Server URL override")
        .setDesc("Leave empty to use the main Server URL.")
        .addText((t) =>
          t
            .setPlaceholder(this.plugin.settings.serverUrl || "https://mdrelay.example.com")
            .setValue(mount.serverUrl ?? "")
            .onChange(async (v) => {
              const clean = v.trim().replace(/\/+$/, "");
              mount.serverUrl = clean || undefined;
              await this.plugin.saveSettings();
              refreshAllMountValidation();
            })
        );

      new Setting(details)
        .setName("Actor ID override")
        .setDesc("Leave empty to use the main Actor ID.")
        .addText((t) =>
          t
            .setPlaceholder(this.plugin.settings.actorId || "iphone")
            .setValue(mount.actorId ?? "")
            .onChange(async (v) => {
              const clean = v.trim();
              mount.actorId = clean || undefined;
              await this.plugin.saveSettings();
              refreshAllMountValidation();
            })
        );

      new Setting(details)
        .setName("Ed25519 private key override")
        .setDesc("Leave empty to use the main Ed25519 private key.")
        .addText((t) => {
          t.inputEl.type = "password";
          t.setPlaceholder("Using main private key")
            .setValue(mount.privateKey ?? "")
            .onChange(async (v) => {
              const clean = v.trim();
              mount.privateKey = clean || undefined;
              await this.plugin.saveSettings();
              refreshAllMountValidation();
            });
        });

      if (hasOverrides) {
        new Setting(details)
          .setName("Reset overrides")
          .setDesc("Clear server URL, actor ID, and private key overrides to inherit main settings.")
          .addButton((btn) =>
            btn.setButtonText("Clear overrides").onClick(async () => {
              mount.serverUrl = undefined;
              mount.actorId = undefined;
              mount.privateKey = undefined;
              await this.plugin.saveSettings();
              this.display();
            })
          );
      }
    }

    refreshAllMountValidation();

    new Setting(containerEl).setName("Sync behavior").setHeading();

    new Setting(containerEl)
      .setName("Sync Obsidian settings")
      .setDesc(
        "Syncs .obsidian JSON settings, themes, and snippets (skips workspace files and private keys)."
      )
      .addToggle((t) =>
        t.setValue(this.plugin.settings.syncConfig).onChange(async (v) => {
          this.plugin.settings.syncConfig = v;
          await this.plugin.saveSettings();
        })
      );

    new Setting(containerEl)
      .setName("Sync installed community plugins")
      .setDesc(
        "Syncs other plugins in .obsidian/plugins/ (excludes mdrelay and competing sync plugins)."
      )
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
