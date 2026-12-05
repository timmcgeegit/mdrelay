import { App, Notice, requestUrl } from "obsidian";
import { base64ToBytes, sha256Hex, signRequestHeaders } from "./crypto";

export interface MDRelaySettings {
  serverUrl: string;
  vaultId: string;
  actorId: string;
  privateKey: string;
  syncConfig: boolean;
  syncPlugins: boolean;
  autoSyncOnSave: boolean;
  pollIntervalSec: number;
  syncedHashes: Record<string, string>;
}

export const DEFAULT_SETTINGS: MDRelaySettings = {
  serverUrl: "",
  vaultId: "vault",
  actorId: "",
  privateKey: "",
  syncConfig: true,
  syncPlugins: false,
  autoSyncOnSave: true,
  pollIntervalSec: 60,
  syncedHashes: {},
};

export interface RemoteFileMeta {
  path: string;
  sha256: string;
  size: number;
  mtime: number;
  lastActor?: string;
  lastCommitAt?: string;
}

export interface HistoryEntry {
  commit: string;
  actor: string;
  author: string;
  email: string;
  date: string;
  subject: string;
  signed: boolean;
  pubKey?: string;
  signature?: string;
}

export interface SyncSummary {
  uploaded: number;
  downloaded: number;
  deletedLocal: number;
  deletedRemote: number;
  merged: number;
  conflicts: string[];
  offline: boolean;
  error?: string;
}

interface PutResponse {
  status: string;
  path: string;
  sha256?: string;
  merged?: boolean;
  contentBase64?: string;
  conflictPath?: string;
  serverSha256?: string;
  serverContentBase64?: string;
}

const ALWAYS_IGNORED_PREFIXES = [
  ".git/",
  ".trash/",
  ".obsidian/cache/",
];

const ALWAYS_IGNORED_EXACT = new Set([
  ".git",
  ".DS_Store",
  "Thumbs.db",
  ".obsidian/workspace.json",
  ".obsidian/workspace-mobile.json",
  ".obsidian/plugins/mdrelay/data.json",
]);

export function shouldSyncPath(relPath: string, settings: MDRelaySettings): boolean {
  const p = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  if (!p) return false;
  if (ALWAYS_IGNORED_EXACT.has(p)) return false;
  if (p.endsWith("/.DS_Store") || p.endsWith("/Thumbs.db")) return false;
  for (const pre of ALWAYS_IGNORED_PREFIXES) {
    if (p.startsWith(pre)) return false;
  }
  if (p.startsWith(".obsidian/")) {
    if (!settings.syncConfig) return false;
    if (p.startsWith(".obsidian/plugins/")) {
      if (!settings.syncPlugins) return false;
      // Never sync competing sync plugins or our own private key state
      if (
        p.startsWith(".obsidian/plugins/mdrelay/") ||
        p.startsWith(".obsidian/plugins/obsidian-livesync/") ||
        p.startsWith(".obsidian/plugins/obsidian-git/")
      ) {
        return false;
      }
    }
  }
  return true;
}

export class MDRelaySyncEngine {
  public remoteMeta: Map<string, RemoteFileMeta> = new Map();
  public syncing = false;
  public suppressLocalEvents = false;
  public lastSyncedAt: number | null = null;
  public lastOffline = false;

  constructor(
    private app: App,
    private getSettings: () => MDRelaySettings,
    private saveSettings: () => Promise<void>
  ) {}

  private isConfigured(s: MDRelaySettings): boolean {
    return Boolean(s.serverUrl && s.vaultId && s.actorId && s.privateKey);
  }

  private fileUri(vaultId: string, relPath: string): string {
    return `/v1/${encodeURIComponent(vaultId)}/file?path=${encodeURIComponent(relPath)}`;
  }

  private async signedRequest(
    method: "GET" | "PUT" | "DELETE",
    reqUri: string,
    body?: Uint8Array,
    ifMatch = ""
  ) {
    const s = this.getSettings();
    const base = s.serverUrl.replace(/\/+$/, "");
    const payload = body ?? new Uint8Array(0);
    const headers = signRequestHeaders(s.privateKey, s.actorId, method, reqUri, payload, ifMatch);

    const opts: Parameters<typeof requestUrl>[0] = {
      url: base + reqUri,
      method,
      headers,
      throw: false,
    };
    if (method === "PUT") {
      opts.body = new Uint8Array(payload).buffer;
      opts.contentType = "application/octet-stream";
    }
    return await requestUrl(opts);
  }

  private async ensureParentDir(relPath: string): Promise<void> {
    const idx = relPath.lastIndexOf("/");
    if (idx <= 0) return;
    const dir = relPath.slice(0, idx);
    const parts = dir.split("/");
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      if (!(await this.app.vault.adapter.exists(cur))) {
        await this.app.vault.adapter.mkdir(cur);
      }
    }
  }

  private async writeLocalBinary(relPath: string, bytes: Uint8Array): Promise<void> {
    this.suppressLocalEvents = true;
    try {
      await this.ensureParentDir(relPath);
      const ab = new Uint8Array(bytes).buffer;
      await this.app.vault.adapter.writeBinary(relPath, ab);
    } finally {
      this.suppressLocalEvents = false;
    }
  }

  private async removeLocal(relPath: string): Promise<void> {
    this.suppressLocalEvents = true;
    try {
      if (await this.app.vault.adapter.exists(relPath)) {
        await this.app.vault.adapter.remove(relPath);
      }
    } finally {
      this.suppressLocalEvents = false;
    }
  }

  private async listLocalFiles(settings: MDRelaySettings): Promise<Map<string, string>> {
    const out = new Map<string, string>();
    const walk = async (dir: string): Promise<void> => {
      const listed = await this.app.vault.adapter.list(dir);
      for (const f of listed.files) {
        const clean = f.replace(/^\/+/, "");
        if (!shouldSyncPath(clean, settings)) continue;
        try {
          const buf = await this.app.vault.adapter.readBinary(clean);
          out.set(clean, sha256Hex(new Uint8Array(buf)));
        } catch {
          // Skip transient unreadable files
        }
      }
      for (const sub of listed.folders) {
        const cleanSub = sub.replace(/^\/+/, "");
        if (cleanSub === ".git" || cleanSub === ".trash" || cleanSub === ".obsidian/cache") continue;
        if (cleanSub === ".obsidian" && !settings.syncConfig) continue;
        if (cleanSub === ".obsidian/plugins" && !settings.syncPlugins) continue;
        await walk(cleanSub);
      }
    };
    await walk("");
    return out;
  }

  public async fetchHistory(relPath: string, limit = 20): Promise<HistoryEntry[]> {
    const s = this.getSettings();
    if (!this.isConfigured(s)) return [];
    const uri = `/v1/${encodeURIComponent(s.vaultId)}/history?path=${encodeURIComponent(relPath)}&limit=${limit}`;
    const resp = await this.signedRequest("GET", uri);
    if (resp.status !== 200) {
      throw new Error(`History request failed (${resp.status})`);
    }
    return (resp.json?.history as HistoryEntry[]) ?? [];
  }

  public async syncNow(): Promise<SyncSummary> {
    const summary: SyncSummary = {
      uploaded: 0,
      downloaded: 0,
      deletedLocal: 0,
      deletedRemote: 0,
      merged: 0,
      conflicts: [],
      offline: false,
    };

    const s = this.getSettings();
    if (!this.isConfigured(s)) {
      summary.error = "Not configured";
      return summary;
    }
    if (this.syncing) return summary;
    this.syncing = true;

    try {
      // 1. Fetch remote manifest
      const mfUri = `/v1/${encodeURIComponent(s.vaultId)}/manifest`;
      let mfResp;
      try {
        mfResp = await this.signedRequest("GET", mfUri);
      } catch {
        this.lastOffline = true;
        summary.offline = true;
        return summary;
      }
      if (mfResp.status === 0 || mfResp.status >= 502) {
        this.lastOffline = true;
        summary.offline = true;
        return summary;
      }
      if (mfResp.status !== 200) {
        summary.error = `Server error ${mfResp.status}: ${mfResp.text}`;
        return summary;
      }

      this.lastOffline = false;
      const remoteFiles = (mfResp.json?.files as RemoteFileMeta[]) ?? [];
      const remoteMap = new Map<string, RemoteFileMeta>();
      for (const rf of remoteFiles) {
        if (shouldSyncPath(rf.path, s)) {
          remoteMap.set(rf.path, rf);
        }
      }
      this.remoteMeta = remoteMap;

      // 2. Scan local files
      const localMap = await this.listLocalFiles(s);
      const synced = s.syncedHashes;

      const allPaths = new Set<string>([
        ...remoteMap.keys(),
        ...localMap.keys(),
        ...Object.keys(synced),
      ]);

      for (const p of Array.from(allPaths).sort()) {
        if (!shouldSyncPath(p, s)) continue;
        const L = localMap.get(p);
        const R = remoteMap.get(p)?.sha256;
        const B = synced[p];

        if (L && R && L === R) {
          synced[p] = L;
          continue;
        }

        if (L && !R) {
          if (B && L === B) {
            // Deleted remotely
            await this.removeLocal(p);
            delete synced[p];
            summary.deletedLocal++;
          } else {
            // New local file (or edited locally after remote delete) -> upload
            const bytes = new Uint8Array(await this.app.vault.adapter.readBinary(p));
            const resp = await this.signedRequest("PUT", this.fileUri(s.vaultId, p), bytes, "");
            if (resp.status === 200) {
              const res = resp.json as PutResponse;
              synced[p] = res.sha256 ?? L;
              summary.uploaded++;
            }
          }
          continue;
        }

        if (!L && R) {
          if (B && R === B) {
            // Deleted locally -> delete remotely
            const resp = await this.signedRequest("DELETE", this.fileUri(s.vaultId, p), undefined, B);
            if (resp.status === 200) {
              delete synced[p];
              summary.deletedRemote++;
            } else if (resp.status === 409) {
              // Remote changed since B -> download instead of losing remote edit
              const dl = await this.signedRequest("GET", this.fileUri(s.vaultId, p));
              if (dl.status === 200) {
                const bytes = new Uint8Array(dl.arrayBuffer);
                await this.writeLocalBinary(p, bytes);
                synced[p] = sha256Hex(bytes);
                summary.downloaded++;
              }
            }
          } else {
            // New remote file -> download
            const dl = await this.signedRequest("GET", this.fileUri(s.vaultId, p));
            if (dl.status === 200) {
              const bytes = new Uint8Array(dl.arrayBuffer);
              await this.writeLocalBinary(p, bytes);
              synced[p] = sha256Hex(bytes);
              summary.downloaded++;
            }
          }
          continue;
        }

        if (L && R && L !== R) {
          if (B && L === B) {
            // Only remote changed -> download
            const dl = await this.signedRequest("GET", this.fileUri(s.vaultId, p));
            if (dl.status === 200) {
              const bytes = new Uint8Array(dl.arrayBuffer);
              await this.writeLocalBinary(p, bytes);
              synced[p] = sha256Hex(bytes);
              summary.downloaded++;
            }
          } else {
            // Local changed (or both changed, or first-time different files) -> PUT with If-Match
            const bytes = new Uint8Array(await this.app.vault.adapter.readBinary(p));
            const ifMatch = B ?? "initial-sync-mismatch";
            const resp = await this.signedRequest("PUT", this.fileUri(s.vaultId, p), bytes, ifMatch);
            if (resp.status === 200) {
              const res = resp.json as PutResponse;
              if (res.merged && res.contentBase64) {
                const mergedBytes = base64ToBytes(res.contentBase64);
                await this.writeLocalBinary(p, mergedBytes);
                synced[p] = res.sha256 ?? sha256Hex(mergedBytes);
                summary.merged++;
              } else {
                synced[p] = res.sha256 ?? L;
                summary.uploaded++;
              }
            } else if (resp.status === 409) {
              const res = resp.json as PutResponse;
              if (res.serverContentBase64) {
                const serverBytes = base64ToBytes(res.serverContentBase64);
                await this.writeLocalBinary(p, serverBytes);
                synced[p] = res.serverSha256 ?? sha256Hex(serverBytes);
              }
              if (res.conflictPath) {
                // Also pull conflict copy locally so user sees both versions immediately
                await this.writeLocalBinary(res.conflictPath, bytes);
                synced[res.conflictPath] = L;
                summary.conflicts.push(res.conflictPath);
                new Notice(`mdrelay conflict saved: ${res.conflictPath}`, 8000);
              }
            }
          }
          continue;
        }

        if (!L && !R && B) {
          delete synced[p];
        }
      }

      // Refresh manifest metadata after pushes so status bar shows updated lastActor
      if (summary.uploaded > 0 || summary.merged > 0 || summary.conflicts.length > 0) {
        const mf2 = await this.signedRequest("GET", mfUri);
        if (mf2.status === 200) {
          const rf2 = (mf2.json?.files as RemoteFileMeta[]) ?? [];
          const m2 = new Map<string, RemoteFileMeta>();
          for (const rf of rf2) m2.set(rf.path, rf);
          this.remoteMeta = m2;
        }
      }

      this.lastSyncedAt = Date.now();
      await this.saveSettings();
      return summary;
    } finally {
      this.syncing = false;
    }
  }
}
