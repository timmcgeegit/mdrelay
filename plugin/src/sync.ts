import { App, Notice, requestUrl } from "obsidian";
import { base64ToBytes, sha256Hex, signRequestHeaders } from "./crypto";
import {
  DEFAULT_SETTINGS,
  MDRelayMount,
  MDRelaySettings,
  ResolvedSyncTarget,
  SyncConnection,
  isConnectionConfigured,
  isPathExcludedByMounts,
  isPathInPrefix,
  localToMountRemotePath,
  mountRemoteToLocalPath,
  normalizeMountPrefix,
  normalizeRelPath,
  prefixesOverlap,
  pruneEmptyParentDirs,
  resolveMountConnection,
  resolveRootConnection,
  resolveSyncTarget,
  shouldSyncMountRemotePath,
  shouldSyncPath,
  shouldSyncRootPath,
  validateMountPrefix,
  validateMounts,
} from "./paths";

export {
  DEFAULT_SETTINGS,
  isConnectionConfigured,
  isPathExcludedByMounts,
  isPathInPrefix,
  localToMountRemotePath,
  mountRemoteToLocalPath,
  normalizeMountPrefix,
  normalizeRelPath,
  prefixesOverlap,
  pruneEmptyParentDirs,
  resolveMountConnection,
  resolveRootConnection,
  resolveSyncTarget,
  shouldSyncMountRemotePath,
  shouldSyncPath,
  shouldSyncRootPath,
  validateMountPrefix,
  validateMounts,
};
export type { MDRelayMount, MDRelaySettings, ResolvedSyncTarget, SyncConnection };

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

interface SyncTargetContext {
  targetId: string;
  label: string;
  localPrefix: string;
  connection: SyncConnection;
  syncedHashes: Record<string, string>;
}

export class MDRelaySyncEngine {
  public remoteMeta: Map<string, RemoteFileMeta> = new Map();
  private remoteMetaByTarget: Map<string, Map<string, RemoteFileMeta>> = new Map();
  public syncing = false;
  public suppressLocalEvents = false;
  public lastSyncedAt: number | null = null;
  public lastOffline = false;

  constructor(
    private app: App,
    private getSettings: () => MDRelaySettings,
    private saveSettings: () => Promise<void>
  ) {}

  public hasConfiguredTarget(settings?: MDRelaySettings): boolean {
    const s = settings ?? this.getSettings();
    if (isConnectionConfigured(resolveRootConnection(s))) {
      return true;
    }
    const mounts = s.mounts ?? [];
    for (const m of mounts) {
      if (!m.enabled) continue;
      if (isConnectionConfigured(resolveMountConnection(m, s))) {
        return true;
      }
    }
    return false;
  }

  public clearTargetMeta(targetId: string): void {
    if (this.remoteMetaByTarget.delete(targetId)) {
      this.rebuildRemoteMeta();
    }
  }

  private rebuildRemoteMeta(): void {
    const combined = new Map<string, RemoteFileMeta>();
    for (const targetMap of this.remoteMetaByTarget.values()) {
      for (const [localPath, meta] of targetMap.entries()) {
        combined.set(localPath, meta);
      }
    }
    this.remoteMeta = combined;
  }

  private setTargetMetaEntry(targetId: string, localPath: string, meta: RemoteFileMeta): void {
    let targetMap = this.remoteMetaByTarget.get(targetId);
    if (!targetMap) {
      targetMap = new Map<string, RemoteFileMeta>();
      this.remoteMetaByTarget.set(targetId, targetMap);
    }
    targetMap.set(localPath, meta);
    this.remoteMeta.set(localPath, meta);
  }

  private deleteTargetMetaEntry(targetId: string, localPath: string): void {
    const targetMap = this.remoteMetaByTarget.get(targetId);
    if (targetMap) {
      targetMap.delete(localPath);
    }
    this.remoteMeta.delete(localPath);
  }

  private fileUri(vaultId: string, relPath: string): string {
    return `/v1/${encodeURIComponent(vaultId)}/file?path=${encodeURIComponent(relPath)}`;
  }

  private async signedRequest(
    conn: SyncConnection,
    method: "GET" | "PUT" | "DELETE",
    reqUri: string,
    body?: Uint8Array,
    ifMatch = ""
  ) {
    const base = conn.serverUrl.replace(/\/+$/, "");
    const payload = body ?? new Uint8Array(0);
    const headers = signRequestHeaders(conn.privateKey, conn.actorId, method, reqUri, payload, ifMatch);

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

  private async removeLocal(relPath: string, stopDir = ""): Promise<void> {
    this.suppressLocalEvents = true;
    try {
      if (await this.app.vault.adapter.exists(relPath)) {
        await this.app.vault.adapter.remove(relPath);
      }
      await pruneEmptyParentDirs(this.app.vault.adapter, relPath, stopDir);
    } finally {
      this.suppressLocalEvents = false;
    }
  }

  private async listLocalFiles(settings: MDRelaySettings): Promise<Map<string, string>> {
    const out = new Map<string, string>();
    const walk = async (dir: string): Promise<void> => {
      const listed = await this.app.vault.adapter.list(dir);
      for (const f of listed.files) {
        const clean = normalizeRelPath(f);
        if (!shouldSyncRootPath(clean, settings)) continue;
        try {
          const buf = await this.app.vault.adapter.readBinary(clean);
          out.set(clean, sha256Hex(new Uint8Array(buf)));
        } catch {
          // Skip transient unreadable files
        }
      }
      for (const sub of listed.folders) {
        const cleanSub = normalizeRelPath(sub);
        if (!cleanSub) continue;
        if (cleanSub === ".git" || cleanSub === ".trash" || cleanSub === ".obsidian/cache") continue;
        if (cleanSub === ".obsidian" && !settings.syncConfig) continue;
        if (cleanSub === ".obsidian/plugins" && !settings.syncPlugins) continue;
        if (isPathExcludedByMounts(cleanSub, settings.mounts)) continue;
        await walk(cleanSub);
      }
    };
    await walk("");
    return out;
  }

  private async listLocalMountFiles(localPrefix: string): Promise<Map<string, string>> {
    const out = new Map<string, string>();
    const cleanPrefix = normalizeMountPrefix(localPrefix);
    if (!cleanPrefix) return out;
    if (!(await this.app.vault.adapter.exists(cleanPrefix))) {
      return out;
    }

    const walk = async (dir: string): Promise<void> => {
      const listed = await this.app.vault.adapter.list(dir);
      for (const f of listed.files) {
        const cleanLocal = normalizeRelPath(f);
        const remotePath = localToMountRemotePath(cleanLocal, cleanPrefix);
        if (!remotePath || !shouldSyncMountRemotePath(remotePath)) continue;
        try {
          const buf = await this.app.vault.adapter.readBinary(cleanLocal);
          out.set(remotePath, sha256Hex(new Uint8Array(buf)));
        } catch {
          // Skip transient unreadable files
        }
      }
      for (const sub of listed.folders) {
        const cleanSub = normalizeRelPath(sub);
        const subRemote = localToMountRemotePath(cleanSub, cleanPrefix);
        if (!subRemote) continue;
        if (
          subRemote === ".git" ||
          subRemote === ".trash" ||
          subRemote === ".obsidian" ||
          subRemote.startsWith(".obsidian/")
        ) {
          continue;
        }
        await walk(cleanSub);
      }
    };

    await walk(cleanPrefix);
    return out;
  }

  public async fetchHistory(localPath: string, limit = 20): Promise<HistoryEntry[]> {
    const s = this.getSettings();
    const target = resolveSyncTarget(localPath, s);
    if (!target) {
      // Check whether this path falls inside an enabled mount with validation errors
      const mounts = s.mounts ?? [];
      const errs = validateMounts(mounts, { enabledOnly: true });
      for (const m of mounts) {
        if (!m.enabled) continue;
        if (validateMountPrefix(m.localPrefix ?? "") === null && isPathInPrefix(localPath, m.localPrefix)) {
          const mountErrs = errs.get(m.id);
          if (mountErrs && mountErrs.length > 0) {
            throw new Error(`Mount '${m.localPrefix}' error: ${mountErrs.join(" ")}`);
          }
        }
      }
      return [];
    }
    if (!isConnectionConfigured(target.connection)) return [];
    const uri = `/v1/${encodeURIComponent(target.connection.vaultId)}/history?path=${encodeURIComponent(
      target.remotePath
    )}&limit=${limit}`;
    const resp = await this.signedRequest(target.connection, "GET", uri);
    if (resp.status !== 200) {
      throw new Error(`History request failed (${resp.status})`);
    }
    return (resp.json?.history as HistoryEntry[]) ?? [];
  }

  private async syncSingleTarget(
    ctx: SyncTargetContext,
    settings: MDRelaySettings,
    summary: SyncSummary
  ): Promise<{ offline: boolean; error?: string }> {
    const { targetId, label, localPrefix, connection: conn, syncedHashes: synced } = ctx;
    const isMount = Boolean(localPrefix);
    const toLocal = (remotePath: string) =>
      isMount ? mountRemoteToLocalPath(remotePath, localPrefix) : remotePath;
    const shouldIncludeRemote = (remotePath: string) =>
      isMount ? shouldSyncMountRemotePath(remotePath) : shouldSyncRootPath(remotePath, settings);

    // 1. Fetch remote manifest
    const mfUri = `/v1/${encodeURIComponent(conn.vaultId)}/manifest`;
    let mfResp;
    try {
      mfResp = await this.signedRequest(conn, "GET", mfUri);
    } catch {
      return { offline: true };
    }
    if (mfResp.status === 0 || mfResp.status >= 502) {
      return { offline: true };
    }
    if (mfResp.status !== 200) {
      return { offline: false, error: `${label}: Server error ${mfResp.status}: ${mfResp.text}` };
    }

    const remoteFiles = (mfResp.json?.files as RemoteFileMeta[]) ?? [];
    const remoteMap = new Map<string, RemoteFileMeta>();
    const targetLocalMeta = new Map<string, RemoteFileMeta>();
    for (const rf of remoteFiles) {
      const cleanRemote = normalizeRelPath(rf.path);
      if (!shouldIncludeRemote(cleanRemote)) continue;
      const localPath = toLocal(cleanRemote);
      remoteMap.set(cleanRemote, { ...rf, path: cleanRemote });
      targetLocalMeta.set(localPath, { ...rf, path: localPath });
    }
    this.remoteMetaByTarget.set(targetId, targetLocalMeta);
    this.rebuildRemoteMeta();

    // 2. Scan local files
    const localMap = isMount
      ? await this.listLocalMountFiles(localPrefix)
      : await this.listLocalFiles(settings);

    const allPaths = new Set<string>([
      ...remoteMap.keys(),
      ...localMap.keys(),
      ...Object.keys(synced),
    ]);

    let targetMutatedRemote = false;

    for (const remotePath of Array.from(allPaths).sort()) {
      if (!shouldIncludeRemote(remotePath)) continue;
      const localPath = toLocal(remotePath);
      const L = localMap.get(remotePath);
      const R = remoteMap.get(remotePath)?.sha256;
      const B = synced[remotePath];

      if (L && R && L === R) {
        synced[remotePath] = L;
        continue;
      }

      if (L && !R) {
        if (B && L === B) {
          // Deleted remotely
          await this.removeLocal(localPath, localPrefix);
          delete synced[remotePath];
          this.deleteTargetMetaEntry(targetId, localPath);
          summary.deletedLocal++;
        } else {
          // New local file (or edited locally after remote delete) -> upload
          const bytes = new Uint8Array(await this.app.vault.adapter.readBinary(localPath));
          const resp = await this.signedRequest(
            conn,
            "PUT",
            this.fileUri(conn.vaultId, remotePath),
            bytes,
            ""
          );
          if (resp.status === 200) {
            const res = resp.json as PutResponse;
            synced[remotePath] = res.sha256 ?? L;
            summary.uploaded++;
            targetMutatedRemote = true;
          }
        }
        continue;
      }

      if (!L && R) {
        if (B && R === B) {
          // Deleted locally -> delete remotely
          const resp = await this.signedRequest(
            conn,
            "DELETE",
            this.fileUri(conn.vaultId, remotePath),
            undefined,
            B
          );
          if (resp.status === 200) {
            delete synced[remotePath];
            this.deleteTargetMetaEntry(targetId, localPath);
            summary.deletedRemote++;
          } else if (resp.status === 409) {
            // Remote changed since B -> download instead of losing remote edit
            const dl = await this.signedRequest(
              conn,
              "GET",
              this.fileUri(conn.vaultId, remotePath)
            );
            if (dl.status === 200) {
              const bytes = new Uint8Array(dl.arrayBuffer);
              await this.writeLocalBinary(localPath, bytes);
              synced[remotePath] = sha256Hex(bytes);
              summary.downloaded++;
            }
          }
        } else {
          // New remote file -> download
          const dl = await this.signedRequest(
            conn,
            "GET",
            this.fileUri(conn.vaultId, remotePath)
          );
          if (dl.status === 200) {
            const bytes = new Uint8Array(dl.arrayBuffer);
            await this.writeLocalBinary(localPath, bytes);
            synced[remotePath] = sha256Hex(bytes);
            summary.downloaded++;
          }
        }
        continue;
      }

      if (L && R && L !== R) {
        if (B && L === B) {
          // Only remote changed -> download
          const dl = await this.signedRequest(
            conn,
            "GET",
            this.fileUri(conn.vaultId, remotePath)
          );
          if (dl.status === 200) {
            const bytes = new Uint8Array(dl.arrayBuffer);
            await this.writeLocalBinary(localPath, bytes);
            synced[remotePath] = sha256Hex(bytes);
            summary.downloaded++;
          }
        } else {
          // Local changed (or both changed, or first-time different files) -> PUT with If-Match
          const bytes = new Uint8Array(await this.app.vault.adapter.readBinary(localPath));
          const ifMatch = B ?? "initial-sync-mismatch";
          const resp = await this.signedRequest(
            conn,
            "PUT",
            this.fileUri(conn.vaultId, remotePath),
            bytes,
            ifMatch
          );
          if (resp.status === 200) {
            const res = resp.json as PutResponse;
            if (res.merged && res.contentBase64) {
              const mergedBytes = base64ToBytes(res.contentBase64);
              await this.writeLocalBinary(localPath, mergedBytes);
              synced[remotePath] = res.sha256 ?? sha256Hex(mergedBytes);
              summary.merged++;
            } else {
              synced[remotePath] = res.sha256 ?? L;
              summary.uploaded++;
            }
            targetMutatedRemote = true;
          } else if (resp.status === 409) {
            const res = resp.json as PutResponse;
            if (res.serverContentBase64) {
              const serverBytes = base64ToBytes(res.serverContentBase64);
              await this.writeLocalBinary(localPath, serverBytes);
              synced[remotePath] = res.serverSha256 ?? sha256Hex(serverBytes);
            }
            if (res.conflictPath) {
              const localConflictPath = toLocal(res.conflictPath);
              await this.writeLocalBinary(localConflictPath, bytes);
              synced[res.conflictPath] = L;
              summary.conflicts.push(localConflictPath);
              new Notice(`mdrelay conflict saved: ${localConflictPath}`, 8000);
            }
            targetMutatedRemote = true;
          }
        }
        continue;
      }

      if (!L && !R && B) {
        delete synced[remotePath];
      }
    }

    // Refresh manifest metadata after pushes so status bar shows updated lastActor
    if (targetMutatedRemote) {
      try {
        const mf2 = await this.signedRequest(conn, "GET", mfUri);
        if (mf2.status === 200) {
          const rf2 = (mf2.json?.files as RemoteFileMeta[]) ?? [];
          const m2 = new Map<string, RemoteFileMeta>();
          for (const rf of rf2) {
            const cleanRemote = normalizeRelPath(rf.path);
            if (!shouldIncludeRemote(cleanRemote)) continue;
            const localPath = toLocal(cleanRemote);
            m2.set(localPath, { ...rf, path: localPath });
          }
          this.remoteMetaByTarget.set(targetId, m2);
          this.rebuildRemoteMeta();
        }
      } catch {
        // Non-fatal metadata refresh error
      }
    }

    return { offline: false };
  }

  public async syncPaths(ops: { upserts: string[]; deletes: string[] }): Promise<SyncSummary> {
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
    if (!this.hasConfiguredTarget(s)) {
      summary.error = "Not configured";
      return summary;
    }
    if (this.syncing) return summary;
    this.syncing = true;

    let anyChanged = false;
    let attempted = 0;
    let offlineCount = 0;
    const errors: string[] = [];

    try {
      // Push upserts first so cross-boundary renames write to destination before deleting from source
      for (const rawPath of ops.upserts) {
        const target = resolveSyncTarget(rawPath, s);
        if (!target || !isConnectionConfigured(target.connection)) continue;

        const { localPath, remotePath, connection: conn, targetId, localPrefix } = target;
        if (!(await this.app.vault.adapter.exists(localPath))) continue;

        const synced = target.kind === "mount" ? (target.mount.syncedHashes ??= {}) : s.syncedHashes;
        let bytes: Uint8Array;
        try {
          bytes = new Uint8Array(await this.app.vault.adapter.readBinary(localPath));
        } catch {
          continue;
        }
        const L = sha256Hex(bytes);
        const B = synced[remotePath];
        if (B && L === B) continue;

        attempted++;
        const ifMatch = B ?? "initial-sync-mismatch";
        let resp;
        try {
          resp = await this.signedRequest(
            conn,
            "PUT",
            this.fileUri(conn.vaultId, remotePath),
            bytes,
            ifMatch
          );
        } catch {
          offlineCount++;
          continue;
        }
        if (resp.status === 0 || resp.status >= 502) {
          offlineCount++;
          continue;
        }
        if (resp.status === 200) {
          const res = resp.json as PutResponse;
          if (res.merged && res.contentBase64) {
            const mergedBytes = base64ToBytes(res.contentBase64);
            await this.writeLocalBinary(localPath, mergedBytes);
            const mergedSha = res.sha256 ?? sha256Hex(mergedBytes);
            synced[remotePath] = mergedSha;
            this.setTargetMetaEntry(targetId, localPath, {
              path: localPath,
              sha256: mergedSha,
              size: mergedBytes.length,
              mtime: Math.floor(Date.now() / 1000),
              lastActor: conn.actorId,
              lastCommitAt: new Date().toISOString(),
            });
            summary.merged++;
          } else {
            const finalSha = res.sha256 ?? L;
            synced[remotePath] = finalSha;
            this.setTargetMetaEntry(targetId, localPath, {
              path: localPath,
              sha256: finalSha,
              size: bytes.length,
              mtime: Math.floor(Date.now() / 1000),
              lastActor: conn.actorId,
              lastCommitAt: new Date().toISOString(),
            });
            summary.uploaded++;
          }
          anyChanged = true;
        } else if (resp.status === 409) {
          const res = resp.json as PutResponse;
          if (res.serverContentBase64) {
            const serverBytes = base64ToBytes(res.serverContentBase64);
            await this.writeLocalBinary(localPath, serverBytes);
            synced[remotePath] = res.serverSha256 ?? sha256Hex(serverBytes);
          }
          if (res.conflictPath) {
            const localConflictPath = localPrefix
              ? mountRemoteToLocalPath(res.conflictPath, localPrefix)
              : res.conflictPath;
            await this.writeLocalBinary(localConflictPath, bytes);
            synced[res.conflictPath] = L;
            summary.conflicts.push(localConflictPath);
            new Notice(`mdrelay conflict saved: ${localConflictPath}`, 8000);
          }
          anyChanged = true;
        } else {
          errors.push(`${conn.vaultId}/${remotePath}: Server error ${resp.status}`);
        }
      }

      for (const rawPath of ops.deletes) {
        const target = resolveSyncTarget(rawPath, s);
        if (!target || !isConnectionConfigured(target.connection)) continue;

        const { localPath, remotePath, connection: conn, targetId } = target;
        if (await this.app.vault.adapter.exists(localPath)) continue;

        const synced = target.kind === "mount" ? (target.mount.syncedHashes ??= {}) : s.syncedHashes;
        const B = synced[remotePath];
        if (!B) continue;

        attempted++;
        let resp;
        try {
          resp = await this.signedRequest(
            conn,
            "DELETE",
            this.fileUri(conn.vaultId, remotePath),
            undefined,
            B
          );
        } catch {
          offlineCount++;
          continue;
        }
        if (resp.status === 0 || resp.status >= 502) {
          offlineCount++;
          continue;
        }
        if (resp.status === 200) {
          delete synced[remotePath];
          this.deleteTargetMetaEntry(targetId, localPath);
          summary.deletedRemote++;
          anyChanged = true;
        } else if (resp.status === 409) {
          const dl = await this.signedRequest(
            conn,
            "GET",
            this.fileUri(conn.vaultId, remotePath)
          );
          if (dl.status === 200) {
            const bytes = new Uint8Array(dl.arrayBuffer);
            await this.writeLocalBinary(localPath, bytes);
            synced[remotePath] = sha256Hex(bytes);
            summary.downloaded++;
            anyChanged = true;
          }
        } else {
          errors.push(`${conn.vaultId}/${remotePath}: Delete failed (${resp.status})`);
        }
      }

      if (attempted > 0 && offlineCount === attempted) {
        this.lastOffline = true;
        summary.offline = true;
      } else if (attempted > offlineCount) {
        this.lastOffline = false;
        this.lastSyncedAt = Date.now();
      }
      if (anyChanged) {
        await this.saveSettings();
      }
      if (errors.length > 0) {
        summary.error = errors.join(" | ");
      }
      return summary;
    } finally {
      this.syncing = false;
    }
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
    if (!this.hasConfiguredTarget(s)) {
      summary.error = "Not configured";
      return summary;
    }
    if (this.syncing) return summary;
    this.syncing = true;

    try {
      const mounts = s.mounts ?? [];
      const activeIds = new Set<string>(["root"]);
      for (const m of mounts) {
        if (m.enabled) activeIds.add(m.id);
      }
      let metaRemoved = false;
      for (const existingId of Array.from(this.remoteMetaByTarget.keys())) {
        if (!activeIds.has(existingId)) {
          this.remoteMetaByTarget.delete(existingId);
          metaRemoved = true;
        }
      }
      if (metaRemoved) {
        this.rebuildRemoteMeta();
      }

      const mountErrors = validateMounts(mounts, { enabledOnly: true });
      const errors: string[] = [];
      let attempted = 0;
      let offlineCount = 0;
      let succeeded = 0;

      // 1. Sync root vault (if configured)
      const rootConn = resolveRootConnection(s);
      if (isConnectionConfigured(rootConn)) {
        attempted++;
        const res = await this.syncSingleTarget(
          {
            targetId: "root",
            label: rootConn.vaultId || "root",
            localPrefix: "",
            connection: rootConn,
            syncedHashes: s.syncedHashes,
          },
          s,
          summary
        );
        if (res.offline) {
          offlineCount++;
        } else if (res.error) {
          errors.push(res.error);
        } else {
          succeeded++;
        }
      }

      // 2. Sync each enabled mount
      for (const m of mounts) {
        if (!m.enabled) continue;
        const mErrs = mountErrors.get(m.id);
        if (mErrs && mErrs.length > 0) {
          errors.push(`Mount '${m.localPrefix || m.id}': ${mErrs.join(" ")}`);
          continue;
        }
        const conn = resolveMountConnection(m, s);
        if (!isConnectionConfigured(conn)) {
          errors.push(`Mount '${m.localPrefix || m.id}': incomplete connection settings`);
          continue;
        }
        if (!m.syncedHashes) m.syncedHashes = {};
        attempted++;
        const prefix = normalizeMountPrefix(m.localPrefix);
        const res = await this.syncSingleTarget(
          {
            targetId: m.id,
            label: `${prefix} (${conn.vaultId})`,
            localPrefix: prefix,
            connection: conn,
            syncedHashes: m.syncedHashes,
          },
          s,
          summary
        );
        if (res.offline) {
          offlineCount++;
        } else if (res.error) {
          errors.push(res.error);
        } else {
          succeeded++;
        }
      }

      if (attempted > 0 && offlineCount === attempted) {
        this.lastOffline = true;
        summary.offline = true;
        return summary;
      }

      if (succeeded > 0) {
        this.lastOffline = false;
        this.lastSyncedAt = Date.now();
        await this.saveSettings();
      }
      if (errors.length > 0) {
        summary.error = errors.join(" | ");
      }
      return summary;
    } finally {
      this.syncing = false;
    }
  }
}
