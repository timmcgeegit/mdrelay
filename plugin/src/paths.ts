export interface MDRelayMount {
  id: string;
  vaultId: string;
  localPrefix: string;
  enabled: boolean;
  serverUrl?: string;
  actorId?: string;
  privateKey?: string;
  syncedHashes: Record<string, string>;
}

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
  mounts?: MDRelayMount[];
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
  mounts: [],
};

export interface SyncConnection {
  serverUrl: string;
  vaultId: string;
  actorId: string;
  privateKey: string;
}

export type ResolvedSyncTarget =
  | {
      kind: "root";
      targetId: "root";
      localPrefix: "";
      localPath: string;
      remotePath: string;
      connection: SyncConnection;
    }
  | {
      kind: "mount";
      targetId: string;
      mount: MDRelayMount;
      localPrefix: string;
      localPath: string;
      remotePath: string;
      connection: SyncConnection;
    };

export interface PruneAdapter {
  list(normalizedPath: string): Promise<{ files: string[]; folders: string[] }>;
  rmdir(normalizedPath: string, recursive: boolean): Promise<void>;
}

const ALWAYS_IGNORED_PREFIXES = [".git/", ".trash/", ".obsidian/cache/"];

const ALWAYS_IGNORED_EXACT = new Set([
  ".git",
  ".DS_Store",
  "Thumbs.db",
  ".obsidian/workspace.json",
  ".obsidian/workspace-mobile.json",
  ".obsidian/plugins/mdrelay/data.json",
]);

export function normalizeRelPath(relPath: string): string {
  return relPath
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

export function normalizeMountPrefix(raw: string): string {
  return raw
    .trim()
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

export function validateMountPrefix(raw: string): string | null {
  if (raw.includes("\0")) {
    return "Mount prefix contains an invalid null byte.";
  }
  const normalized = normalizeMountPrefix(raw);
  if (!normalized) {
    return "Local folder prefix is required.";
  }
  const segments = normalized.split("/");
  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      return "Mount prefix cannot contain '.' or '..' segments.";
    }
    if (seg === ".obsidian") {
      return "Mount prefix cannot target .obsidian.";
    }
    if (seg === ".git" || seg === ".trash") {
      return `Mount prefix cannot target ${seg}.`;
    }
  }
  return null;
}

export function prefixesOverlap(a: string, b: string): boolean {
  const na = normalizeMountPrefix(a).toLowerCase();
  const nb = normalizeMountPrefix(b).toLowerCase();
  if (!na || !nb) return false;
  return na === nb || na.startsWith(`${nb}/`) || nb.startsWith(`${na}/`);
}

export function validateMounts(
  mounts: readonly MDRelayMount[],
  opts?: { enabledOnly?: boolean }
): Map<string, string[]> {
  const enabledOnly = opts?.enabledOnly ?? false;
  const errors = new Map<string, string[]>();
  const addErr = (id: string, msg: string) => {
    const list = errors.get(id) ?? [];
    if (!list.includes(msg)) {
      list.push(msg);
      errors.set(id, list);
    }
  };

  const candidates = enabledOnly ? mounts.filter((m) => m.enabled) : [...mounts];
  const validPrefixes: Array<{ mount: MDRelayMount; prefix: string }> = [];

  for (const m of candidates) {
    const prefixErr = validateMountPrefix(m.localPrefix ?? "");
    if (prefixErr) {
      addErr(m.id, prefixErr);
    } else {
      validPrefixes.push({ mount: m, prefix: normalizeMountPrefix(m.localPrefix) });
    }
    if (!m.vaultId || !m.vaultId.trim()) {
      addErr(m.id, "Remote Vault ID is required.");
    }
  }

  for (let i = 0; i < validPrefixes.length; i++) {
    for (let j = i + 1; j < validPrefixes.length; j++) {
      const a = validPrefixes[i];
      const b = validPrefixes[j];
      if (prefixesOverlap(a.prefix, b.prefix)) {
        addErr(a.mount.id, `Mount prefix '${a.prefix}' overlaps with '${b.prefix}'.`);
        addErr(b.mount.id, `Mount prefix '${b.prefix}' overlaps with '${a.prefix}'.`);
      }
    }
  }

  return errors;
}

export function isPathInPrefix(relPath: string, prefix: string): boolean {
  const p = normalizeRelPath(relPath);
  const pre = normalizeMountPrefix(prefix);
  if (!p || !pre) return false;
  return p === pre || p.startsWith(`${pre}/`);
}

export function isPathExcludedByMounts(
  relPath: string,
  mounts?: readonly MDRelayMount[]
): boolean {
  if (!mounts || mounts.length === 0) return false;
  for (const m of mounts) {
    if (!m.enabled) continue;
    if (validateMountPrefix(m.localPrefix ?? "") !== null) continue;
    if (isPathInPrefix(relPath, m.localPrefix)) {
      return true;
    }
  }
  return false;
}

export function localToMountRemotePath(localPath: string, localPrefix: string): string | null {
  const p = normalizeRelPath(localPath);
  const pre = normalizeMountPrefix(localPrefix);
  if (!p || !pre) return null;
  if (!p.startsWith(`${pre}/`)) return null;
  const rel = p.slice(pre.length + 1);
  return rel || null;
}

export function mountRemoteToLocalPath(remotePath: string, localPrefix: string): string {
  const rel = normalizeRelPath(remotePath);
  const pre = normalizeMountPrefix(localPrefix);
  if (!pre) return rel;
  if (!rel) return pre;
  return `${pre}/${rel}`;
}

export function shouldSyncRootPath(relPath: string, settings: MDRelaySettings): boolean {
  const p = normalizeRelPath(relPath);
  if (!p) return false;
  if (isPathExcludedByMounts(p, settings.mounts)) return false;
  if (ALWAYS_IGNORED_EXACT.has(p)) return false;
  if (p.endsWith("/.DS_Store") || p.endsWith("/Thumbs.db")) return false;
  for (const pre of ALWAYS_IGNORED_PREFIXES) {
    if (p.startsWith(pre)) return false;
  }
  if (p === ".obsidian" || p.startsWith(".obsidian/")) {
    if (!settings.syncConfig) return false;
    if (p === ".obsidian/plugins" || p.startsWith(".obsidian/plugins/")) {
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

export function shouldSyncPath(relPath: string, settings: MDRelaySettings): boolean {
  return shouldSyncRootPath(relPath, settings);
}

export function shouldSyncMountRemotePath(remoteRelPath: string): boolean {
  const p = normalizeRelPath(remoteRelPath);
  if (!p) return false;
  if (p.includes("\0")) return false;
  const segs = p.split("/");
  for (const seg of segs) {
    if (seg === "." || seg === ".." || seg === ".git" || seg === ".trash") {
      return false;
    }
  }
  // Mounts NEVER sync .obsidian/ config or plugins
  if (p === ".obsidian" || p.startsWith(".obsidian/") || segs.includes(".obsidian")) {
    return false;
  }
  if (ALWAYS_IGNORED_EXACT.has(p)) return false;
  if (p.endsWith("/.DS_Store") || p.endsWith("/Thumbs.db")) return false;
  for (const pre of ALWAYS_IGNORED_PREFIXES) {
    if (p.startsWith(pre)) return false;
  }
  return true;
}

export function resolveRootConnection(settings: MDRelaySettings): SyncConnection {
  return {
    serverUrl: (settings.serverUrl ?? "").trim().replace(/\/+$/, ""),
    vaultId: (settings.vaultId ?? "").trim(),
    actorId: (settings.actorId ?? "").trim(),
    privateKey: (settings.privateKey ?? "").trim(),
  };
}

export function resolveMountConnection(
  mount: MDRelayMount,
  settings: MDRelaySettings
): SyncConnection {
  return {
    serverUrl: ((mount.serverUrl ?? "").trim() || (settings.serverUrl ?? "").trim()).replace(
      /\/+$/,
      ""
    ),
    vaultId: (mount.vaultId ?? "").trim(),
    actorId: (mount.actorId ?? "").trim() || (settings.actorId ?? "").trim(),
    privateKey: (mount.privateKey ?? "").trim() || (settings.privateKey ?? "").trim(),
  };
}

export function isConnectionConfigured(conn: SyncConnection): boolean {
  return Boolean(conn.serverUrl && conn.vaultId && conn.actorId && conn.privateKey);
}

export function resolveSyncTarget(
  localPath: string,
  settings: MDRelaySettings
): ResolvedSyncTarget | null {
  const cleanLocal = normalizeRelPath(localPath);
  if (!cleanLocal) return null;

  const mounts = settings.mounts ?? [];
  const enabledErrors = validateMounts(mounts, { enabledOnly: true });

  for (const m of mounts) {
    if (!m.enabled) continue;
    if (validateMountPrefix(m.localPrefix ?? "") !== null) continue;
    const prefix = normalizeMountPrefix(m.localPrefix);
    if (!isPathInPrefix(cleanLocal, prefix)) continue;

    // Path belongs to this mount prefix, so never fall back to root even if invalid/overlapping.
    if (enabledErrors.has(m.id)) {
      return null;
    }
    const remotePath = localToMountRemotePath(cleanLocal, prefix);
    if (!remotePath || !shouldSyncMountRemotePath(remotePath)) {
      return null;
    }
    return {
      kind: "mount",
      targetId: m.id,
      mount: m,
      localPrefix: prefix,
      localPath: cleanLocal,
      remotePath,
      connection: resolveMountConnection(m, settings),
    };
  }

  if (!shouldSyncRootPath(cleanLocal, settings)) {
    return null;
  }
  return {
    kind: "root",
    targetId: "root",
    localPrefix: "",
    localPath: cleanLocal,
    remotePath: cleanLocal,
    connection: resolveRootConnection(settings),
  };
}

/**
 * Walks up parent directories of `relPath` and removes any that are completely empty.
 * Stops before the vault root, before `stopDir` (e.g. a mount's localPrefix), and never
 * touches `.obsidian` or any of its ancestors.
 */
export async function pruneEmptyParentDirs(
  adapter: PruneAdapter,
  relPath: string,
  stopDir = ""
): Promise<string[]> {
  const removed: string[] = [];
  const cleanPath = normalizeRelPath(relPath);
  const cleanStop = normalizeMountPrefix(stopDir);
  const lastSlash = cleanPath.lastIndexOf("/");
  if (lastSlash <= 0) return removed;

  let cur = cleanPath.slice(0, lastSlash);
  while (cur) {
    if (cleanStop) {
      if (cur === cleanStop || !cur.startsWith(`${cleanStop}/`)) {
        break;
      }
    }
    if (cur === ".obsidian" || cur.startsWith(".obsidian/") || cur.split("/").includes(".obsidian")) {
      break;
    }

    let listed: { files: string[]; folders: string[] };
    try {
      listed = await adapter.list(cur);
    } catch {
      break;
    }
    if (listed.files.length > 0 || listed.folders.length > 0) {
      break;
    }

    try {
      await adapter.rmdir(cur, false);
      removed.push(cur);
    } catch {
      break;
    }

    const slash = cur.lastIndexOf("/");
    if (slash <= 0) break;
    cur = cur.slice(0, slash);
  }

  return removed;
}
