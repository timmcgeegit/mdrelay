import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_SETTINGS,
  type MDRelayMount,
  type MDRelaySettings,
  type PruneAdapter,
  isPathExcludedByMounts,
  isPathInPrefix,
  localToMountRemotePath,
  mountRemoteToLocalPath,
  normalizeMountPrefix,
  prefixesOverlap,
  pruneEmptyParentDirs,
  resolveMountConnection,
  resolveSyncTarget,
  shouldSyncMountRemotePath,
  shouldSyncPath,
  shouldSyncRootPath,
  validateMountPrefix,
  validateMounts,
} from "../src/paths.ts";

function makeSettings(overrides: Partial<MDRelaySettings> = {}): MDRelaySettings {
  return {
    ...DEFAULT_SETTINGS,
    serverUrl: "https://mdrelay.example.com",
    vaultId: "vault",
    actorId: "laptop",
    privateKey: "AAAA",
    syncedHashes: {},
    mounts: [],
    ...overrides,
  };
}

function makeMount(overrides: Partial<MDRelayMount> = {}): MDRelayMount {
  return {
    id: "mount-1",
    vaultId: "space-family",
    localPrefix: "spaces/family",
    enabled: true,
    syncedHashes: {},
    ...overrides,
  };
}

class MemoryAdapter implements PruneAdapter {
  public dirs = new Set<string>();
  public files = new Set<string>();
  public failRmdirOn = new Set<string>();
  public rmdirCalls: Array<{ path: string; recursive: boolean }> = [];

  addDir(dir: string) {
    const parts = dir.split("/").filter(Boolean);
    let cur = "";
    for (const p of parts) {
      cur = cur ? `${cur}/${p}` : p;
      this.dirs.add(cur);
    }
  }

  addFile(file: string) {
    const idx = file.lastIndexOf("/");
    if (idx > 0) this.addDir(file.slice(0, idx));
    this.files.add(file);
  }

  removeFile(file: string) {
    this.files.delete(file);
  }

  async list(normalizedPath: string): Promise<{ files: string[]; folders: string[] }> {
    if (normalizedPath && !this.dirs.has(normalizedPath)) {
      throw new Error(`ENOENT: ${normalizedPath}`);
    }
    const prefix = normalizedPath ? `${normalizedPath}/` : "";
    const directFiles: string[] = [];
    const directFolders: string[] = [];

    for (const f of this.files) {
      if (f.startsWith(prefix)) {
        const rest = f.slice(prefix.length);
        if (!rest.includes("/")) directFiles.push(f);
      }
    }
    for (const d of this.dirs) {
      if (d.startsWith(prefix)) {
        const rest = d.slice(prefix.length);
        if (rest && !rest.includes("/")) directFolders.push(d);
      }
    }
    return { files: directFiles, folders: directFolders };
  }

  async rmdir(normalizedPath: string, recursive: boolean): Promise<void> {
    this.rmdirCalls.push({ path: normalizedPath, recursive });
    if (this.failRmdirOn.has(normalizedPath)) {
      throw new Error(`ENOTEMPTY: ${normalizedPath}`);
    }
    if (!this.dirs.has(normalizedPath)) {
      throw new Error(`ENOENT: ${normalizedPath}`);
    }
    const listed = await this.list(normalizedPath);
    if (!recursive && (listed.files.length > 0 || listed.folders.length > 0)) {
      throw new Error(`ENOTEMPTY: ${normalizedPath}`);
    }
    this.dirs.delete(normalizedPath);
  }
}

test("normalizeMountPrefix strips leading/trailing slashes, backslashes, and duplicates", () => {
  assert.equal(normalizeMountPrefix("spaces/family"), "spaces/family");
  assert.equal(normalizeMountPrefix("/spaces/family/"), "spaces/family");
  assert.equal(normalizeMountPrefix("  ///spaces//family///  "), "spaces/family");
  assert.equal(normalizeMountPrefix("spaces\\family\\nested\\"), "spaces/family/nested");
  assert.equal(normalizeMountPrefix("/"), "");
  assert.equal(normalizeMountPrefix("   "), "");
});

test("validateMountPrefix rejects empty, .obsidian, traversal, .git, .trash", () => {
  assert.equal(validateMountPrefix("spaces/family"), null);
  assert.equal(validateMountPrefix("family"), null);
  assert.equal(validateMountPrefix("/spaces/lumis/"), null);

  assert.notEqual(validateMountPrefix(""), null);
  assert.notEqual(validateMountPrefix("///"), null);
  assert.notEqual(validateMountPrefix(".obsidian"), null);
  assert.notEqual(validateMountPrefix(".obsidian/plugins"), null);
  assert.notEqual(validateMountPrefix("spaces/.obsidian"), null);
  assert.notEqual(validateMountPrefix(".."), null);
  assert.notEqual(validateMountPrefix("../outside"), null);
  assert.notEqual(validateMountPrefix("spaces/../escape"), null);
  assert.notEqual(validateMountPrefix("./spaces"), null);
  assert.notEqual(validateMountPrefix(".git"), null);
  assert.notEqual(validateMountPrefix("spaces/.trash"), null);
  assert.notEqual(validateMountPrefix("spaces/bad\0name"), null);
});

test("prefixesOverlap detects exact, nested, and case-colliding prefixes without false positives", () => {
  assert.equal(prefixesOverlap("spaces/family", "spaces/family"), true);
  assert.equal(prefixesOverlap("spaces/family", "/spaces/family/"), true);
  assert.equal(prefixesOverlap("spaces/family", "spaces/family/sub"), true);
  assert.equal(prefixesOverlap("spaces/family/sub", "spaces/family"), true);
  assert.equal(prefixesOverlap("Spaces/Family", "spaces/family/docs"), true);

  assert.equal(prefixesOverlap("spaces/fam", "spaces/family"), false);
  assert.equal(prefixesOverlap("spaces/family", "spaces/lumis"), false);
  assert.equal(prefixesOverlap("", "spaces/family"), false);
});

test("validateMounts flags overlapping, nested, invalid prefixes, and missing vaultId", () => {
  const m1 = makeMount({ id: "m1", localPrefix: "spaces/family", vaultId: "space-family" });
  const m2 = makeMount({ id: "m2", localPrefix: "spaces/family/nested", vaultId: "space-sub" });
  const m3 = makeMount({ id: "m3", localPrefix: ".obsidian/foo", vaultId: "" });
  const m4 = makeMount({ id: "m4", localPrefix: "spaces/lumis", vaultId: "space-lumis", enabled: false });

  const errs = validateMounts([m1, m2, m3, m4]);
  assert.ok(errs.get("m1")?.some((e) => e.includes("overlaps")));
  assert.ok(errs.get("m2")?.some((e) => e.includes("overlaps")));
  assert.ok(errs.get("m3")?.some((e) => e.includes(".obsidian")));
  assert.ok(errs.get("m3")?.some((e) => e.includes("Vault ID")));
  assert.equal(errs.has("m4"), false);

  // Disabled mount does not cause enabledOnly overlap
  const m2Disabled = { ...m2, enabled: false };
  const enabledErrs = validateMounts([m1, m2Disabled], { enabledOnly: true });
  assert.equal(enabledErrs.size, 0);
});

test("root vault excludes enabled mount prefixes cleanly and stays backwards-compatible", () => {
  const legacySettings = makeSettings();
  delete legacySettings.mounts;
  assert.equal(shouldSyncPath("spaces/family/meals.md", legacySettings), true);

  const familyMount = makeMount({ localPrefix: "spaces/family", enabled: true });
  const disabledMount = makeMount({
    id: "mount-2",
    vaultId: "space-lumis",
    localPrefix: "spaces/lumis",
    enabled: false,
  });
  const settings = makeSettings({ mounts: [familyMount, disabledMount] });

  assert.equal(isPathInPrefix("spaces/family", "spaces/family"), true);
  assert.equal(isPathInPrefix("spaces/family/meals.md", "spaces/family"), true);
  assert.equal(isPathInPrefix("spaces/family-archive/old.md", "spaces/family"), false);

  assert.equal(isPathExcludedByMounts("spaces/family", settings.mounts), true);
  assert.equal(isPathExcludedByMounts("spaces/family/meals.md", settings.mounts), true);
  assert.equal(isPathExcludedByMounts("spaces/lumis/plan.md", settings.mounts), false);

  assert.equal(shouldSyncRootPath("spaces/family/meals.md", settings), false);
  assert.equal(shouldSyncRootPath("spaces/family", settings), false);
  assert.equal(shouldSyncRootPath("spaces/README.md", settings), true);
  assert.equal(shouldSyncRootPath("spaces/family-extra/note.md", settings), true);
  assert.equal(shouldSyncRootPath("spaces/lumis/plan.md", settings), true);
  assert.equal(shouldSyncRootPath("notes/daily.md", settings), true);
});

test("mount path translation strips/prepends prefix and blocks .obsidian inside mounts", () => {
  assert.equal(localToMountRemotePath("spaces/family/meals/dinner.md", "spaces/family"), "meals/dinner.md");
  assert.equal(localToMountRemotePath("spaces/family/note.md", "/spaces/family/"), "note.md");
  assert.equal(localToMountRemotePath("spaces/family", "spaces/family"), null);
  assert.equal(localToMountRemotePath("spaces/family-2/note.md", "spaces/family"), null);
  assert.equal(localToMountRemotePath("notes/other.md", "spaces/family"), null);

  assert.equal(mountRemoteToLocalPath("meals/dinner.md", "spaces/family"), "spaces/family/meals/dinner.md");
  assert.equal(mountRemoteToLocalPath("/meals/dinner.md", "/spaces/family/"), "spaces/family/meals/dinner.md");

  assert.equal(shouldSyncMountRemotePath("meals/dinner.md"), true);
  assert.equal(shouldSyncMountRemotePath(".obsidian/app.json"), false);
  assert.equal(shouldSyncMountRemotePath(".obsidian/plugins/foo/main.js"), false);
  assert.equal(shouldSyncMountRemotePath("sub/.obsidian/config.json"), false);
  assert.equal(shouldSyncMountRemotePath(".git/HEAD"), false);
  assert.equal(shouldSyncMountRemotePath("../escape.md"), false);
  assert.equal(shouldSyncMountRemotePath("folder/.DS_Store"), false);
});

test("resolveSyncTarget routes root, mounts, overrides, cross-boundary renames, and blocks invalid mounts", () => {
  const familyMount = makeMount({
    id: "family",
    vaultId: "space-family",
    localPrefix: "spaces/family",
    enabled: true,
    actorId: "iphone-family",
  });
  const settings = makeSettings({ mounts: [familyMount] });

  // Normal root file
  const rootTarget = resolveSyncTarget("notes/plan.md", settings);
  assert.ok(rootTarget);
  assert.equal(rootTarget.kind, "root");
  assert.equal(rootTarget.remotePath, "notes/plan.md");
  assert.equal(rootTarget.connection.vaultId, "vault");
  assert.equal(rootTarget.connection.actorId, "laptop");

  // Mounted file inherits serverUrl/privateKey and overrides actorId/vaultId
  const mountTarget = resolveSyncTarget("spaces/family/recipes/pasta.md", settings);
  assert.ok(mountTarget);
  assert.equal(mountTarget.kind, "mount");
  assert.equal(mountTarget.remotePath, "recipes/pasta.md");
  assert.equal(mountTarget.localPrefix, "spaces/family");
  assert.equal(mountTarget.connection.vaultId, "space-family");
  assert.equal(mountTarget.connection.actorId, "iphone-family");
  assert.equal(mountTarget.connection.serverUrl, "https://mdrelay.example.com");
  assert.equal(mountTarget.connection.privateKey, "AAAA");

  // .obsidian inside mount is never synced to mount OR root
  assert.equal(resolveSyncTarget("spaces/family/.obsidian/app.json", settings), null);

  // Overlapping enabled mounts refuse to route to either mount or root
  const nestedMount = makeMount({
    id: "nested",
    vaultId: "space-nested",
    localPrefix: "spaces/family/sub",
    enabled: true,
  });
  const conflictSettings = makeSettings({ mounts: [familyMount, nestedMount] });
  assert.equal(resolveSyncTarget("spaces/family/sub/doc.md", conflictSettings), null);
  assert.equal(resolveSyncTarget("spaces/family/doc.md", conflictSettings), null);

  // resolveMountConnection explicit overrides
  const customMount = makeMount({
    serverUrl: "https://other.example.com/",
    actorId: "custom-actor",
    privateKey: "BBBB",
  });
  const conn = resolveMountConnection(customMount, settings);
  assert.deepEqual(conn, {
    serverUrl: "https://other.example.com",
    vaultId: "space-family",
    actorId: "custom-actor",
    privateKey: "BBBB",
  });
});

test("pruneEmptyParentDirs prunes empty parents up to root and stops at non-empty dirs or .gitkeep", async () => {
  const adapter = new MemoryAdapter();
  adapter.addFile("notes/2026/12/temp.md");
  adapter.addFile("notes/keep.md");
  adapter.removeFile("notes/2026/12/temp.md");

  const removed = await pruneEmptyParentDirs(adapter, "notes/2026/12/temp.md");
  assert.deepEqual(removed, ["notes/2026/12", "notes/2026"]);
  assert.equal(adapter.dirs.has("notes/2026/12"), false);
  assert.equal(adapter.dirs.has("notes/2026"), false);
  assert.equal(adapter.dirs.has("notes"), true);
  assert.ok(adapter.rmdirCalls.every((c) => c.recursive === false));

  // Stops at .gitkeep
  const adapter2 = new MemoryAdapter();
  adapter2.addFile("archive/2026/.gitkeep");
  adapter2.addFile("archive/2026/old.md");
  adapter2.removeFile("archive/2026/old.md");

  const removed2 = await pruneEmptyParentDirs(adapter2, "archive/2026/old.md");
  assert.deepEqual(removed2, []);
  assert.equal(adapter2.dirs.has("archive/2026"), true);

  // Prunes all the way to top-level dir without attempting vault root ""
  const adapter3 = new MemoryAdapter();
  adapter3.addFile("ephemeral/nested/doc.md");
  adapter3.removeFile("ephemeral/nested/doc.md");

  const removed3 = await pruneEmptyParentDirs(adapter3, "ephemeral/nested/doc.md");
  assert.deepEqual(removed3, ["ephemeral/nested", "ephemeral"]);
  assert.equal(adapter3.dirs.size, 0);
});

test("pruneEmptyParentDirs stops before mount localPrefix root folder", async () => {
  const adapter = new MemoryAdapter();
  adapter.addFile("spaces/family/recipes/pasta/carbonara.md");
  adapter.removeFile("spaces/family/recipes/pasta/carbonara.md");

  const removed = await pruneEmptyParentDirs(
    adapter,
    "spaces/family/recipes/pasta/carbonara.md",
    "spaces/family"
  );
  assert.deepEqual(removed, ["spaces/family/recipes/pasta", "spaces/family/recipes"]);
  assert.equal(adapter.dirs.has("spaces/family"), true);
  assert.equal(adapter.dirs.has("spaces"), true);

  // Direct child of mount root prunes nothing
  adapter.addFile("spaces/family/top.md");
  adapter.removeFile("spaces/family/top.md");
  const removed2 = await pruneEmptyParentDirs(adapter, "spaces/family/top.md", "spaces/family");
  assert.deepEqual(removed2, []);
  assert.equal(adapter.dirs.has("spaces/family"), true);
});

test("pruneEmptyParentDirs never touches .obsidian or its ancestors and safely catches rmdir errors", async () => {
  const adapter = new MemoryAdapter();
  adapter.addFile(".obsidian/snippets/custom.css");
  adapter.removeFile(".obsidian/snippets/custom.css");

  const removed = await pruneEmptyParentDirs(adapter, ".obsidian/snippets/custom.css");
  assert.deepEqual(removed, []);
  assert.equal(adapter.dirs.has(".obsidian"), true);
  assert.equal(adapter.dirs.has(".obsidian/snippets"), true);

  // Ancestor of .obsidian
  const adapterNested = new MemoryAdapter();
  adapterNested.addFile("sub/.obsidian/foo.json");
  adapterNested.removeFile("sub/.obsidian/foo.json");
  const removedNested = await pruneEmptyParentDirs(adapterNested, "sub/.obsidian/foo.json");
  assert.deepEqual(removedNested, []);
  assert.equal(adapterNested.dirs.has("sub/.obsidian"), true);
  assert.equal(adapterNested.dirs.has("sub"), true);

  // rmdir failure is swallowed safely without throwing
  const adapterErr = new MemoryAdapter();
  adapterErr.addFile("a/b/c.md");
  adapterErr.removeFile("a/b/c.md");
  adapterErr.failRmdirOn.add("a/b");

  const removedErr = await pruneEmptyParentDirs(adapterErr, "a/b/c.md");
  assert.deepEqual(removedErr, []);
  assert.equal(adapterErr.dirs.has("a/b"), true);
  assert.equal(adapterErr.dirs.has("a"), true);
});
