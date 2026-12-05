package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type FileMeta struct {
	Path         string `json:"path"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Mtime        int64  `json:"mtime"`
	LastActor    string `json:"lastActor,omitempty"`
	LastCommitAt string `json:"lastCommitAt,omitempty"`
}

type HistoryEntry struct {
	Commit    string `json:"commit"`
	Actor     string `json:"actor"`
	Author    string `json:"author"`
	Email     string `json:"email"`
	Date      string `json:"date"`
	Subject   string `json:"subject"`
	Signed    bool   `json:"signed"`
	PubKey    string `json:"pubKey,omitempty"`
	Signature string `json:"signature,omitempty"`
}

type PutResult struct {
	Status              string `json:"status"`
	Path                string `json:"path"`
	SHA256              string `json:"sha256,omitempty"`
	Merged              bool   `json:"merged,omitempty"`
	Commit              string `json:"commit,omitempty"`
	ContentBase64       string `json:"contentBase64,omitempty"`
	ConflictPath        string `json:"conflictPath,omitempty"`
	ServerSHA256        string `json:"serverSha256,omitempty"`
	ServerContentBase64 string `json:"serverContentBase64,omitempty"`
}

type blameInfo struct {
	Actor string
	Date  string
}

type VaultStore struct {
	cfg           VaultConfig
	defaultIgnore []string
	mu            sync.Mutex

	blameHead string
	blameMap  map[string]blameInfo
}

func NewVaultStore(v VaultConfig, defaultIgnore []string) (*VaultStore, error) {
	if err := os.MkdirAll(v.Path, 0o755); err != nil {
		return nil, fmt.Errorf("create vault dir %s: %w", v.Path, err)
	}
	vs := &VaultStore{
		cfg:           v,
		defaultIgnore: defaultIgnore,
		blameMap:      map[string]blameInfo{},
	}
	if v.GitAutoCommit {
		if err := vs.ensureGitRepo(); err != nil {
			return nil, err
		}
	}
	return vs, nil
}

func (v *VaultStore) runGit(env []string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", v.cfg.Path}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return stdout.Bytes(), fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func (v *VaultStore) ensureGitRepo() error {
	if _, err := os.Stat(filepath.Join(v.cfg.Path, ".git")); err == nil {
		return nil
	}
	if _, err := v.runGit(nil, "init", "-b", "main"); err != nil {
		// Fallback for older git without -b
		if _, err2 := v.runGit(nil, "init"); err2 != nil {
			return err
		}
	}
	_, _ = v.runGit(nil, "config", "user.name", "mdrelay")
	_, _ = v.runGit(nil, "config", "user.email", "mdrelay@local")
	return nil
}

func (v *VaultStore) headSHA() string {
	out, err := v.runGit(nil, "rev-parse", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// commitLocalChangesLocked snapshots any direct edits made on Core's disk before applying remote writes.
func (v *VaultStore) commitLocalChangesLocked() error {
	if !v.cfg.GitAutoCommit {
		return nil
	}
	out, err := v.runGit(nil, "status", "--porcelain")
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		return nil
	}
	if _, err := v.runGit(nil, "add", "-A"); err != nil {
		return err
	}
	env := []string{
		"GIT_AUTHOR_NAME=local-core",
		"GIT_AUTHOR_EMAIL=local-core@mdrelay.local",
		"GIT_COMMITTER_NAME=mdrelay",
		"GIT_COMMITTER_EMAIL=mdrelay@local",
	}
	_, err = v.runGit(env, "commit", "-q", "-m", "mdrelay: snapshot local core edits\n\nMDRelay-Actor: local-core")
	return err
}

func (v *VaultStore) commitActorChangeLocked(ver *VerifiedRequest, subject string, paths []string, extraTrailers []string) (string, error) {
	if !v.cfg.GitAutoCommit {
		return "", nil
	}
	addArgs := append([]string{"add", "-A", "--"}, paths...)
	if _, err := v.runGit(nil, addArgs...); err != nil {
		return "", err
	}
	// Check if anything is actually staged
	if _, err := v.runGit(nil, "diff", "--cached", "--quiet"); err == nil {
		return v.headSHA(), nil
	}
	var msg strings.Builder
	msg.WriteString(subject)
	msg.WriteString("\n\n")
	msg.WriteString("MDRelay-Actor: " + ver.Actor.ID + "\n")
	msg.WriteString("MDRelay-PubKey: " + ver.PubKeyPrefix + "\n")
	msg.WriteString("MDRelay-Content-SHA256: " + ver.ContentSHA256 + "\n")
	msg.WriteString("MDRelay-Signature: " + ver.SignatureB64 + "\n")
	for _, t := range extraTrailers {
		msg.WriteString(t + "\n")
	}

	env := []string{
		"GIT_AUTHOR_NAME=" + ver.Actor.Name,
		"GIT_AUTHOR_EMAIL=" + ver.Actor.Email,
		"GIT_COMMITTER_NAME=mdrelay",
		"GIT_COMMITTER_EMAIL=mdrelay@local",
	}
	commitArgs := []string{"commit", "-q", "-m", msg.String()}
	if v.cfg.SSHSigningKey != "" {
		commitArgs = append([]string{
			"-c", "gpg.format=ssh",
			"-c", "user.signingkey=" + v.cfg.SSHSigningKey,
		}, append(commitArgs, "-S")...)
	}
	if _, err := v.runGit(env, commitArgs...); err != nil {
		return "", err
	}
	return v.headSHA(), nil
}

func (v *VaultStore) refreshBlameCacheLocked() {
	if !v.cfg.GitAutoCommit {
		return
	}
	head := v.headSHA()
	if head == "" || head == v.blameHead {
		return
	}
	out, err := v.runGit(nil, "log", "--name-only", "--format=::COMMIT::%x00%an%x00%aI%x00%(trailers:key=MDRelay-Actor,valueonly,separator=%x20)")
	if err != nil {
		return
	}
	m := map[string]blameInfo{}
	var cur blameInfo
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "::COMMIT::\x00") {
			parts := strings.SplitN(strings.TrimPrefix(line, "::COMMIT::\x00"), "\x00", 3)
			if len(parts) == 3 {
				actor := strings.TrimSpace(parts[2])
				if actor == "" {
					actor = strings.TrimSpace(parts[0])
				}
				cur = blameInfo{Actor: actor, Date: strings.TrimSpace(parts[1])}
			}
			continue
		}
		// git log prints newest commits first, so keep the first seen entry per path.
		if _, exists := m[line]; !exists && cur.Actor != "" {
			m[line] = cur
		}
	}
	v.blameMap = m
	v.blameHead = head
}

func (v *VaultStore) Manifest(actor *ActorConfig) (string, []FileMeta, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	_ = v.commitLocalChangesLocked()
	v.refreshBlameCacheLocked()

	var files []FileMeta
	err := filepath.WalkDir(v.cfg.Path, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fullPath == v.cfg.Path {
			return nil
		}
		relFS, err := filepath.Rel(v.cfg.Path, fullPath)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relFS)
		if d.IsDir() {
			if d.Name() == ".git" || isIgnoredPath(rel, v.defaultIgnore, v.cfg.IgnoreGlobs) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if isIgnoredPath(rel, v.defaultIgnore, v.cfg.IgnoreGlobs) {
			return nil
		}
		if !actor.CanAccess(v.cfg.ID, rel) {
			return nil
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		bi := v.blameMap[rel]
		files = append(files, FileMeta{
			Path:         rel,
			SHA256:       sha256Hex(data),
			Size:         int64(len(data)),
			Mtime:        info.ModTime().Unix(),
			LastActor:    bi.Actor,
			LastCommitAt: bi.Date,
		})
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return v.headSHA(), files, nil
}

func (v *VaultStore) ReadFile(rel string) ([]byte, string, blameInfo, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	full := filepath.Join(v.cfg.Path, filepath.FromSlash(rel))
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, "", blameInfo{}, err
	}
	v.refreshBlameCacheLocked()
	return data, sha256Hex(data), v.blameMap[rel], nil
}

func (v *VaultStore) findBaseBlobLocked(rel, baseSHA string) ([]byte, bool) {
	if !v.cfg.GitAutoCommit || baseSHA == "" {
		return nil, false
	}
	out, err := v.runGit(nil, "log", "-n", "100", "--format=%H", "--", rel)
	if err != nil {
		return nil, false
	}
	for _, commit := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		commit = strings.TrimSpace(commit)
		if commit == "" {
			continue
		}
		blob, err := v.runGit(nil, "show", commit+":"+rel)
		if err != nil {
			continue
		}
		if sha256Hex(blob) == baseSHA {
			return blob, true
		}
	}
	return nil, false
}

func isMergeableText(b []byte) bool {
	return !bytes.ContainsRune(b, 0) && utf8.Valid(b)
}

func threeWayMerge(incoming, base, current []byte) ([]byte, bool, error) {
	tmpDir, err := os.MkdirTemp("", "mdrelay-merge-*")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(tmpDir)

	pOurs := filepath.Join(tmpDir, "ours")
	pBase := filepath.Join(tmpDir, "base")
	pTheirs := filepath.Join(tmpDir, "theirs")
	if err := os.WriteFile(pOurs, incoming, 0o600); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(pBase, base, 0o600); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(pTheirs, current, 0o600); err != nil {
		return nil, false, err
	}
	cmd := exec.Command("git", "merge-file", "-p", pOurs, pBase, pTheirs)
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	if err == nil {
		return out.Bytes(), true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		return out.Bytes(), false, nil
	}
	return nil, false, err
}

func writeAtomic(fullPath string, data []byte) error {
	dir := filepath.Dir(fullPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mdrelay-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, fullPath)
}

func conflictFilename(rel, actorID string, now time.Time) string {
	dir := path.Dir(rel)
	base := path.Base(rel)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	safeActor := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, actorID)
	name := fmt.Sprintf("%s (conflict %s %s)%s", stem, safeActor, now.UTC().Format("2006-01-02-150405"), ext)
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

func (v *VaultStore) PutFile(rel string, incoming []byte, ifMatch string, ver *VerifiedRequest, now time.Time) (*PutResult, int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if err := v.commitLocalChangesLocked(); err != nil {
		return nil, 500, err
	}

	full := filepath.Join(v.cfg.Path, filepath.FromSlash(rel))
	current, err := os.ReadFile(full)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return nil, 500, err
	}

	incomingSHA := sha256Hex(incoming)
	if exists {
		currentSHA := sha256Hex(current)
		if currentSHA == incomingSHA {
			return &PutResult{
				Status: "ok",
				Path:   rel,
				SHA256: currentSHA,
				Commit: v.headSHA(),
			}, 200, nil
		}

		baseSHA := strings.ToLower(strings.Trim(strings.TrimSpace(ifMatch), `"`))
		if baseSHA != "" && baseSHA != currentSHA {
			// Concurrent edit detected — try 3-way merge if we have the base blob and both are text.
			if isMergeableText(incoming) && isMergeableText(current) {
				if baseBlob, ok := v.findBaseBlobLocked(rel, baseSHA); ok && isMergeableText(baseBlob) {
					merged, clean, merr := threeWayMerge(incoming, baseBlob, current)
					if merr == nil && clean {
						if err := writeAtomic(full, merged); err != nil {
							return nil, 500, err
						}
						commit, err := v.commitActorChangeLocked(ver, "mdrelay: merge "+rel, []string{rel}, []string{"MDRelay-Merged: true"})
						if err != nil {
							return nil, 500, err
						}
						return &PutResult{
							Status:        "merged",
							Path:          rel,
							SHA256:        sha256Hex(merged),
							Merged:        true,
							Commit:        commit,
							ContentBase64: base64.StdEncoding.EncodeToString(merged),
						}, 200, nil
					}
				}
			}

			// Could not cleanly auto-merge: save incoming bytes as a conflict copy so nothing is lost.
			cRel := conflictFilename(rel, ver.Actor.ID, now)
			cFull := filepath.Join(v.cfg.Path, filepath.FromSlash(cRel))
			if err := writeAtomic(cFull, incoming); err != nil {
				return nil, 500, err
			}
			commit, err := v.commitActorChangeLocked(ver, "mdrelay: conflict copy "+cRel, []string{cRel}, []string{"MDRelay-Conflict-Of: " + rel})
			if err != nil {
				return nil, 500, err
			}
			return &PutResult{
				Status:              "conflict",
				Path:                rel,
				ConflictPath:        cRel,
				Commit:              commit,
				ServerSHA256:        currentSHA,
				ServerContentBase64: base64.StdEncoding.EncodeToString(current),
			}, 409, nil
		}
	}

	if err := writeAtomic(full, incoming); err != nil {
		return nil, 500, err
	}
	action := "create"
	if exists {
		action = "update"
	}
	commit, err := v.commitActorChangeLocked(ver, "mdrelay: "+action+" "+rel, []string{rel}, nil)
	if err != nil {
		return nil, 500, err
	}
	return &PutResult{
		Status: "ok",
		Path:   rel,
		SHA256: incomingSHA,
		Commit: commit,
	}, 200, nil
}

func (v *VaultStore) DeleteFile(rel, ifMatch string, ver *VerifiedRequest) (int, string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if err := v.commitLocalChangesLocked(); err != nil {
		return 500, "", err
	}
	full := filepath.Join(v.cfg.Path, filepath.FromSlash(rel))
	current, err := os.ReadFile(full)
	if os.IsNotExist(err) {
		return 200, v.headSHA(), nil
	}
	if err != nil {
		return 500, "", err
	}
	baseSHA := strings.ToLower(strings.Trim(strings.TrimSpace(ifMatch), `"`))
	if baseSHA != "" && baseSHA != sha256Hex(current) {
		return 409, "", errors.New("file changed on server since baseSha256")
	}
	if err := os.Remove(full); err != nil {
		return 500, "", err
	}
	// Clean up empty parent dirs inside vault
	for dir := filepath.Dir(full); dir != v.cfg.Path && strings.HasPrefix(dir, v.cfg.Path); dir = filepath.Dir(dir) {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) > 0 {
			break
		}
		_ = os.Remove(dir)
	}
	commit, err := v.commitActorChangeLocked(ver, "mdrelay: delete "+rel, []string{rel}, nil)
	if err != nil {
		return 500, "", err
	}
	return 200, commit, nil
}

func (v *VaultStore) History(rel string, limit int) ([]HistoryEntry, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.cfg.GitAutoCommit {
		return []HistoryEntry{}, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	format := "%H%x1f%an%x1f%ae%x1f%aI%x1f%s%x1f%(trailers:key=MDRelay-Actor,valueonly,separator=)%x1f%(trailers:key=MDRelay-PubKey,valueonly,separator=)%x1f%(trailers:key=MDRelay-Signature,valueonly,separator=)%x1f%G?%x1e"
	args := []string{"log", fmt.Sprintf("-n%d", limit), "--format=" + format}
	if rel != "" {
		args = append(args, "--", rel)
	}
	out, err := v.runGit(nil, args...)
	if err != nil {
		return []HistoryEntry{}, nil
	}
	var entries []HistoryEntry
	for _, rec := range strings.Split(string(out), "\x1e") {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		fields := strings.Split(rec, "\x1f")
		if len(fields) < 9 {
			continue
		}
		actor := strings.TrimSpace(fields[5])
		if actor == "" {
			actor = strings.TrimSpace(fields[1])
		}
		sig := strings.TrimSpace(fields[7])
		gitSig := strings.TrimSpace(fields[8])
		entries = append(entries, HistoryEntry{
			Commit:    fields[0],
			Author:    fields[1],
			Email:     fields[2],
			Date:      fields[3],
			Subject:   fields[4],
			Actor:     actor,
			PubKey:    strings.TrimSpace(fields[6]),
			Signature: sig,
			Signed:    sig != "" || gitSig == "G" || gitSig == "U",
		})
	}
	return entries, nil
}
