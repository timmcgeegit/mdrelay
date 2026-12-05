package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type Config struct {
	Listen             string        `json:"listen"`
	MaxBodyMB          int64         `json:"maxBodyMB,omitempty"`
	MaxClockSkewSec    int64         `json:"maxClockSkewSec,omitempty"`
	DefaultIgnoreGlobs []string      `json:"defaultIgnoreGlobs,omitempty"`
	Vaults             []VaultConfig `json:"vaults"`
	Actors             []ActorConfig `json:"actors"`
}

type VaultConfig struct {
	ID            string   `json:"id"`
	Path          string   `json:"path"`
	GitAutoCommit bool     `json:"gitAutoCommit"`
	SSHSigningKey string   `json:"sshSigningKey,omitempty"`
	IgnoreGlobs   []string `json:"ignoreGlobs,omitempty"`
}

type VaultACL struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny,omitempty"`
}

type ActorConfig struct {
	ID        string              `json:"id"`
	Name      string              `json:"name"`
	Email     string              `json:"email"`
	PublicKey string              `json:"publicKey"`
	Vaults    map[string]VaultACL `json:"vaults"`

	pubKeyBytes ed25519.PublicKey
}

var builtinIgnoreGlobs = []string{
	".git",
	".git/**",
	".DS_Store",
	"**/.DS_Store",
	"Thumbs.db",
	"**/Thumbs.db",
	".obsidian/workspace.json",
	".obsidian/workspace-mobile.json",
	".obsidian/cache",
	".obsidian/cache/**",
	".obsidian/plugins/mdrelay/data.json",
	".trash",
	".trash/**",
}

func LoadConfig(cfgPath string) (*Config, error) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:7890"
	}
	if cfg.MaxBodyMB <= 0 {
		cfg.MaxBodyMB = 25
	}
	if cfg.MaxClockSkewSec <= 0 {
		cfg.MaxClockSkewSec = 300
	}
	if len(cfg.Vaults) == 0 {
		return nil, errors.New("config must define at least one vault")
	}
	seenVaults := map[string]bool{}
	for i := range cfg.Vaults {
		v := &cfg.Vaults[i]
		if v.ID == "" || strings.ContainsAny(v.ID, "/\\ ") {
			return nil, fmt.Errorf("invalid vault id %q", v.ID)
		}
		if seenVaults[v.ID] {
			return nil, fmt.Errorf("duplicate vault id %q", v.ID)
		}
		seenVaults[v.ID] = true
		if v.Path == "" {
			return nil, fmt.Errorf("vault %q missing path", v.ID)
		}
		abs, err := filepath.Abs(v.Path)
		if err != nil {
			return nil, fmt.Errorf("vault %q path: %w", v.ID, err)
		}
		v.Path = abs
	}
	seenActors := map[string]bool{}
	for i := range cfg.Actors {
		a := &cfg.Actors[i]
		if a.ID == "" {
			return nil, errors.New("actor missing id")
		}
		if seenActors[a.ID] {
			return nil, fmt.Errorf("duplicate actor id %q", a.ID)
		}
		seenActors[a.ID] = true
		if a.Name == "" {
			a.Name = a.ID
		}
		if a.Email == "" {
			a.Email = a.ID + "@mdrelay.local"
		}
		pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a.PublicKey))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("actor %q has invalid base64 ed25519 publicKey", a.ID)
		}
		a.pubKeyBytes = ed25519.PublicKey(pub)
	}
	return &cfg, nil
}

func (a *ActorConfig) CanAccess(vaultID, relPath string) bool {
	acl, ok := a.Vaults[vaultID]
	if !ok {
		return false
	}
	allowed := false
	for _, pat := range acl.Allow {
		if matchGlob(pat, relPath) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, pat := range acl.Deny {
		if matchGlob(pat, relPath) {
			return false
		}
	}
	return true
}

func isIgnoredPath(relPath string, extra ...[]string) bool {
	for _, pat := range builtinIgnoreGlobs {
		if matchGlob(pat, relPath) {
			return true
		}
	}
	for _, list := range extra {
		for _, pat := range list {
			if matchGlob(pat, relPath) {
				return true
			}
		}
	}
	return false
}

// cleanRelPath validates and normalizes a vault-relative slash path.
func cleanRelPath(p string) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) {
		return "", errors.New("empty or invalid path")
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(p, "/") {
		return "", errors.New("absolute paths are not allowed")
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("path traversal is not allowed")
	}
	parts := strings.Split(cleaned, "/")
	for _, seg := range parts {
		if seg == ".git" {
			return "", errors.New(".git paths are not allowed")
		}
	}
	return cleaned, nil
}

// matchGlob supports '*', '?', and '**' across slash-separated paths.
func matchGlob(pattern, target string) bool {
	pattern = strings.TrimPrefix(path.Clean(strings.ReplaceAll(pattern, "\\", "/")), "./")
	target = strings.TrimPrefix(path.Clean(strings.ReplaceAll(target, "\\", "/")), "./")
	if pattern == "**" {
		return true
	}
	return matchSegments(strings.Split(pattern, "/"), strings.Split(target, "/"))
}

func matchSegments(patSegs, tgtSegs []string) bool {
	if len(patSegs) == 0 {
		return len(tgtSegs) == 0
	}
	if patSegs[0] == "**" {
		// '**' matches zero segments
		if matchSegments(patSegs[1:], tgtSegs) {
			return true
		}
		// or consumes one target segment and continues
		if len(tgtSegs) > 0 {
			return matchSegments(patSegs, tgtSegs[1:])
		}
		return false
	}
	if len(tgtSegs) == 0 {
		return false
	}
	ok, err := path.Match(patSegs[0], tgtSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(patSegs[1:], tgtSegs[1:])
}
