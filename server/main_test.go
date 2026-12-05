package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupTestServer(t *testing.T) (*Server, *httptest.Server, ed25519.PrivateKey, ed25519.PrivateKey, string) {
	t.Helper()
	vaultDir := t.TempDir()

	pubTim, privTim, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubAgent, privAgent, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		Listen:          "127.0.0.1:0",
		MaxBodyMB:       10,
		MaxClockSkewSec: 300,
		Vaults: []VaultConfig{
			{ID: "vault", Path: vaultDir, GitAutoCommit: true},
		},
		Actors: []ActorConfig{
			{
				ID:          "alice-laptop",
				Name:        "Alice (Laptop)",
				Email:       "alice-laptop@mdrelay.local",
				PublicKey:   base64.StdEncoding.EncodeToString(pubTim),
				pubKeyBytes: pubTim,
				Vaults: map[string]VaultACL{
					"vault": {Allow: []string{"**"}},
				},
			},
			{
				ID:          "agent:claude",
				Name:        "Agent Claude",
				Email:       "agent-claude@mdrelay.local",
				PublicKey:   base64.StdEncoding.EncodeToString(pubAgent),
				pubKeyBytes: pubAgent,
				Vaults: map[string]VaultACL{
					"vault": {Allow: []string{"inbox/**", "tasks/**"}, Deny: []string{"inbox/private/**"}},
				},
			},
		},
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return srv, ts, privTim, privAgent, vaultDir
}

func signedDo(t *testing.T, ts *httptest.Server, priv ed25519.PrivateKey, actor, method, reqURI string, body []byte, ifMatch string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+reqURI, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	hdrs := SignRequestHeaders(priv, actor, method, reqURI, body, ifMatch, time.Now())
	for k, vals := range hdrs {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAuthACLAndBasicSync(t *testing.T) {
	_, ts, privTim, privAgent, _ := setupTestServer(t)

	// Unauthenticated request rejected
	resp, err := http.Get(ts.URL + "/v1/vault/manifest")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 unauth, got %d", resp.StatusCode)
	}

	// Health check works unauthenticated
	resp, err = http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 healthz, got %d", resp.StatusCode)
	}

	// Tim creates a note in inbox/hello world.md (with spaces!)
	uri := "/v1/vault/file?path=" + url.QueryEscape("inbox/hello world.md")
	// Also test %20 encoding specifically
	uri = strings.ReplaceAll(uri, "+", "%20")
	body := []byte("# Hello\n\nLine 1\nLine 2\n")
	resp = signedDo(t, ts, privTim, "alice-laptop", "PUT", uri, body, "")
	if resp.StatusCode != 200 {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("PUT failed (%d): %s", resp.StatusCode, string(raw))
	}
	var putRes PutResult
	_ = json.NewDecoder(resp.Body).Decode(&putRes)
	resp.Body.Close()
	if putRes.SHA256 != sha256Hex(body) {
		t.Fatalf("unexpected sha256: %s", putRes.SHA256)
	}

	// Agent cannot write outside inbox/** or tasks/**
	badURI := "/v1/vault/file?path=secret.md"
	resp = signedDo(t, ts, privAgent, "agent:claude", "PUT", badURI, []byte("nope"), "")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 ACL deny, got %d", resp.StatusCode)
	}

	// Agent denied by explicit deny glob
	denyURI := "/v1/vault/file?path=inbox%2Fprivate%2Fdiary.md"
	resp = signedDo(t, ts, privAgent, "agent:claude", "PUT", denyURI, []byte("nope"), "")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 explicit deny, got %d", resp.StatusCode)
	}

	// Path traversal blocked
	travURI := "/v1/vault/file?path=..%2Fetc%2Fpasswd"
	resp = signedDo(t, ts, privTim, "alice-laptop", "GET", travURI, nil, "")
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("expected 400 traversal, got %d", resp.StatusCode)
	}

	// Manifest includes lastActor attribution
	resp = signedDo(t, ts, privTim, "alice-laptop", "GET", "/v1/vault/manifest", nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("manifest failed: %d", resp.StatusCode)
	}
	var mf struct {
		Files []FileMeta `json:"files"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&mf)
	resp.Body.Close()
	if len(mf.Files) != 1 || mf.Files[0].LastActor != "alice-laptop" {
		t.Fatalf("unexpected manifest: %+v", mf.Files)
	}
}

func TestThreeWayMergeAndConflictCopy(t *testing.T) {
	_, ts, privTim, privAgent, vaultDir := setupTestServer(t)
	uri := "/v1/vault/file?path=inbox%2Fcollab.md"

	v1 := []byte("Line 1\nLine 2\nLine 3\nLine 4\nLine 5\n")
	resp := signedDo(t, ts, privTim, "alice-laptop", "PUT", uri, v1, "")
	var r1 PutResult
	_ = json.NewDecoder(resp.Body).Decode(&r1)
	resp.Body.Close()
	baseSHA := r1.SHA256

	// Agent edits Line 5 while Tim is offline
	vAgent := []byte("Line 1\nLine 2\nLine 3\nLine 4\nLine 5 edited by agent\n")
	resp = signedDo(t, ts, privAgent, "agent:claude", "PUT", uri, vAgent, baseSHA)
	if resp.StatusCode != 200 {
		t.Fatalf("agent PUT failed: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Tim comes back online and pushes edit to Line 1 with stale baseSHA -> should cleanly 3-way merge!
	vTim := []byte("Line 1 edited by tim\nLine 2\nLine 3\nLine 4\nLine 5\n")
	resp = signedDo(t, ts, privTim, "alice-laptop", "PUT", uri, vTim, baseSHA)
	if resp.StatusCode != 200 {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 merged, got %d: %s", resp.StatusCode, string(raw))
	}
	var mergedRes PutResult
	_ = json.NewDecoder(resp.Body).Decode(&mergedRes)
	resp.Body.Close()
	if !mergedRes.Merged {
		t.Fatalf("expected merged=true, got %+v", mergedRes)
	}
	mergedBytes, _ := base64.StdEncoding.DecodeString(mergedRes.ContentBase64)
	mergedStr := string(mergedBytes)
	if !strings.Contains(mergedStr, "Line 1 edited by tim") || !strings.Contains(mergedStr, "Line 5 edited by agent") {
		t.Fatalf("unexpected merged content: %q", mergedStr)
	}

	// Now test true same-line conflict -> should return 409 + create conflict copy
	mergedBase := mergedRes.SHA256
	resp = signedDo(t, ts, privAgent, "agent:claude", "PUT", uri, []byte("Line 1 agent wins\nLine 2\nLine 3\nLine 4\nLine 5 edited by agent\n"), mergedBase)
	resp.Body.Close()

	resp = signedDo(t, ts, privTim, "alice-laptop", "PUT", uri, []byte("Line 1 tim conflicts\nLine 2\nLine 3\nLine 4\nLine 5 edited by agent\n"), mergedBase)
	if resp.StatusCode != 409 {
		t.Fatalf("expected 409 conflict, got %d", resp.StatusCode)
	}
	var confRes PutResult
	_ = json.NewDecoder(resp.Body).Decode(&confRes)
	resp.Body.Close()
	if confRes.ConflictPath == "" {
		t.Fatalf("expected conflictPath, got %+v", confRes)
	}
	if _, err := os.Stat(filepath.Join(vaultDir, filepath.FromSlash(confRes.ConflictPath))); err != nil {
		t.Fatalf("conflict copy not written to disk: %v", err)
	}

	// Check history endpoint shows both actors & signed=true
	resp = signedDo(t, ts, privTim, "alice-laptop", "GET", "/v1/vault/history?path=inbox%2Fcollab.md", nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("history failed: %d", resp.StatusCode)
	}
	var hist struct {
		History []HistoryEntry `json:"history"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&hist)
	resp.Body.Close()
	if len(hist.History) < 3 {
		t.Fatalf("expected >=3 history entries, got %d", len(hist.History))
	}
	if !hist.History[0].Signed || hist.History[0].Actor != "agent:claude" {
		t.Fatalf("unexpected latest history entry: %+v", hist.History[0])
	}
}
