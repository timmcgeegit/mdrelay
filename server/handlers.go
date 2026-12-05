package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

const Version = "0.1.0"

type Server struct {
	cfg    *Config
	vaults map[string]*VaultStore
	actors map[string]*ActorConfig
	now    func() time.Time
}

func NewServer(cfg *Config) (*Server, error) {
	s := &Server{
		cfg:    cfg,
		vaults: map[string]*VaultStore{},
		actors: map[string]*ActorConfig{},
		now:    time.Now,
	}
	for _, v := range cfg.Vaults {
		vs, err := NewVaultStore(v, cfg.DefaultIgnoreGlobs)
		if err != nil {
			return nil, fmt.Errorf("init vault %q: %w", v.ID, err)
		}
		s.vaults[v.ID] = vs
	}
	for i := range cfg.Actors {
		a := &cfg.Actors[i]
		s.actors[a.ID] = a
	}
	return s, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, If-Match, X-MDRelay-Actor, X-MDRelay-Timestamp, X-MDRelay-Content-SHA256, X-MDRelay-Signature")
			w.Header().Set("Access-Control-Expose-Headers", "ETag, X-MDRelay-SHA256, X-MDRelay-Last-Actor, X-MDRelay-Last-Commit-At")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /v1/{vault}/manifest", s.handleManifest)
	mux.HandleFunc("GET /v1/{vault}/file", s.handleGetFile)
	mux.HandleFunc("PUT /v1/{vault}/file", s.handlePutFile)
	mux.HandleFunc("DELETE /v1/{vault}/file", s.handleDeleteFile)
	mux.HandleFunc("GET /v1/{vault}/history", s.handleHistory)
	return withCORS(mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": Version})
}

func (s *Server) readAndVerify(w http.ResponseWriter, r *http.Request) (*VerifiedRequest, *VaultStore, []byte, bool) {
	vaultID := r.PathValue("vault")
	vs, ok := s.vaults[vaultID]
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown vault")
		return nil, nil, nil, false
	}
	maxBytes := s.cfg.MaxBodyMB * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed reading body")
		return nil, nil, nil, false
	}
	if int64(len(body)) > maxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "body exceeds maxBodyMB")
		return nil, nil, nil, false
	}
	ver, err := s.verifyRequest(r, body)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return nil, nil, nil, false
	}
	if _, hasVault := ver.Actor.Vaults[vaultID]; !hasVault {
		writeErr(w, http.StatusForbidden, "actor not authorized for vault")
		return nil, nil, nil, false
	}
	return ver, vs, body, true
}

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	ver, vs, _, ok := s.readAndVerify(w, r)
	if !ok {
		return
	}
	head, files, err := vs.Manifest(ver.Actor)
	if err != nil {
		log.Printf("manifest error: %v", err)
		writeErr(w, http.StatusInternalServerError, "manifest failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vault": vs.cfg.ID,
		"head":  head,
		"files": files,
	})
}

func (s *Server) checkFileAccess(w http.ResponseWriter, ver *VerifiedRequest, vs *VaultStore, rawPath string) (string, bool) {
	rel, err := cleanRelPath(rawPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	if isIgnoredPath(rel, s.cfg.DefaultIgnoreGlobs, vs.cfg.IgnoreGlobs) {
		writeErr(w, http.StatusForbidden, "path is ignored by server policy")
		return "", false
	}
	if !ver.Actor.CanAccess(vs.cfg.ID, rel) {
		writeErr(w, http.StatusForbidden, "actor ACL forbids path")
		return "", false
	}
	return rel, true
}

func (s *Server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	ver, vs, _, ok := s.readAndVerify(w, r)
	if !ok {
		return
	}
	rel, ok := s.checkFileAccess(w, ver, vs, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	data, sum, bi, err := vs.ReadFile(rel)
	if os.IsNotExist(err) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read failed")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+sum+`"`)
	w.Header().Set("X-MDRelay-SHA256", sum)
	if bi.Actor != "" {
		w.Header().Set("X-MDRelay-Last-Actor", bi.Actor)
	}
	if bi.Date != "" {
		w.Header().Set("X-MDRelay-Last-Commit-At", bi.Date)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handlePutFile(w http.ResponseWriter, r *http.Request) {
	ver, vs, body, ok := s.readAndVerify(w, r)
	if !ok {
		return
	}
	rel, ok := s.checkFileAccess(w, ver, vs, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	res, status, err := vs.PutFile(rel, body, r.Header.Get("If-Match"), ver, s.now())
	if err != nil {
		log.Printf("put error (%s): %v", rel, err)
		writeErr(w, status, err.Error())
		return
	}
	log.Printf("PUT vault=%s actor=%s path=%s status=%s merged=%v", vs.cfg.ID, ver.Actor.ID, rel, res.Status, res.Merged)
	writeJSON(w, status, res)
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	ver, vs, _, ok := s.readAndVerify(w, r)
	if !ok {
		return
	}
	rel, ok := s.checkFileAccess(w, ver, vs, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	status, commit, err := vs.DeleteFile(rel, r.Header.Get("If-Match"), ver)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	log.Printf("DELETE vault=%s actor=%s path=%s", vs.cfg.ID, ver.Actor.ID, rel)
	writeJSON(w, status, map[string]any{"status": "deleted", "path": rel, "commit": commit})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	ver, vs, _, ok := s.readAndVerify(w, r)
	if !ok {
		return
	}
	rawPath := r.URL.Query().Get("path")
	rel := ""
	if rawPath != "" {
		var okPath bool
		rel, okPath = s.checkFileAccess(w, ver, vs, rawPath)
		if !okPath {
			return
		}
	}
	limit := 20
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if n, err := strconv.Atoi(lStr); err == nil {
			limit = n
		}
	}
	entries, err := vs.History(rel, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vault": vs.cfg.ID, "path": rel, "history": entries})
}
