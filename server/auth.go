package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderActor         = "X-MDRelay-Actor"
	HeaderTimestamp     = "X-MDRelay-Timestamp"
	HeaderContentSHA256 = "X-MDRelay-Content-SHA256"
	HeaderSignature     = "X-MDRelay-Signature"
)

type VerifiedRequest struct {
	Actor         *ActorConfig
	Timestamp     int64
	ContentSHA256 string
	SignatureB64  string
	PubKeyPrefix  string
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func CanonicalString(method, requestURI, timestamp, contentSHA256, ifMatch string) string {
	return strings.Join([]string{
		strings.ToUpper(method),
		requestURI,
		timestamp,
		strings.ToLower(contentSHA256),
		strings.Trim(strings.TrimSpace(ifMatch), `"`),
	}, "\n")
}

func SignRequestHeaders(priv ed25519.PrivateKey, actorID, method, requestURI string, body []byte, ifMatch string, now time.Time) http.Header {
	ts := strconv.FormatInt(now.Unix(), 10)
	bodyHash := sha256Hex(body)
	msg := CanonicalString(method, requestURI, ts, bodyHash, ifMatch)
	sig := ed25519.Sign(priv, []byte(msg))

	h := http.Header{}
	h.Set(HeaderActor, actorID)
	h.Set(HeaderTimestamp, ts)
	h.Set(HeaderContentSHA256, bodyHash)
	h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	if ifMatch != "" {
		h.Set("If-Match", ifMatch)
	}
	return h
}

func (s *Server) verifyRequest(r *http.Request, body []byte) (*VerifiedRequest, error) {
	actorID := strings.TrimSpace(r.Header.Get(HeaderActor))
	tsStr := strings.TrimSpace(r.Header.Get(HeaderTimestamp))
	bodyHashHdr := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderContentSHA256)))
	sigB64 := strings.TrimSpace(r.Header.Get(HeaderSignature))

	if actorID == "" || tsStr == "" || bodyHashHdr == "" || sigB64 == "" {
		return nil, errors.New("missing authentication headers")
	}

	actor, ok := s.actors[actorID]
	if !ok {
		return nil, fmt.Errorf("unknown actor %q", actorID)
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return nil, errors.New("invalid timestamp")
	}
	now := s.now().Unix()
	skew := now - ts
	if skew < 0 {
		skew = -skew
	}
	if skew > s.cfg.MaxClockSkewSec {
		return nil, fmt.Errorf("timestamp outside allowed skew (%ds)", s.cfg.MaxClockSkewSec)
	}

	actualHash := sha256Hex(body)
	if actualHash != bodyHashHdr {
		return nil, errors.New("content sha256 mismatch")
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("invalid signature encoding")
	}

	msg := CanonicalString(r.Method, r.URL.RequestURI(), tsStr, bodyHashHdr, r.Header.Get("If-Match"))
	if !ed25519.Verify(actor.pubKeyBytes, []byte(msg), sigBytes) {
		return nil, errors.New("invalid ed25519 signature")
	}

	pubShort := actor.PublicKey
	if len(pubShort) > 16 {
		pubShort = pubShort[:16]
	}
	return &VerifiedRequest{
		Actor:         actor,
		Timestamp:     ts,
		ContentSHA256: actualHash,
		SignatureB64:  sigB64,
		PubKeyPrefix:  pubShort,
	}, nil
}
