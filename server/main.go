package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "keygen":
		runKeygen(os.Args[2:])
	case "healthcheck":
		runHealthcheck(os.Args[2:])
	case "version":
		fmt.Println("mdrelay", Version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `mdrelay %s — Git-backed Markdown sync relay with Ed25519 actor signing

Commands:
  serve       --config /path/to/mdrelay.json
  keygen      --actor <id> [--name "Display Name"] [--url https://...] [--vault vault]
  healthcheck [--url http://127.0.0.1:7890/healthz]
  version
`, Version)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", os.Getenv("MDRELAY_CONFIG"), "Path to mdrelay.json")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		*cfgPath = "/config/mdrelay.json"
	}
	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 15 * time.Second,
	}
	log.Printf("mdrelay %s listening on %s (%d vault(s), %d actor(s))", Version, cfg.Listen, len(cfg.Vaults), len(cfg.Actors))
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	actorID := fs.String("actor", "", "Actor ID (e.g. laptop, iphone, agent:claude)")
	name := fs.String("name", "", "Display name for Git commits")
	email := fs.String("email", "", "Email for Git commits")
	url := fs.String("url", "https://mdrelay.example.com", "Relay base URL for setup token")
	vault := fs.String("vault", "vault", "Vault ID for setup token")
	jsonOut := fs.Bool("json", false, "Output raw JSON only")
	_ = fs.Parse(args)

	if *actorID == "" {
		log.Fatal("--actor is required")
	}
	if *name == "" {
		*name = *actorID
	}
	if *email == "" {
		safe := strings.NewReplacer(":", "-", " ", "-").Replace(*actorID)
		*email = safe + "@mdrelay.local"
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("generate key: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	// Store 32-byte seed (works seamlessly with both Go ed25519.NewKeyFromSeed and @noble/ed25519!)
	seedB64 := base64.StdEncoding.EncodeToString(priv.Seed())

	actorBlock := ActorConfig{
		ID:        *actorID,
		Name:      *name,
		Email:     *email,
		PublicKey: pubB64,
		Vaults: map[string]VaultACL{
			*vault: {Allow: []string{"**"}},
		},
	}
	setupPayload := map[string]string{
		"url":        strings.TrimRight(*url, "/"),
		"vault":      *vault,
		"actor":      *actorID,
		"privateKey": seedB64,
	}
	setupJSON, _ := json.Marshal(setupPayload)
	setupToken := "mdrelay://" + base64.RawURLEncoding.EncodeToString(setupJSON)

	if *jsonOut {
		out := map[string]any{
			"actorConfig": actorBlock,
			"privateKey":  seedB64,
			"setupToken":  setupToken,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}

	blockJSON, _ := json.MarshalIndent(actorBlock, "", "  ")
	fmt.Println("=== Add this actor to mdrelay.json (server) ===")
	fmt.Println(string(blockJSON))
	fmt.Println()
	fmt.Println("=== Paste this one-line setup token into Obsidian mdrelay plugin (KEEP SECRET) ===")
	fmt.Println(setupToken)
}

func runHealthcheck(args []string) {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	u := fs.String("url", "http://127.0.0.1:7890/healthz", "Health URL")
	_ = fs.Parse(args)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(*u)
	if err != nil || resp.StatusCode != 200 {
		os.Exit(1)
	}
}
