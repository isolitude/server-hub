package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"server-hub/internal/agent"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: server-hub-agent <register|run|rotate-key|version> [flags]")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Println(agent.AgentVersion)

	case "register":
		fs := flag.NewFlagSet("register", flag.ExitOnError)
		hubURL := fs.String("hub", "", "Hub base URL (e.g. https://monitor.example.com)")
		cfgPath := fs.String("config", "/etc/server-hub/agent.yaml", "Path to local agent.yaml")
		statePath := fs.String("state", "", "Optional path to writable registration.json")
		keyPath := fs.String("key", "", "Path to Ed25519 node identity key (optional)")
		pluginsRaw := fs.String("plugins", "sys", "Comma-separated enabled plugins (e.g. sys,gpu)")
		tokenStdin := fs.Bool("token-stdin", false, "Read one-time registration token from stdin")
		tokenFile := fs.String("token-file", "", "Read one-time registration token from a 0600 file")
		allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plaintext http:// to loopback Hub (local dev only)")
		_ = fs.Parse(os.Args[2:])

		if *tokenStdin == (*tokenFile != "") {
			log.Fatal("specify exactly one of --token-stdin or --token-file (CLI --token flag is intentionally disallowed)")
		}
		var (
			token string
			err   error
		)
		if *tokenStdin {
			token, err = agent.ReadTokenFromStdin(os.Stdin)
		} else {
			token, err = agent.ReadTokenFromFile(*tokenFile)
		}
		if err != nil {
			log.Fatalf("read registration token: %v", err)
		}

		var plugins []string
		for _, p := range strings.Split(*pluginsRaw, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				plugins = append(plugins, trimmed)
			}
		}

		resp, err := agent.Register(context.Background(), agent.RegisterOptions{
			HubURL:            *hubURL,
			ConfigPath:        *cfgPath,
			StatePath:         *statePath,
			KeyPath:           *keyPath,
			Plugins:           plugins,
			Token:             token,
			AllowInsecureHTTP: *allowInsecure,
		})
		if err != nil {
			log.Fatalf("register failed: %v", err)
		}
		fmt.Printf("Registered node %q (%s) in group %q. Registration state saved separately from policy (%s).\n",
			resp.NodeName, resp.NodeID, resp.GroupName, *cfgPath)

	case "rotate-key":
		fs := flag.NewFlagSet("rotate-key", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/server-hub/agent.yaml", "Path to local agent.yaml")
		allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plaintext http:// to loopback Hub (local dev only)")
		_ = fs.Parse(os.Args[2:])

		res, err := agent.RotateKey(context.Background(), agent.RotateKeyOptions{
			ConfigPath:        *cfgPath,
			AllowInsecureHTTP: *allowInsecure,
		})
		if err != nil {
			log.Fatalf("rotate-key failed: %v", err)
		}
		fmt.Printf("Rotated Ed25519 identity key for node %s (%s -> %s).\n",
			res.NodeID, res.OldFingerprint, res.NewFingerprint)

	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		cfgPath := fs.String("config", "/etc/server-hub/agent.yaml", "Path to local agent.yaml")
		allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plaintext http:// to loopback Hub (local dev only)")
		_ = fs.Parse(os.Args[2:])

		cfg, err := agent.LoadConfig(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		if *allowInsecure {
			cfg.AllowInsecureHTTP = true
		}
		if cfg.HubURL == "" || cfg.NodeID == "" {
			log.Fatalf("agent is not registered (hub_url or node_id missing in %s / registration.json)", *cfgPath)
		}
		if _, err := agent.ValidateHubURL(cfg.HubURL, cfg.AllowInsecureHTTP); err != nil {
			log.Fatalf("invalid hub URL: %v", err)
		}
		privKey, _, err := agent.EnsureIdentityKey(cfg.IdentityKeyPath)
		if err != nil {
			log.Fatalf("load identity key: %v", err)
		}

		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		mon := agent.NewMonitor(cfg, privKey)
		log.Printf("server-hub-agent %s starting (node_id=%s plugins=%v ssh_tunnel=%t gpu_cmdline=%t)",
			agent.AgentVersion, cfg.NodeID, cfg.Plugins, cfg.EnableSSHTunnel, cfg.AllowGPUCmdline)
		if err := mon.Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatalf("agent stopped with error: %v", err)
		}

	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q (expected register, run, rotate-key, or version)\n", os.Args[1])
		os.Exit(1)
	}
}
