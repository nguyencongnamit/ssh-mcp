// Command ssh-mcp-agent is the check-in agent: it connects out to the
// ssh-mcp server, runs the signed, read-only tasks its compiled-in catalog
// knows, and reports. It never listens on a socket, runs no shell and
// loads no code. See docs/agent.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"syscall"

	"github.com/nguyencongnamit/ssh-mcp/internal/agent"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/cloudid"
)

var version = "dev"

// exitNoRestart tells the service manager not to restart the agent: it
// was stopped, disabled or revoked on purpose (RestartPreventExitStatus).
const exitNoRestart = 3

func main() {
	agent.Version = version
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssh-mcp-agent:", err)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	cmd := "run"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	path := fs.String("config", agent.DefaultConfigPath, "root-owned agent configuration")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	switch cmd {
	case "version":
		fmt.Println(version)
		return 0, nil
	case "catalog":
		names := append([]string(nil), agentproto.Catalog...)
		sort.Strings(names)
		for _, n := range names {
			fmt.Println(n)
		}
		return 0, nil
	case "check":
		cfg, _, err := loadConfig(*path)
		if err != nil {
			return 1, err
		}
		fmt.Printf("config ok: server %s, host %s, incident_mode=%v, memory_capture=%v, journal=%v\n",
			cfg.Server, cfg.Host, cfg.IncidentMode, cfg.MemoryCapture, cfg.Journal.Enabled)
		fmt.Println("sandbox:", agent.SandboxReport())
		return 0, nil
	case "run":
	default:
		return 2, errors.New("usage: ssh-mcp-agent [run|check|catalog|version] [-config path]")
	}
	cfg, raw, err := loadConfig(*path)
	if err != nil {
		return 1, err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if os.Geteuid() == 0 {
		return exitNoRestart, errors.New("refusing to run as root: run as the agent-ro user (see deploy/ssh-mcp-agent.service)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	a := &agent.Agent{Cfg: cfg, ConfigRaw: raw, Exec: newExecutor(cfg), Log: log}
	switch cfg.Identity {
	case "ec2":
		a.IdentityFn = cloudid.FetchEC2
	case "auto":
		a.IdentityFn = cloudid.FetchEC2 // nil when there is no metadata service
	}
	if cfg.Journal.Enabled {
		j, err := agent.NewJournal(cfg)
		if err != nil {
			log.Warn("journal unavailable", "err", err)
		} else {
			a.Journal = j
		}
	}
	log.Info("starting", "version", version, "host", cfg.Host, "server", cfg.Server, "sandbox", agent.SandboxReport())
	if err := a.Start(ctx); err != nil {
		if errors.Is(err, agent.ErrDisabled) || errors.Is(err, agent.ErrRevoked) {
			return exitNoRestart, err
		}
		return 1, err
	}
	err = a.Run(ctx)
	switch {
	case err == nil:
		return 0, nil
	case errors.Is(err, agent.ErrStopped), errors.Is(err, agent.ErrDisabled), errors.Is(err, agent.ErrRevoked):
		log.Warn("agent exiting", "reason", err.Error())
		return exitNoRestart, err
	}
	return 1, err
}

func loadConfig(path string) (*agent.Config, []byte, error) {
	b, err := agent.ReadRootOwned(path)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := agent.ParseConfig(b)
	if err != nil {
		return nil, nil, err
	}
	return cfg, b, nil
}
