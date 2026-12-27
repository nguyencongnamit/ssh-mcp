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
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/nguyencongnamit/ssh-mcp/internal/agent"
	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/cloudid"
)

var version = "dev"

// exitNoRestart tells the service manager not to restart the agent: it
// was stopped, disabled or revoked on purpose (systemd
// RestartPreventExitStatus=3, the Windows recovery actions). launchd cannot
// exempt one exit code, so on macOS it is 0 and the job restarts only on a
// failure (KeepAlive SuccessfulExit=false).
var exitNoRestart = 3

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
		names := slices.DeleteFunc(append([]string(nil), agentproto.Catalog...), func(n string) bool {
			return slices.Contains(agentproto.WindowsOnly, n)
		})
		if runtime.GOOS == "windows" {
			names = append([]string(nil), agent.WinTools...)
		}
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
	case "update":
		return update(*path)
	case "run":
	default:
		return 2, errors.New("usage: ssh-mcp-agent [run|check|update|catalog|version] [-config path]")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		// The Unix executor is the helper with Linux or macOS commands: on
		// any other system every tool would fail after enrolment.
		return exitNoRestart, fmt.Errorf("the agent runs on Linux, Windows and macOS only, not %s", runtime.GOOS)
	}
	cfg, raw, err := loadConfig(*path)
	if err != nil {
		return 1, err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if privileged() {
		return exitNoRestart, errors.New(privilegedHint)
	}
	body := func(ctx context.Context) (int, error) { return runAgent(ctx, cfg, raw, log) }
	if is, code, err := asService(body); is {
		return code, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return body(ctx)
}

func runAgent(ctx context.Context, cfg *agent.Config, raw []byte, log *slog.Logger) (int, error) {
	a := &agent.Agent{Cfg: cfg, ConfigRaw: raw, Exec: newExecutor(cfg), Log: log}
	// A Compute Engine token's audience is the server URL the agent uses.
	gcp := func(ctx context.Context) *agentproto.Identity {
		return cloudid.FetchGCP(ctx, strings.TrimSuffix(cfg.Server, "/"))
	}
	switch cfg.Identity {
	case "ec2":
		a.IdentityFn = cloudid.FetchEC2
	case "gcp":
		a.IdentityFn = gcp
	case "auto":
		// Each returns nil when its metadata service is not there.
		a.IdentityFn = func(ctx context.Context) *agentproto.Identity {
			if id := cloudid.FetchEC2(ctx); id != nil {
				return id
			}
			return gcp(ctx)
		}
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
	err := a.Run(ctx)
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

// update applies a parked, signed update offer (root from the
// ssh-mcp-agent-update timer; SYSTEM from the ssh-mcp-agent-update
// scheduled task on Windows).
func update(path string) (int, error) {
	if err := updaterPrivileges(); err != nil {
		return 1, err
	}
	cfg, _, err := loadConfig(path)
	if err != nil {
		return 1, err
	}
	if cfg.ReleaseKey == "" {
		fmt.Println("self-update is off (no release_key in the agent configuration)")
		return 0, nil
	}
	if _, err := os.Lstat(cfg.DisableFile); err == nil {
		fmt.Println("the agent is disabled (" + cfg.DisableFile + "): no update")
		return 0, nil
	}
	key, err := agent.LoadReleaseKey(cfg.ReleaseKey)
	if err != nil {
		return 1, err
	}
	bin, err := os.Executable()
	if err != nil {
		return 1, err
	}
	u := &agent.Updater{Cfg: cfg, BinPath: bin, Current: version, Key: key, Wait: 2 * time.Minute,
		Log: func(f string, a ...any) { fmt.Printf(f+"\n", a...) }, Restart: restartAgent, Stop: stopAgent}
	err = u.Run(context.Background())
	if errors.Is(err, agent.ErrNoOffer) {
		return 0, nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}
