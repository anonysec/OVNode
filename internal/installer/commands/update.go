package commands

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"ovnode/internal/assets"
	"ovnode/internal/fsx"
	"ovnode/internal/installer"
	"ovnode/internal/logging"
	"ovnode/internal/updater"
	"ovnode/internal/version"
)

type updateCtx struct {
	from, safety, identity string
}

// stageStaticAssets carries everything the new tree needs besides the binary:
// the identity file, the version marker and the embedded shell scripts. The
// update renames the staged directory into place, so without this the service
// starts with no EnvironmentFile and systemd refuses to spawn it.
func stageStaticAssets(oldDir, stage string) error {
	for _, item := range []struct {
		name string
		mode os.FileMode
	}{{".env", 0o600}, {"VERSION", 0o644}, {installMarker, 0o644}} {
		data, err := os.ReadFile(filepath.Join(oldDir, item.name)) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if err := os.WriteFile(filepath.Join(stage, item.name), data, item.mode); err != nil { // #nosec G703 -- path is built from fixed fsx paths and validated config
			return err
		}
	}
	return writeStagedAssets(stage)
}

// writeStagedAssets writes the shell files embedded in the release being
// installed, not the ones in the process doing the update. Running the staged
// binary is what keeps install.sh, ovnode.sh and lib.sh in step with the new
// agent; the running binary's copy is a fallback for a local update that has
// no downloaded binary.
func writeStagedAssets(stage string) error {
	bin := filepath.Join(stage, "ovnode")
	if info, err := os.Stat(bin); err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
		out, err := exec.Command(bin, "assets", "write", "--dest", stage).CombinedOutput() // #nosec G204 -- fixed binary with validated arguments
		if err != nil {
			return fmt.Errorf("staged release cannot write its assets: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	_, err := assets.Write(stage)
	return err
}

// Update reproduces do_update, including the failover ordering.
func Update(c *Config, runner Runner) error {
	if _, err := os.Stat(c.AppDir); err != nil {
		return notInstalled("(%s missing)", c.AppDir)
	}
	if _, err := os.Stat(c.AgentBin()); err != nil {
		return fmt.Errorf("the node agent binary is missing (%s), reinstall instead of updating", c.AgentBin())
	}
	if err := checkRoot(); err != nil {
		return fmt.Errorf("%w: %d", ErrRoot, ExitError)
	}
	if !c.Local {
		if err := c.resolveVersion(); err != nil {
			return err
		}
	}
	if err := c.operationBegin("update"); err != nil {
		return err
	}
	defer c.operationEnd()
	c.recoverEnvFromDotEnv()
	// [1/6] Backup — safety bundle before anything else.
	safety, err := installer.Bundle(c.AppDir, c.DataDir(), c.OpenVPNRoot, c.backupRoot(), c.NodeName, version.Version)
	if err != nil {
		return fmt.Errorf("could not create the mandatory state safety snapshot: %w", err)
	}
	// Record the running version in the tree and snapshot it before the
	// swap, so `ovnode rollback` has the exact release to return to.
	verPath := filepath.Join(c.AppDir, "VERSION")
	if _, err := os.Stat(verPath); os.IsNotExist(err) {
		if err := os.WriteFile(verPath, []byte(version.Version+"\n"), 0o644); err != nil { // #nosec G306 -- config/script file, no secrets
			logging.Event(fsx.LogFile(), "update: write current VERSION: %v", err)
		}
	}
	if _, err := installer.SnapshotCode(c.AppDir, c.backupRoot(), "node"); err != nil {
		return fmt.Errorf("could not snapshot the current release for rollback: %w", err)
	}
	from := version.Version
	identity := installer.IdentitySHA(c.NodeName, c.APIKey)
	u := &updateCtx{from: from, safety: safety, identity: identity}
	// [2/6] Stage — fetch and stage the candidate.
	stage := c.AppDir + ".staging"
	_ = os.RemoveAll(stage)
	if err := os.MkdirAll(stage, 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return err
	}
	if err := c.fetchRelease(filepath.Join(stage, "ovnode")); err != nil {
		return err
	}
	if err := stageStaticAssets(c.AppDir, stage); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "VERSION"), []byte(c.Version+"\n"), 0o644); err != nil { // #nosec G306 -- config/script file, no secrets
		return fmt.Errorf("write staged version: %w", err)
	}
	// [3/6] Maintenance
	marker := u.marker(c)
	if err := os.MkdirAll(filepath.Dir(marker), 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return err
	}
	if err := os.WriteFile(marker, []byte{}, 0o600); err != nil {
		return err
	}
	u.writeState(c, "activating", c.Version)
	// [4/6] Activate — atomic rename, previous is kept for failover.
	previous := c.AppDir + ".previous"
	_ = os.RemoveAll(previous)
	if err := os.Rename(c.AppDir, previous); err != nil {
		// Previous tree vanished mid-flight: maintenance stays, journal says so.
		u.writeState(c, "recovery_required", c.Version)
		return fmt.Errorf("could not activate the staged release; the previous release remains active and state was not changed: %d", ExitError)
	}
	if err := os.Rename(stage, c.AppDir); err != nil {
		// Put the old tree back, clear the marker — rollback contract.
		state := "failed_over"
		if _, err := os.Stat(c.AppDir); err != nil && os.IsNotExist(err) {
			state = "recovery_required"
		}
		_ = os.Remove(marker)
		u.writeState(c, state, c.Version)
		if _, err := os.Stat(c.AppDir); err != nil {
			_ = os.Rename(previous, c.AppDir)
		}
		return fmt.Errorf("could not activate or restore release files; writes remain blocked; run: ovnode recover-update: %d", ExitError)
	}
	// Candidate starts.
	if err := c.writeSystemdUnit(runner); err != nil {
		return failover(c, u, runner)
	}
	if err := c.writeNatUnit(runner); err != nil {
		return failover(c, u, runner)
	}
	if err := c.installAgentBinary(); err != nil {
		logging.Event(fsx.LogFile(), "update: install CLI: %v", err)
	}
	if err := systemctlBounded(runner, "restart", c.Service); err != nil {
		return failover(c, u, runner)
	}
	// [5/6] Verify
	scheme := "http"
	if c.TLSMethod != "none" {
		scheme = "https"
	}
	healthURL := scheme + "://127.0.0.1:" + c.Port + "/sync/health"
	if !healthCheck(healthURL, 60) {
		return failover(c, u, runner)
	}
	// [6/6] Commit
	_ = os.Remove(marker)
	if err := c.setupNAT(runner); err != nil {
		logging.Event(fsx.LogFile(), "update: apply NAT: %v", err)
	}
	if err := c.setupLogrotate(); err != nil {
		logging.Event(fsx.LogFile(), "update: apply logrotate: %v", err)
	}
	if !healthCheck(healthURL, 60) {
		if err := os.WriteFile(marker, []byte{}, 0o600); err != nil {
			logging.Event(fsx.LogFile(), "update: rewrite maintenance marker: %v", err)
		}
		u.writeState(c, "recovery_required", c.Version)
		return fmt.Errorf("candidate passed verification but failed its final check; writes are blocked; run: ovnode recover-update")
	}
	u.writeState(c, "committed", c.Version)
	logging.Event(fsx.LogFile(), "update: %s -> %s committed", from, c.Version)
	u.writeStatus(c.AppDir, "completed")
	_ = os.RemoveAll(previous)
	c.installCLI()
	return nil
}

func failover(c *Config, u *updateCtx, runner Runner) error {
	// Same ordering as node_failover: stop, restore previous + state, restart.
	_ = systemctlBounded(runner, "stop", c.Service)
	previous := c.AppDir + ".previous"
	stage := c.AppDir + ".staging"
	_ = os.RemoveAll(stage)
	_ = os.Rename(c.AppDir, stage)
	if err := os.Rename(previous, c.AppDir); err != nil {
		u.writeState(c, "recovery_required", c.Version)
		return fmt.Errorf("automatic failover could not restore the previous release; snapshot: %s", u.safety)
	}
	if err := installer.Restore(u.safety, c.AppDir, c.DataBase, c.OpenVPNRoot); err != nil {
		u.writeState(c, "recovery_required", c.Version)
		return fmt.Errorf("previous code was restored but state could not be restored")
	}
	if err := systemctlBounded(runner, "restart", c.Service); err != nil {
		u.writeState(c, "recovery_required", c.Version)
		return fmt.Errorf("previous release restored but will not start")
	}
	scheme := "http"
	if c.TLSMethod != "none" {
		scheme = "https"
	}
	healthURL := scheme + "://127.0.0.1:" + c.Port + "/sync/health"
	if healthCheck(healthURL, 60) {
		_ = os.Remove(u.marker(c))
		u.writeState(c, "failed_over", c.Version)
		logging.Event(fsx.LogFile(), "update: %s -> %s failed over to %s", u.from, c.Version, u.from)
		u.writeStatus(c.AppDir, "failed_over")
		return fmt.Errorf("update failed over safely to v%s; state was restored from %s; check logs before retrying", u.from, u.safety)
	}
	u.writeState(c, "recovery_required", c.Version)
	u.writeStatus(c.AppDir, "recovery_required")
	return fmt.Errorf("failover did not restore health either; state backup at %s", u.safety)
}

func (u *updateCtx) marker(c *Config) string {
	return filepath.Join(c.DataDir(), "update-maintenance")
}

func (u *updateCtx) statePath(c *Config) string {
	return filepath.Join(c.DataBase, "update-state.json")
}

// writeState records the update journal; recovery commands read this file, so
// a failed write must appear in the update log even though the update continues.
func (u *updateCtx) writeState(c *Config, state, version string) {
	if err := installer.WriteUpdateState(u.statePath(c), state, u.from, version, u.safety, u.identity); err != nil {
		logging.Event(fsx.LogFile(), "update: state %s write failed: %v", state, err)
	}
}

func (u *updateCtx) writeStatus(appDir, status string) {
	if err := updater.WriteStatus(appDir, status); err != nil {
		logging.Event(fsx.LogFile(), "update: status %s write failed: %v", status, err)
	}
}

func (c *Config) recoverEnvFromDotEnv() {
	if c.NodeName == "" {
		c.NodeName = c.EnvGet("Instance")
	}
	if c.NodeName == "" {
		c.NodeName = "ovnode"
	}
	if c.Port == "" {
		c.Port = c.EnvGet("ApiPort")
	}
	if c.Port == "" {
		c.Port = "2083"
	}
	// Identity is never regenerated on update.
	c.APIKey = c.EnvGet("ApiKey")
	// Keep the install's TLS material unless the caller passed one.
	if c.TLSKey == "" {
		c.TLSKey = c.EnvGet("TlsKeyFile")
	}
	if c.TLSCert == "" {
		c.TLSCert = c.EnvGet("TlsCertFile")
	}
	if os.Getenv("TlsMethod") == "" {
		if c.TLSCert != "" && c.TLSKey != "" {
			c.TLSMethod = "custom"
		}
	}
	if !c.IPv6 && c.EnvGet("EnableIpv6") == "1" {
		c.IPv6 = true
	}
}
