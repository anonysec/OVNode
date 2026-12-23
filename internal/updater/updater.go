// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package updater

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"ovnode/internal/fsx"
	"ovnode/internal/logging"
)

const lockName = ".update.lock"
const statusName = ".update-status"

var (
	updateLockMu   sync.Mutex
	updateLockFile *os.File
)

// TriggerUpdate runs install.sh update detached via systemd-run. The unit
// lives outside the service sandbox, so it can replace binaries and survive
// the restart. The version must be plain semver and the installer root-owned.
func TriggerUpdate(appDir, version string) error {
	if version != "" {
		if !ValidVersion(version) {
			return fmt.Errorf("invalid target version %q", version)
		}
	}
	installer := filepath.Join(appDir, "install.sh")
	info, err := os.Stat(installer)
	if err != nil {
		return err
	}
	if info.Mode()&0o022 != 0 {
		return fmt.Errorf("install.sh is group/world-writable: refusing update")
	}
	// install.sh must be root-owned so a non-root caller cannot overwrite the
	// node's upgrade script while it runs as root. The check is only meaningful
	// when the updater itself runs as root (the panel runs updates as root);
	// a non-root caller (for example the CI test runner) cannot chown to root,
	// so skip the check itself in that case.
	if os.Getuid() == 0 {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return fmt.Errorf("install.sh is not root-owned: refusing update")
		}
	}

	lockPath := filepath.Join(appDir, lockName)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		return errors.New("update already running")
	}
	// Keep a live reference: an unreferenced os.File is closed by the finalizer,
	// which would silently release the flock midway through the update.
	updateLockMu.Lock()
	if updateLockFile != nil {
		_ = updateLockFile.Close()
	}
	updateLockFile = lockFile
	updateLockMu.Unlock()

	marker := filepath.Join(appDir, statusName)
	_ = os.WriteFile(marker, []byte("running\n"), 0o600)

	// Name the whole instance, not just its AppDir: an installer that only
	// knows the directory derives the first node's unit and data paths.
	unit := "ovnode-update-" + sanitizeUnit(appDir)
	args := []string{"--unit=" + unit, "--collect", "--quiet"}
	for _, kv := range [][2]string{
		{"AppDir", appDir}, {"Version", version}, {"Instance", fsx.InstanceName()},
		{"DataDir", fsx.OVNodeDir()}, {"OpenVpnRoot", fsx.OpenVPNRoot()}, {"LogDir", fsx.LogDir()},
	} {
		args = append(args, "--setenv="+kv[0]+"="+kv[1])
	}
	args = append(args, "/bin/bash", installer, "update")
	cmd := exec.Command("systemd-run", args...) // #nosec G204 -- fixed binary with validated arguments
	cmd.Dir = appDir
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
		"AppDir=" + appDir,
	}
	if version != "" {
		cmd.Env = append(cmd.Env, "Version="+version)
	}
	if err := cmd.Run(); err != nil {
		_ = WriteStatus(appDir, "failed")
		releaseLock(lockFile)
		return fmt.Errorf("could not start the update unit: %w", err)
	}
	// The unit was only started. Keep the lock while it runs, so a second
	// update cannot start.
	go watchUnit(unit, appDir, lockFile)
	return nil
}

func releaseLock(f *os.File) {
	updateLockMu.Lock()
	defer updateLockMu.Unlock()
	if updateLockFile == f {
		updateLockFile = nil
	}
	_ = f.Close() // drops the flock
}

// unitPoll is the pause between looks at the update unit; a var for tests.
var unitPoll = 5 * time.Second

// watchUnit releases the lock when the update unit is gone. A successful update
// restarts the agent and with it this process, so this matters for the others:
// a unit that ends before the installer records a result, for example because
// the download failed, left "running" behind and blocked every later update.
func watchUnit(unit, appDir string, lockFile *os.File) {
	for {
		time.Sleep(unitPoll)
		// The exit code is non-zero for every state but active; the word is
		// what counts. No word means systemd did not answer: ask again.
		out, _ := exec.Command("systemctl", "is-active", unit+".service").Output() // #nosec G204 -- fixed binary, sanitized unit name
		switch strings.TrimSpace(string(out)) {
		case "inactive", "failed", "unknown":
		default:
			continue
		}
		data, _ := os.ReadFile(filepath.Join(appDir, statusName)) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if strings.TrimSpace(string(data)) == "running" {
			logging.Error("the update unit %s ended without a result; see: journalctl -u %s", unit, unit)
			_ = WriteStatus(appDir, "failed")
		}
		releaseLock(lockFile)
		return
	}
}

func WriteStatus(appDir, status string) error {
	if len(status) > 32 {
		status = status[:32]
	}
	return os.WriteFile(filepath.Join(appDir, statusName), []byte(status+"\n"), 0o600)
}

func UpdateStatus(appDir string) string {
	data, err := os.ReadFile(filepath.Join(appDir, statusName)) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		return "idle"
	}
	status := strings.TrimSpace(string(data))
	if status == "running" {
		// A released lock with a running marker means the updater died.
		f, err := os.OpenFile(filepath.Join(appDir, lockName), os.O_RDWR, 0) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if err != nil {
			return "running"
		}
		defer f.Close()
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			return "interrupted"
		}
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return "running"
		}
		return "running"
	}
	if len(status) > 32 {
		status = status[:32]
	}
	return status
}

func sanitizeUnit(appDir string) string {
	// The unit name comes from the app dir so parallel installs do not
	// share one transient unit.
	var b strings.Builder
	for _, r := range filepath.Base(appDir) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "update"
	}
	return b.String()
}

var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// ValidVersion reports whether v is a plain semver X.Y.Z.
func ValidVersion(v string) bool {
	return versionRe.MatchString(v)
}
