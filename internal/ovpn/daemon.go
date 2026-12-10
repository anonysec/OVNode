// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"context"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"ovnode/internal/fsx"
	"ovnode/internal/logging"
	"ovnode/internal/pki"
)

// SuperviseOpenVPN runs the OpenVPN daemon as a child of the agent process.
//
// Before OpenVPN ran as a separate unit; now it is a child of the agent and
// is respawned by SuperviseOpenVPN. There is no separate unit to restart.
func SuperviseOpenVPN(ctx context.Context) bool {
	if _, err := exec.LookPath("openvpn"); err != nil {
		return false
	}
	if !pki.IsInstalledTree() {
		return false
	}
	started := false
	for _, proto := range currentSettings().Protos() {
		conf := fsx.ServerConf(proto)
		if _, err := os.Stat(conf); err != nil {
			continue
		}
		go supervise(ctx, proto)
		go ensureStatusReadable(ctx, proto)
		started = true
	}
	return started
}

type logLineWriter struct{ buf strings.Builder }

func (w *logLineWriter) Write(p []byte) (int, error) {
	w.buf.Write(p)
	for {
		s := w.buf.String()
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(s[:i], "\r")
		if line != "" {
			logging.Info("openvpn: %s", line)
		}
		w.buf.Reset()
		w.buf.WriteString(s[i+1:])
	}
	return len(p), nil
}

// ensureStatusReadable makes the OpenVPN status file readable by the hook
// user. OpenVPN starts as root and creates the file 0600 root:root; the hooks
// run as RuntimeUser and cannot read it, which hides live sessions from the
// status fallback.
func ensureStatusReadable(ctx context.Context, proto string) {
	path := fsx.StatusFile(proto)
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(path); err == nil {
			if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- public/runtime-readable file
				log.Printf("openvpn: make %s readable: %v", path, err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func supervise(ctx context.Context, proto string) {
	conf := fsx.ServerConf(proto)
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		started := time.Now()
		cmd := exec.CommandContext(ctx, "openvpn", "--config", conf) // #nosec G204 -- fixed binary with validated arguments
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
		lw := &logLineWriter{}
		cmd.Stdout = io.MultiWriter(lw, io.Discard)
		cmd.Stderr = lw
		if err := cmd.Run(); err != nil {
			logging.Warn("openvpn child exited: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if time.Since(started) > 5*time.Minute {
			backoff = time.Second
		} else {
			backoff *= 2
			if backoff > 60*time.Second {
				backoff = 60 * time.Second
			}
		}
		logging.Info("respawning openvpn")
	}
}
