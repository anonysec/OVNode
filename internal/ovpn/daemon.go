// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"context"
	"io"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"ovnode/internal/fsx"
	"ovnode/internal/logging"
	"ovnode/internal/pki"
)

// stopGrace is how long a child gets to act on SIGTERM before SIGKILL.
const stopGrace = 10 * time.Second

// supervisors is the set of protocols this process keeps alive. It exists only
// in `ovnode serve`: a hook or a CLI call has no children, so its zero value
// supervises nothing.
type supervisorSet struct {
	mu      sync.Mutex
	ctx     context.Context
	running map[string]*supervisedChild
	// stopping holds the last retired child per protocol, so a protocol that
	// is selected again does not race its predecessor for the port.
	stopping map[string]<-chan struct{}
}

type supervisedChild struct {
	cancel context.CancelFunc
	done   chan struct{}
}

var supervisors supervisorSet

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
	supervisors.mu.Lock()
	supervisors.ctx = ctx
	supervisors.running = map[string]*supervisedChild{}
	supervisors.stopping = map[string]<-chan struct{}{}
	supervisors.mu.Unlock()
	return len(supervisors.sync(currentSettings().Protos())) > 0
}

// covers reports whether every protocol has a supervised child. A process that
// supervises nothing has nothing to miss.
func (s *supervisorSet) covers(protos []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil || s.ctx.Err() != nil {
		return true
	}
	for _, proto := range protos {
		if s.running[proto] == nil {
			return false
		}
	}
	return true
}

// sync makes the supervised children match protos: it retires the children of
// deselected protocols and starts the missing ones, whose names it returns.
// Without it a switch from udp to tcp kept the old server running and never
// started the new one.
func (s *supervisorSet) sync(protos []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil || s.ctx.Err() != nil {
		return nil
	}
	for proto, child := range s.running {
		if !slices.Contains(protos, proto) {
			logging.Info("openvpn %s is no longer selected, stopping it", proto)
			child.cancel()
			s.stopping[proto] = child.done
			delete(s.running, proto)
		}
	}
	var started []string
	for _, proto := range protos {
		if s.running[proto] != nil {
			continue
		}
		if _, err := os.Stat(fsx.ServerConf(proto)); err != nil {
			continue
		}
		ctx, cancel := context.WithCancel(s.ctx)
		child := &supervisedChild{cancel: cancel, done: make(chan struct{})}
		previous := s.stopping[proto]
		delete(s.stopping, proto)
		s.running[proto] = child
		go func() {
			defer close(child.done)
			defer cancel()
			if previous != nil {
				<-previous
			}
			go ensureStatusReadable(ctx, proto)
			supervise(ctx, proto)
		}()
		started = append(started, proto)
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
		// SIGTERM, not the default SIGKILL: OpenVPN removes its tun device
		// and tells its clients that it is going away.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = stopGrace
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
		lw := &logLineWriter{}
		cmd.Stdout = io.MultiWriter(lw, io.Discard)
		cmd.Stderr = lw
		err := cmd.Run()
		if err != nil && ctx.Err() == nil {
			logging.Warn("openvpn child exited: %v", err)
		}
		if err == nil {
			// OpenVPN exits with 0 only when it was told to stop, here to
			// pick up new settings. That is no crash, so it is not delayed
			// like one: a few saves in a row would add up to a minute.
			backoff = time.Second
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
