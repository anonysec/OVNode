// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ovnode/internal/pki"
	"ovnode/internal/settings"
)

// fakeOpenVPN behaves like the daemon as far as the supervisor can see: it
// writes the pid file beside its config and exits on SIGTERM.
const fakeOpenVPN = `#!/bin/bash
echo $$ > "$(dirname "$2")/ovnode.pid"
trap 'exit 0' TERM
while :; do sleep 0.02; done
`

func superviseFake(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "openvpn"), []byte(fakeOpenVPN), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	previewSetup(t)
	EnsureServerConf()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		supervisors.mu.Lock()
		var waits []<-chan struct{}
		for _, child := range supervisors.running {
			waits = append(waits, child.done)
		}
		for _, done := range supervisors.stopping {
			waits = append(waits, done)
		}
		supervisors.ctx, supervisors.running, supervisors.stopping = nil, nil, nil
		supervisors.mu.Unlock()
		for _, done := range waits {
			<-done
		}
	})
	if !SuperviseOpenVPN(ctx) {
		t.Fatal("supervisor did not start")
	}
}

func waitProtos(t *testing.T, udp, tcp bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		gotUDP, gotTCP := pidFileAlive(pki.PIDFile("udp")), pidFileAlive(pki.PIDFile("tcp"))
		if gotUDP == udp && gotTCP == tcp {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("running udp=%v tcp=%v, want udp=%v tcp=%v", gotUDP, gotTCP, udp, tcp)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Supervisors used to exist only for the protocols selected at boot. Every
// switch must stop the old server and start the new one.
func TestProtocolSwitchMovesTheRunningServer(t *testing.T) {
	superviseFake(t)
	waitProtos(t, true, false)
	for _, step := range []struct {
		proto    string
		udp, tcp bool
	}{{"tcp", false, true}, {"both", true, true}, {"udp", true, false}, {"tcp", false, true}, {"udp", true, false}} {
		res, err := ChangeConfig(ChangeConfigRequest{Protocol: step.proto, OVPNPort: 1194})
		if err != nil {
			t.Fatalf("switch to %s: %v", step.proto, err)
		}
		if !res.Changed || !res.RestartRequired {
			t.Fatalf("switch to %s = %+v", step.proto, res)
		}
		waitProtos(t, step.udp, step.tcp)
	}
}

func waitNewPID(t *testing.T, before string) string {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		after, _ := os.ReadFile(pki.PIDFile("udp"))
		if len(after) > 0 && string(after) != before && pidFileAlive(pki.PIDFile("udp")) {
			return string(after)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the udp server was not restarted")
	return ""
}

func TestPortChangeRestartsTheSameServer(t *testing.T) {
	superviseFake(t)
	waitProtos(t, true, false)
	before, err := os.ReadFile(pki.PIDFile("udp"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ChangeConfig(ChangeConfigRequest{Protocol: settings.ProtoUDP, OVPNPort: 8443}); err != nil {
		t.Fatal(err)
	}
	waitNewPID(t, string(before))
}

// A change that is not in server.conf used to send SIGHUP and drop everyone.
// Others restart the server, and doing so repeatedly must not run into the
// growing delay that is meant for crashes.
func TestSettingsRestartOnlyWhenServerConfChanges(t *testing.T) {
	superviseFake(t)
	waitProtos(t, true, false)
	data, err := os.ReadFile(pki.PIDFile("udp"))
	if err != nil {
		t.Fatal(err)
	}
	pid := string(data)
	address := "vpn.example.org"
	res, err := applySettingsPatch(SettingsPatch{TunnelAddress: &address, ExtraPorts: &[]int{8443}})
	if err != nil || !res.HotReload || res.RestartRequired {
		t.Fatalf("result %+v, %v", res, err)
	}
	time.Sleep(200 * time.Millisecond)
	if data, _ := os.ReadFile(pki.PIDFile("udp")); string(data) != pid || !pidFileAlive(pki.PIDFile("udp")) {
		t.Fatal("OpenVPN was touched by a change that is not in server.conf")
	}
	start := time.Now()
	for _, mssfix := range []int{1300, 1310, 1320, 1330} {
		if _, err := applySettingsPatch(SettingsPatch{Mssfix: &mssfix}); err != nil {
			t.Fatal(err)
		}
		pid = waitNewPID(t, pid)
	}
	if took := time.Since(start); took > 7*time.Second {
		t.Errorf("four restarts took %v", took)
	}
}
