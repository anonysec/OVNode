// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	unitPoll = 10 * time.Millisecond
	os.Exit(m.Run())
}

// fakeSystemd puts stub systemd programs first in PATH: run is the body of
// systemd-run, and the returned function sets what `systemctl is-active` says,
// "active" at first. The unit ends with the test, and its watcher with it.
func fakeSystemd(t *testing.T, run string) (set func(state string)) {
	t.Helper()
	bin := t.TempDir()
	state := filepath.Join(bin, "state")
	set = func(s string) {
		t.Helper()
		if err := os.WriteFile(state+".new", []byte(s+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(state+".new", state); err != nil {
			t.Fatal(err)
		}
	}
	set("active")
	for name, body := range map[string]string{"systemd-run": run, "systemctl": `cat "` + state + `"; exit 3`} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() {
		set("inactive")
		waitLockFree(t)
	})
	return set
}

func waitLockFree(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		updateLockMu.Lock()
		free := updateLockFile == nil
		updateLockMu.Unlock()
		if free {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the update lock was not released")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func updateTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "install.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTriggerUpdatePassesInstanceIdentity(t *testing.T) {
	dir := updateTree(t)
	record := filepath.Join(t.TempDir(), "args")
	fakeSystemd(t, `printf '%s\n' "$@" > "`+record+`"`)
	t.Setenv("Instance", "node2")
	t.Setenv("DataDir", "/srv/node2")
	t.Setenv("OpenVpnRoot", "/srv/node2/vpn")
	t.Setenv("LogDir", "/srv/node2/log")
	if err := TriggerUpdate(dir, "2.0.30"); err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--setenv=AppDir=" + dir, "--setenv=Version=2.0.30", "--setenv=Instance=node2",
		"--setenv=DataDir=/srv/node2", "--setenv=OpenVpnRoot=/srv/node2/vpn", "--setenv=LogDir=/srv/node2/log",
	} {
		if !strings.Contains(string(args), want+"\n") {
			t.Errorf("systemd-run did not receive %s:\n%s", want, args)
		}
	}
}
