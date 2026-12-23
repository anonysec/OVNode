// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTriggerUpdatePassesInstanceIdentity(t *testing.T) {
	dir, bin := t.TempDir(), t.TempDir()
	record := filepath.Join(bin, "args")
	if err := os.WriteFile(filepath.Join(dir, "install.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \""+record+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(func() {
		updateLockMu.Lock()
		defer updateLockMu.Unlock()
		if updateLockFile != nil {
			_ = updateLockFile.Close()
			updateLockFile = nil
		}
	})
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
