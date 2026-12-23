// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package commands

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestOperationLockHoldsWhileOwnerLives(t *testing.T) {
	c := &Config{DataBase: t.TempDir()}
	if err := c.operationBegin("update"); err != nil {
		t.Fatal(err)
	}
	// The owner is this process, so it is alive.
	err := c.operationBegin("uninstall")
	if err == nil || !strings.Contains(err.Error(), strconv.Itoa(os.Getpid())) {
		t.Fatalf("second operation = %v, want a refusal that names the owner", err)
	}
	c.operationEnd()
	if err := c.operationBegin("uninstall"); err != nil {
		t.Fatalf("after release: %v", err)
	}
	c.operationEnd()
}

func TestOperationLockOfDeadOwnerIsTaken(t *testing.T) {
	c := &Config{DataBase: t.TempDir()}
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(c.DataBase, ".operation.lock")
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lock, "pid"), []byte(strconv.Itoa(dead.Process.Pid)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.operationBegin("update"); err != nil {
		t.Fatalf("stale lock not taken over: %v", err)
	}
	c.operationEnd()
}
