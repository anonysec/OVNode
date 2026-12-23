// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package updater

import (
	"runtime"
	"testing"
)

func TestTriggerUpdateHoldsLockAcrossGC(t *testing.T) {
	dir := updateTree(t)
	fakeSystemd(t, "exit 0")
	if err := TriggerUpdate(dir, ""); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.Gosched()
	if got := UpdateStatus(dir); got != "running" {
		t.Fatalf("status after GC = %q, want running", got)
	}
	if err := TriggerUpdate(dir, ""); err == nil {
		t.Fatal("a second update started while the first was in flight")
	}
}
