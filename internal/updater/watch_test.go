// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package updater

import (
	"testing"
	"time"
)

// The agent held the lock and the "running" marker until it was restarted, so
// one failed download blocked all later updates.
func TestFailedUnitReleasesTheUpdate(t *testing.T) {
	dir := updateTree(t)
	set := fakeSystemd(t, "exit 0")

	if err := TriggerUpdate(dir, "2.0.30"); err != nil {
		t.Fatal(err)
	}
	// Neither a running unit nor a silent systemd ends the update.
	set("")
	time.Sleep(50 * time.Millisecond)
	if got := UpdateStatus(dir); got != "running" {
		t.Fatalf("status while the unit runs = %q", got)
	}
	if err := TriggerUpdate(dir, "2.0.30"); err == nil {
		t.Fatal("a second update started while the first one runs")
	}
	set("inactive")
	waitLockFree(t)
	if got := UpdateStatus(dir); got != "failed" {
		t.Fatalf("status after the unit died = %q, want failed", got)
	}

	// The installer's own result is kept, and the lock is free again.
	set("active")
	if err := TriggerUpdate(dir, "2.0.30"); err != nil {
		t.Fatalf("update after a failed one: %v", err)
	}
	if err := WriteStatus(dir, "rolled_back"); err != nil {
		t.Fatal(err)
	}
	set("inactive")
	waitLockFree(t)
	if got := UpdateStatus(dir); got != "rolled_back" {
		t.Fatalf("status = %q, want the installer's rolled_back", got)
	}
}

func TestUnitThatDoesNotStartIsNotRunning(t *testing.T) {
	dir := updateTree(t)
	fakeSystemd(t, "exit 1")
	for range 2 {
		if err := TriggerUpdate(dir, ""); err == nil || err.Error() == "update already running" {
			t.Fatalf("err = %v", err)
		}
	}
	if got := UpdateStatus(dir); got != "failed" {
		t.Fatalf("status = %q", got)
	}
}
