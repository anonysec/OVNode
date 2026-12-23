// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"slices"
	"strings"
	"testing"

	"ovnode/internal/settings"
)

func recordClientKills(t *testing.T, reply func(proto, cmd string) string) *[]string {
	t.Helper()
	prev := sendClientKills
	t.Cleanup(func() { sendClientKills = prev })
	var sent []string
	sendClientKills = func(proto string, cmds []string) ([]string, error) {
		var out []string
		for _, cmd := range cmds {
			sent = append(sent, proto+"|"+cmd)
			out = append(out, reply(proto, cmd))
		}
		return out, nil
	}
	return &sent
}

// Client ids are per process. Kicking alice (udp id 3) must not reach the tcp
// process, where id 3 is somebody else.
func TestKillSessionsStaysOnTheOwningProtocol(t *testing.T) {
	sent := recordClientKills(t, func(string, string) string { return "SUCCESS: client-kill command succeeded" })
	killed, ok := killSessions("alice", []Session{
		{CommonName: "alice", ClientID: "3", Protocol: "udp"},
		{CommonName: "alice", ClientID: "5", Protocol: "tcp"},
		{CommonName: "bob", ClientID: "3", Protocol: "tcp"},
	})
	if killed != 2 || !ok {
		t.Fatalf("killed=%d ok=%v, want 2 true", killed, ok)
	}
	slices.Sort(*sent)
	if want := []string{"tcp|client-kill 5", "udp|client-kill 3"}; !slices.Equal(*sent, want) {
		t.Fatalf("sent %v, want %v", *sent, want)
	}
}

func TestKillSessionsReportsPartialFailure(t *testing.T) {
	recordClientKills(t, func(proto, _ string) string {
		if proto == "tcp" {
			return "ERROR: client-kill command failed"
		}
		return "SUCCESS: client-kill command succeeded"
	})
	killed, ok := killSessions("alice", []Session{
		{CommonName: "alice", ClientID: "3", Protocol: "udp"},
		{CommonName: "alice", ClientID: "5", Protocol: "tcp"},
	})
	if killed != 1 || ok {
		t.Fatalf("killed=%d ok=%v, want 1 false", killed, ok)
	}
}

func TestSendClientKillsRefusesAmbiguousID(t *testing.T) {
	previewSetup(t)
	s := settings.Defaults()
	s.Protocol = settings.ProtoBoth
	if err := settings.Save(s); err != nil {
		t.Fatal(err)
	}
	_, err := SendClientKills("", []string{"client-kill 3"})
	if err == nil || !strings.Contains(err.Error(), "no protocol") {
		t.Fatalf("err = %v, want a refusal", err)
	}
}
