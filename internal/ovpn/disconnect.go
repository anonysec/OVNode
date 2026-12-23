// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"ovnode/internal/pki"
)

// DisconnectUser drops a user's sessions and reports what it did.
//
// only_stale is the safe mode: it never kills a live session, it only drops
// the markers whose session is gone. A user who also holds a healthy session
// must not be disconnected by a stale-marker sweep, and a live session must
// never be killed because of a marker.
func DisconnectUser(cn string, onlyStale bool) (removed []string, killed int, mgmt map[string]any) {
	sessions := AllSessions()
	idx := newLiveIndex(sessions)

	killOK := false
	mgmt = map[string]any{"available": nil, "ok": nil, "skipped": "only_stale"}
	if !onlyStale {
		if !OpenVPNIsRunning() {
			// The tree's OpenVPN is not running: there is nothing to kill
			// and the socket on the port may belong to another tree.
			mgmt = map[string]any{"available": false, "ok": false, "skipped": "openvpn not running"}
		} else {
			killed, killOK = killSessions(cn, sessions)
			mgmt = map[string]any{"available": true, "ok": killOK, "killed_sessions": killed}
		}
	}

	if onlyStale {
		for _, m := range readMarkers() {
			if m.commonName != cn {
				continue
			}
			if m.isLive(idx) {
				continue
			}
			path := filepath.Join(pki.SessionsDir(), m.key)
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				continue
			}
			removed = append(removed, m.key)
		}
	}
	return removed, killed, mgmt
}

// killSessions kills the live sessions of a common name over the management
// socket.
//
// client-kill <CID> targets the exact session regardless of the client's
// current address; kill <cn> is the fallback for a status file that carries
// no client id.
func killSessions(cn string, sessions []Session) (int, bool) {
	// Client ids count up per OpenVPN process, so udp's 3 and tcp's 3 are two
	// different clients: every id is sent only to the socket it came from.
	byProto := map[string][]string{}
	total := 0
	for _, s := range sessions {
		if s.CommonName == cn && isDigits(s.ClientID) {
			byProto[s.Protocol] = append(byProto[s.Protocol], "client-kill "+s.ClientID)
			total++
		}
	}
	if total == 0 {
		// A common name is safe to send everywhere; one protocol answering
		// "not found" does not undo the kill on the other.
		replies, err := SendCommands([]string{"kill " + cn})
		return 0, err == nil && anyReplyOK(replies)
	}
	killed := 0
	for proto, cmds := range byProto {
		replies, err := sendClientKills(proto, cmds)
		if err != nil {
			continue
		}
		for _, r := range replies {
			if replyOK([]string{r}) {
				killed++
			}
		}
	}
	return killed, killed == total
}

// sendClientKills runs client-kill commands against the one management socket
// that owns the ids. Tests replace it to avoid a live socket.
var sendClientKills = SendClientKills

// SendClientKills sends client-kill commands to the owning protocol. Without a
// known protocol the ids are unambiguous only when a single OpenVPN process
// runs; otherwise the call is refused, because broadcasting an id would
// disconnect an unrelated client of the other process.
func SendClientKills(proto string, cmds []string) ([]string, error) {
	if proto == "" {
		protos := currentSettings().Protos()
		if len(protos) != 1 {
			return nil, errors.New("client id has no protocol and more than one is running")
		}
		proto = protos[0]
	}
	return SendCommandsToProtocol(proto, cmds)
}

// anyReplyOK reports whether at least one management reply says SUCCESS.
func anyReplyOK(replies []string) bool {
	for _, r := range replies {
		if replyOK([]string{r}) {
			return true
		}
	}
	return false
}

// replyOK reports whether a management reply says SUCCESS.
func replyOK(replies []string) bool {
	for _, r := range replies {
		if !strings.Contains(strings.ToUpper(r), "SUCCESS") {
			return false
		}
	}
	return len(replies) > 0
}

// isDigits reports whether a string is a non-empty run of digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
