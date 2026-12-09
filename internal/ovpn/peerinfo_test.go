// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import "testing"

func TestParsePeerInfo(t *testing.T) {
	lines := []string{
		"2026-12-08 18:54:23 udp4:203.0.113.7:38196 peer info: IV_VER=3.11.8",
		"2026-12-08 18:54:23 udp4:203.0.113.7:38196 peer info: IV_PLAT=ios",
		"2026-12-08 18:54:23 udp4:203.0.113.7:38196 peer info: IV_GUI_VER=net.openvpn.connect.ios_3.7.4-7008",
		"2026-12-08 18:55:23 tcp4-server:[AF_INET]198.51.100.8:5000 peer info: IV_PLAT=win",
		"2026-12-08 18:55:23 tcp4-server:[AF_INET]198.51.100.8:5000 peer info: IV_GUI_VER=OpenVPN_GUI_11",
	}
	got := parsePeerInfo(lines)

	ios := got["203.0.113.7:38196"]
	if ios.Platform != "iOS" || ios.Client != "OpenVPN Connect 3.7.4" {
		t.Errorf("ios = %#v", ios)
	}
	win := got["198.51.100.8:5000"]
	if win.Platform != "Windows" || win.Client != "OpenVPN_GUI_11" {
		t.Errorf("windows = %#v", win)
	}
}

func TestParsePeerInfoIgnoresUnrelatedLines(t *testing.T) {
	if got := parsePeerInfo([]string{"2026-12-08 18:54:23 udp4:203.0.113.7:38196 VERIFY OK: depth=0, CN=42"}); len(got) != 0 {
		t.Errorf("unrelated log line produced %#v", got)
	}
}

func TestPeerAddressStripsStatusTransportPrefix(t *testing.T) {
	cases := map[string]string{
		"udp4:203.0.113.7":         "203.0.113.7:38196",
		"tcp4-server:198.51.100.8": "198.51.100.8:38196",
		"[2001:db8::1]":            "2001:db8::1:38196",
	}
	for in, want := range cases {
		if got := peerAddress(in, "38196"); got != want {
			t.Errorf("peerAddress(%q) = %q, want %q", in, got, want)
		}
	}
}
