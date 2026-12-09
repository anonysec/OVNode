// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package ovpn

import (
	"regexp"
	"strings"
)

// peerDevice is the best-effort client identity OpenVPN reports through
// peer info. It is only present when the client sends IV_* variables.
type peerDevice struct {
	Platform string
	Client   string
}

var peerInfoRe = regexp.MustCompile(`(?:^|\s)[^\s:]+:(?:\[AF_INET6?\])?(\[[^\]]+\]|[0-9a-fA-F.]+):(\d+) peer info: ([A-Za-z0-9_]+)=(.*)$`)

func peerAddress(ip, port string) string {
	ip = strings.TrimSpace(ip)
	// OpenVPN's status file keeps the transport prefix on the client address
	// (udp4:1.2.3.4, tcp4-server:1.2.3.4), while peer-info log lines do not.
	for _, prefix := range []string{
		"udp4-server:", "udp6-server:", "tcp4-server:", "tcp6-server:",
		"udp4:", "udp6:", "tcp4:", "tcp6:",
	} {
		if strings.HasPrefix(ip, prefix) {
			ip = strings.TrimPrefix(ip, prefix)
			break
		}
	}
	return strings.Trim(ip, "[]") + ":" + port
}

// parsePeerInfo folds the peer info lines of the OpenVPN logs into one device
// record per client ip:port. Lines for one client arrive consecutively, so a
// later line can overwrite a missing field without losing the rest.
func parsePeerInfo(lines []string) map[string]peerDevice {
	out := map[string]peerDevice{}
	gui := map[string]string{}
	ver := map[string]string{}
	for _, line := range lines {
		m := peerInfoRe.FindStringSubmatch(line)
		if len(m) < 5 {
			continue
		}
		key := peerAddress(m[1], m[2])
		name := m[3]
		value := strings.TrimSpace(m[4])
		switch name {
		case "IV_PLAT", "IV_PLATFORM":
			d := out[key]
			d.Platform = normalizePlatform(value)
			out[key] = d
		case "IV_GUI_VER", "IV_UI_VER":
			gui[key] = value
		case "IV_VER":
			ver[key] = value
		}
	}
	for key, d := range out {
		d.Client = cleanPeerClient(gui[key], ver[key])
		out[key] = d
	}
	for key, value := range gui {
		if _, ok := out[key]; !ok {
			out[key] = peerDevice{Client: cleanPeerClient(value, ver[key])}
		}
	}
	return out
}

func peerInfoDevices() map[string]peerDevice {
	return parsePeerInfo(openvpnLogLines())
}

func normalizePlatform(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "ios":
		return "iOS"
	case "android":
		return "Android"
	case "win", "windows":
		return "Windows"
	case "mac", "macos", "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	case "bsd", "freebsd", "openbsd":
		return "BSD"
	case "":
		return ""
	default:
		return raw
	}
}

// cleanPeerClient turns the long IV_GUI_VER token into something a human can
// read; unknown clients keep their reported string.
func cleanPeerClient(gui, ver string) string {
	raw := strings.TrimSpace(gui)
	if raw != "" {
		low := strings.ToLower(raw)
		switch {
		case strings.Contains(low, "openvpn connect"), strings.Contains(low, "openvpn.connect"):
			if i := strings.LastIndex(raw, "_"); i >= 0 && i+1 < len(raw) {
				v := strings.SplitN(raw[i+1:], "-", 2)[0]
				if strings.TrimSpace(v) != "" {
					return "OpenVPN Connect " + v
				}
			}
			return "OpenVPN Connect"
		case strings.Contains(low, "tunnelblick"):
			if i := strings.LastIndex(raw, "_"); i >= 0 && i+1 < len(raw) {
				v := strings.Fields(raw[i+1:])
				if len(v) > 0 {
					return "Tunnelblick " + v[0]
				}
			}
			return "Tunnelblick"
		}
		if len(raw) > 48 {
			return raw[:48] + "…"
		}
		return raw
	}
	if v := strings.TrimSpace(ver); v != "" {
		return "OpenVPN " + v
	}
	return ""
}
