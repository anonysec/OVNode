// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

// Package policy holds the desired-state policy files (ports, DNS, IPv6)
// and their server.conf rewriters.
package policy

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"ovnode/internal/fsx"
)

func statePath(name string) string {
	return filepath.Join(fsx.OVNodeDir(), name)
}

// ── Ports ────────────────────────────────────────────────────────────

func PortsStatePath() string { return statePath("ports") }

func reservedExtraPorts(primary int) map[int]bool {
	m := map[int]bool{
		22:      true,
		primary: true,
		7505:    true,
		2083:    true,
	}
	// management/API ports may be overridden by env
	if mp := envInt("ManagementPort", 7505); mp > 0 {
		m[mp] = true
	}
	if ap := envInt("ApiPort", 2083); ap > 0 {
		m[ap] = true
	}
	if !allowWebExtraPorts() {
		m[80] = true
		m[443] = true
	}
	return m
}

func allowWebExtraPorts() bool {
	for _, name := range []string{"AllowExtraWebPorts", "AllowPrivilegedExtraPorts", "AllowExtraWebPorts", "AllowPrivilegedExtraPorts"} {
		v := strings.ToLower(strings.TrimSpace(fsx.Get(name, "")))
		if v == "1" || v == "true" || v == "yes" || v == "on" {
			return true
		}
	}
	return false
}

func envInt(name string, def int) int {
	v := strings.TrimSpace(fsx.Get(name, ""))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// ValidateExtraPorts strictly validates pushed extra ports.
func ValidateExtraPorts(raw string, primary int) ([]int, error) {
	out := []int{}
	seen := map[int]bool{}
	reserved := reservedExtraPorts(primary)
	count := 0
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		n, err := strconv.Atoi(tok)
		if err != nil {
			return nil, fmt.Errorf("invalid extra port %q", tok)
		}
		if n < 1 || n > 65535 {
			return nil, fmt.Errorf("extra port %d out of range", n)
		}
		if reserved[n] {
			return nil, fmt.Errorf("extra port %d is reserved", n)
		}
		if seen[n] {
			continue
		}
		if count >= 16 {
			return nil, fmt.Errorf("too many extra ports (max 16)")
		}
		seen[n] = true
		out = append(out, n)
		count++
	}
	return out, nil
}

func ParseExtraPorts(raw string, primary int) []int {
	out, err := ValidateExtraPorts(raw, primary)
	if err != nil {
		// lenient fallback: skip invalid/reserved
		out = []int{}
		seen := map[int]bool{}
		reserved := reservedExtraPorts(primary)
		count := 0
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' }) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			n, err := strconv.Atoi(tok)
			if err != nil {
				continue
			}
			if n < 1 || n > 65535 {
				continue
			}
			if reserved[n] || n == primary || seen[n] {
				continue
			}
			if count >= 16 {
				break
			}
			seen[n] = true
			out = append(out, n)
			count++
		}
	}
	return out
}

type PortsState struct {
	Ports  []int
	Pinned bool
}

func ReadPortsState() PortsState {
	st := PortsState{}
	data, err := os.ReadFile(PortsStatePath())
	if err != nil {
		return st
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ports=") {
			continue
		}
		st.Pinned = true
		val := strings.TrimPrefix(line, "ports=")
		if val == "" {
			st.Ports = []int{}
			return st
		}
		st.Ports = ParseExtraPorts(val, 0)
	}
	return st
}

func WritePortsState(ports []int) bool {
	path := PortsStatePath()
	desired := "ports=" + joinInts(ports)
	// pinned empty list means explicitly cleared; write "ports=" for empty
	if len(ports) == 0 {
		desired = "ports="
	}
	if _, err := os.Stat(path); err == nil {
		old, _ := os.ReadFile(path) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if strings.TrimSpace(string(old)) == desired {
			return false
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return false
	}
	if err := fsx.WriteFileAtomic(path, []byte(desired+"\n"), 0o644); err != nil {
		return false
	}
	return true
}

func PortsEffective(defaultPorts []int) []int {
	st := ReadPortsState()
	if st.Pinned {
		return st.Ports
	}
	return defaultPorts
}

// SyncNATConfig updates the owned NAT configuration and applies it through the
// native node binary. A node that is not enrolled for NAT (VpnNatEnabled=0,
// or no owned config file) is left untouched so an opt-out survives updates.
// Errors are returned to the caller instead of being logged as success.
func natConfigPath() string {
	if v := os.Getenv("NatConf"); v != "" {
		return v
	}
	return "/etc/default/" + fsx.InstanceName() + "-nat"
}

func SyncNATConfig(primaryPort int, extraPorts []int) error {
	natConf := natConfigPath()
	data, err := os.ReadFile(natConf) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		// No owned config file means not enrolled: do not create one here.
		return nil
	}
	enabled := true
	keySeen := false
	for _, line := range strings.Split(string(data), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) == 2 && strings.TrimSpace(kv[0]) == "VpnNatEnabled" {
			keySeen = true
			v := strings.TrimSpace(kv[1])
			enabled = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		}
	}
	if !keySeen {
		enabled = true
	}
	enabledStr := "0"
	if enabled {
		enabledStr = "1"
	}
	content := fmt.Sprintf("# OVNode NAT configuration\nVpnNatEnabled=%s\nVpnPrimaryPort=%d\nVpnExtraPorts=%s\n", enabledStr, primaryPort, joinInts(extraPorts))
	// preserve previous desired config on apply failure
	if err := fsx.WriteFileAtomic(natConf, []byte(content), 0o644); err != nil {
		return fmt.Errorf("policy: write nat config: %w", err)
	}
	if !enabled {
		return nil
	}
	if err := exec.Command(fsx.AgentBin(), "nat", "apply").Run(); err != nil { // #nosec G204 -- fixed binary with validated arguments
		// restore previous desired config
		perm := os.FileMode(0o644)
		if st, statErr := os.Stat(natConf); statErr == nil {
			perm = st.Mode().Perm()
		}
		if rerr := fsx.WriteFileAtomic(natConf, data, perm); rerr != nil {
			return fmt.Errorf("policy: nat apply: %w (restore config: %v)", err, rerr)
		}
		return fmt.Errorf("policy: nat apply: %w", err)
	}
	return nil
}

// ── DNS ──────────────────────────────────────────────────────────────

func DNSStatePath() string { return statePath("dns") }

type DNSState struct {
	DNS1 string
	DNS2 string
}

func ReadDNSState() DNSState {
	st := DNSState{}
	data, err := os.ReadFile(DNSStatePath())
	if err != nil {
		return st
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if k == "dns1" {
			st.DNS1 = v
		}
		if k == "dns2" {
			st.DNS2 = v
		}
	}
	return st
}

func WriteDNSState(dns1, dns2 string) bool {
	path := DNSStatePath()
	var lines []string
	if dns1 != "" {
		lines = append(lines, "dns1="+dns1)
	}
	if dns2 != "" {
		lines = append(lines, "dns2="+dns2)
	}
	desired := strings.Join(lines, "\n")
	if _, err := os.Stat(path); err == nil {
		old, _ := os.ReadFile(path) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if strings.TrimSpace(string(old)) == desired {
			return false
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return false
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dns-")
	if err != nil {
		return false
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if desired != "" {
		if _, err := tmp.WriteString(desired + "\n"); err != nil {
			cleanup()
			return false
		}
	}
	if err := tmp.Chmod(0o644); err != nil {
		cleanup()
		return false
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return false
	}
	return true
}

func DNSEffective(def1, def2 string) []string {
	st := ReadDNSState()
	v1 := st.DNS1
	if v1 == "" {
		v1 = def1
	}
	v2 := st.DNS2
	if v2 == "" {
		v2 = def2
	}
	out := []string{}
	if v1 != "" {
		out = append(out, v1)
	}
	if v2 != "" {
		out = append(out, v2)
	}
	return out
}

func ValidateIP(s string) string {
	ip := strings.TrimSpace(s)
	if ip == "" {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func ValidatePrefix(s string) string {
	candidate := strings.TrimSpace(s)
	if candidate == "" || !strings.Contains(candidate, "/") {
		return ""
	}
	_, ipnet, err := net.ParseCIDR(candidate)
	if err != nil || ipnet.IP.To4() != nil {
		return ""
	}
	return ipnet.String()
}

// ── IPv6 ─────────────────────────────────────────────────────────────

func IPv6StatePath() string { return statePath("ipv6") }

type IPv6State struct {
	Enabled string
	Prefix  string
}

func ReadIPv6State() IPv6State {
	st := IPv6State{}
	data, err := os.ReadFile(IPv6StatePath())
	if err != nil {
		return st
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if k == "enabled" {
			st.Enabled = v
		}
		if k == "prefix" {
			st.Prefix = v
		}
	}
	return st
}

func WriteIPv6State(enabled bool, prefix string) bool {
	path := IPv6StatePath()
	en := "0"
	if enabled {
		en = "1"
	}
	desired := "enabled=" + en + "\nprefix=" + prefix
	if _, err := os.Stat(path); err == nil {
		old, _ := os.ReadFile(path) // #nosec G304 -- path is built from fixed fsx paths and validated config
		if strings.TrimSpace(string(old)) == desired {
			return false
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return false
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ipv6-")
	if err != nil {
		return false
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.WriteString(desired + "\n"); err != nil {
		cleanup()
		return false
	}
	if err := tmp.Chmod(0o644); err != nil {
		cleanup()
		return false
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return false
	}
	return true
}

func IPv6Effective(defEnabled bool, defPrefix string) (bool, string) {
	st := ReadIPv6State()
	enabled := defEnabled
	if v := strings.TrimSpace(st.Enabled); v != "" {
		vl := strings.ToLower(v)
		enabled = vl == "1" || vl == "true" || vl == "yes" || vl == "on"
	}
	prefix := defPrefix
	if v := strings.TrimSpace(st.Prefix); v != "" {
		prefix = v
	}
	return enabled, prefix
}

// ── Rewrite helpers (text) ───────────────────────────────────────────

// IsReservedPrimaryPort reports whether p may not be used as the primary
// OpenVPN port. 80 and 443 remain legal as the primary port.
func IsReservedPrimaryPort(p int) bool {
	if p == 22 || p == 2083 || p == 7505 {
		return true
	}
	if mp := envInt("ManagementPort", 7505); mp > 0 && p == mp {
		return true
	}
	if sp := envInt("ApiPort", 2083); sp > 0 && p == sp {
		return true
	}
	return false
}

func joinInts(ns []int) string {
	parts := make([]string, len(ns))
	for i, n := range ns {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}
