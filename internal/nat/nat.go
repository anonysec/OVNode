package nat

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"ovnode/internal/fsx"
	"ovnode/internal/logging"
	"ovnode/internal/ovpn"
	"ovnode/internal/policy"
	"ovnode/internal/settings"
)

// Config holds NAT parameters. /etc/default/<instance>-nat (or env) decides
// whether this node uses NAT at all; the ports come from the OpenVPN settings.
type Config struct {
	Enabled     bool
	PrimaryPort int
	ExtraPorts  string
	Subnet      string
	TunDev      string
}

func ConfigPath() string {
	if v := os.Getenv("NatConf"); v != "" {
		return v
	}
	return "/etc/default/" + fsx.InstanceName() + "-nat"
}

func LoadConfig() Config {
	cfg := Config{Enabled: false, Subnet: ovpn.VPNSubnet(), TunDev: "tun0"}
	// env overrides
	if v := os.Getenv("VpnPrimaryPort"); v != "" {
		if n, _ := strconv.Atoi(v); n >= 1 && n <= 65535 {
			cfg.PrimaryPort = n
		}
	}
	if v := os.Getenv("VpnExtraPorts"); v != "" {
		cfg.ExtraPorts = v
	}
	if v := os.Getenv("VpnSubnet"); v != "" {
		cfg.Subnet = v
	}
	if v := os.Getenv("VpnTunDev"); v != "" {
		cfg.TunDev = v
	}
	envNATSet := false
	if v := os.Getenv("VpnNatEnabled"); v != "" {
		envNATSet = true
		cfg.Enabled = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	// conf file
	data, err := os.ReadFile(ConfigPath())
	if err == nil {
		natKeySeen := false
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			kv := strings.SplitN(line, "=", 2)
			if len(kv) != 2 {
				continue
			}
			key := strings.TrimSpace(kv[0])
			val := strings.Trim(strings.TrimSpace(kv[1]), `"`)
			switch key {
			case "VpnNatEnabled":
				natKeySeen = true
				cfg.Enabled = val == "1" || strings.EqualFold(val, "true") || strings.EqualFold(val, "yes")
			case "VpnPrimaryPort":
				if n, _ := strconv.Atoi(val); n >= 1 && n <= 65535 {
					cfg.PrimaryPort = n
				}
			case "VpnExtraPorts":
				if cfg.ExtraPorts == "" {
					cfg.ExtraPorts = val
				}
			case "VpnSubnet":
				if cfg.Subnet == ovpn.VPNSubnet() {
					cfg.Subnet = val
				}
			case "VpnTunDev":
				if cfg.TunDev == "tun0" {
					cfg.TunDev = val
				}
			}
		}
		if !natKeySeen && !envNATSet {
			cfg.Enabled = true
		}
	}
	applySettingsPorts(&cfg)
	if _, _, err := net.ParseCIDR(cfg.Subnet); err != nil {
		cfg.Subnet = ovpn.VPNSubnet()
	}
	if !validIface(cfg.TunDev) {
		cfg.TunDev = "tun0"
	}
	if cfg.ExtraPorts != "" {
		ports := policy.ParseExtraPorts(cfg.ExtraPorts, cfg.PrimaryPort)
		strs := make([]string, len(ports))
		for i, p := range ports {
			strs[i] = strconv.Itoa(p)
		}
		cfg.ExtraPorts = strings.Join(strs, ",")
	}
	return cfg
}

// settingsPath is a seam for tests, like settingsLoad.
var settingsPath = settings.Path

// applySettingsPorts takes the VPN ports from the OpenVPN settings, the file
// the panel changes. The copy in /etc/default is written by the installer only
// (the agent's sandbox cannot write there), so it goes stale with the first
// port change. It is used only for a node that has no settings file yet.
func applySettingsPorts(cfg *Config) {
	if _, err := os.Stat(settingsPath()); err != nil {
		return
	}
	st, err := settingsLoad()
	if err != nil {
		logging.Warn("nat: read settings for the VPN ports: %v", err)
		return
	}
	extra := make([]string, len(st.ExtraPorts))
	for i, p := range st.ExtraPorts {
		extra[i] = strconv.Itoa(p)
	}
	cfg.PrimaryPort, cfg.ExtraPorts = st.Port, strings.Join(extra, ",")
}

// execCmd is a seam so tests can record iptables invocations.
var execCmd = exec.Command

func defaultIface() string {
	out, err := execCmd("ip", "-o", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "dev" {
				iface := fields[i+1]
				if validIface(iface) {
					return iface
				}
			}
		}
	}
	return ""
}

func validIface(name string) bool {
	if len(name) < 1 || len(name) > 15 {
		return false
	}
	for _, c := range name {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func addRule(bin, chain string, args ...string) error {
	if execCmd(bin, append([]string{"-t", "nat", "-C", chain}, args...)...).Run() == nil {
		return nil // already present
	}
	if err := execCmd(bin, append([]string{"-t", "nat", "-A", chain}, args...)...).Run(); err != nil {
		return fmt.Errorf("%s add nat/%s: %w", bin, chain, err)
	}
	return nil
}

func Apply() error {
	cfg := LoadConfig()
	if !cfg.Enabled {
		return nil
	}
	iface := defaultIface()
	if iface == "" {
		return fmt.Errorf("ovnode-nat: no default interface found")
	}
	if err := flushOwnRedirects(cfg.PrimaryPort); err != nil {
		return err
	}
	if err := flushOwnRules("POSTROUTING", masqueradeTag()); err != nil {
		return err
	}
	v6Prefix, v6On := ipv6Prefix()
	if v6On {
		if err := flushOwnRules6("POSTROUTING", masqueradeTag()); err != nil {
			return err
		}
	} else {
		_ = flushOwnRules6("POSTROUTING", masqueradeTag())
	}
	// Owner-marked so Cleanup never deletes a pre-existing identical
	// non-owned rule.
	if err := addRule("iptables", "POSTROUTING", "-s", cfg.Subnet, "-o", iface, "-m", "comment", "--comment", masqueradeTag(), "-j", "MASQUERADE"); err != nil {
		return err
	}
	// redirects
	if cfg.PrimaryPort > 0 && cfg.ExtraPorts != "" {
		for _, p := range strings.Fields(strings.ReplaceAll(cfg.ExtraPorts, ",", " ")) {
			for _, proto := range []string{"tcp", "udp"} {
				if err := addRule("iptables", "PREROUTING", "-p", proto, "--dport", p, "-m", "comment", "--comment", redirectTag(), "-j", "REDIRECT", "--to-ports", strconv.Itoa(cfg.PrimaryPort)); err != nil {
					return err
				}
			}
		}
	}

	if v6On {
		_ = execCmd("sysctl", "-w", "net.ipv6.conf.all.forwarding=1").Run()
		if err := addRule("ip6tables", "POSTROUTING", "-s", v6Prefix, "-o", iface, "-m", "comment", "--comment", masqueradeTag(), "-j", "MASQUERADE"); err != nil {
			return err
		}
	}

	return nil
}

// ipv6Prefix returns the tunnel IPv6 prefix when the OpenVPN settings have
// IPv6 enabled. The settings file is the single source of truth, so a panel
// toggle takes effect on the next Apply (config post or ovnode-nat.service
// at boot) without reinstalling.
// settingsLoad is a seam for tests: the real loader resolves the live
// instance path, which a test running on a live host must never touch.
var settingsLoad = settings.Load

func ipv6Prefix() (string, bool) {
	st, err := settingsLoad()
	if err != nil {
		logging.Warn("nat: read settings for ipv6: %v", err)
		return "", false
	}
	if !st.IPv6Enabled {
		return "", false
	}
	p := strings.TrimSpace(st.IPv6Prefix)
	if _, _, err := net.ParseCIDR(p); err != nil {
		logging.Warn("nat: invalid ipv6 prefix %q: %v", p, err)
		return "", false
	}
	return p, true
}

// legacyRedirectTag marked the redirects of every instance before the tags
// carried the instance name.
const legacyRedirectTag = "ovnode-redirect"

// The owner tags name the instance, so two nodes on one host never delete each
// other's rules. For the default instance they equal the tags older versions
// used, which is what lets an upgrade find and replace its rules.
func masqueradeTag() string { return fsx.InstanceName() + "-nat" }
func redirectTag() string   { return fsx.InstanceName() + "-redirect" }

// flushOwnRedirects removes redirect rules previously created by this
// instance, so a removed or changed extra port stops redirecting. A failure
// to list rules aborts the apply: silently continuing would leave stale
// redirects in place.
//
// Rules with the old shared tag belong to this instance only if they point at
// its own port.
func flushOwnRedirects(primary int) error {
	own := redirectTag()
	return flushRules("iptables", "PREROUTING", func(fields []string) bool {
		switch option(fields, "--comment") {
		case own:
			return true
		case legacyRedirectTag:
			return option(fields, "--to-ports") == strconv.Itoa(primary)
		}
		return false
	})
}

func flushOwnRules(chain, comment string) error {
	return flushRules("iptables", chain, func(fields []string) bool { return option(fields, "--comment") == comment })
}

func flushOwnRules6(chain, comment string) error {
	return flushRules("ip6tables", chain, func(fields []string) bool { return option(fields, "--comment") == comment })
}

// option returns the value that follows name in an iptables rule.
func option(fields []string, name string) string {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == name {
			return fields[i+1]
		}
	}
	return ""
}

func flushRules(bin, chain string, owned func([]string) bool) error {
	out, err := execCmd(bin, "-t", "nat", "-S", chain).Output()
	if err != nil {
		return fmt.Errorf("ovnode-nat: list %s %s rules: %w", bin, chain, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "-A" || fields[1] != chain {
			continue
		}
		// iptables quotes a comment that has more than letters, digits, - and _
		// (an instance name may contain a dot); -D wants the bare value.
		for i := range fields {
			fields[i] = strings.Trim(fields[i], `"`)
		}
		if !owned(fields) {
			continue
		}
		fields[0] = "-D"
		if err := execCmd(bin, append([]string{"-t", "nat"}, fields...)...).Run(); err != nil {
			return fmt.Errorf("ovnode-nat: delete %s %s rule: %w", bin, chain, err)
		}
	}
	return nil
}

// Cleanup removes the rules of this instance. It goes by the owner tag and not
// by the current settings, which may have changed since the rules were added.
func Cleanup() {
	_ = flushOwnRedirects(LoadConfig().PrimaryPort)
	_ = flushOwnRules("POSTROUTING", masqueradeTag())
	_ = flushOwnRules6("POSTROUTING", masqueradeTag())
}
