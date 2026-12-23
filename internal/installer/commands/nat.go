package commands

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ovnode/internal/settings"
)

// recoverVPNPorts fills the VPN ports on a run that was not given any, which is
// every update: they belong to the node's settings, and writing the empty
// values back removed the extra-port redirects.
func (c *Config) recoverVPNPorts() {
	if c.VPNSport != "" {
		return
	}
	path := filepath.Join(c.DataDir(), "state", "openvpn.json")
	if _, err := os.Stat(path); err == nil {
		st, err := settings.LoadFrom(path)
		if err == nil {
			extra := make([]string, len(st.ExtraPorts))
			for i, p := range st.ExtraPorts {
				extra[i] = strconv.Itoa(p)
			}
			c.VPNSport, c.ExtraPorts = strconv.Itoa(st.Port), strings.Join(extra, ",")
			c.IPv6 = c.IPv6 || st.IPv6Enabled
			return
		}
		fmt.Fprintf(os.Stderr, "  %v; keeping the NAT ports already configured\n", err)
	}
	data, err := os.ReadFile(c.natConfigPath()) // #nosec G304 -- path is built from fixed fsx paths and validated config
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "VpnPrimaryPort":
			c.VPNSport = strings.Trim(value, `"`)
		case "VpnExtraPorts":
			c.ExtraPorts = strings.Trim(value, `"`)
		}
	}
}

func (c *Config) setupNAT(r Runner) error {
	c.recoverVPNPorts()
	natEnabled := !c.NoNAT
	natConfigPath := c.natConfigPath()
	if natEnabled {
		if data, err := os.ReadFile(natConfigPath); err == nil { // #nosec G304 -- path is built from fixed fsx paths and validated config
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "VpnNatEnabled=") {
					v := strings.TrimSpace(strings.Trim(strings.TrimPrefix(line, "VpnNatEnabled="), `"`))
					if v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "no") {
						natEnabled = false
					}
				}
			}
		}
	}
	content := fmt.Sprintf("# OVNode NAT configuration (managed by install.sh)\nVpnNatEnabled=%d\nVpnPrimaryPort=%s\nVpnExtraPorts=%s\n", b2i(natEnabled), c.VPNSport, c.ExtraPorts)
	if err := os.MkdirAll("/etc/default", 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return err
	}
	if err := os.WriteFile(natConfigPath, []byte(content), 0o644); err != nil { // #nosec G306 -- config/script file, no secrets
		return err
	}
	if !natEnabled {
		return nil
	}
	// sysctl
	sysctl := "net.ipv4.ip_forward = 1\n"
	if c.IPv6 {
		sysctl += "net.ipv6.conf.all.forwarding = 1\n"
	}
	if err := os.MkdirAll("/etc/sysctl.d", 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return err
	}
	if err := os.WriteFile(c.sysctlPath(), []byte(sysctl), 0o644); err != nil { // #nosec G306 -- config/script file, no secrets
		return err
	}
	if err := r.Run("sysctl", "-p", c.sysctlPath()); err != nil {
		fmt.Fprintf(os.Stderr, "  sysctl apply failed (%v); forwarding may stay disabled until reboot\n", err)
	}
	return r.Run(c.AgentBin(), "nat", "apply")
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (c *Config) setupLogrotate() error {
	if err := os.MkdirAll("/etc/logrotate.d", 0o755); err != nil { // #nosec G301 -- install tree must be traversable by the runtime user
		return err
	}
	// The OpenVPN children are supervised by the agent (no separate unit), so
	// the rotation signal goes straight to each child's PID. SIGHUP makes
	// OpenVPN reopen its log-append file.
	hookLog := filepath.Join(c.LogDir, "hook-events.log")
	content := fmt.Sprintf(`%[1]s/server/*/openvpn.log {
    size 10M
    rotate 3
    compress
    missingok
    notifempty
    postrotate
        for pidfile in %[1]s/server/*/ovnode.pid; do
            [ -f "$pidfile" ] && kill -HUP "$(cat "$pidfile")" 2>/dev/null || true
        done
    endscript
}

%[2]s {
    size 10M
    rotate 5
    compress
    missingok
    notifempty
    copytruncate
}
`, c.OpenVPNRoot, hookLog)
	if err := os.WriteFile(c.logrotatePath(), []byte(content), 0o644); err != nil { // #nosec G306 -- config/script file, no secrets
		return err
	}
	fmt.Fprintf(os.Stderr, "  # %s\n", hookLog)
	return nil
}

func (c *Config) openFirewall(r Runner) {
	ports := []string{c.VPNSport}
	if c.ExtraPorts != "" {
		ports = append(ports, strings.Split(c.ExtraPorts, ",")...)
	}
	if err := r.Run("ufw", "status"); err == nil {
		if err := r.Run("ufw", "allow", c.Port+"/tcp"); err != nil {
			fmt.Fprintf(os.Stderr, "  ufw allow %s/tcp failed: %v\n", c.Port, err)
		}
		for _, p := range ports {
			if err := r.Run("ufw", "allow", p+"/udp"); err != nil {
				fmt.Fprintf(os.Stderr, "  ufw allow %s/udp failed: %v\n", p, err)
			}
			if err := r.Run("ufw", "allow", p+"/tcp"); err != nil {
				fmt.Fprintf(os.Stderr, "  ufw allow %s/tcp failed: %v\n", p, err)
			}
		}
		return
	}
	if err := r.Run("firewall-cmd", "--state"); err == nil {
		if err := r.Run("firewall-cmd", "--permanent", "--add-port="+c.Port+"/tcp"); err != nil {
			fmt.Fprintf(os.Stderr, "  firewalld open %s/tcp failed: %v\n", c.Port, err)
		}
		for _, p := range ports {
			if err := r.Run("firewall-cmd", "--permanent", "--add-port="+p+"/udp"); err != nil {
				fmt.Fprintf(os.Stderr, "  firewalld open %s/udp failed: %v\n", p, err)
			}
			if err := r.Run("firewall-cmd", "--permanent", "--add-port="+p+"/tcp"); err != nil {
				fmt.Fprintf(os.Stderr, "  firewalld open %s/tcp failed: %v\n", p, err)
			}
		}
		if err := r.Run("firewall-cmd", "--reload"); err != nil {
			fmt.Fprintf(os.Stderr, "  firewalld reload failed: %v\n", err)
		}
	}
}
