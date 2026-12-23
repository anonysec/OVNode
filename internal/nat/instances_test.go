// Copyright (c) 2026 anonysec
// SPDX-License-Identifier: MIT

package nat

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// statefulIptables installs an iptables that keeps its rules in a file per
// binary and chain, and quotes comments the way the real -S output does.
func statefulIptables(t *testing.T) func(bin string) string {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/bash
db="` + dir + `/$(basename "$0").rules"; touch "$db"
shift 2; op="$1"; shift
want="-A $*"
case "$op" in
  -S) sed -E 's/--comment ([^ ]*[^A-Za-z0-9_ -][^ ]*)/--comment "\1"/' "$db" | grep -- "^-A $1 "; exit 0 ;;
  -C) grep -qxF -- "$want" "$db" ;;
  -A) echo "$want" >> "$db" ;;
  -D) grep -qxF -- "$want" "$db" || exit 1
      grep -vxF -- "$want" "$db" > "$db.new"; mv "$db.new" "$db" ;;
esac
`
	for name, body := range map[string]string{
		"iptables": script, "ip6tables": script, "sysctl": "#!/bin/sh\n",
		"ip": "#!/bin/sh\necho 'default via 192.0.2.1 dev eth0'\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return func(bin string) string { return readFile(t, filepath.Join(dir, bin+".rules")) }
}

func TestInstancesKeepEachOthersRules(t *testing.T) {
	rules := statefulIptables(t)
	stubSettings(t, true)
	use := func(instance, port, extra string) {
		t.Setenv("Instance", instance)
		writeConf(t, "VpnNatEnabled=1\nVpnPrimaryPort="+port+"\nVpnExtraPorts="+extra+"\n")
	}
	apply := func() {
		t.Helper()
		if err := Apply(); err != nil {
			t.Fatal(err)
		}
	}
	// "ovnode" is a prefix of "ovnode2", and a dot makes iptables quote the tag.
	for _, other := range []string{"ovnode2", "node.b"} {
		use("ovnode", "1194", "2053")
		apply()
		use(other, "1300", "2400")
		apply()
		use("ovnode", "1194", "2054")
		apply()

		got := rules("iptables")
		for want, n := range map[string]int{
			"--comment ovnode-nat ": 1, "--comment " + other + "-nat ": 1,
			"--dport 2054 -m comment --comment ovnode-redirect ":        2,
			"--dport 2400 -m comment --comment " + other + "-redirect ": 2,
			"--dport 2053 ": 0,
		} {
			if c := strings.Count(got, want); c != n {
				t.Errorf("%s: %q appears %d times, want %d:\n%s", other, want, c, n, got)
			}
		}
		if c := strings.Count(rules("ip6tables"), "MASQUERADE"); c != 2 {
			t.Errorf("%s: %d ip6 rules, want 2:\n%s", other, c, rules("ip6tables"))
		}

		use(other, "1300", "2400")
		Cleanup()
		got = rules("iptables")
		if strings.Contains(got, other) || !strings.Contains(got, "ovnode-nat") || !strings.Contains(got, "ovnode-redirect") {
			t.Errorf("cleanup of %s left or removed the wrong rules:\n%s", other, got)
		}
		use("ovnode", "1194", "2054")
		Cleanup()
		if got := rules("iptables") + rules("ip6tables"); got != "" {
			t.Errorf("rules left after both cleanups:\n%s", got)
		}
	}
}

// Rules written before the tags carried the instance must not outlive an
// upgrade, and a second instance must leave the first one's alone.
func TestLegacyRedirectsAreReplaced(t *testing.T) {
	rules := statefulIptables(t)
	stubSettings(t, false)
	dir := strings.SplitN(os.Getenv("PATH"), ":", 2)[0]
	legacy := "-A PREROUTING -p udp --dport 2400 -m comment --comment ovnode-redirect -j REDIRECT --to-ports 1300\n"
	first := "-A PREROUTING -p udp --dport 2053 -m comment --comment ovnode-redirect -j REDIRECT --to-ports 1194\n"
	if err := os.WriteFile(filepath.Join(dir, "iptables.rules"), []byte(legacy+first), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("Instance", "node2")
	writeConf(t, "VpnNatEnabled=1\nVpnPrimaryPort=1300\nVpnExtraPorts=2500\n")
	if err := Apply(); err != nil {
		t.Fatal(err)
	}
	got := rules("iptables")
	if strings.Contains(got, legacy) || !strings.Contains(got, first) || !strings.Contains(got, "--comment node2-redirect") {
		t.Fatalf("legacy rules handled wrongly:\n%s", got)
	}
}
