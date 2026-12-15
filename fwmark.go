// Copyright (c) 2026 Artronah1
// SPDX-License-Identifier: MulanPubL-2.0

package main

// fwmark.go — auto-detection of the routing proxy's firewall mark.
//
// Why this exists: ksd trusts traffic carrying the proxy's firewall mark
// (allowed_mark). That mark used to be hard-coded in the config, so when the
// proxy changed it (Passwall2 26.x moved 0x50535732 -> 0x50005732), every
// marked packet silently fell through to the terminal drop — the tunnel and
// DNS died while "the internet still worked". Detection makes the killswitch
// track whatever mark the proxy actually uses, so a proxy upgrade cannot
// break it again.
//
// Precedence: the live ruleset wins over the package script. Only the live
// value reflects what the proxy has applied right now; the script may have
// been updated without a restart yet.

import (
	"os"
	"regexp"
	"strings"
)

// DefaultPasswallScript is where the Passwall2 package declares FWMARK.
const DefaultPasswallScript = "/usr/share/passwall2/nftables.sh"

var (
	// FWMARK="0x50005732" in the package script.
	reScriptFwmark = regexp.MustCompile(`(?m)^\s*FWMARK=["']?(0x[0-9a-fA-F]+)`)
	// `meta mark set 0x50005732 ...` in the live ruleset (assignment).
	reTableMarkSet = regexp.MustCompile(`meta mark set (0x[0-9a-fA-F]+)`)
	// `meta mark 0x50005732 tproxy ...` in the live ruleset (match).
	reTableTproxy = regexp.MustCompile(`meta mark (0x[0-9a-fA-F]+) tproxy`)
)

// parseFwmarkScript extracts FWMARK from an nftables.sh body.
func parseFwmarkScript(body string) (string, bool) {
	m := reScriptFwmark.FindStringSubmatch(body)
	if m == nil {
		return "", false
	}
	return strings.ToLower(m[1]), true
}

// parseMarkFromTable extracts the proxy mark from `nft list table` text.
// Assignments (`meta mark set 0x…`) are preferred; tproxy matches are the
// fallback. If more than one distinct value is present the result is
// ambiguous and rejected (never guess a firewall mark).
func parseMarkFromTable(text string) (string, bool) {
	vals := distinctMarks(reTableMarkSet, text)
	if len(vals) == 0 {
		vals = distinctMarks(reTableTproxy, text)
	}
	if len(vals) != 1 {
		return "", false
	}
	for v := range vals {
		return v, true
	}
	return "", false
}

func distinctMarks(re *regexp.Regexp, text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		out[strings.ToLower(m[1])] = true
	}
	return out
}

// DetectFwmark returns the firewall mark the routing proxy is using, a human
// source string, and the *complete* set of marks the provider's contract adds
// to allowed_mark.
//
// For a fixed-mark provider (Tachyon) the whole contract is returned at once:
// the proxy does not expose a single "its mark" the way Passwall2 does, and a
// parser that refused to answer on seeing several marks would leave the router
// unable to route its own traffic. For a single-mark provider (Passwall2) the
// live ruleset is preferred over the package script, exactly as before.
func DetectFwmark(c *Config) (mark, source string, marks []string) {
	p := c.resolveProvider()
	if p == nil {
		return "", "", nil
	}
	if len(p.Marks) > 0 {
		// Fixed contract: report the last mark as the "primary" (most
		// distinctive) one, but trust them all.
		return p.Marks[len(p.Marks)-1], "provider " + p.Name, append([]string(nil), p.Marks...)
	}
	if nftTableExists(p.Family, p.Table) {
		if out, err := nft("list", "table", p.Family, p.Table); err == nil {
			if m, ok := parseMarkFromTable(string(out)); ok {
				return m, "live table " + p.Family + " " + p.Table, []string{m}
			}
		}
	}
	// Script fallback. For Passwall2 the user-configurable fwmark_source_path
	// wins over the built-in default, preserving the pre-provider behaviour.
	script := p.ScriptPath
	if p.Name == ProviderPasswall2 && strings.TrimSpace(c.FwmarkSourcePath) != "" {
		script = c.FwmarkSourcePath
	}
	if script != "" {
		if b, err := os.ReadFile(script); err == nil {
			if m, ok := parseFwmarkScript(string(b)); ok {
				return m, script, []string{m}
			}
		}
	}
	return "", "", nil
}

// EnsureDetectedFwmark appends every detected proxy mark to AllowedMarks if not
// already present, and returns the normalized marks that were added (nil if
// nothing changed). Idempotent: safe to call on every poll.
func (c *Config) EnsureDetectedFwmark() []string {
	if !c.AutoFwmark {
		return nil
	}
	_, _, marks := DetectFwmark(c)
	if len(marks) == 0 {
		return nil
	}
	var added []string
	for _, m := range marks {
		nm, err := normalizeMark(m)
		if err != nil {
			continue
		}
		dup := false
		for _, have := range c.AllowedMarks {
			if have == nm {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		c.AllowedMarks = append(c.AllowedMarks, nm)
		added = append(added, nm)
	}
	return added
}
