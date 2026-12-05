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

// DetectFwmark returns the firewall mark the routing proxy is using and where
// it was found. The live ruleset is preferred over the package script.
func DetectFwmark(c *Config) (mark, source string) {
	fam, tbl := c.SourceFamily, c.SourceTable
	if fam == "" || tbl == "" {
		fam, tbl = "inet", "passwall2"
	}
	if nftTableExists(fam, tbl) {
		if out, err := nft("list", "table", fam, tbl); err == nil {
			if m, ok := parseMarkFromTable(string(out)); ok {
				return m, "live table " + fam + " " + tbl
			}
		}
	}
	if c.FwmarkSourcePath != "" {
		if b, err := os.ReadFile(c.FwmarkSourcePath); err == nil {
			if m, ok := parseFwmarkScript(string(b)); ok {
				return m, c.FwmarkSourcePath
			}
		}
	}
	return "", ""
}

// EnsureDetectedFwmark appends the detected proxy mark to AllowedMarks if it is
// not already there, and returns the normalized mark that was added ("" if
// nothing changed). Idempotent: safe to call on every poll.
func (c *Config) EnsureDetectedFwmark() string {
	if !c.AutoFwmark {
		return ""
	}
	m, _ := DetectFwmark(c)
	if m == "" {
		return ""
	}
	nm, err := normalizeMark(m)
	if err != nil {
		return ""
	}
	for _, have := range c.AllowedMarks {
		if have == nm {
			return ""
		}
	}
	c.AllowedMarks = append(c.AllowedMarks, nm)
	return nm
}
