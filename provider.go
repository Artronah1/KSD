// Copyright (c) 2026 Artronah1
// SPDX-License-Identifier: MulanPubL-2.0

package main

// provider.go — which routing proxy is installed, and what marks it uses.
//
// ksd trusts traffic that carries the proxy's firewall mark (allowed_mark).
// Until now that knowledge was Passwall2-shaped: one mark, read from one live
// table or one package script. Tachyon breaks that assumption in two ways:
//
//  1. It stamps *several* marks instead of one. Router-originated traffic is
//     marked ROUTER_TPROXY_FWMARK and delivered to the core's tproxy; the
//     core's own upstream sockets carry BYPASS_FWMARK (its default_mark); a
//     legacy value is kept for compatibility. A single-value parser (which
//     deliberately refuses to guess when it sees more than one mark) cannot
//     describe it.
//
//  2. It exposes *no* node-IP nft set. Passwall2 publishes `psw2_vps`, so ksd
//     could allow the tunnel endpoints by address; Tachyon keeps node
//     addresses inside tachyon-core and relies purely on marks. That is why a
//     Tachyon setup runs with `source_set none` — the marks are the contract.
//
// A provider is therefore not just "how to read the mark" but "what this
// proxy's contract is": which live table proves it is running, which marks to
// trust, and whether it publishes an endpoint set at all.
//
// The marks below are Tachyon's compiled constants (net_stack.rs:
// ROUTER_TPROXY_FWMARK / BYPASS_FWMARK / LEGACY_TPROXY_FWMARK). They are
// masked so ksd trusts exactly those bits and nothing else.

import (
	"strings"
)

// provider names for the `provider` option.
const (
	ProviderAuto      = "auto"
	ProviderPasswall2 = "passwall2"
	ProviderTachyon   = "tachyon"
	ProviderNone      = "none"
)

// ProviderSpec describes one routing proxy.
type ProviderSpec struct {
	// Name is the canonical provider id (also the `provider` option value).
	Name string
	// Family/Table identify the live nft table that proves the provider is
	// running. For Tachyon that is `inet TachyonTable`.
	Family string
	Table  string
	// ScriptPath is the package script that declares FWMARK=, used as a
	// fallback only when the live table is unreadable (single-mark providers).
	ScriptPath string
	// Marks is the fixed mark contract for providers that stamp a stable set.
	// Empty means "detect a single mark from the live table / script".
	Marks []string
	// PublishesNodeSet is true when the proxy exposes an nft set of tunnel
	// endpoint addresses that ksd can allow by IP (Passwall2). Tachyon does
	// not, so its setups are marks-only.
	PublishesNodeSet bool
}

var passwall2Provider = ProviderSpec{
	Name:             ProviderPasswall2,
	Family:           "inet",
	Table:            "passwall2",
	ScriptPath:       DefaultPasswallScript,
	PublishesNodeSet: true,
}

var tachyonProvider = ProviderSpec{
	Name:             ProviderTachyon,
	Family:           "inet",
	Table:            "TachyonTable",
	PublishesNodeSet: false,
	// Order matters only in that the last entry is what DetectFwmark reports
	// as the primary mark; all of them are added to allowed_mark.
	Marks: []string{
		"0x04000000/0x04000000", // LEGACY_TPROXY_FWMARK
		"0x10000000/0x10000000", // ROUTER_TPROXY_FWMARK (router-originated traffic)
		"0x40000000/0x40000000", // BYPASS_FWMARK / core default_mark (core egress)
	},
}

// resolveProvider returns the provider whose contract ksd should follow, or
// nil when marks should not be auto-detected. In `auto` mode the live tables
// decide: Passwall2 if its table is up, else Tachyon if its table is up.
func (c *Config) resolveProvider() *ProviderSpec {
	switch strings.ToLower(strings.TrimSpace(c.Provider)) {
	case ProviderPasswall2:
		return &passwall2Provider
	case ProviderTachyon:
		return &tachyonProvider
	case ProviderNone:
		return nil
	}
	// auto
	if nftTableExists(passwall2Provider.Family, passwall2Provider.Table) {
		return &passwall2Provider
	}
	if nftTableExists(tachyonProvider.Family, tachyonProvider.Table) {
		return &tachyonProvider
	}
	// Neither live table is up. Fall back to the configured script path — the
	// classic single-mark case (Passwall2's `nftables.sh` declaring FWMARK=).
	// This preserves the pre-provider behaviour where a Passwall2 whose table
	// was momentarily down could still be recognised from its script.
	if strings.TrimSpace(c.FwmarkSourcePath) != "" {
		return &passwall2Provider
	}
	return nil
}

// RouterTrafficRouted reports whether the router's own outbound traffic is
// routed through the provider.
//
// For Tachyon this is the `route_router_traffic` feature. When it is off, the
// router's locally-originated sockets (apk, NTP, subscription fetch, wget) are
// left unmarked and fall through to ksd's terminal output drop — the router
// looks online to LAN clients but cannot reach the internet itself. This is
// not a killswitch fault, so it is a warning, not a failure.
//
// applicable is false for providers that do not have this failure mode, so the
// caller can stay quiet rather than print a misleading "OK".
func (c *Config) RouterTrafficRouted() (routed, applicable bool, msg string) {
	p := c.resolveProvider()
	if p == nil || p.Name != ProviderTachyon {
		return true, false, ""
	}
	if !nftTableExists(p.Family, p.Table) {
		return true, false, ""
	}
	out, err := nft("list", "chain", p.Family, p.Table, "mangle_output")
	if err != nil {
		return true, false, ""
	}
	// The catch-all that marks ALL remaining router-originated traffic begins
	// with a bare `meta l4proto { tcp, udp } meta mark set 0x10000000` line.
	// The FakeIP rule has an `ip daddr 198.18.0.0/15` prefix, so the prefix
	// check distinguishes them.
	for _, line := range strings.Split(string(out), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "meta l4proto") && strings.Contains(t, "meta mark set 0x10000000") {
			return true, true, ""
		}
	}
	return false, true, "Tachyon is not routing the router's own traffic " +
		"(route_router_traffic=0): unmarked router egress (apk, NTP, subscription " +
		"fetch) will be dropped by ksd. Enable it in the Tachyon panel."
}
