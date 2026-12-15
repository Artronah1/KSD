// Copyright (c) 2026 Artronah1
// SPDX-License-Identifier: MulanPubL-2.0

package main

import (
	"os"
	"testing"
)

func TestParseFwmarkScript(t *testing.T) {
	body := `#!/bin/sh
# comments
FWMARK="0x50005732"
DIRECT_GID=9912
`
	m, ok := parseFwmarkScript(body)
	if !ok || m != "0x50005732" {
		t.Fatalf("got %q ok=%v, want 0x50005732", m, ok)
	}

	if _, ok := parseFwmarkScript("# no mark here\n"); ok {
		t.Fatal("expected no match on a body without FWMARK")
	}
}

func TestParseMarkFromTable(t *testing.T) {
	// Assignment form, several identical occurrences -> single value.
	assign := `
		meta mark set 0x50005732 counter packets 1 bytes 2
		meta mark set 0x50005732 counter packets 3 bytes 4
	`
	m, ok := parseMarkFromTable(assign)
	if !ok || m != "0x50005732" {
		t.Fatalf("assign form: got %q ok=%v", m, ok)
	}

	// tproxy fallback when there is no assignment.
	tproxy := `meta mark 0x50535732 tproxy ip to :2001`
	m, ok = parseMarkFromTable(tproxy)
	if !ok || m != "0x50535732" {
		t.Fatalf("tproxy form: got %q ok=%v", m, ok)
	}

	// Ambiguous (two different marks) must be rejected, never guessed.
	ambig := `
		meta mark set 0x50005732
		meta mark set 0x50535732
	`
	if _, ok := parseMarkFromTable(ambig); ok {
		t.Fatal("expected ambiguity to be rejected")
	}

	if _, ok := parseMarkFromTable("no marks at all"); ok {
		t.Fatal("expected no match on a table without marks")
	}
}

func TestEnsureDetectedFwmark(t *testing.T) {
	dir := t.TempDir()
	script := dir + "/nftables.sh"
	if err := os.WriteFile(script, []byte(`FWMARK="0x50005732"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	c := DefaultConfig()
	c.AllowedMarks = []string{"0x000000ff"}
	c.FwmarkSourcePath = script

	// First call learns the mark from the script (live table not available).
	if got := c.EnsureDetectedFwmark(); len(got) != 1 || got[0] != "0x50005732" {
		t.Fatalf("first detect: got %v, want [0x50005732]", got)
	}
	// Idempotent: second call must not add a duplicate.
	if got := c.EnsureDetectedFwmark(); len(got) != 0 {
		t.Fatalf("second detect should be a no-op, got %v", got)
	}
	seen := 0
	for _, m := range c.AllowedMarks {
		if m == "0x50005732" {
			seen++
		}
	}
	if seen != 1 {
		t.Fatalf("mark present %d times, want exactly 1", seen)
	}

	// auto_fwmark off => never touch the list.
	c2 := DefaultConfig()
	c2.AllowedMarks = []string{"0x000000ff"}
	c2.AutoFwmark = false
	c2.FwmarkSourcePath = script
	if got := c2.EnsureDetectedFwmark(); len(got) != 0 {
		t.Fatalf("auto off: got %v, want no-op", got)
	}
}

// TestTachyonProviderMarks pins the Tachyon mark contract: a fixed set of
// masked marks is returned regardless of live state, and every one is added to
// allowed_mark exactly once. This is the behaviour that lets the router reach
// the internet through Tachyon while ksd stays fail-closed.
func TestTachyonProviderMarks(t *testing.T) {
	c := DefaultConfig()
	c.Provider = ProviderTachyon
	c.AutoFwmark = true
	c.AllowedMarks = []string{"0x000000ff"}

	// No live table needed: the contract is fixed.
	added := c.EnsureDetectedFwmark()
	want := []string{"0x4000000/0x4000000", "0x10000000/0x10000000", "0x40000000/0x40000000"}
	if len(added) != len(want) {
		t.Fatalf("added %v, want %v", added, want)
	}
	for _, w := range want {
		found := false
		for _, a := range added {
			if a == w {
				found = true
			}
		}
		if !found {
			t.Fatalf("added %v, missing %s", added, w)
		}
	}

	// Idempotent.
	if again := c.EnsureDetectedFwmark(); len(again) != 0 {
		t.Fatalf("second run should add nothing, got %v", again)
	}
	// All marks present exactly once.
	for _, w := range want {
		n := 0
		for _, m := range c.AllowedMarks {
			if m == w {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("mark %s present %d times, want 1", w, n)
		}
	}

	// provider=none disables detection entirely.
	c3 := DefaultConfig()
	c3.Provider = ProviderNone
	if got := c3.EnsureDetectedFwmark(); len(got) != 0 {
		t.Fatalf("provider none: got %v, want no-op", got)
	}
}

// TestTachyonResolveWhenNoTable ensures `auto` with no live proxy table is a
// quiet no-op: no marks are guessed. (Even when a script path is configured
// but absent, detection must yield nothing rather than invent a mark.)
func TestTachyonResolveWhenNoTable(t *testing.T) {
	c := DefaultConfig()
	c.Provider = ProviderAuto
	// Point the script path at a location that does not exist, simulating a
	// host with neither a live table nor a real Passwall2 install.
	c.FwmarkSourcePath = "/nonexistent/nftables.sh"
	if m, _, marks := DetectFwmark(c); len(marks) != 0 {
		t.Fatalf("expected no marks, got mark=%q marks=%v", m, marks)
	}
}
