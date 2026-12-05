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
	if got := c.EnsureDetectedFwmark(); got != "0x50005732" {
		t.Fatalf("first detect: got %q, want 0x50005732", got)
	}
	// Idempotent: second call must not add a duplicate.
	if got := c.EnsureDetectedFwmark(); got != "" {
		t.Fatalf("second detect should be a no-op, got %q", got)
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
	if got := c2.EnsureDetectedFwmark(); got != "" {
		t.Fatalf("auto off: got %q, want no-op", got)
	}
}
