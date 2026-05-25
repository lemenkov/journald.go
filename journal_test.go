// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadTestJournal(t *testing.T) {
	jf, err := OpenJournalFile("test/system0001.journal")
	if err != nil {
		t.Fatalf("OpenJournalFile: %v", err)
	}
	defer jf.Close()

	if jf.Header.NEntries == 0 {
		t.Fatal("expected entries in test journal")
	}

	var count int
	err = jf.ForEachEntry(func(e *JournalEntry) error {
		if e.Seqnum == 0 {
			t.Error("entry has zero seqnum")
		}
		if e.Get("MESSAGE") == "" && e.Get("_TRANSPORT") == "" {
			t.Logf("entry seq=%d has no MESSAGE (possibly truncated)", e.Seqnum)
		}
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachEntry: %v", err)
	}
	if count == 0 {
		t.Fatal("no entries iterated")
	}
	t.Logf("read %d entries from test journal", count)
}

func TestWriteAndReadBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.journal")

	jw, err := CreateJournalFile(path, JournalWriteOptions{})
	if err != nil {
		t.Fatalf("CreateJournalFile: %v", err)
	}

	fields := []EntryField{
		{Name: "MESSAGE", Value: "hello world"},
		{Name: "PRIORITY", Value: "6"},
		{Name: "_HOSTNAME", Value: "testhost"},
	}

	for i := 0; i < 10; i++ {
		if err := jw.AppendEntry(fields); err != nil {
			t.Fatalf("AppendEntry %d: %v", i, err)
		}
	}

	if err := jw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Read back
	jf, err := OpenJournalFile(path)
	if err != nil {
		t.Fatalf("OpenJournalFile: %v", err)
	}
	defer jf.Close()

	if jf.Header.NEntries != 10 {
		t.Errorf("header NEntries = %d, want 10", jf.Header.NEntries)
	}
	if jf.Header.State != StateOffline {
		t.Errorf("state = %d, want OFFLINE", jf.Header.State)
	}

	var count int
	err = jf.ForEachEntry(func(e *JournalEntry) error {
		if e.Get("MESSAGE") != "hello world" {
			t.Errorf("entry %d MESSAGE = %q", e.Seqnum, e.Get("MESSAGE"))
		}
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachEntry: %v", err)
	}
	if count != 10 {
		t.Errorf("iterated %d entries, want 10", count)
	}
}

func TestDataDedup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dedup.journal")

	jw, err := CreateJournalFile(path, JournalWriteOptions{})
	if err != nil {
		t.Fatalf("CreateJournalFile: %v", err)
	}

	// Write 5 entries with identical PRIORITY — should create only one DATA object for it
	for i := 0; i < 5; i++ {
		if err := jw.AppendEntry([]EntryField{
			{Name: "MESSAGE", Value: "msg"},
			{Name: "PRIORITY", Value: "6"},
		}); err != nil {
			t.Fatalf("AppendEntry %d: %v", i, err)
		}
	}
	if err := jw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	jf, err := OpenJournalFile(path)
	if err != nil {
		t.Fatalf("OpenJournalFile: %v", err)
	}
	defer jf.Close()

	// 2 unique field=value pairs: MESSAGE=msg, PRIORITY=6
	if jf.Header.NData != 2 {
		t.Errorf("NData = %d, want 2 (dedup should collapse identical values)", jf.Header.NData)
	}
	// 2 unique field names: MESSAGE, PRIORITY
	if jf.Header.NFields != 2 {
		t.Errorf("NFields = %d, want 2", jf.Header.NFields)
	}
}

func TestCompressionRoundTrip(t *testing.T) {
	longMsg := "SELinux: 2048 avtab hash slots, 104334 rules. " +
		"SELinux: 8 users, 102 roles, 4981 types, 294 bools, 1 sens, 1024 cats. " +
		"SELinux: 83 classes, 104334 rules. " +
		"SELinux: Permission audit_read in class capability2 not defined in policy. " +
		"SELinux: the above unknown classes and permissions will be allowed. " +
		"SELinux: Completing initialization. Setting up existing superblocks. " +
		"SELinux: initialized (dev rootfs, type rootfs), uses genfs_contexts."

	for _, tc := range []struct {
		name string
		comp Compression
	}{
		{"LZ4", CompressionLZ4},
		{"ZSTD", CompressionZSTD},
		{"XZ", CompressionXZ},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "compressed.journal")

			jw, err := CreateJournalFile(path, JournalWriteOptions{Compression: tc.comp})
			if err != nil {
				t.Fatalf("CreateJournalFile: %v", err)
			}
			if err := jw.AppendEntry([]EntryField{
				{Name: "MESSAGE", Value: longMsg},
			}); err != nil {
				t.Fatalf("AppendEntry: %v", err)
			}
			if err := jw.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			fi, _ := os.Stat(path)
			t.Logf("file size: %d bytes", fi.Size())

			jf, err := OpenJournalFile(path)
			if err != nil {
				t.Fatalf("OpenJournalFile: %v", err)
			}
			defer jf.Close()

			var got string
			jf.ForEachEntry(func(e *JournalEntry) error {
				got = e.Get("MESSAGE")
				return nil
			})
			if got != longMsg {
				t.Errorf("message mismatch after %s round-trip:\n got: %q\nwant: %q", tc.name, got, longMsg)
			}
		})
	}
}

func TestVerifyWrittenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "verify.journal")

	jw, err := CreateJournalFile(path, JournalWriteOptions{})
	if err != nil {
		t.Fatalf("CreateJournalFile: %v", err)
	}
	for i := 0; i < 20; i++ {
		if err := jw.AppendEntry([]EntryField{
			{Name: "MESSAGE", Value: "test"},
			{Name: "N", Value: string(rune('A' + i))},
		}); err != nil {
			t.Fatalf("AppendEntry: %v", err)
		}
	}
	if err := jw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	jf, err := OpenJournalFile(path)
	if err != nil {
		t.Fatalf("OpenJournalFile: %v", err)
	}
	defer jf.Close()

	if err := jf.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestJenkinsHash(t *testing.T) {
	// Empty input should produce a deterministic hash
	h := JenkinsHash([]byte{})
	if h == 0 {
		t.Error("JenkinsHash of empty input should not be 0")
	}

	// Same input must produce same hash
	h1 := JenkinsHash([]byte("MESSAGE=hello"))
	h2 := JenkinsHash([]byte("MESSAGE=hello"))
	if h1 != h2 {
		t.Errorf("JenkinsHash not deterministic: %d != %d", h1, h2)
	}

	// Different inputs should (almost certainly) differ
	h3 := JenkinsHash([]byte("MESSAGE=world"))
	if h1 == h3 {
		t.Error("JenkinsHash collision on trivially different inputs")
	}
}
