// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"fmt"
	"time"
)

// JournalEntry is a resolved journal entry with all fields extracted from DATA objects.
type JournalEntry struct {
	Seqnum    uint64
	Realtime  uint64
	Monotonic uint64
	BootID    SDID128
	Fields    []EntryField
}

// EntryField is a single key=value field from a journal entry.
// Used by both the reader (resolved from DATA objects) and the writer (input to AppendEntry).
type EntryField struct {
	Name  string
	Value string
}

// Get returns the first value for the named field, or "" if not found.
func (e *JournalEntry) Get(name string) string {
	for _, f := range e.Fields {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// Time converts the entry's realtime timestamp to time.Time.
func (e *JournalEntry) Time() time.Time {
	return UsecToTime(e.Realtime)
}

// PrintShort prints the entry in a format similar to journalctl's short output.
func (e *JournalEntry) PrintShort() {
	t := e.Time()
	host := e.Get("_HOSTNAME")
	ident := e.Get("SYSLOG_IDENTIFIER")
	if ident == "" {
		ident = e.Get("_COMM")
	}
	pid := e.Get("_PID")
	msg := e.Get("MESSAGE")

	if pid != "" {
		fmt.Printf("%s %s %s[%s]: %s\n", t.Format("Jan 02 15:04:05"), host, ident, pid, msg)
	} else if ident != "" {
		fmt.Printf("%s %s %s: %s\n", t.Format("Jan 02 15:04:05"), host, ident, msg)
	} else {
		fmt.Printf("%s %s %s\n", t.Format("Jan 02 15:04:05"), host, msg)
	}
}

// PrintVerbose prints the entry with all fields.
func (e *JournalEntry) PrintVerbose() {
	t := e.Time()
	fmt.Printf("%s [seq=%d]\n", t.Format(time.RFC3339Nano), e.Seqnum)
	for _, f := range e.Fields {
		fmt.Printf("    %s=%s\n", f.Name, f.Value)
	}
}
