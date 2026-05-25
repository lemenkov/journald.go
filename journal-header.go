// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

// https://github.com/systemd/systemd/blob/ff9b60f/src/journal/journal-def.h

const (
	StateOffline = iota
	StateOnline
	StateArchived
)

func StateName(state byte) string {
	switch state {
	case StateOffline:
		return "OFFLINE"
	case StateOnline:
		return "ONLINE"
	case StateArchived:
		return "ARCHIVED"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", state)
	}
}

const (
	HeaderIncompatibleCompressedXZ   uint32 = 1 << 0
	HeaderIncompatibleCompressedLZ4  uint32 = 1 << 1
	HeaderIncompatibleKeyedHash      uint32 = 1 << 2
	HeaderIncompatibleCompressedZSTD uint32 = 1 << 3
	HeaderIncompatibleCompact        uint32 = 1 << 4
)

// SupportedIncompatibleFlags lists the flags this implementation can handle.
const SupportedIncompatibleFlags = HeaderIncompatibleCompressedXZ |
	HeaderIncompatibleCompressedLZ4 |
	HeaderIncompatibleKeyedHash |
	HeaderIncompatibleCompressedZSTD |
	HeaderIncompatibleCompact

const (
	HeaderCompatibleSealed uint32 = 1 << 0
)

const HeaderSignature = "LPKSHHRH"
const FSSHeaderSignature = "KSHHRHLP"

type JournalHeader struct {
	Signature            [8]byte
	CompatibleFlags      uint32
	IncompatibleFlags    uint32
	State                byte
	Reserved             [7]byte
	FileID               SDID128
	MachineID            SDID128
	BootID               SDID128
	SeqnumID             SDID128
	HeaderSize           uint64
	ArenaSize            uint64
	DataHashTableOffset  uint64
	DataHashTableSize    uint64
	FieldHashTableOffset uint64
	FieldHashTableSize   uint64
	TailObjectOffset     uint64
	NObjects             uint64
	NEntries             uint64
	TailEntrySeqnum      uint64
	HeadEntrySeqnum      uint64
	EntryArrayOffset     uint64
	HeadEntryRealtime    uint64
	TailEntryRealtime    uint64
	TailEntryMonotonic   uint64

	// Added in 187
	NData   uint64
	NFields uint64

	// Added in 189
	NTags        uint64
	NEntryArrays uint64
}

func (h *JournalHeader) HasFlag(flag uint32) bool {
	return h.IncompatibleFlags&flag != 0
}

func (h *JournalHeader) IsSealed() bool {
	return h.CompatibleFlags&HeaderCompatibleSealed != 0
}

func (h *JournalHeader) PrintSummary() {
	fmt.Printf("File ID:    %x\n", h.FileID)
	fmt.Printf("Machine ID: %x\n", h.MachineID)
	fmt.Printf("Boot ID:    %x\n", h.BootID)
	fmt.Printf("Seqnum ID:  %x\n", h.SeqnumID)
	fmt.Printf("State:      %s\n", StateName(h.State))

	fmt.Printf("Compatible flags:   %#x", h.CompatibleFlags)
	if h.IsSealed() {
		fmt.Print(" SEALED")
	}
	fmt.Println()

	fmt.Printf("Incompatible flags: %#x", h.IncompatibleFlags)
	if h.HasFlag(HeaderIncompatibleCompressedXZ) {
		fmt.Print(" COMPRESSED_XZ")
	}
	if h.HasFlag(HeaderIncompatibleCompressedLZ4) {
		fmt.Print(" COMPRESSED_LZ4")
	}
	if h.HasFlag(HeaderIncompatibleKeyedHash) {
		fmt.Print(" KEYED_HASH")
	}
	if h.HasFlag(HeaderIncompatibleCompressedZSTD) {
		fmt.Print(" COMPRESSED_ZSTD")
	}
	if h.HasFlag(HeaderIncompatibleCompact) {
		fmt.Print(" COMPACT")
	}
	fmt.Println()

	fmt.Printf("Header size:  %d bytes\n", h.HeaderSize)
	fmt.Printf("Arena size:   %d bytes\n", h.ArenaSize)
	fmt.Printf("Objects:      %d\n", h.NObjects)
	fmt.Printf("Entries:      %d\n", h.NEntries)
	fmt.Printf("Data:         %d\n", h.NData)
	fmt.Printf("Fields:       %d\n", h.NFields)
	fmt.Printf("Tags:         %d\n", h.NTags)
	fmt.Printf("Entry Arrays: %d\n", h.NEntryArrays)
	fmt.Printf("Seqnum range: %d .. %d\n", h.HeadEntrySeqnum, h.TailEntrySeqnum)
	if h.HeadEntryRealtime > 0 {
		fmt.Printf("Time range:   %s .. %s\n",
			UsecToTime(h.HeadEntryRealtime).Format(time.RFC3339),
			UsecToTime(h.TailEntryRealtime).Format(time.RFC3339))
	}
}

// UsecToTime converts a journal realtime timestamp (microseconds since Unix epoch)
// to a Go time.Time.
func UsecToTime(usec uint64) time.Time {
	return time.Unix(int64(usec/1_000_000), int64(usec%1_000_000)*1000)
}

// IsJournal validates that the reader is positioned at a systemd journal file
// by checking the magic signature.
func IsJournal(r io.ReadSeeker) error {
	var sig [8]byte
	if _, err := io.ReadFull(r, sig[:]); err != nil {
		return fmt.Errorf("reading signature: %w", err)
	}
	if _, err := r.Seek(-8, io.SeekCurrent); err != nil {
		return fmt.Errorf("seeking back after signature check: %w", err)
	}
	if string(sig[:]) != HeaderSignature {
		return fmt.Errorf("not a journal file (signature: %q)", sig)
	}
	return nil
}

// ReadJournalHeader reads and parses the journal file header.
// Handles versioned fields based on HeaderSize.
func ReadJournalHeader(r io.Reader) (JournalHeader, error) {
	var jh JournalHeader

	fields := []any{
		&jh.Signature,
		&jh.CompatibleFlags,
		&jh.IncompatibleFlags,
		&jh.State,
		&jh.Reserved,
		&jh.FileID,
		&jh.MachineID,
		&jh.BootID,
		&jh.SeqnumID,
		&jh.HeaderSize,
		&jh.ArenaSize,
		&jh.DataHashTableOffset,
		&jh.DataHashTableSize,
		&jh.FieldHashTableOffset,
		&jh.FieldHashTableSize,
		&jh.TailObjectOffset,
		&jh.NObjects,
		&jh.NEntries,
		&jh.TailEntrySeqnum,
		&jh.HeadEntrySeqnum,
		&jh.EntryArrayOffset,
		&jh.HeadEntryRealtime,
		&jh.TailEntryRealtime,
		&jh.TailEntryMonotonic,
	}
	for _, f := range fields {
		if err := binary.Read(r, binary.LittleEndian, f); err != nil {
			return jh, fmt.Errorf("reading header: %w", err)
		}
	}

	// Added in version 187
	if jh.HeaderSize > 208 {
		for _, f := range []any{&jh.NData, &jh.NFields} {
			if err := binary.Read(r, binary.LittleEndian, f); err != nil {
				return jh, fmt.Errorf("reading v187 header: %w", err)
			}
		}
	}

	// Added in version 189
	if jh.HeaderSize > 224 {
		for _, f := range []any{&jh.NTags, &jh.NEntryArrays} {
			if err := binary.Read(r, binary.LittleEndian, f); err != nil {
				return jh, fmt.Errorf("reading v189 header: %w", err)
			}
		}
	}

	return jh, nil
}
