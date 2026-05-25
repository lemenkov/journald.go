// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
)

// JournalFile provides offset-based access to a systemd journal file.
type JournalFile struct {
	f       *os.File
	Header  JournalHeader
	compact bool
}

// OpenJournalFile opens and validates a journal file. It checks the
// signature and incompatible flags, returning an error for unsupported formats.
func OpenJournalFile(path string) (*JournalFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	jf := &JournalFile{f: f}

	if err := IsJournal(f); err != nil {
		f.Close()
		return nil, err
	}

	header, err := ReadJournalHeader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("reading header: %w", err)
	}
	jf.Header = header
	jf.compact = header.HasFlag(HeaderIncompatibleCompact)

	unsupported := header.IncompatibleFlags &^ SupportedIncompatibleFlags
	if unsupported != 0 {
		f.Close()
		return nil, fmt.Errorf("unsupported incompatible flags: %#x (upgrade journald-fsck)", unsupported)
	}

	return jf, nil
}

func (jf *JournalFile) Close() error {
	return jf.f.Close()
}

// ReadObjectHeaderAt reads an ObjectHeader at the given file offset.
func (jf *JournalFile) ReadObjectHeaderAt(offset uint64) (ObjectHeader, error) {
	var oh ObjectHeader
	if _, err := jf.f.Seek(int64(offset), io.SeekStart); err != nil {
		return oh, err
	}
	return oh, binary.Read(jf.f, binary.LittleEndian, &oh)
}

// ReadDataObjectAt reads a DataObject at offset, decompressing the payload if needed.
func (jf *JournalFile) ReadDataObjectAt(offset uint64) (*DataObject, ObjectHeader, error) {
	oh, err := jf.ReadObjectHeaderAt(offset)
	if err != nil {
		return nil, oh, err
	}
	if oh.Type != ObjectData {
		return nil, oh, fmt.Errorf("expected DATA at offset %d, got %s", offset, ObjectTypeName(oh.Type))
	}

	var obj DataObject
	if err := obj.Read(jf.f, oh.Size-ObjectHeaderSize, jf.compact); err != nil {
		return nil, oh, err
	}

	obj.Payload, err = Decompress(oh.Flags, obj.Payload)
	if err != nil {
		return nil, oh, fmt.Errorf("decompressing DATA at offset %d: %w", offset, err)
	}

	return &obj, oh, nil
}

// ReadEntryObjectAt reads an EntryObject at offset.
func (jf *JournalFile) ReadEntryObjectAt(offset uint64) (*EntryObject, error) {
	oh, err := jf.ReadObjectHeaderAt(offset)
	if err != nil {
		return nil, err
	}
	if oh.Type != ObjectEntry {
		return nil, fmt.Errorf("expected ENTRY at offset %d, got %s", offset, ObjectTypeName(oh.Type))
	}
	var obj EntryObject
	return &obj, obj.Read(jf.f, oh.Size-ObjectHeaderSize, jf.compact)
}

// ReadEntryArrayObjectAt reads an EntryArrayObject at offset.
func (jf *JournalFile) ReadEntryArrayObjectAt(offset uint64) (*EntryArrayObject, error) {
	oh, err := jf.ReadObjectHeaderAt(offset)
	if err != nil {
		return nil, err
	}
	if oh.Type != ObjectEntryArray {
		return nil, fmt.Errorf("expected ENTRY_ARRAY at offset %d, got %s", offset, ObjectTypeName(oh.Type))
	}
	var obj EntryArrayObject
	return &obj, obj.Read(jf.f, oh.Size-ObjectHeaderSize, jf.compact)
}

// ResolveEntry reads all DATA objects referenced by an EntryObject
// and returns a JournalEntry with the extracted fields.
func (jf *JournalFile) ResolveEntry(entry *EntryObject) (*JournalEntry, error) {
	je := &JournalEntry{
		Seqnum:    entry.Seqnum,
		Realtime:  entry.Realtime,
		Monotonic: entry.Monotonic,
		BootID:    entry.BootID,
	}

	for _, item := range entry.Items {
		if item.ObjectOffset == 0 {
			continue
		}
		data, _, err := jf.ReadDataObjectAt(item.ObjectOffset)
		if err != nil {
			return nil, fmt.Errorf("reading data at offset %d: %w", item.ObjectOffset, err)
		}

		payload := string(data.Payload)
		if idx := strings.IndexByte(payload, '='); idx >= 0 {
			je.Fields = append(je.Fields, EntryField{
				Name:  payload[:idx],
				Value: payload[idx+1:],
			})
		} else {
			je.Fields = append(je.Fields, EntryField{Name: payload})
		}
	}

	return je, nil
}

// ForEachEntry iterates over all entries in the journal in order,
// following the entry array chain from the header.
func (jf *JournalFile) ForEachEntry(fn func(*JournalEntry) error) error {
	offset := jf.Header.EntryArrayOffset
	if offset == 0 {
		return nil
	}

	for offset != 0 {
		ea, err := jf.ReadEntryArrayObjectAt(offset)
		if err != nil {
			return fmt.Errorf("reading entry array at offset %d: %w", offset, err)
		}

		for _, entryOff := range ea.Items {
			if entryOff == 0 {
				continue
			}
			entry, err := jf.ReadEntryObjectAt(entryOff)
			if err != nil {
				// Gracefully skip entries in unwritten regions
				// (the spec says readers should handle corruption gracefully)
				continue
			}
			resolved, err := jf.ResolveEntry(entry)
			if err != nil {
				continue
			}
			if err := fn(resolved); err != nil {
				return err
			}
		}

		offset = ea.NextEntryArrayOffset
	}

	return nil
}
