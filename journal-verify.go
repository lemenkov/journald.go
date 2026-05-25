// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"fmt"
	"io"
)

// DumpObjects reads all objects sequentially from the file and prints them.
func (jf *JournalFile) DumpObjects() error {
	if _, err := jf.f.Seek(int64(jf.Header.HeaderSize), io.SeekStart); err != nil {
		return err
	}

	offset := jf.Header.HeaderSize
	end := jf.Header.HeaderSize + jf.Header.ArenaSize
	var count int
	for offset < end {
		oh, err := jf.ReadObjectHeaderAt(offset)
		if err != nil {
			break
		}
		if oh.Size == 0 {
			break
		}
		if oh.Size < ObjectHeaderSize {
			break
		}

		// Seek back to read the full object (header + payload)
		if _, err := jf.f.Seek(int64(offset), io.SeekStart); err != nil {
			break
		}
		var obj Object
		if err := obj.Read(jf.f, jf.compact); err != nil {
			break
		}
		obj.Payload.PrettyPrint()
		count++
		offset += align64(oh.Size)
	}
	fmt.Printf("Total objects: %d\n", count)
	return nil
}

// Verify performs an integrity check by sequentially scanning all objects
// and verifying structure, counts, and data hashes.
func (jf *JournalFile) Verify() error {
	offset := jf.Header.HeaderSize
	end := jf.Header.HeaderSize + jf.Header.ArenaSize
	keyedHash := jf.Header.HasFlag(HeaderIncompatibleKeyedHash)

	var counts [8]uint64
	var totalObjects uint64
	var hashErrors uint64
	var prevEntrySeqnum uint64

	for offset < end {
		oh, err := jf.ReadObjectHeaderAt(offset)
		if err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return fmt.Errorf("reading object header at offset %d: %w", offset, err)
		}

		// Size 0 means we've reached unused space at the end of the arena
		if oh.Size == 0 {
			break
		}

		// Validate size
		if oh.Size < ObjectHeaderSize {
			return fmt.Errorf("FAIL: object at offset %d has invalid size %d", offset, oh.Size)
		}
		if offset+oh.Size > end+ObjectHeaderSize {
			return fmt.Errorf("FAIL: object at offset %d (size %d) extends beyond arena", offset, oh.Size)
		}

		// Validate type
		if oh.Type >= 8 {
			fmt.Printf("WARNING: unknown object type %d at offset %d (skipping)\n", oh.Type, offset)
			totalObjects++
			offset += align64(oh.Size)
			continue
		}
		counts[oh.Type]++
		totalObjects++

		// Type-specific checks
		switch oh.Type {
		case ObjectData:
			if !keyedHash {
				data, _, err := jf.ReadDataObjectAt(offset)
				if err == nil {
					computed := JenkinsHash(data.Payload)
					if data.Hash != computed {
						fmt.Printf("FAIL: data hash mismatch at offset %d: stored=%d computed=%d payload=%q\n",
							offset, data.Hash, computed, truncate(string(data.Payload), 60))
						hashErrors++
					}
				}
			}

		case ObjectField:
			if !keyedHash {
				if _, err := jf.f.Seek(int64(offset+ObjectHeaderSize), io.SeekStart); err == nil {
					var fobj FieldObject
					if err := fobj.Read(jf.f, oh.Size-ObjectHeaderSize, jf.compact); err == nil {
						computed := JenkinsHash(fobj.Payload)
						if fobj.Hash != computed {
							fmt.Printf("FAIL: field hash mismatch at offset %d: stored=%d computed=%d field=%q\n",
								offset, fobj.Hash, computed, string(fobj.Payload))
							hashErrors++
						}
					}
				}
			}

		case ObjectEntry:
			entry, err := jf.ReadEntryObjectAt(offset)
			if err == nil {
				if prevEntrySeqnum > 0 && entry.Seqnum <= prevEntrySeqnum {
					fmt.Printf("WARNING: entry at offset %d has seqnum %d <= previous %d\n",
						offset, entry.Seqnum, prevEntrySeqnum)
				}
				prevEntrySeqnum = entry.Seqnum

				// Verify XOR hash (not available in compact mode — no per-item hashes)
				if !jf.compact {
					var xorHash uint64
					for _, item := range entry.Items {
						xorHash ^= item.Hash
					}
					if xorHash != entry.XorHash {
						fmt.Printf("FAIL: entry XOR hash mismatch at offset %d: stored=%d computed=%d\n",
							offset, entry.XorHash, xorHash)
						hashErrors++
					}
				}
			}

		case ObjectDataHashTable:
			if offset+ObjectHeaderSize != jf.Header.DataHashTableOffset {
				fmt.Printf("WARNING: data hash table at offset %d, header says payload at %d\n",
					offset, jf.Header.DataHashTableOffset)
			}

		case ObjectFieldHashTable:
			if offset+ObjectHeaderSize != jf.Header.FieldHashTableOffset {
				fmt.Printf("WARNING: field hash table at offset %d, header says payload at %d\n",
					offset, jf.Header.FieldHashTableOffset)
			}
		}

		offset += align64(oh.Size)
	}

	fmt.Printf("\n--- Verification Results ---\n")
	fmt.Printf("Objects scanned: %d (header: %d)\n", totalObjects, jf.Header.NObjects)
	fmt.Printf("  %-18s %8d\n", "Unused:", counts[ObjectUnused])
	fmt.Printf("  %-18s %8d (header: %d)\n", "Data:", counts[ObjectData], jf.Header.NData)
	fmt.Printf("  %-18s %8d (header: %d)\n", "Field:", counts[ObjectField], jf.Header.NFields)
	fmt.Printf("  %-18s %8d (header: %d)\n", "Entry:", counts[ObjectEntry], jf.Header.NEntries)
	fmt.Printf("  %-18s %8d\n", "Data Hash Table:", counts[ObjectDataHashTable])
	fmt.Printf("  %-18s %8d\n", "Field Hash Table:", counts[ObjectFieldHashTable])
	fmt.Printf("  %-18s %8d (header: %d)\n", "Entry Array:", counts[ObjectEntryArray], jf.Header.NEntryArrays)
	fmt.Printf("  %-18s %8d (header: %d)\n", "Tag:", counts[ObjectTag], jf.Header.NTags)

	var warnings int

	if totalObjects != jf.Header.NObjects {
		fmt.Printf("WARNING: total object count mismatch (found %d, header says %d)\n", totalObjects, jf.Header.NObjects)
		warnings++
	}
	if counts[ObjectEntry] != jf.Header.NEntries {
		fmt.Printf("WARNING: entry count mismatch (found %d, header says %d)\n", counts[ObjectEntry], jf.Header.NEntries)
		warnings++
	}
	if counts[ObjectData] != jf.Header.NData && jf.Header.NData > 0 {
		fmt.Printf("WARNING: data count mismatch (found %d, header says %d)\n", counts[ObjectData], jf.Header.NData)
		warnings++
	}
	if counts[ObjectField] != jf.Header.NFields && jf.Header.NFields > 0 {
		fmt.Printf("WARNING: field count mismatch (found %d, header says %d)\n", counts[ObjectField], jf.Header.NFields)
		warnings++
	}

	if hashErrors > 0 {
		fmt.Printf("FAIL: %d hash error(s) detected\n", hashErrors)
		return fmt.Errorf("verification failed: %d hash errors", hashErrors)
	}

	if warnings > 0 {
		fmt.Printf("PASS (with %d warning(s) — file may have been preallocated or not cleanly closed)\n", warnings)
	} else {
		fmt.Printf("PASS\n")
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
