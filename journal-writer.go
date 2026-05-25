// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Default hash table sizes (primes, matching systemd defaults).
const (
	DefaultDataHashBuckets  = 233017
	DefaultFieldHashBuckets = 333
)

// On-disk field offsets relative to the start of each object.
const (
	dataNextHashOffsetPos  = ObjectHeaderSize + 8  // 24
	dataNextFieldOffsetPos = ObjectHeaderSize + 16 // 32
	dataEntryOffsetPos     = ObjectHeaderSize + 24 // 40
	dataNEntriesPos        = ObjectHeaderSize + 40 // 56
	dataPayloadPos         = ObjectHeaderSize + 48 // 64

	fieldNextHashOffsetPos  = ObjectHeaderSize + 8  // 24
	fieldHeadDataOffsetPos  = ObjectHeaderSize + 16 // 32
	fieldPayloadPos         = ObjectHeaderSize + 24 // 40

	entryArrayNextPos  = ObjectHeaderSize     // 16
	entryArrayItemsPos = ObjectHeaderSize + 8 // 24
)

// writerHeaderSize is the on-disk header size we write (v189, 240 bytes).
const writerHeaderSize = 240

// JournalWriteOptions configures a new journal file.
type JournalWriteOptions struct {
	MachineID        SDID128
	BootID           SDID128
	Compression      Compression // CompressionNone, CompressionXZ, CompressionLZ4, CompressionZSTD
	DataHashBuckets  int         // 0 = DefaultDataHashBuckets
	FieldHashBuckets int         // 0 = DefaultFieldHashBuckets
}

// JournalWriter creates and appends entries to a journal file.
type JournalWriter struct {
	f      *os.File
	header JournalHeader

	tailOffset  uint64 // next write position (end of valid data)
	nextSeqnum  uint64
	compression Compression

	dataHashBuckets  int
	fieldHashBuckets int

	// Global entry array chain tracking
	globalEAOffset   uint64 // current (tail) entry array offset
	globalEACount    int    // items written in current array
	globalEACapacity int    // total item slots in current array
}

func newSDID128() SDID128 {
	var id SDID128
	rand.Read(id[:])
	return id
}

// ReadSystemMachineID reads /etc/machine-id.
func ReadSystemMachineID() (SDID128, error) {
	data, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return SDID128{}, err
	}
	return ParseHexID128(strings.TrimSpace(string(data)))
}

// ReadSystemBootID reads /proc/sys/kernel/random/boot_id.
func ReadSystemBootID() (SDID128, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return SDID128{}, err
	}
	return ParseHexID128(strings.ReplaceAll(strings.TrimSpace(string(data)), "-", ""))
}

// ParseHexID128 parses a 32-character hex string into an SDID128.
func ParseHexID128(s string) (SDID128, error) {
	var id SDID128
	if len(s) != 32 {
		return id, fmt.Errorf("invalid ID128 hex length: %d", len(s))
	}
	_, err := hex.Decode(id[:], []byte(s))
	return id, err
}

// CreateJournalFile creates a new journal file with header and empty hash tables.
// The file is left in STATE_ONLINE until Close().
func CreateJournalFile(path string, opts JournalWriteOptions) (*JournalWriter, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0640)
	if err != nil {
		return nil, err
	}

	jw := &JournalWriter{
		f:                f,
		nextSeqnum:       1,
		compression:      opts.Compression,
		dataHashBuckets:  opts.DataHashBuckets,
		fieldHashBuckets: opts.FieldHashBuckets,
	}
	if jw.dataHashBuckets <= 0 {
		jw.dataHashBuckets = DefaultDataHashBuckets
	}
	if jw.fieldHashBuckets <= 0 {
		jw.fieldHashBuckets = DefaultFieldHashBuckets
	}

	machineID := opts.MachineID
	if machineID == (SDID128{}) {
		machineID, err = ReadSystemMachineID()
		if err != nil {
			f.Close()
			os.Remove(path)
			return nil, fmt.Errorf("reading machine-id: %w", err)
		}
	}
	bootID := opts.BootID
	if bootID == (SDID128{}) {
		bootID, err = ReadSystemBootID()
		if err != nil {
			f.Close()
			os.Remove(path)
			return nil, fmt.Errorf("reading boot-id: %w", err)
		}
	}

	// Initialize header
	copy(jw.header.Signature[:], HeaderSignature)
	jw.header.IncompatibleFlags = opts.Compression.headerFlag()
	jw.header.State = StateOnline
	jw.header.FileID = newSDID128()
	jw.header.MachineID = machineID
	jw.header.BootID = bootID
	jw.header.SeqnumID = newSDID128()
	jw.header.HeaderSize = writerHeaderSize

	jw.tailOffset = writerHeaderSize

	// Write FIELD_HASH_TABLE as the first object (per spec)
	fieldHTPayload := make([]byte, jw.fieldHashBuckets*16)
	fieldHTOffset := jw.tailOffset
	if err := jw.writeObject(ObjectFieldHashTable, 0, fieldHTPayload); err != nil {
		return nil, jw.abortCreate(path, err)
	}
	jw.header.FieldHashTableOffset = fieldHTOffset + ObjectHeaderSize
	jw.header.FieldHashTableSize = uint64(len(fieldHTPayload))
	jw.header.NObjects++

	// Write DATA_HASH_TABLE as the second object
	dataHTPayload := make([]byte, jw.dataHashBuckets*16)
	dataHTOffset := jw.tailOffset
	if err := jw.writeObject(ObjectDataHashTable, 0, dataHTPayload); err != nil {
		return nil, jw.abortCreate(path, err)
	}
	jw.header.DataHashTableOffset = dataHTOffset + ObjectHeaderSize
	jw.header.DataHashTableSize = uint64(len(dataHTPayload))
	jw.header.NObjects++

	jw.header.ArenaSize = jw.tailOffset - writerHeaderSize
	jw.header.TailObjectOffset = dataHTOffset

	if err := jw.flushHeader(); err != nil {
		return nil, jw.abortCreate(path, err)
	}
	if err := f.Sync(); err != nil {
		return nil, jw.abortCreate(path, err)
	}

	return jw, nil
}

func (jw *JournalWriter) abortCreate(path string, cause error) error {
	jw.f.Close()
	os.Remove(path)
	return cause
}

// --- Low-level I/O helpers ---

// writeObject writes an object at tailOffset and advances it.
// Does NOT update header counters (caller's responsibility).
func (jw *JournalWriter) writeObject(objType byte, flags byte, payload []byte) error {
	objSize := uint64(ObjectHeaderSize) + uint64(len(payload))
	totalLen := align64(objSize)

	buf := make([]byte, totalLen)
	buf[0] = objType
	buf[1] = flags
	// bytes 2-7: reserved (zero)
	binary.LittleEndian.PutUint64(buf[8:16], objSize)
	copy(buf[ObjectHeaderSize:], payload)

	if _, err := jw.f.WriteAt(buf, int64(jw.tailOffset)); err != nil {
		return err
	}

	jw.header.TailObjectOffset = jw.tailOffset
	jw.tailOffset += totalLen
	jw.header.ArenaSize = jw.tailOffset - writerHeaderSize
	return nil
}

func (jw *JournalWriter) writeUint64At(offset, value uint64) error {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], value)
	_, err := jw.f.WriteAt(buf[:], int64(offset))
	return err
}

func (jw *JournalWriter) readUint64At(offset uint64) (uint64, error) {
	var buf [8]byte
	if _, err := jw.f.ReadAt(buf[:], int64(offset)); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(buf[:]), nil
}

func (jw *JournalWriter) readHashBucket(tablePayloadOffset uint64, idx int) (HashItem, error) {
	var buf [16]byte
	off := int64(tablePayloadOffset) + int64(idx)*16
	if _, err := jw.f.ReadAt(buf[:], off); err != nil {
		return HashItem{}, err
	}
	return HashItem{
		HeadHashOffset: binary.LittleEndian.Uint64(buf[:8]),
		TailHashOffset: binary.LittleEndian.Uint64(buf[8:]),
	}, nil
}

func (jw *JournalWriter) writeHashBucket(tablePayloadOffset uint64, idx int, item HashItem) error {
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[:8], item.HeadHashOffset)
	binary.LittleEndian.PutUint64(buf[8:], item.TailHashOffset)
	off := int64(tablePayloadOffset) + int64(idx)*16
	_, err := jw.f.WriteAt(buf[:], off)
	return err
}

func (jw *JournalWriter) flushHeader() error {
	if _, err := jw.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return binary.Write(jw.f, binary.LittleEndian, &jw.header)
}

// --- Hash table operations ---

// lookupDataHash searches the data hash table for an existing DATA object
// with the given payload. Returns 0 if not found.
func (jw *JournalWriter) lookupDataHash(payload []byte, hash uint64) (uint64, error) {
	idx := int(hash % uint64(jw.dataHashBuckets))
	bucket, err := jw.readHashBucket(jw.header.DataHashTableOffset, idx)
	if err != nil {
		return 0, err
	}
	if bucket.HeadHashOffset == 0 {
		return 0, nil
	}

	offset := bucket.HeadHashOffset
	for offset != 0 {
		// Read stored hash
		storedHash, err := jw.readUint64At(offset + ObjectHeaderSize)
		if err != nil {
			return 0, err
		}
		if storedHash == hash {
			// Read object flags and size
			var ohBuf [2]byte
			if _, err := jw.f.ReadAt(ohBuf[:], int64(offset)); err != nil {
				return 0, err
			}
			objFlags := ohBuf[1]

			objSize, err := jw.readUint64At(offset + 8)
			if err != nil {
				return 0, err
			}
			rawLen := objSize - dataPayloadPos
			rawPayload := make([]byte, rawLen)
			if _, err := jw.f.ReadAt(rawPayload, int64(offset+dataPayloadPos)); err != nil {
				return 0, err
			}
			storedPayload, err := Decompress(objFlags, rawPayload)
			if err != nil {
				return 0, err
			}
			if bytes.Equal(storedPayload, payload) {
				return offset, nil
			}
		}
		// Follow collision chain
		offset, err = jw.readUint64At(offset + dataNextHashOffsetPos)
		if err != nil {
			return 0, err
		}
	}
	return 0, nil
}

// lookupFieldHash searches the field hash table. Returns 0 if not found.
func (jw *JournalWriter) lookupFieldHash(fieldName []byte, hash uint64) (uint64, error) {
	idx := int(hash % uint64(jw.fieldHashBuckets))
	bucket, err := jw.readHashBucket(jw.header.FieldHashTableOffset, idx)
	if err != nil {
		return 0, err
	}
	if bucket.HeadHashOffset == 0 {
		return 0, nil
	}

	offset := bucket.HeadHashOffset
	for offset != 0 {
		storedHash, err := jw.readUint64At(offset + ObjectHeaderSize)
		if err != nil {
			return 0, err
		}
		if storedHash == hash {
			objSize, err := jw.readUint64At(offset + 8)
			if err != nil {
				return 0, err
			}
			payloadLen := objSize - fieldPayloadPos
			storedPayload := make([]byte, payloadLen)
			if _, err := jw.f.ReadAt(storedPayload, int64(offset+fieldPayloadPos)); err != nil {
				return 0, err
			}
			if bytes.Equal(storedPayload, fieldName) {
				return offset, nil
			}
		}
		offset, err = jw.readUint64At(offset + fieldNextHashOffsetPos)
		if err != nil {
			return 0, err
		}
	}
	return 0, nil
}

// linkDataHash inserts a DATA object into the data hash table's collision chain.
func (jw *JournalWriter) linkDataHash(dataOffset uint64, hash uint64) error {
	idx := int(hash % uint64(jw.dataHashBuckets))
	bucket, err := jw.readHashBucket(jw.header.DataHashTableOffset, idx)
	if err != nil {
		return err
	}

	if bucket.HeadHashOffset == 0 {
		bucket.HeadHashOffset = dataOffset
		bucket.TailHashOffset = dataOffset
	} else {
		// Append to chain: old tail's next_hash_offset → new DATA
		if err := jw.writeUint64At(bucket.TailHashOffset+dataNextHashOffsetPos, dataOffset); err != nil {
			return err
		}
		bucket.TailHashOffset = dataOffset
	}
	return jw.writeHashBucket(jw.header.DataHashTableOffset, idx, bucket)
}

// linkFieldHash inserts a FIELD object into the field hash table's collision chain.
func (jw *JournalWriter) linkFieldHash(fieldOffset uint64, hash uint64) error {
	idx := int(hash % uint64(jw.fieldHashBuckets))
	bucket, err := jw.readHashBucket(jw.header.FieldHashTableOffset, idx)
	if err != nil {
		return err
	}

	if bucket.HeadHashOffset == 0 {
		bucket.HeadHashOffset = fieldOffset
		bucket.TailHashOffset = fieldOffset
	} else {
		if err := jw.writeUint64At(bucket.TailHashOffset+fieldNextHashOffsetPos, fieldOffset); err != nil {
			return err
		}
		bucket.TailHashOffset = fieldOffset
	}
	return jw.writeHashBucket(jw.header.FieldHashTableOffset, idx, bucket)
}

// linkDataToField prepends a DATA object to a FIELD's data chain.
func (jw *JournalWriter) linkDataToField(dataOffset, fieldOffset uint64) error {
	oldHead, err := jw.readUint64At(fieldOffset + fieldHeadDataOffsetPos)
	if err != nil {
		return err
	}
	// New DATA's next_field_offset → old head
	if err := jw.writeUint64At(dataOffset+dataNextFieldOffsetPos, oldHead); err != nil {
		return err
	}
	// FIELD's head_data_offset → new DATA
	return jw.writeUint64At(fieldOffset+fieldHeadDataOffsetPos, dataOffset)
}

// --- Object creation ---

type writerDataRef struct {
	offset uint64
	hash   uint64
	isNew  bool
}

// ensureData looks up or creates a DATA object for the given key=value payload.
// The hash is always computed on the uncompressed payload; compression is applied
// to the on-disk representation only.
func (jw *JournalWriter) ensureData(payload []byte) (writerDataRef, error) {
	hash := JenkinsHash(payload)

	existing, err := jw.lookupDataHash(payload, hash)
	if err != nil {
		return writerDataRef{}, err
	}
	if existing != 0 {
		return writerDataRef{offset: existing, hash: hash}, nil
	}

	// Compress the payload for on-disk storage
	stored, objFlags, err := Compress(jw.compression, payload)
	if err != nil {
		return writerDataRef{}, fmt.Errorf("compressing: %w", err)
	}

	// Build on-disk payload: 6 × uint64 fixed fields + (possibly compressed) data
	buf := make([]byte, 48+len(stored))
	binary.LittleEndian.PutUint64(buf[0:], hash)
	// bytes 8-47: zeros (next_hash, next_field, entry, entry_array, n_entries)
	copy(buf[48:], stored)

	dataOffset := jw.tailOffset
	if err := jw.writeObject(ObjectData, objFlags, buf); err != nil {
		return writerDataRef{}, err
	}
	jw.header.NObjects++
	jw.header.NData++

	if err := jw.linkDataHash(dataOffset, hash); err != nil {
		return writerDataRef{}, err
	}

	return writerDataRef{offset: dataOffset, hash: hash, isNew: true}, nil
}

// ensureField looks up or creates a FIELD object for the given field name.
func (jw *JournalWriter) ensureField(fieldName []byte) (uint64, error) {
	hash := JenkinsHash(fieldName)

	existing, err := jw.lookupFieldHash(fieldName, hash)
	if err != nil {
		return 0, err
	}
	if existing != 0 {
		return existing, nil
	}

	// Build on-disk payload: 3 × uint64 fixed fields + variable name
	buf := make([]byte, 24+len(fieldName))
	binary.LittleEndian.PutUint64(buf[0:], hash)
	// bytes 8-23: zeros (next_hash, head_data)
	copy(buf[24:], fieldName)

	fieldOffset := jw.tailOffset
	if err := jw.writeObject(ObjectField, 0, buf); err != nil {
		return 0, err
	}
	jw.header.NObjects++
	jw.header.NFields++

	if err := jw.linkFieldHash(fieldOffset, hash); err != nil {
		return 0, err
	}

	return fieldOffset, nil
}

// --- Entry array management ---

// addToGlobalEntryArray adds an entry offset to the global entry array chain,
// allocating new arrays as needed (doubling in size).
func (jw *JournalWriter) addToGlobalEntryArray(entryOffset uint64) error {
	if jw.globalEAOffset == 0 {
		// First entry array ever
		return jw.allocateEntryArray(entryOffset, 4)
	}

	if jw.globalEACount >= jw.globalEACapacity {
		// Current array is full — allocate a new one with double capacity
		oldOffset := jw.globalEAOffset
		newCap := jw.globalEACapacity * 2
		if err := jw.allocateEntryArray(entryOffset, newCap); err != nil {
			return err
		}
		// Chain: old array's next → new array
		return jw.writeUint64At(oldOffset+entryArrayNextPos, jw.globalEAOffset)
	}

	// Write entry offset into current array's next slot
	slotOffset := jw.globalEAOffset + entryArrayItemsPos + uint64(jw.globalEACount)*8
	if err := jw.writeUint64At(slotOffset, entryOffset); err != nil {
		return err
	}
	jw.globalEACount++
	return nil
}

func (jw *JournalWriter) allocateEntryArray(firstEntry uint64, capacity int) error {
	// On-disk: next_entry_array_offset(8) + items(capacity × 8)
	buf := make([]byte, 8+capacity*8)
	// next = 0
	binary.LittleEndian.PutUint64(buf[8:], firstEntry)

	arrayOffset := jw.tailOffset
	if err := jw.writeObject(ObjectEntryArray, 0, buf); err != nil {
		return err
	}
	jw.header.NObjects++
	jw.header.NEntryArrays++

	if jw.header.EntryArrayOffset == 0 {
		jw.header.EntryArrayOffset = arrayOffset
	}

	jw.globalEAOffset = arrayOffset
	jw.globalEACount = 1
	jw.globalEACapacity = capacity
	return nil
}

// --- Public API ---

// AppendEntry writes a new journal entry with the current time.
func (jw *JournalWriter) AppendEntry(fields []EntryField) error {
	now := time.Now()
	realtime := uint64(now.UnixMicro())
	monotonic := getMonotonicUsec()
	return jw.AppendEntryWithTimestamp(realtime, monotonic, fields)
}

// AppendEntryWithTimestamp writes a new journal entry with explicit timestamps.
func (jw *JournalWriter) AppendEntryWithTimestamp(realtime, monotonic uint64, fields []EntryField) error {
	// Phase 1: Ensure all DATA and FIELD objects exist
	refs := make([]writerDataRef, 0, len(fields))
	var xorHash uint64

	for _, field := range fields {
		payload := []byte(field.Name + "=" + field.Value)

		ref, err := jw.ensureData(payload)
		if err != nil {
			return fmt.Errorf("data %q: %w", field.Name, err)
		}

		if ref.isNew {
			fieldOffset, err := jw.ensureField([]byte(field.Name))
			if err != nil {
				return fmt.Errorf("field %q: %w", field.Name, err)
			}
			if err := jw.linkDataToField(ref.offset, fieldOffset); err != nil {
				return fmt.Errorf("link %q: %w", field.Name, err)
			}
		}

		refs = append(refs, ref)
		xorHash ^= ref.hash
	}

	// Phase 2: Write ENTRY object
	seqnum := jw.nextSeqnum
	jw.nextSeqnum++

	entryBuf := make([]byte, 48+len(refs)*16)
	binary.LittleEndian.PutUint64(entryBuf[0:], seqnum)
	binary.LittleEndian.PutUint64(entryBuf[8:], realtime)
	binary.LittleEndian.PutUint64(entryBuf[16:], monotonic)
	copy(entryBuf[24:40], jw.header.BootID[:])
	binary.LittleEndian.PutUint64(entryBuf[40:], xorHash)
	for i, ref := range refs {
		pos := 48 + i*16
		binary.LittleEndian.PutUint64(entryBuf[pos:], ref.offset)
		binary.LittleEndian.PutUint64(entryBuf[pos+8:], ref.hash)
	}

	entryOffset := jw.tailOffset
	if err := jw.writeObject(ObjectEntry, 0, entryBuf); err != nil {
		return err
	}
	jw.header.NObjects++
	jw.header.NEntries++

	// Phase 3: Update each DATA's entry reference count
	for _, ref := range refs {
		nEntries, err := jw.readUint64At(ref.offset + dataNEntriesPos)
		if err != nil {
			return err
		}
		nEntries++
		if err := jw.writeUint64At(ref.offset+dataNEntriesPos, nEntries); err != nil {
			return err
		}
		if nEntries == 1 {
			if err := jw.writeUint64At(ref.offset+dataEntryOffsetPos, entryOffset); err != nil {
				return err
			}
		}
	}

	// Phase 4: Add to global entry array
	if err := jw.addToGlobalEntryArray(entryOffset); err != nil {
		return err
	}

	// Phase 5: Update header timestamps
	jw.header.TailEntrySeqnum = seqnum
	if jw.header.HeadEntrySeqnum == 0 {
		jw.header.HeadEntrySeqnum = seqnum
	}
	if jw.header.HeadEntryRealtime == 0 {
		jw.header.HeadEntryRealtime = realtime
	}
	jw.header.TailEntryRealtime = realtime
	jw.header.TailEntryMonotonic = monotonic

	return jw.flushHeader()
}

// Close sets the journal state to OFFLINE, syncs, and closes the file.
func (jw *JournalWriter) Close() error {
	jw.header.State = StateOffline
	if err := jw.flushHeader(); err != nil {
		jw.f.Close()
		return err
	}
	if err := jw.f.Sync(); err != nil {
		jw.f.Close()
		return err
	}
	return jw.f.Close()
}

// getMonotonicUsec returns CLOCK_MONOTONIC in microseconds.
func getMonotonicUsec() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Sec)*1_000_000 + uint64(ts.Nsec)/1000
}
