// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

const (
	ObjectUnused = iota
	ObjectData
	ObjectField
	ObjectEntry
	ObjectDataHashTable
	ObjectFieldHashTable
	ObjectEntryArray
	ObjectTag
)

func ObjectTypeName(t byte) string {
	switch t {
	case ObjectUnused:
		return "UNUSED"
	case ObjectData:
		return "DATA"
	case ObjectField:
		return "FIELD"
	case ObjectEntry:
		return "ENTRY"
	case ObjectDataHashTable:
		return "DATA_HASH_TABLE"
	case ObjectFieldHashTable:
		return "FIELD_HASH_TABLE"
	case ObjectEntryArray:
		return "ENTRY_ARRAY"
	case ObjectTag:
		return "TAG"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

const (
	ObjectCompressedXZ   = 1 << 0
	ObjectCompressedLZ4  = 1 << 1
	ObjectCompressedZSTD = 1 << 2
)

// ObjectHeaderSize is the fixed on-disk size of an ObjectHeader (16 bytes).
const ObjectHeaderSize = 16

type ObjectHeader struct {
	Type     byte
	Flags    byte
	Reserved [6]byte
	Size     uint64
}

func (obj *ObjectHeader) Read(r io.Reader) error {
	return binary.Read(r, binary.LittleEndian, obj)
}

// ObjectPayload is implemented by all journal object payload types.
type ObjectPayload interface {
	Read(r io.Reader, payloadSize uint64, compact bool) error
	PrettyPrint()
}

// UnusedObject is padding to align to 64-byte boundaries.
type UnusedObject struct {
	Payload [48]byte
}

func (obj *UnusedObject) Read(r io.Reader, payloadSize uint64, compact bool) error {
	return binary.Read(r, binary.LittleEndian, obj)
}

func (obj UnusedObject) PrettyPrint() {}

// DataObject stores one field=value pair of a journal entry.
// In compact mode, two extra le32_t fields appear before the payload.
type DataObject struct {
	Hash             uint64
	NextHashOffset   uint64
	NextFieldOffset  uint64
	EntryOffset      uint64
	EntryArrayOffset uint64
	NEntries         uint64
	// Compact mode only:
	TailEntryArrayOffset  uint32
	TailEntryArrayNEntries uint32
	Payload          []byte
	Padding          []byte
}

func (obj *DataObject) Read(r io.Reader, payloadSize uint64, compact bool) error {
	fields := []any{
		&obj.Hash,
		&obj.NextHashOffset,
		&obj.NextFieldOffset,
		&obj.EntryOffset,
		&obj.EntryArrayOffset,
		&obj.NEntries,
	}
	for _, f := range fields {
		if err := binary.Read(r, binary.LittleEndian, f); err != nil {
			return err
		}
	}

	fixedSize := uint64(6 * 8) // 48 bytes
	if compact {
		if err := binary.Read(r, binary.LittleEndian, &obj.TailEntryArrayOffset); err != nil {
			return err
		}
		if err := binary.Read(r, binary.LittleEndian, &obj.TailEntryArrayNEntries); err != nil {
			return err
		}
		fixedSize += 8 // 2 * le32_t
	}

	dataSize := payloadSize - fixedSize
	obj.Payload = make([]byte, dataSize)
	if _, err := io.ReadFull(r, obj.Payload); err != nil {
		return err
	}

	if pad := countPadding(dataSize); pad > 0 {
		obj.Padding = make([]byte, pad)
		if _, err := io.ReadFull(r, obj.Padding); err != nil {
			return err
		}
	}

	return nil
}

func (obj DataObject) PrettyPrint() {
	fmt.Printf("  DATA H[%d] NHO[%d] NFO[%d] EO[%d] EAO[%d] NumE[%d] Payload: [%s]\n",
		obj.Hash, obj.NextHashOffset, obj.NextFieldOffset,
		obj.EntryOffset, obj.EntryArrayOffset, obj.NEntries, obj.Payload)
}

// FieldObject stores a field name (without = or value).
// In compact mode, an extra le32_t tail_data_offset appears before the payload.
type FieldObject struct {
	Hash           uint64
	NextHashOffset uint64
	HeadDataOffset uint64
	// Compact mode only:
	TailDataOffset uint32
	Payload        []byte
	Padding        []byte
}

func (obj *FieldObject) Read(r io.Reader, payloadSize uint64, compact bool) error {
	fields := []any{
		&obj.Hash,
		&obj.NextHashOffset,
		&obj.HeadDataOffset,
	}
	for _, f := range fields {
		if err := binary.Read(r, binary.LittleEndian, f); err != nil {
			return err
		}
	}

	fixedSize := uint64(3 * 8) // 24 bytes
	if compact {
		if err := binary.Read(r, binary.LittleEndian, &obj.TailDataOffset); err != nil {
			return err
		}
		fixedSize += 4
	}

	dataSize := payloadSize - fixedSize
	obj.Payload = make([]byte, dataSize)
	if _, err := io.ReadFull(r, obj.Payload); err != nil {
		return err
	}

	if pad := countPadding(dataSize); pad > 0 {
		obj.Padding = make([]byte, pad)
		if _, err := io.ReadFull(r, obj.Padding); err != nil {
			return err
		}
	}

	return nil
}

func (obj FieldObject) PrettyPrint() {
	fmt.Printf("  FIELD H[%d] NHO[%d] HDO[%d] Payload: [%s]\n",
		obj.Hash, obj.NextHashOffset, obj.HeadDataOffset, obj.Payload)
}

// EntryItem references a DATA object from within an ENTRY.
// In compact mode, Hash is not stored on disk (left as 0).
type EntryItem struct {
	ObjectOffset uint64
	Hash         uint64
}

// EntryObject binds DATA objects into a log entry with timestamps.
// In compact mode, items are le32_t offsets (no hashes).
type EntryObject struct {
	Seqnum    uint64
	Realtime  uint64
	Monotonic uint64
	BootID    SDID128
	XorHash   uint64
	Items     []EntryItem
}

func (obj *EntryObject) Read(r io.Reader, payloadSize uint64, compact bool) error {
	fields := []any{
		&obj.Seqnum,
		&obj.Realtime,
		&obj.Monotonic,
		&obj.BootID,
		&obj.XorHash,
	}
	for _, f := range fields {
		if err := binary.Read(r, binary.LittleEndian, f); err != nil {
			return err
		}
	}

	// Fixed fields: seqnum(8) + realtime(8) + monotonic(8) + boot_id(16) + xor_hash(8) = 48
	if compact {
		nItems := (payloadSize - 48) / 4
		obj.Items = make([]EntryItem, nItems)
		for i := range obj.Items {
			var offset32 uint32
			if err := binary.Read(r, binary.LittleEndian, &offset32); err != nil {
				return err
			}
			obj.Items[i].ObjectOffset = uint64(offset32)
		}
	} else {
		nItems := (payloadSize - 48) / 16
		obj.Items = make([]EntryItem, nItems)
		for i := range obj.Items {
			if err := binary.Read(r, binary.LittleEndian, &obj.Items[i]); err != nil {
				return err
			}
		}
	}

	return nil
}

func (obj EntryObject) PrettyPrint() {
	t := UsecToTime(obj.Realtime)
	var parts []string
	for _, item := range obj.Items {
		parts = append(parts, fmt.Sprintf("OO[%d] H[%d]", item.ObjectOffset, item.Hash))
	}
	fmt.Printf("  ENTRY seq=%d time=%s items=[%s]\n",
		obj.Seqnum, t.Format("2006-01-02 15:04:05.000000"), strings.Join(parts, " "))
}

// HashItem is one bucket in a hash table (head/tail of a collision chain).
type HashItem struct {
	HeadHashOffset uint64
	TailHashOffset uint64
}

// HashTableObject is the common structure for DATA and FIELD hash tables.
type HashTableObject struct {
	Items []HashItem
}

func (obj *HashTableObject) Read(r io.Reader, payloadSize uint64, compact bool) error {
	obj.Items = make([]HashItem, payloadSize/16)
	for i := range obj.Items {
		if err := binary.Read(r, binary.LittleEndian, &obj.Items[i]); err != nil {
			return err
		}
	}
	return nil
}

type DataHashTableObject struct {
	HashTableObject
}

func (obj DataHashTableObject) PrettyPrint() {
	occupied := 0
	for _, item := range obj.Items {
		if item.HeadHashOffset != 0 {
			occupied++
		}
	}
	fmt.Printf("  DATA_HASH_TABLE buckets=%d occupied=%d\n", len(obj.Items), occupied)
}

type FieldHashTableObject struct {
	HashTableObject
}

func (obj FieldHashTableObject) PrettyPrint() {
	occupied := 0
	for _, item := range obj.Items {
		if item.HeadHashOffset != 0 {
			occupied++
		}
	}
	fmt.Printf("  FIELD_HASH_TABLE buckets=%d occupied=%d\n", len(obj.Items), occupied)
}

// EntryArrayObject stores a sorted array of offsets to ENTRY objects.
// In compact mode, items are le32_t instead of le64_t.
type EntryArrayObject struct {
	NextEntryArrayOffset uint64
	Items                []uint64
}

func (obj *EntryArrayObject) Read(r io.Reader, payloadSize uint64, compact bool) error {
	if err := binary.Read(r, binary.LittleEndian, &obj.NextEntryArrayOffset); err != nil {
		return err
	}

	if compact {
		nItems := (payloadSize - 8) / 4
		obj.Items = make([]uint64, nItems)
		for i := range obj.Items {
			var v uint32
			if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
				return err
			}
			obj.Items[i] = uint64(v)
		}
	} else {
		nItems := (payloadSize - 8) / 8
		obj.Items = make([]uint64, nItems)
		for i := range obj.Items {
			if err := binary.Read(r, binary.LittleEndian, &obj.Items[i]); err != nil {
				return err
			}
		}
	}

	return nil
}

func (obj EntryArrayObject) PrettyPrint() {
	fmt.Printf("  ENTRY_ARRAY items=%d next=%d\n", len(obj.Items), obj.NextEntryArrayOffset)
}

// TagLength is the size of the SHA-256 HMAC in a TAG object.
const TagLength = 256 / 8

// TagObject contains a Forward Secure Sealing tag.
type TagObject struct {
	Seqnum uint64
	Epoch  uint64
	Tag    [TagLength]byte
}

func (obj *TagObject) Read(r io.Reader, payloadSize uint64, compact bool) error {
	return binary.Read(r, binary.LittleEndian, obj)
}

func (obj TagObject) PrettyPrint() {
	fmt.Printf("  TAG seq=%d epoch=%d tag=%x\n", obj.Seqnum, obj.Epoch, obj.Tag)
}

// Object combines an ObjectHeader with its type-specific payload.
type Object struct {
	Header  ObjectHeader
	Payload ObjectPayload
}

func (obj *Object) Read(r io.Reader, compact bool) error {
	if err := obj.Header.Read(r); err != nil {
		return err
	}

	switch obj.Header.Type {
	case ObjectUnused:
		obj.Payload = &UnusedObject{}
	case ObjectData:
		obj.Payload = &DataObject{}
	case ObjectField:
		obj.Payload = &FieldObject{}
	case ObjectEntry:
		obj.Payload = &EntryObject{}
	case ObjectDataHashTable:
		obj.Payload = &DataHashTableObject{}
	case ObjectFieldHashTable:
		obj.Payload = &FieldHashTableObject{}
	case ObjectEntryArray:
		obj.Payload = &EntryArrayObject{}
	case ObjectTag:
		obj.Payload = &TagObject{}
	default:
		return fmt.Errorf("unknown object type: %#x", obj.Header.Type)
	}

	payloadSize := obj.Header.Size - ObjectHeaderSize
	return obj.Payload.Read(r, payloadSize, compact)
}

// countPadding returns bytes needed to align size to an 8-byte boundary.
func countPadding(size uint64) uint64 {
	return (8 - size%8) % 8
}

// align64 rounds up to the next 8-byte boundary.
func align64(v uint64) uint64 {
	return (v + 7) &^ 7
}
