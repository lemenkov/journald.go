// SPDX-License-Identifier: Apache-2.0
// Copyright 2014 Peter Lemenkov <lemenkov@gmail.com>

package journal

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
)

// Compression selects the algorithm for writing DATA object payloads.
type Compression int

const (
	CompressionNone Compression = iota
	CompressionXZ
	CompressionLZ4
	CompressionZSTD
)

// CompressionThreshold is the minimum payload size worth compressing (matches systemd).
const CompressionThreshold = 512

// compressionFlag returns the ObjectHeader flags byte for this compression type.
func (c Compression) compressionFlag() byte {
	switch c {
	case CompressionXZ:
		return ObjectCompressedXZ
	case CompressionLZ4:
		return ObjectCompressedLZ4
	case CompressionZSTD:
		return ObjectCompressedZSTD
	default:
		return 0
	}
}

// headerFlag returns the incompatible header flag for this compression type.
func (c Compression) headerFlag() uint32 {
	switch c {
	case CompressionXZ:
		return HeaderIncompatibleCompressedXZ
	case CompressionLZ4:
		return HeaderIncompatibleCompressedLZ4
	case CompressionZSTD:
		return HeaderIncompatibleCompressedZSTD
	default:
		return 0
	}
}

// Compress compresses data using the given algorithm. Returns the compressed
// payload and the object flag byte to set. If the payload is below the
// threshold or compression doesn't shrink it, the original data is returned
// with flag 0.
func Compress(c Compression, data []byte) ([]byte, byte, error) {
	if c == CompressionNone || len(data) < CompressionThreshold {
		return data, 0, nil
	}

	var compressed []byte
	var err error

	switch c {
	case CompressionXZ:
		compressed, err = compressXZ(data)
	case CompressionLZ4:
		compressed, err = compressLZ4(data)
	case CompressionZSTD:
		compressed, err = compressZSTD(data)
	default:
		return data, 0, nil
	}

	if err != nil {
		return nil, 0, err
	}
	// Only use compressed form if it's actually smaller
	if len(compressed) >= len(data) {
		return data, 0, nil
	}
	return compressed, c.compressionFlag(), nil
}

// Decompress decompresses DATA object payload based on the object's compression flags.
func Decompress(flags byte, data []byte) ([]byte, error) {
	if flags&ObjectCompressedXZ != 0 {
		return decompressXZ(data)
	}
	if flags&ObjectCompressedLZ4 != 0 {
		return decompressLZ4(data)
	}
	if flags&ObjectCompressedZSTD != 0 {
		return decompressZSTD(data)
	}
	return data, nil
}

// --- XZ ---

func compressXZ(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		return nil, fmt.Errorf("XZ: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return nil, fmt.Errorf("XZ: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("XZ: %w", err)
	}
	return buf.Bytes(), nil
}

func decompressXZ(data []byte) ([]byte, error) {
	r, err := xz.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("XZ: %w", err)
	}
	return io.ReadAll(r)
}

// --- LZ4 ---
// Journal LZ4 format: le64(uncompressed_size) + LZ4 block data

func compressLZ4(data []byte) ([]byte, error) {
	maxDst := lz4.CompressBlockBound(len(data))
	buf := make([]byte, 8+maxDst)
	binary.LittleEndian.PutUint64(buf[:8], uint64(len(data)))
	n, err := lz4.CompressBlock(data, buf[8:], nil)
	if err != nil {
		return nil, fmt.Errorf("LZ4: %w", err)
	}
	if n == 0 {
		// lz4 returns 0 when data is incompressible
		return data, nil
	}
	return buf[:8+n], nil
}

func decompressLZ4(data []byte) ([]byte, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("LZ4 data too short (%d bytes)", len(data))
	}
	uncompressedSize := binary.LittleEndian.Uint64(data[:8])
	if uncompressedSize > 64*1024*1024 {
		return nil, fmt.Errorf("LZ4 uncompressed size too large (%d)", uncompressedSize)
	}
	dst := make([]byte, uncompressedSize)
	n, err := lz4.UncompressBlock(data[8:], dst)
	if err != nil {
		return nil, fmt.Errorf("LZ4: %w", err)
	}
	return dst[:n], nil
}

// --- ZSTD ---

var zstdDecoder *zstd.Decoder
var zstdEncoder *zstd.Encoder

func compressZSTD(data []byte) ([]byte, error) {
	if zstdEncoder == nil {
		var err error
		zstdEncoder, err = zstd.NewWriter(nil)
		if err != nil {
			return nil, fmt.Errorf("ZSTD init: %w", err)
		}
	}
	return zstdEncoder.EncodeAll(data, nil), nil
}

func decompressZSTD(data []byte) ([]byte, error) {
	if zstdDecoder == nil {
		var err error
		zstdDecoder, err = zstd.NewReader(nil)
		if err != nil {
			return nil, fmt.Errorf("ZSTD init: %w", err)
		}
	}
	result, err := zstdDecoder.DecodeAll(data, nil)
	if err != nil {
		return nil, fmt.Errorf("ZSTD: %w", err)
	}
	return result, nil
}
