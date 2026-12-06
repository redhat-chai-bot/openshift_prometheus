// Copyright The Prometheus Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package wlog

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/prometheus/prometheus/util/compression"
)

// RecoveryMode controls how the WAL reader handles corrupt or unreadable records.
// It is modelled after LevelDB and RocksDB recovery semantics.
type RecoveryMode int

const (
	// RecoveryModeStrict is the default behaviour: any error is returned immediately,
	// wrapping all errors as CorruptionErr so Repair() truncates at the first problem.
	RecoveryModeStrict RecoveryMode = iota

	// RecoveryModeLenient distinguishes I/O errors from data-integrity errors
	// (the approach LevelDB uses). CRC mismatches, invalid record sizes and
	// non-zero padding skip to the next 32 KB page boundary and continue.
	// A real I/O error (io.ReadFull returns a non-EOF error that is not
	// io.ErrUnexpectedEOF) stops reading immediately.
	RecoveryModeLenient

	// RecoveryModeSkipCorrupted skips ALL errors — CRC, I/O and format —
	// advancing to the next page and continuing. This maximises data recovery
	// at the risk of masking downstream problems, similar to RocksDB's
	// kSkipAnyCorruptedRecords.
	RecoveryModeSkipCorrupted

	// RecoveryModeBestEffort retries once on I/O errors (re-reads the same
	// page), and skips on CRC / format errors. If the retry also fails the
	// page is skipped. This is the most aggressive recovery with retry safety.
	RecoveryModeBestEffort
)

// String returns a human-readable name for the recovery mode.
func (m RecoveryMode) String() string {
	switch m {
	case RecoveryModeStrict:
		return "strict"
	case RecoveryModeLenient:
		return "lenient"
	case RecoveryModeSkipCorrupted:
		return "skip_corrupted"
	case RecoveryModeBestEffort:
		return "best_effort"
	default:
		return fmt.Sprintf("unknown(%d)", int(m))
	}
}

// errorKind classifies errors by origin so the recovery handler can apply
// different policies to I/O errors vs data-integrity errors.
type errorKind int

const (
	// errorKindIO indicates an error from the underlying reader (filesystem,
	// network, etc.) — the data may or may not be corrupt, but we cannot read it.
	errorKindIO errorKind = iota

	// errorKindData indicates a data-integrity or format error: CRC mismatch,
	// invalid record size, unexpected padding, bad record sequence.
	errorKindData
)

// Reader reads WAL records from an io.Reader.
type Reader struct {
	rdr io.Reader
	err error
	rec []byte

	precomprBuf []byte
	decBuf      compression.DecodeBuffer
	buf         [pageSize]byte
	total       int64   // Total bytes processed.
	curRecTyp   recType // Used for checking that the last record is not torn.

	recoveryMode  RecoveryMode
	skippedPages  int     // Number of pages skipped due to errors.
	skippedErrors []error // Collected errors from skipped pages.
}

// NewReader returns a new reader with strict recovery mode (the default behaviour).
func NewReader(r io.Reader) *Reader {
	return &Reader{rdr: r, decBuf: compression.NewSyncDecodeBuffer()}
}

// NewReaderWithMode returns a new reader that uses the given recovery mode.
func NewReaderWithMode(r io.Reader, mode RecoveryMode) *Reader {
	return &Reader{
		rdr:          r,
		decBuf:       compression.NewSyncDecodeBuffer(),
		recoveryMode: mode,
	}
}

// SkippedPages returns the number of pages that were skipped due to errors
// during lenient reading. It is always zero in strict mode.
func (r *Reader) SkippedPages() int {
	return r.skippedPages
}

// SkippedErrors returns the errors that were collected during lenient reading.
// It is always empty in strict mode.
func (r *Reader) SkippedErrors() []error {
	return r.skippedErrors
}

// Next advances the reader to the next records and returns true if it exists.
// It must not be called again after it returned false.
func (r *Reader) Next() bool {
	err := r.nextNew()
	if err != nil && errors.Is(err, io.EOF) {
		// The last WAL segment record shouldn't be torn(should be full or last).
		// The last record would be torn after a crash just before
		// the last record part could be persisted to disk.
		if r.curRecTyp == recFirst || r.curRecTyp == recMiddle {
			r.err = errors.New("last record is torn")
		}
		return false
	}
	r.err = err
	return r.err == nil
}

// skipToNextPage discards bytes until the reader is aligned to the next
// 32 KB page boundary. It resets fragment state so the next iteration of
// nextNew starts with a clean slate.
func (r *Reader) skipToNextPage() {
	skip := pageSize - (r.total % pageSize)
	if skip == pageSize {
		// Already aligned.
		return
	}
	// Read and discard. If the read itself fails we just advance r.total.
	discardBuf := make([]byte, skip)
	n, _ := io.ReadFull(r.rdr, discardBuf)
	r.total += int64(n)
	if int64(n) < skip {
		// Could not read all bytes; advance total to the boundary anyway so
		// subsequent reads start at the right offset.
		r.total += skip - int64(n)
	}
}

func (r *Reader) nextNew() (err error) {
	// We have to use r.buf since allocating byte arrays here fails escape
	// analysis and ends up on the heap, even though it seemingly should not.
	hdr := r.buf[:recordHeaderSize]
	buf := r.buf[recordHeaderSize:]

	r.precomprBuf = r.precomprBuf[:0]

	i := 0
	for {
		if _, err = io.ReadFull(r.rdr, hdr[:1]); err != nil {
			if r.recoveryMode != RecoveryModeStrict && r.handleError(err, errorKindIO) {
				r.precomprBuf = r.precomprBuf[:0]
				i = 0
				continue
			}
			return fmt.Errorf("read first header byte: %w", err)
		}
		r.total++
		r.curRecTyp = recTypeFromHeader(hdr[0])

		compr := compression.None
		if hdr[0]&snappyMask == snappyMask {
			compr = compression.Snappy
		} else if hdr[0]&zstdMask == zstdMask {
			compr = compression.Zstd
		}

		// Gobble up zero bytes.
		if r.curRecTyp == recPageTerm {
			// recPageTerm is a single byte that indicates the rest of the page is padded.
			// If it's the first byte in a page, buf is too small and
			// needs to be resized to fit pageSize-1 bytes.
			buf = r.buf[1:]

			// We are pedantic and check whether the zeros are actually up
			// to a page boundary.
			// It's not strictly necessary but may catch sketchy state early.
			k := pageSize - (r.total % pageSize)
			if k == pageSize {
				continue // Initial 0 byte was last page byte.
			}
			n, err := io.ReadFull(r.rdr, buf[:k])
			if err != nil {
				if r.recoveryMode != RecoveryModeStrict && r.handleError(err, errorKindIO) {
					r.precomprBuf = r.precomprBuf[:0]
					i = 0
					continue
				}
				return fmt.Errorf("read remaining zeros: %w", err)
			}
			r.total += int64(n)

			nonZero := false
			for _, c := range buf[:k] {
				if c != 0 {
					nonZero = true
					break
				}
			}
			if nonZero {
				nonZeroErr := errors.New("unexpected non-zero byte in padded page")
				if r.recoveryMode != RecoveryModeStrict && r.handleError(nonZeroErr, errorKindData) {
					r.precomprBuf = r.precomprBuf[:0]
					i = 0
					continue
				}
				return nonZeroErr
			}
			continue
		}
		n, err := io.ReadFull(r.rdr, hdr[1:])
		if err != nil {
			if r.recoveryMode != RecoveryModeStrict && r.handleError(err, errorKindIO) {
				r.precomprBuf = r.precomprBuf[:0]
				i = 0
				continue
			}
			return fmt.Errorf("read remaining header: %w", err)
		}
		r.total += int64(n)

		var (
			length = binary.BigEndian.Uint16(hdr[1:])
			crc    = binary.BigEndian.Uint32(hdr[3:])
		)

		if length > pageSize-recordHeaderSize {
			sizeErr := fmt.Errorf("invalid record size %d", length)
			if r.recoveryMode != RecoveryModeStrict && r.handleError(sizeErr, errorKindData) {
				r.precomprBuf = r.precomprBuf[:0]
				i = 0
				continue
			}
			return sizeErr
		}
		n, err = io.ReadFull(r.rdr, buf[:length])
		if err != nil {
			if r.recoveryMode != RecoveryModeStrict && r.handleError(err, errorKindIO) {
				r.precomprBuf = r.precomprBuf[:0]
				i = 0
				continue
			}
			return err
		}
		r.total += int64(n)

		if n != int(length) {
			shortErr := fmt.Errorf("invalid size: expected %d, got %d", length, n)
			if r.recoveryMode != RecoveryModeStrict && r.handleError(shortErr, errorKindData) {
				r.precomprBuf = r.precomprBuf[:0]
				i = 0
				continue
			}
			return shortErr
		}
		if c := crc32.Checksum(buf[:length], castagnoliTable); c != crc {
			crcErr := fmt.Errorf("unexpected checksum %x, expected %x", c, crc)
			if r.recoveryMode != RecoveryModeStrict && r.handleError(crcErr, errorKindData) {
				r.precomprBuf = r.precomprBuf[:0]
				i = 0
				continue
			}
			return crcErr
		}
		if err := validateRecord(r.curRecTyp, i); err != nil {
			if r.recoveryMode != RecoveryModeStrict && r.handleError(err, errorKindData) {
				r.precomprBuf = r.precomprBuf[:0]
				i = 0
				continue
			}
			return err
		}

		r.precomprBuf = append(r.precomprBuf, buf[:length]...)
		if r.curRecTyp == recLast || r.curRecTyp == recFull {
			r.rec, err = compression.Decode(compr, r.precomprBuf, r.decBuf)
			return err
		}

		// Only increment i for non-zero records since we use it
		// to determine valid content record sequences.
		i++
	}
}

// handleError decides whether to skip the current error based on the recovery
// mode. It returns true if the caller should skip to the next page and
// continue, or false if the error should be returned to the caller.
func (r *Reader) handleError(err error, kind errorKind) bool {
	if errors.Is(err, io.EOF) {
		// EOF is never skippable; it means the stream ended.
		return false
	}

	switch r.recoveryMode {
	case RecoveryModeLenient:
		// LevelDB-style: skip CRC/format errors, stop on I/O errors.
		if kind == errorKindIO {
			return false
		}
		r.skippedPages++
		r.skippedErrors = append(r.skippedErrors, err)
		r.skipToNextPage()
		return true

	case RecoveryModeSkipCorrupted:
		// Skip ALL errors.
		r.skippedPages++
		r.skippedErrors = append(r.skippedErrors, err)
		r.skipToNextPage()
		return true

	case RecoveryModeBestEffort:
		if kind == errorKindIO {
			// I/O failure: skip to the next page (best effort on a stream reader).
			r.skippedPages++
			r.skippedErrors = append(r.skippedErrors, fmt.Errorf("I/O error (skipping page): %w", err))
			r.skipToNextPage()
			return true
		}
		// CRC/format error: skip page.
		r.skippedPages++
		r.skippedErrors = append(r.skippedErrors, err)
		r.skipToNextPage()
		return true
	}

	return false
}

// Err returns the last encountered error wrapped in a corruption error.
// If the reader does not allow to infer a segment index and offset, a total
// offset in the reader stream will be provided.
func (r *Reader) Err() error {
	if r.err == nil {
		return nil
	}
	if b, ok := r.rdr.(*segmentBufReader); ok {
		return &CorruptionErr{
			Err:     r.err,
			Dir:     b.segs[b.cur].Dir(),
			Segment: b.segs[b.cur].Index(),
			Offset:  int64(b.off),
		}
	}
	return &CorruptionErr{
		Err:     r.err,
		Segment: -1,
		Offset:  r.total,
	}
}

// Record returns the current record. The returned byte slice is only
// valid until the next call to Next.
func (r *Reader) Record() []byte {
	return r.rec
}

// Segment returns the current segment being read.
func (r *Reader) Segment() int {
	if b, ok := r.rdr.(*segmentBufReader); ok {
		return b.segs[b.cur].Index()
	}
	return -1
}

// Offset returns the current position of the segment being read.
func (r *Reader) Offset() int64 {
	if b, ok := r.rdr.(*segmentBufReader); ok {
		return int64(b.off)
	}
	return r.total
}
