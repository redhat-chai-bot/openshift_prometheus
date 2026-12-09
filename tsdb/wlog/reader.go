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

// ReaderOption configures a Reader.
type ReaderOption func(*Reader)

// WithLenient enables lenient mode on the reader.
// In lenient mode, the reader skips over corrupted records
// instead of stopping, and counts them in CorruptionsSkipped.
func WithLenient(lenient bool) ReaderOption {
	return func(r *Reader) {
		r.lenient = lenient
	}
}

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

	lenient            bool
	corruptionsSkipped int64
}

// NewReader returns a new reader.
func NewReader(r io.Reader, opts ...ReaderOption) *Reader {
	reader := &Reader{rdr: r, decBuf: compression.NewSyncDecodeBuffer()}
	for _, opt := range opts {
		opt(reader)
	}
	return reader
}

// Next advances the reader to the next records and returns true if it exists.
// It must not be called again after it returned false.
func (r *Reader) Next() bool {
	for {
		err := r.nextNew()
		if err != nil && errors.Is(err, io.EOF) {
			// The last WAL segment record shouldn't be torn (should be full or last).
			// The last record would be torn after a crash just before
			// the last record part could be persisted to disk.
			if r.curRecTyp == recFirst || r.curRecTyp == recMiddle {
				if r.lenient {
					return false
				}
				r.err = errors.New("last record is torn")
			}
			return false
		}
		if err != nil {
			if _, ok := errors.AsType[*CorruptionErr](err); r.lenient && ok {
				if skipErr := r.skipToNextPage(); skipErr != nil {
					if errors.Is(skipErr, io.EOF) {
						r.corruptionsSkipped++
						return false
					}
					r.err = skipErr
					return false
				}
				r.corruptionsSkipped++
				continue
			}
			r.err = err
			return false
		}
		return true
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
				return fmt.Errorf("read remaining zeros: %w", err)
			}
			r.total += int64(n)

			for _, c := range buf[:k] {
				if c != 0 {
					return r.wrapCorruptionErr(errors.New("unexpected non-zero byte in padded page"))
				}
			}
			continue
		}
		n, err := io.ReadFull(r.rdr, hdr[1:])
		if err != nil {
			return fmt.Errorf("read remaining header: %w", err)
		}
		r.total += int64(n)

		var (
			length = binary.BigEndian.Uint16(hdr[1:])
			crc    = binary.BigEndian.Uint32(hdr[3:])
		)

		if length > pageSize-recordHeaderSize {
			return r.wrapCorruptionErr(fmt.Errorf("invalid record size %d", length))
		}
		n, err = io.ReadFull(r.rdr, buf[:length])
		if err != nil {
			return err
		}
		r.total += int64(n)

		if n != int(length) {
			return fmt.Errorf("invalid size: expected %d, got %d", length, n)
		}
		if c := crc32.Checksum(buf[:length], castagnoliTable); c != crc {
			return r.wrapCorruptionErr(fmt.Errorf("unexpected checksum %x, expected %x", c, crc))
		}

		action, err := validateRecord(r.curRecTyp, i)
		if action != acceptRec {
			if !r.lenient {
				return r.wrapCorruptionErr(err)
			}
			r.corruptionsSkipped++
			r.precomprBuf = r.precomprBuf[:0]
			i = 0
			if action != resetRec {
				continue
			}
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

// Err returns the last encountered error wrapped in a corruption error.
// If the reader does not allow to infer a segment index and offset, a total
// offset in the reader stream will be provided.
func (r *Reader) Err() error {
	if r.err == nil {
		return nil
	}
	if _, ok := errors.AsType[*CorruptionErr](r.err); ok {
		return r.err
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

// wrapCorruptionErr wraps an error as a CorruptionErr with the current reader position.
func (r *Reader) wrapCorruptionErr(err error) error {
	if b, ok := r.rdr.(*segmentBufReader); ok {
		return &CorruptionErr{
			Err:     err,
			Dir:     b.segs[b.cur].Dir(),
			Segment: b.segs[b.cur].Index(),
			Offset:  int64(b.off),
		}
	}
	return &CorruptionErr{
		Err:     err,
		Segment: -1,
		Offset:  r.total,
	}
}

// skipToNextPage skips the remaining bytes in the current page.
func (r *Reader) skipToNextPage() error {
	k := pageSize - (r.total % pageSize)
	if k == pageSize {
		return nil // Already at a page boundary.
	}
	n, err := io.ReadFull(r.rdr, r.buf[:k])
	r.total += int64(n)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return io.EOF
		}
		return err
	}
	return nil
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

// CorruptionsSkipped returns the number of corruption errors
// the reader has skipped over in lenient mode.
func (r *Reader) CorruptionsSkipped() int64 {
	return r.corruptionsSkipped
}
