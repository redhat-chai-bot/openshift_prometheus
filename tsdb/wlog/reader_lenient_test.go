package wlog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/prometheus/util/compression"
)

const lenientReaderName = "LenientReader"

var lenientReaderConstructor = func(r io.Reader) reader {
	return NewReader(r, WithLenient(true))
}

// TestValidateRecord checks every recType at every meaningful position
// in a fragment sequence (i==0 boundary vs i>0, plus unknown types).
func TestValidateRecord(t *testing.T) {
	cases := []struct {
		name   string
		typ    recType
		i      int
		action recAction
		hasErr bool
	}{
		{"Full_start", recFull, 0, acceptRec, false},
		{"Full_mid", recFull, 1, resetRec, true},
		{"Full_deep", recFull, 100, resetRec, true},

		{"First_start", recFirst, 0, acceptRec, false},
		{"First_mid", recFirst, 1, resetRec, true},
		{"First_deep", recFirst, 100, resetRec, true},

		{"Middle_start", recMiddle, 0, skipRec, true},
		{"Middle_mid", recMiddle, 1, acceptRec, false},
		{"Middle_deep", recMiddle, 100, acceptRec, false},

		{"Last_start", recLast, 0, skipRec, true},
		{"Last_mid", recLast, 1, acceptRec, false},
		{"Last_deep", recLast, 100, acceptRec, false},

		{"PageTerm", recPageTerm, 0, rejectRec, true},
		{"Type5_start", recType(5), 0, rejectRec, true},
		{"Type5_mid", recType(5), 1, rejectRec, true},
		{"Type255", recType(255), 0, rejectRec, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			action, err := validateRecord(c.typ, c.i)
			require.Equal(t, c.action, action)
			if c.hasErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

var testLenientReaderCases = []struct {
	t                     []rec
	exp                   [][]byte
	fail                  bool
	expCorruptionsSkipped int64
}{
	// No corruption.

	// 0: Valid Full + multi-fragment.
	{
		t:   []rec{{recFull, data[:100]}, {recFirst, data[100:200]}, {recMiddle, data[200:300]}, {recLast, data[300:400]}},
		exp: [][]byte{data[:100], data[100:400]},
	},
	// 1: Valid sequence with PageTerm.
	{
		t:   []rec{{recFull, data[:200]}, {recPageTerm, make([]byte, pageSize-200-recordHeaderSize-1)}, {recFull, data[200:400]}},
		exp: [][]byte{data[:200], data[200:400]},
	},
	// 2: PageTerm at last byte of page (k == pageSize, continue).
	{
		t:   []rec{{recFull, data[:pageSize-recordHeaderSize-1]}, {recPageTerm, nil}, {recFull, data[:200]}},
		exp: [][]byte{data[:pageSize-recordHeaderSize-1], data[:200]},
	},
	// 3: Empty stream.
	{
		t: []rec{},
	},

	// skipRec: orphan Middle/Last at i==0.

	// 4: Orphan Middle.
	{t: []rec{{recMiddle, data[:200]}}, expCorruptionsSkipped: 1},
	// 5: Orphan Last.
	{t: []rec{{recLast, data[:200]}}, expCorruptionsSkipped: 1},
	// 6: Orphan Middle then Full.
	{
		t:                     []rec{{recMiddle, data[:100]}, {recFull, data[100:200]}},
		exp:                   [][]byte{data[100:200]},
		expCorruptionsSkipped: 1,
	},
	// 7: Orphan Last then Full.
	{
		t:                     []rec{{recLast, data[:100]}, {recFull, data[100:200]}},
		exp:                   [][]byte{data[100:200]},
		expCorruptionsSkipped: 1,
	},
	// 8: Orphan Middle then multi-fragment record.
	{
		t:                     []rec{{recMiddle, data[:100]}, {recFirst, data[100:200]}, {recLast, data[200:400]}},
		exp:                   [][]byte{data[100:400]},
		expCorruptionsSkipped: 1,
	},
	// 9: Two orphans, no valid record.
	{
		t:                     []rec{{recMiddle, data[:100]}, {recLast, data[100:200]}},
		expCorruptionsSkipped: 2,
	},
	// 10: Two orphans then Full.
	{
		t:                     []rec{{recMiddle, data[:100]}, {recLast, data[100:200]}, {recFull, data[200:400]}},
		exp:                   [][]byte{data[200:400]},
		expCorruptionsSkipped: 2,
	},
	// 11: Two orphan Middles then Full.
	{
		t:                     []rec{{recMiddle, data[:100]}, {recMiddle, data[100:200]}, {recFull, data[200:400]}},
		exp:                   [][]byte{data[200:400]},
		expCorruptionsSkipped: 2,
	},

	// resetRec: First/Full at i>0.

	// 12: First then Full.
	{
		t:                     []rec{{recFirst, data[:100]}, {recFull, data[100:200]}},
		exp:                   [][]byte{data[100:200]},
		expCorruptionsSkipped: 1,
	},
	// 13: First then First+Last.
	{
		t:                     []rec{{recFirst, data[:100]}, {recFirst, data[100:200]}, {recLast, data[200:300]}},
		exp:                   [][]byte{data[100:300]},
		expCorruptionsSkipped: 1,
	},
	// 14: First+Middle then Full.
	{
		t:                     []rec{{recFirst, data[:100]}, {recMiddle, data[100:200]}, {recFull, data[200:400]}},
		exp:                   [][]byte{data[200:400]},
		expCorruptionsSkipped: 1,
	},
	// 15: First+Middle then First+Last.
	{
		t:                     []rec{{recFirst, data[:100]}, {recMiddle, data[100:200]}, {recFirst, data[200:300]}, {recLast, data[300:400]}},
		exp:                   [][]byte{data[200:400]},
		expCorruptionsSkipped: 1,
	},
	// 16: First+Middle then First+Middle+Last.
	{
		t:                     []rec{{recFirst, data[:100]}, {recMiddle, data[100:200]}, {recFirst, data[200:300]}, {recMiddle, data[300:400]}, {recLast, data[400:500]}},
		exp:                   [][]byte{data[200:500]},
		expCorruptionsSkipped: 1,
	},

	// Valid record, broken sequence, valid record.

	// 17: Full, orphan Middle, Full.
	{
		t:                     []rec{{recFull, data[:100]}, {recMiddle, data[100:200]}, {recFull, data[200:300]}},
		exp:                   [][]byte{data[:100], data[200:300]},
		expCorruptionsSkipped: 1,
	},
	// 18: Full, orphan Last, Full.
	{
		t:                     []rec{{recFull, data[:100]}, {recLast, data[100:200]}, {recFull, data[200:300]}},
		exp:                   [][]byte{data[:100], data[200:300]},
		expCorruptionsSkipped: 1,
	},
	// 19: Multi-fragment, orphan, Full.
	{
		t:                     []rec{{recFirst, data[:100]}, {recLast, data[100:200]}, {recMiddle, data[200:300]}, {recFull, data[300:400]}},
		exp:                   [][]byte{data[:200], data[300:400]},
		expCorruptionsSkipped: 1,
	},

	// Mixed skip + reset in same nextNew() call.

	// 20: skipRec then resetRec.
	{
		t:                     []rec{{recMiddle, data[:100]}, {recFirst, data[100:200]}, {recFull, data[200:400]}},
		exp:                   [][]byte{data[200:400]},
		expCorruptionsSkipped: 2,
	},
	// 21: Double resetRec.
	{
		t:                     []rec{{recFirst, data[:100]}, {recFirst, data[100:200]}, {recFull, data[200:400]}},
		exp:                   [][]byte{data[200:400]},
		expCorruptionsSkipped: 2,
	},

	// Page-level corruption via Next -> skipToNextPage.

	// 22: Non-zero byte in PageTerm padding.
	{
		t:                     []rec{{recFull, data[:100]}, {recPageTerm, append(make([]byte, pageSize-recordHeaderSize-102), 1)}},
		exp:                   [][]byte{data[:100]},
		expCorruptionsSkipped: 1,
	},

	// Trailing torn record.

	// 23: Trailing First torn at EOF (lenient ignores).
	{
		t:                     []rec{{recFirst, data[:100]}, {recFull, data[100:200]}, {recFirst, data[200:300]}},
		exp:                   [][]byte{data[100:200]},
		expCorruptionsSkipped: 1,
	},
}

func TestLenientReader(t *testing.T) {
	for i, c := range testLenientReaderCases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			var buf []byte
			for _, r := range c.t {
				buf = append(buf, encodedRecord(r.t, r.b)...)
			}
			r := NewReader(bytes.NewReader(buf), WithLenient(true))

			for j := 0; r.Next(); j++ {
				t.Logf("record %d", j)
				require.Less(t, j, len(c.exp), "received more records than expected")
				require.Equal(t, c.exp[j], r.Record(), "Bytes within record did not match expected Bytes")
			}
			if c.fail {
				require.Error(t, r.Err())
			} else {
				require.NoError(t, r.Err())
			}
			require.Equal(t, c.expCorruptionsSkipped, r.CorruptionsSkipped())

			// Verify strict reader fails on every case that has corruptions.
			if c.expCorruptionsSkipped > 0 {
				var buf2 []byte
				for _, r := range c.t {
					buf2 = append(buf2, encodedRecord(r.t, r.b)...)
				}
				strict := NewReader(bytes.NewReader(buf2))
				for strict.Next() {
				}
				require.Error(t, strict.Err(), "strict reader should have errored")
			}
		})
	}
}

// failAfterReader serves data normally from an inner bytes.Reader,
// then returns err on any read after failAt bytes have been consumed.
type failAfterReader struct {
	inner  *bytes.Reader
	read   int
	failAt int
	err    error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if r.read >= r.failAt {
		return 0, r.err
	}
	n, err := r.inner.Read(p)
	r.read += n
	if r.read >= r.failAt {
		return n, r.err
	}
	return n, err
}

// TestLenientReaderCorruption tests corruption that requires manually
// constructed byte streams: CRC mismatch, invalid size, unknown record
// type, truncated stream, and I/O errors during page skip.
func TestLenientReaderCorruption(t *testing.T) {
	t.Run("crc_mismatch_then_valid", func(t *testing.T) {
		corrupted := encodedRecord(recFull, data[:pageSize-recordHeaderSize])
		corrupted[recordHeaderSize] ^= 0xff
		buf := append(corrupted, encodedRecord(recFull, data[:200])...)

		r := NewReader(bytes.NewReader(buf), WithLenient(true))
		require.True(t, r.Next())
		require.Equal(t, data[:200], r.Record())
		require.False(t, r.Next())
		require.NoError(t, r.Err())
		require.Equal(t, int64(1), r.CorruptionsSkipped())
	})

	t.Run("crc_mismatch_eof_during_skip", func(t *testing.T) {
		corrupted := encodedRecord(recFull, data[:100])
		corrupted[recordHeaderSize] ^= 0xff

		r := NewReader(bytes.NewReader(corrupted), WithLenient(true))
		require.False(t, r.Next())
		require.NoError(t, r.Err())
		require.Equal(t, int64(1), r.CorruptionsSkipped())
	})

	t.Run("two_crc_corruptions_then_valid", func(t *testing.T) {
		page1 := encodedRecord(recFull, data[:pageSize-recordHeaderSize])
		page1[recordHeaderSize] ^= 0xff
		page2 := encodedRecord(recFull, data[:pageSize-recordHeaderSize])
		page2[recordHeaderSize] ^= 0xff
		buf := append(append(page1, page2...), encodedRecord(recFull, data[:200])...)

		r := NewReader(bytes.NewReader(buf), WithLenient(true))
		require.True(t, r.Next())
		require.Equal(t, data[:200], r.Record())
		require.False(t, r.Next())
		require.NoError(t, r.Err())
		require.Equal(t, int64(2), r.CorruptionsSkipped())
	})

	t.Run("invalid_record_size", func(t *testing.T) {
		hdr := make([]byte, recordHeaderSize)
		hdr[0] = byte(recFull)
		binary.BigEndian.PutUint16(hdr[1:], pageSize)
		page := append(hdr, make([]byte, pageSize-recordHeaderSize)...)
		buf := append(page, encodedRecord(recFull, data[:200])...)

		r := NewReader(bytes.NewReader(buf), WithLenient(true))
		require.True(t, r.Next())
		require.Equal(t, data[:200], r.Record())
		require.False(t, r.Next())
		require.NoError(t, r.Err())
		require.Equal(t, int64(1), r.CorruptionsSkipped())
	})

	t.Run("unknown_record_type", func(t *testing.T) {
		rec := encodedRecord(recFull, data[:pageSize-recordHeaderSize])
		rec[0] = 5
		buf := append(rec, encodedRecord(recFull, data[:200])...)

		r := NewReader(bytes.NewReader(buf), WithLenient(true))
		require.True(t, r.Next())
		require.Equal(t, data[:200], r.Record())
		require.False(t, r.Next())
		require.NoError(t, r.Err())
		require.Equal(t, int64(1), r.CorruptionsSkipped())
	})

	t.Run("truncated_header", func(t *testing.T) {
		hdr := make([]byte, 3)
		hdr[0] = byte(recFull)

		r := NewReader(bytes.NewReader(hdr), WithLenient(true))
		require.False(t, r.Next())
		require.Error(t, r.Err())
		require.Equal(t, int64(0), r.CorruptionsSkipped())
	})

	t.Run("truncated_data", func(t *testing.T) {
		rec := encodedRecord(recFull, data[:100])
		truncated := rec[:recordHeaderSize+50]

		r := NewReader(bytes.NewReader(truncated), WithLenient(true))
		require.False(t, r.Next())
		require.Error(t, r.Err())
		require.Equal(t, int64(0), r.CorruptionsSkipped())
	})

	t.Run("truncated_pageterm_padding", func(t *testing.T) {
		buf := encodedRecord(recFull, data[:100])
		buf = append(buf, 0)
		buf = append(buf, make([]byte, 10)...)

		r := NewReader(bytes.NewReader(buf), WithLenient(true))
		require.True(t, r.Next())
		require.Equal(t, data[:100], r.Record())
		require.False(t, r.Next())
		require.Error(t, r.Err())
		require.Equal(t, int64(0), r.CorruptionsSkipped())
	})

	t.Run("skip_io_error", func(t *testing.T) {
		// CRC mismatch triggers skipToNextPage, which hits a non-EOF I/O error.
		corrupted := encodedRecord(recFull, data[:100])
		corrupted[recordHeaderSize] ^= 0xff
		// Pad so skipToNextPage has bytes to read before the error.
		allData := append(corrupted, make([]byte, 500)...)
		errIO := errors.New("disk read error")
		rdr := &failAfterReader{
			inner:  bytes.NewReader(allData),
			failAt: 300, // Past the record (107 bytes), into the skip region.
			err:    errIO,
		}

		r := NewReader(rdr, WithLenient(true))
		require.False(t, r.Next())
		require.Error(t, r.Err())
		require.Equal(t, int64(0), r.CorruptionsSkipped())
	})

	// Gap 1: reader.go:77 — strict reader returns "last record is torn"
	// when the stream ends mid-fragment-sequence.
	t.Run("strict_torn_record", func(t *testing.T) {
		// A bare recFirst at EOF — the strict reader reports a torn record.
		buf := encodedRecord(recFirst, data[:100])
		strict := NewReader(bytes.NewReader(buf))
		require.False(t, strict.Next())
		require.Error(t, strict.Err())
		require.Contains(t, strict.Err().Error(), "last record is torn")

		// The lenient reader silently ignores torn records at EOF.
		r := NewReader(bytes.NewReader(buf), WithLenient(true))
		require.False(t, r.Next())
		require.NoError(t, r.Err())
		require.Equal(t, int64(0), r.CorruptionsSkipped())
	})

	// Gap 2: reader.go:269-281 — Segment() and Offset() with bytes.Reader.
	t.Run("segment_and_offset", func(t *testing.T) {
		buf := encodedRecord(recFull, data[:100])
		r := NewReader(bytes.NewReader(buf), WithLenient(true))
		require.True(t, r.Next())
		require.Equal(t, data[:100], r.Record())
		// bytes.Reader is not a segmentBufReader, so Segment returns -1
		// and Offset returns total bytes consumed.
		require.Equal(t, -1, r.Segment())
		require.Greater(t, r.Offset(), int64(0))
	})
}

// TestLenientReaderFuzz writes a valid WAL, verifies the lenient reader
// recovers everything, then corrupts the WAL with patterns from real
// Prometheus issues and verifies the reader never fabricates data.
//
// Corruption patterns:
//   - Bit rot: random byte flips (#13152 "unexpected full record" at offset 188)
//   - ENOSPC: zero-filled spans from failed writes (#12882, Repair deleted 4820 segments)
//   - Crash: truncated last segment (#5456, EC2 crash mid-write)
//
// Guard invariant: every returned record must byte-match an originally
// written record, in the same relative order.
func TestLenientReaderFuzz(t *testing.T) {
	t.Parallel()
	for _, compress := range compression.Types() {
		t.Run("compress="+string(compress), func(t *testing.T) {
			dir := t.TempDir()

			w, err := NewSize(nil, nil, dir, 128*pageSize, compress)
			require.NoError(t, err)

			input := make(chan []byte, fuzzLen)
			err = generateRandomEntries(w, input)
			require.NoError(t, err)
			close(input)
			require.NoError(t, w.Close())

			var written [][]byte
			for rec := range input {
				written = append(written, rec)
			}

			// Phase 1: clean WAL. Lenient must recover every record and
			// report zero corruptions.
			sr, err := allSegments(dir)
			require.NoError(t, err)
			cleanReader := NewReader(sr, WithLenient(true))
			for i := 0; cleanReader.Next(); i++ {
				require.Less(t, i, len(written))
				require.Equal(t, written[i], cleanReader.Record(),
					"lenient reader altered record %d on clean WAL", i)
			}
			sr.Close()
			require.NoError(t, cleanReader.Err())
			require.Equal(t, int64(0), cleanReader.CorruptionsSkipped(),
				"lenient reader reported corruption on clean WAL")

			// Phase 2: corrupt the WAL with real-world patterns.
			rng := mathrand.New(mathrand.NewPCG(42, 0))
			segs, err := listSegments(dir)
			require.NoError(t, err)
			for i, seg := range segs {
				path := filepath.Join(dir, seg.name)
				raw, err := os.ReadFile(path)
				require.NoError(t, err)

				// Bit rot: flip ~0.5% of bytes.
				for j := 0; j < len(raw)/200; j++ {
					pos := rng.IntN(len(raw))
					raw[pos] ^= byte(1 + rng.IntN(255))
				}

				// ENOSPC: zero-fill a random span up to one page.
				if len(raw) > pageSize {
					start := rng.IntN(len(raw) - pageSize)
					span := rng.IntN(pageSize)
					for k := start; k < start+span; k++ {
						raw[k] = 0
					}
				}

				// Crash: truncate last segment at non-page boundary.
				if i == len(segs)-1 && len(raw) > pageSize {
					raw = raw[:len(raw)-rng.IntN(pageSize)]
				}

				require.NoError(t, os.WriteFile(path, raw, 0o644))
			}

			// Phase 3: read corrupted WAL. Every returned record must
			// be one that was written, in the same relative order.
			sr, err = allSegments(dir)
			require.NoError(t, err)
			defer sr.Close()

			corruptReader := NewReader(sr, WithLenient(true))

			lastWrittenIdx := -1
			var recovered int
			for corruptReader.Next() {
				rec := corruptReader.Record()
				found := false
				for j := lastWrittenIdx + 1; j < len(written); j++ {
					if bytes.Equal(rec, written[j]) {
						lastWrittenIdx = j
						found = true
						break
					}
				}
				require.True(t, found,
					"lenient reader returned a record that was never written or is out of order (recovered record %d)", recovered)
				recovered++
			}

			require.LessOrEqual(t, recovered, len(written))
			require.GreaterOrEqual(t, corruptReader.CorruptionsSkipped(), int64(1))
			t.Logf("recovered %d/%d records, skipped %d corruptions",
				recovered, len(written), corruptReader.CorruptionsSkipped())
		})
	}
}

// encodedCompressedRecord builds a single WAL record with the compression mask
// set in the header byte. The payload is compressed before computing the CRC.
func encodedCompressedRecord(rt recType, payload []byte, compr compression.Type) []byte {
	encBuf := compression.NewSyncEncodeBuffer()
	compressed, err := compression.Encode(compr, payload, encBuf)
	if err != nil {
		panic(err)
	}

	hdr := make([]byte, recordHeaderSize)
	hdr[0] = byte(rt)
	switch compr {
	case compression.Snappy:
		hdr[0] |= snappyMask
	case compression.Zstd:
		hdr[0] |= zstdMask
	}
	binary.BigEndian.PutUint16(hdr[1:], uint16(len(compressed)))
	binary.BigEndian.PutUint32(hdr[3:], crc32.Checksum(compressed, castagnoliTable))
	return append(hdr, compressed...)
}

// Gap 6: reader.go:118-122 — snappy and zstd compression detection in Reader.
func TestLenientReaderCompression(t *testing.T) {
	// Compressible payload so the compressed form fits in one page.
	payload := bytes.Repeat([]byte{0xAB}, 500)

	for _, tc := range []struct {
		name  string
		compr compression.Type
	}{
		{"snappy", compression.Snappy},
		{"zstd", compression.Zstd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := encodedCompressedRecord(recFull, payload, tc.compr)

			r := NewReader(bytes.NewReader(rec))
			require.True(t, r.Next())
			require.Equal(t, payload, r.Record())
			require.False(t, r.Next())
			require.NoError(t, r.Err())
		})
	}
}

// Gap 3: live_reader.go:47-49, 55-60 — NewLiveReaderMetrics with real registry
// and Unregister.
func TestLiveReaderMetricsRegisterUnregister(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewLiveReaderMetrics(reg)
	require.NotNil(t, m)

	// Initialize a label so the metric appears in Gather output.
	m.readerCorruptionErrors.WithLabelValues("test").Inc()
	families, err := reg.Gather()
	require.NoError(t, err)
	found := false
	for _, f := range families {
		if f.GetName() == "prometheus_tsdb_wal_reader_corruption_errors_total" {
			found = true
			break
		}
	}
	require.True(t, found, "metric should be registered")

	// Unregister should not panic and should remove the metric.
	m.Unregister()

	families, err = reg.Gather()
	require.NoError(t, err)
	for _, f := range families {
		require.NotEqual(t, "prometheus_tsdb_wal_reader_corruption_errors_total", f.GetName(),
			"metric should be unregistered")
	}
}

// Gap 4: live_reader.go:309-311 — partial header EOF in LiveReader.
func TestLiveReaderPartialHeader(t *testing.T) {
	fd, err := os.CreateTemp("", "TestLiveReaderPartialHeader")
	require.NoError(t, err)
	defer os.Remove(fd.Name())

	// Write fewer than recordHeaderSize (7) bytes.
	_, err = fd.Write([]byte{byte(recFull), 0, 100})
	require.NoError(t, err)
	require.NoError(t, fd.Close())

	readFd, err := os.Open(fd.Name())
	require.NoError(t, err)
	defer readFd.Close()

	lr := NewLiveReader(promslog.NewNopLogger(), NewLiveReaderMetrics(nil), readFd)
	lr.eofNonErr = true
	require.False(t, lr.Next())
	require.NoError(t, lr.Err())
}

// Gap 5: live_reader.go:331-333 — CRC mismatch in LiveReader readRecord.
func TestLiveReaderCRCMismatch(t *testing.T) {
	fd, err := os.CreateTemp("", "TestLiveReaderCRCMismatch")
	require.NoError(t, err)
	defer os.Remove(fd.Name())

	rec := encodedRecord(recFull, data[:100])
	rec[recordHeaderSize] ^= 0xff // Flip a data byte to cause CRC mismatch.
	_, err = fd.Write(rec)
	require.NoError(t, err)
	require.NoError(t, fd.Close())

	readFd, err := os.Open(fd.Name())
	require.NoError(t, err)
	defer readFd.Close()

	lr := NewLiveReader(promslog.NewNopLogger(), NewLiveReaderMetrics(nil), readFd)
	require.False(t, lr.Next())
	require.Error(t, lr.Err())
	require.Contains(t, lr.Err().Error(), "unexpected checksum")
}

// Gap 6 (LiveReader): live_reader.go:213-217 — snappy and zstd compression
// detection in LiveReader buildRecord.
func TestLiveReaderCompression(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 500)

	for _, tc := range []struct {
		name  string
		compr compression.Type
	}{
		{"snappy", compression.Snappy},
		{"zstd", compression.Zstd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := encodedCompressedRecord(recFull, payload, tc.compr)

			fd, err := os.CreateTemp("", "TestLiveReaderCompression")
			require.NoError(t, err)
			defer os.Remove(fd.Name())
			_, err = fd.Write(rec)
			require.NoError(t, err)
			require.NoError(t, fd.Close())

			readFd, err := os.Open(fd.Name())
			require.NoError(t, err)
			defer readFd.Close()

			lr := NewLiveReader(promslog.NewNopLogger(), NewLiveReaderMetrics(nil), readFd)
			lr.eofNonErr = true
			require.True(t, lr.Next())
			require.Equal(t, payload, lr.Record())
			require.False(t, lr.Next())
			require.NoError(t, lr.Err())
		})
	}
}

// Gap 7: live_reader.go:228-230 — decompression error from invalid compressed payload.
func TestLiveReaderDecompressionError(t *testing.T) {
	// Construct a record with the snappy mask bit set but invalid compressed
	// payload. CRC is computed over the invalid payload so the CRC check passes
	// but compression.Decode fails.
	invalidPayload := []byte{0xFF, 0xFE, 0xFD, 0xFC}

	hdr := make([]byte, recordHeaderSize)
	hdr[0] = byte(recFull) | snappyMask
	binary.BigEndian.PutUint16(hdr[1:], uint16(len(invalidPayload)))
	binary.BigEndian.PutUint32(hdr[3:], crc32.Checksum(invalidPayload, castagnoliTable))
	rec := append(hdr, invalidPayload...)

	fd, err := os.CreateTemp("", "TestLiveReaderDecompressionError")
	require.NoError(t, err)
	defer os.Remove(fd.Name())
	_, err = fd.Write(rec)
	require.NoError(t, err)
	require.NoError(t, fd.Close())

	readFd, err := os.Open(fd.Name())
	require.NoError(t, err)
	defer readFd.Close()

	lr := NewLiveReader(promslog.NewNopLogger(), NewLiveReaderMetrics(nil), readFd)
	require.False(t, lr.Next())
	require.Error(t, lr.Err())
}

// TestLenientReader_SegmentBufReader uses a real on-disk WAL with
// NewSegmentsReader (which returns a segmentBufReader) to verify that
// the lenient reader correctly reports Segment/Offset via CorruptionErr
// when it encounters and skips corruption. This covers the
// segmentBufReader branches at reader.go lines 213-220 and 230-237.
func TestLenientReader_SegmentBufReader(t *testing.T) {
	dir := t.TempDir()
	// Use a large segment so many records fit in one segment across
	// multiple pages.
	w, err := NewSize(nil, nil, dir, pageSize*32, compression.None)
	require.NoError(t, err)

	// Write records large enough to fill one page each, so corruption
	// of one page leaves subsequent pages' records intact.
	payload := data[:pageSize-recordHeaderSize]
	const numRecords = 10
	for i := 0; i < numRecords; i++ {
		require.NoError(t, w.Log(payload))
	}
	require.NoError(t, w.Close())

	// Corrupt the first page of the first segment by flipping data bytes.
	segs, err := listSegments(dir)
	require.NoError(t, err)
	require.NotEmpty(t, segs)
	segPath := filepath.Join(dir, segs[0].name)
	raw, err := os.ReadFile(segPath)
	require.NoError(t, err)
	// Flip bytes only in the first record's data area (first page) to
	// cause a CRC mismatch, leaving subsequent pages untouched.
	for i := recordHeaderSize; i < recordHeaderSize+20 && i < len(raw); i++ {
		raw[i] ^= 0xFF
	}
	require.NoError(t, os.WriteFile(segPath, raw, 0o644))

	// Read with lenient reader using segmentBufReader.
	sr, err := NewSegmentsReader(dir)
	require.NoError(t, err)
	defer sr.Close()

	r := NewReader(sr, WithLenient(true))
	var count int
	for r.Next() {
		count++
	}
	require.NoError(t, r.Err())
	require.Greater(t, r.CorruptionsSkipped(), int64(0),
		"lenient reader should have skipped at least one corruption")
	require.Greater(t, count, 0, "some records should survive")
	require.Less(t, count, numRecords, "not all records should survive")

	// Verify Err() wraps a CorruptionErr with correct Segment field when
	// non-lenient reader hits the same corruption.
	sr2, err := NewSegmentsReader(dir)
	require.NoError(t, err)
	defer sr2.Close()
	strict := NewReader(sr2)
	for strict.Next() {
	}
	require.Error(t, strict.Err())
	var cerr *CorruptionErr
	require.ErrorAs(t, strict.Err(), &cerr)
	require.Equal(t, segs[0].index, cerr.Segment,
		"CorruptionErr should reference the corrupted segment index")
	require.Greater(t, cerr.Offset, int64(0),
		"CorruptionErr should have a non-zero offset")
}

// TestLenientReader_MultiSegment creates a 3-segment WAL, corrupts the
// middle segment, and verifies the lenient reader recovers records from
// segments 0 and 2.
func TestLenientReader_MultiSegment(t *testing.T) {
	dir := t.TempDir()
	// Use a small segment size so records span multiple segments.
	segSize := pageSize * 2
	w, err := NewSize(nil, nil, dir, segSize, compression.None)
	require.NoError(t, err)

	// Write enough records to create at least 3 segments.
	recordPayload := data[:200]
	var totalRecords int
	for {
		require.NoError(t, w.Log(recordPayload))
		totalRecords++
		segs, _ := listSegments(dir)
		if len(segs) >= 3 {
			// Write a few more into segment 2.
			for j := 0; j < 5; j++ {
				require.NoError(t, w.Log(recordPayload))
				totalRecords++
			}
			break
		}
	}
	require.NoError(t, w.Close())

	segs, err := listSegments(dir)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(segs), 3, "need at least 3 segments")

	// Count records per segment before corruption.
	segRecords := make([]int, len(segs))
	for idx, seg := range segs {
		segPath := filepath.Join(dir, seg.name)
		s, err := OpenReadSegment(segPath)
		require.NoError(t, err)
		sr := NewSegmentBufReader(s)
		r := NewReader(sr)
		for r.Next() {
			segRecords[idx]++
		}
		require.NoError(t, r.Err())
		sr.Close()
	}

	// Corrupt the middle segment entirely with garbage.
	midPath := filepath.Join(dir, segs[1].name)
	midRaw, err := os.ReadFile(midPath)
	require.NoError(t, err)
	for i := range midRaw {
		midRaw[i] = 0xDE
	}
	require.NoError(t, os.WriteFile(midPath, midRaw, 0o644))

	// Read all segments with lenient reader.
	sr, err := NewSegmentsReader(dir)
	require.NoError(t, err)
	defer sr.Close()

	r := NewReader(sr, WithLenient(true))
	var recovered int
	for r.Next() {
		require.Equal(t, recordPayload, r.Record())
		recovered++
	}
	require.NoError(t, r.Err())
	require.Greater(t, r.CorruptionsSkipped(), int64(0))

	// Records from segment 0 and 2 should survive; segment 1 is lost.
	expectedMin := segRecords[0] + segRecords[len(segs)-1]
	require.GreaterOrEqual(t, recovered, expectedMin,
		"expected at least segment 0 + segment 2 records to survive")
	require.Less(t, recovered, totalRecords,
		"some records should be lost due to corruption")
}

// TestLenientReader_AllPagesCorrupted verifies that when every page has
// CRC corruption, the lenient reader returns no records, counts each
// page as a skipped corruption, and does not crash.
func TestLenientReader_AllPagesCorrupted(t *testing.T) {
	// Build a buffer with multiple full pages, each containing one record
	// with corrupted CRC.
	const numPages = 5
	var buf []byte
	for i := 0; i < numPages; i++ {
		rec := encodedRecord(recFull, data[:pageSize-recordHeaderSize])
		// Flip a byte in the payload to cause CRC mismatch.
		rec[recordHeaderSize] ^= 0xFF
		buf = append(buf, rec...)
	}

	r := NewReader(bytes.NewReader(buf), WithLenient(true))
	var count int
	for r.Next() {
		count++
	}
	require.NoError(t, r.Err())
	require.Equal(t, 0, count, "no records should be returned when all pages are corrupted")
	require.Equal(t, int64(numPages), r.CorruptionsSkipped(),
		"each corrupted page should be counted")
}

// TestLenientReader_AlternatingCorruption writes alternating clean and
// corrupted pages, and verifies that exactly the clean-page records survive.
func TestLenientReader_AlternatingCorruption(t *testing.T) {
	// Each page contains exactly one full record that fills the page.
	const numPages = 8
	payloadSize := pageSize - recordHeaderSize
	var buf []byte
	var expectedRecords int
	for i := 0; i < numPages; i++ {
		rec := encodedRecord(recFull, data[:payloadSize])
		if i%2 == 1 {
			// Corrupt odd pages by flipping a data byte.
			rec[recordHeaderSize] ^= 0xFF
		} else {
			expectedRecords++
		}
		buf = append(buf, rec...)
	}

	r := NewReader(bytes.NewReader(buf), WithLenient(true))
	var recovered int
	for r.Next() {
		require.Equal(t, data[:payloadSize], r.Record())
		recovered++
	}
	require.NoError(t, r.Err())
	require.Equal(t, expectedRecords, recovered,
		"only clean-page records should survive")
	require.Equal(t, int64(numPages/2), r.CorruptionsSkipped(),
		"corrupted pages should be counted")
}
