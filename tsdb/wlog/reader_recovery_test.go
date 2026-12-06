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
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"testing"

	"github.com/stretchr/testify/require"
)

// buildMultiPageWAL creates a raw WAL byte stream with several small records,
// each fitting in a single page, with explicit page-term padding between them
// so that every record starts at a known page boundary. This makes it easy to
// corrupt a specific page and verify which records survive.
//
// Returns the raw WAL bytes and the list of record payloads in order.
func buildMultiPageWAL(numRecords int) ([]byte, [][]byte) {
	var buf []byte
	payloads := make([][]byte, numRecords)

	for i := range numRecords {
		// Each record payload is distinct and small enough for a single page.
		payload := make([]byte, 100)
		for j := range payload {
			payload[j] = byte(i + j)
		}
		payloads[i] = payload

		rec := encodeFullRecord(payload)

		// Pad remaining page with recPageTerm (zeros).
		padLen := pageSize - len(rec)
		if padLen < 0 {
			panic("record too large for a single page")
		}
		page := make([]byte, pageSize)
		copy(page, rec)
		// Rest is already zeros (recPageTerm + zero padding).
		buf = append(buf, page...)
	}
	return buf, payloads
}

// encodeFullRecord encodes a single full WAL record (recFull) with header.
func encodeFullRecord(payload []byte) []byte {
	rec := make([]byte, recordHeaderSize+len(payload))
	rec[0] = byte(recFull)
	binary.BigEndian.PutUint16(rec[1:], uint16(len(payload)))
	binary.BigEndian.PutUint32(rec[3:], crc32.Checksum(payload, castagnoliTable))
	copy(rec[recordHeaderSize:], payload)
	return rec
}

// corruptPage overwrites the data portion of the record in pageIdx with garbage
// bytes, breaking its CRC.
func corruptPage(buf []byte, pageIdx int) {
	offset := pageIdx * pageSize
	// Overwrite bytes after the header to break CRC.
	for i := recordHeaderSize; i < recordHeaderSize+50 && offset+i < len(buf); i++ {
		buf[offset+i] = 0xFF
	}
}

func TestRecoveryModeStrict(t *testing.T) {
	const numRecords = 5
	buf, payloads := buildMultiPageWAL(numRecords)

	// Corrupt page 2 (third record).
	corruptPage(buf, 2)

	r := NewReader(bytes.NewReader(buf))
	var recovered [][]byte
	for r.Next() {
		rec := make([]byte, len(r.Record()))
		copy(rec, r.Record())
		recovered = append(recovered, rec)
	}
	require.Error(t, r.Err(), "strict mode should return an error on corruption")

	// Strict mode should recover records 0 and 1, then stop at page 2.
	require.Len(t, recovered, 2, "strict mode should recover records before corruption")
	require.Equal(t, payloads[0], recovered[0])
	require.Equal(t, payloads[1], recovered[1])
	require.Equal(t, 0, r.SkippedPages(), "strict mode should not skip pages")
}

func TestRecoveryModeLenient(t *testing.T) {
	const numRecords = 5
	buf, payloads := buildMultiPageWAL(numRecords)

	// Corrupt page 2 (third record).
	corruptPage(buf, 2)

	r := NewReaderWithMode(bytes.NewReader(buf), RecoveryModeLenient)
	var recovered [][]byte
	for r.Next() {
		rec := make([]byte, len(r.Record()))
		copy(rec, r.Record())
		recovered = append(recovered, rec)
	}
	require.NoError(t, r.Err(), "lenient mode should not return an error for CRC corruption")

	// Lenient mode skips page 2 and recovers records 0, 1, 3, 4.
	require.Len(t, recovered, 4, "lenient mode should recover records from non-corrupted pages")
	require.Equal(t, payloads[0], recovered[0])
	require.Equal(t, payloads[1], recovered[1])
	require.Equal(t, payloads[3], recovered[2])
	require.Equal(t, payloads[4], recovered[3])
	require.Equal(t, 1, r.SkippedPages(), "lenient mode should report one skipped page")
	require.Len(t, r.SkippedErrors(), 1, "lenient mode should collect one skipped error")
}

func TestRecoveryModeLenient_MultipleCorruptions(t *testing.T) {
	const numRecords = 7
	buf, payloads := buildMultiPageWAL(numRecords)

	// Corrupt pages 1, 3, and 5.
	corruptPage(buf, 1)
	corruptPage(buf, 3)
	corruptPage(buf, 5)

	r := NewReaderWithMode(bytes.NewReader(buf), RecoveryModeLenient)
	var recovered [][]byte
	for r.Next() {
		rec := make([]byte, len(r.Record()))
		copy(rec, r.Record())
		recovered = append(recovered, rec)
	}
	require.NoError(t, r.Err())

	// Should recover records 0, 2, 4, 6 (pages 0, 2, 4, 6).
	require.Len(t, recovered, 4)
	require.Equal(t, payloads[0], recovered[0])
	require.Equal(t, payloads[2], recovered[1])
	require.Equal(t, payloads[4], recovered[2])
	require.Equal(t, payloads[6], recovered[3])
	require.Equal(t, 3, r.SkippedPages())
	require.Len(t, r.SkippedErrors(), 3)
}

func TestRecoveryModeSkipCorrupted(t *testing.T) {
	const numRecords = 5
	buf, payloads := buildMultiPageWAL(numRecords)

	// Corrupt pages 1 and 3.
	corruptPage(buf, 1)
	corruptPage(buf, 3)

	r := NewReaderWithMode(bytes.NewReader(buf), RecoveryModeSkipCorrupted)
	var recovered [][]byte
	for r.Next() {
		rec := make([]byte, len(r.Record()))
		copy(rec, r.Record())
		recovered = append(recovered, rec)
	}
	require.NoError(t, r.Err())

	// SkipCorrupted skips all errors; should recover records 0, 2, 4.
	require.Len(t, recovered, 3)
	require.Equal(t, payloads[0], recovered[0])
	require.Equal(t, payloads[2], recovered[1])
	require.Equal(t, payloads[4], recovered[2])
	require.Equal(t, 2, r.SkippedPages())
}

func TestRecoveryModeBestEffort(t *testing.T) {
	const numRecords = 5
	buf, payloads := buildMultiPageWAL(numRecords)

	// Corrupt page 2 (CRC error — should be skipped immediately).
	corruptPage(buf, 2)

	r := NewReaderWithMode(bytes.NewReader(buf), RecoveryModeBestEffort)
	var recovered [][]byte
	for r.Next() {
		rec := make([]byte, len(r.Record()))
		copy(rec, r.Record())
		recovered = append(recovered, rec)
	}
	require.NoError(t, r.Err())

	// BestEffort should skip corrupted page 2 and recover records 0, 1, 3, 4.
	require.Len(t, recovered, 4)
	require.Equal(t, payloads[0], recovered[0])
	require.Equal(t, payloads[1], recovered[1])
	require.Equal(t, payloads[3], recovered[2])
	require.Equal(t, payloads[4], recovered[3])
	require.Equal(t, 1, r.SkippedPages())
}

func TestRecoveryMode_NoCorruption(t *testing.T) {
	// All modes should read a clean WAL identically.
	const numRecords = 4
	buf, payloads := buildMultiPageWAL(numRecords)

	for _, mode := range []RecoveryMode{
		RecoveryModeStrict,
		RecoveryModeLenient,
		RecoveryModeSkipCorrupted,
		RecoveryModeBestEffort,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			r := NewReaderWithMode(bytes.NewReader(buf), mode)
			var recovered [][]byte
			for r.Next() {
				rec := make([]byte, len(r.Record()))
				copy(rec, r.Record())
				recovered = append(recovered, rec)
			}
			require.NoError(t, r.Err(), "mode %s should not error on clean WAL", mode)
			require.Len(t, recovered, numRecords)
			for i, p := range payloads {
				require.Equal(t, p, recovered[i])
			}
			require.Equal(t, 0, r.SkippedPages())
		})
	}
}

func TestRecoveryMode_InvalidRecordSize(t *testing.T) {
	// Create a WAL where one page has an invalid record size field.
	const numRecords = 3
	buf, payloads := buildMultiPageWAL(numRecords)

	// Overwrite page 1's length field to an impossibly large value.
	offset := 1 * pageSize
	binary.BigEndian.PutUint16(buf[offset+1:], 0xFFFF)

	for _, tc := range []struct {
		mode    RecoveryMode
		wantLen int
	}{
		{RecoveryModeStrict, 1},          // Stops at page 1.
		{RecoveryModeLenient, 2},         // Skips page 1, reads pages 0 and 2.
		{RecoveryModeSkipCorrupted, 2},   // Same as lenient for format errors.
		{RecoveryModeBestEffort, 2},      // Same.
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			r := NewReaderWithMode(bytes.NewReader(buf), tc.mode)
			var recovered [][]byte
			for r.Next() {
				rec := make([]byte, len(r.Record()))
				copy(rec, r.Record())
				recovered = append(recovered, rec)
			}
			require.Len(t, recovered, tc.wantLen)
			require.Equal(t, payloads[0], recovered[0])
			if tc.wantLen > 1 {
				require.Equal(t, payloads[2], recovered[1])
			}
		})
	}
}

func TestRecoveryMode_String(t *testing.T) {
	require.Equal(t, "strict", RecoveryModeStrict.String())
	require.Equal(t, "lenient", RecoveryModeLenient.String())
	require.Equal(t, "skip_corrupted", RecoveryModeSkipCorrupted.String())
	require.Equal(t, "best_effort", RecoveryModeBestEffort.String())
	require.Equal(t, fmt.Sprintf("unknown(%d)", 99), RecoveryMode(99).String())
}

func TestRecoveryMode_AllPagesCorrupted(t *testing.T) {
	// When every page is corrupted, lenient modes should return no records
	// and no final error (all errors were skipped).
	const numRecords = 3
	buf, _ := buildMultiPageWAL(numRecords)

	for i := range numRecords {
		corruptPage(buf, i)
	}

	for _, mode := range []RecoveryMode{
		RecoveryModeLenient,
		RecoveryModeSkipCorrupted,
		RecoveryModeBestEffort,
	} {
		t.Run(mode.String(), func(t *testing.T) {
			r := NewReaderWithMode(bytes.NewReader(buf), mode)
			var recovered [][]byte
			for r.Next() {
				rec := make([]byte, len(r.Record()))
				copy(rec, r.Record())
				recovered = append(recovered, rec)
			}
			require.NoError(t, r.Err(), "all errors should be skipped")
			require.Empty(t, recovered)
			require.Equal(t, numRecords, r.SkippedPages())
		})
	}
}
