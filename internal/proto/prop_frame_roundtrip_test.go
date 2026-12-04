package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 6: Frame round trip. For any sequence of 0 to 20 Frames with FrameTypes from the 13 and
// payloads of 0 to 4,096 bytes, writing the sequence with WriteFrame and reading it back with ReadFrame through any
// partition of the bytes into reads, including one byte at a time, returns the same Frames in the same order, then io.EOF.
//
// **Validates: Requirements 4.9**
//
// Each case writes the whole sequence with WriteFrame into a spyWriter, then reads it back with ReadFrame from a
// chunkedReader over a drawn partition. propFrameRTDiff demands:
//
//   - every WriteFrame call returns nil, and the bytes written equal the oracle encoding frameEncodeSeq, which is built by
//     hand from Requirement 3 and does not call WriteFrame. Without this a Frame writer and a Frame reader that agree on a
//     wrong layout would still round trip;
//   - ReadFrame returns, for each Frame in order, the same type and the same payload bytes and a nil error;
//   - after each Frame the reader has served exactly the bytes up to that Clean_Boundary (Requirement 4 criterion 6: 5
//     plus the declared length and no byte beyond), counted by a countingReader;
//   - after the last Frame ReadFrame returns io.EOF itself (not a wrapped one, not io.ErrUnexpectedEOF) with every byte
//     served, and returns io.EOF again when called once more.
//
// The partition generator mixes reads of one byte (the all-single-bytes partition), the whole string in one read,
// single bytes with zero-sized reads between them, and random cut points, so a header or a payload is cut at every kind
// of place. A run fails unless it reached the cases that Requirement 16 criterion 5 names (a sequence of at least 2
// Frames, an empty payload) and the cases listed below, so a run that never exercised the rule cannot pass. The harness
// tests at the end of the file feed propFrameRTDiff a writer or a reader with one defect each and require a report, so each
// check above is shown to be able to fail.

// Labels that TestPropFrameRoundTrip requires beyond frameReachSeq2, frameReachEmptyPayload, frameReachSingleBytes and
// frameReachZeroRead. The cut labels are measured from the Read calls that ReadFrame actually made, not from the drawn
// partition, because ReadFrame asks for exact sizes and a drawn size can be larger than the buffer it meets.
const (
	propFrameRTReachEmptySeq   = "empty sequence"
	propFrameRTReachOneFrame   = "sequence of exactly 1 Frame"
	propFrameRTReachWide       = "payload longer than 255 bytes"
	propFrameRTReachHeaderCut  = "read ended inside a Frame_Header"
	propFrameRTReachPayloadCut = "read ended inside a payload"
	propFrameRTReachZeroServed = "Read returned 0 bytes and a nil error"
)

// propFrameRTWrite and propFrameRTRead have the shapes of WriteFrame and ReadFrame. The property passes the real ones; the
// harness tests pass broken ones.
type (
	propFrameRTWrite func(w io.Writer, t FrameType, payload []byte) error
	propFrameRTRead  func(r io.Reader) (FrameType, []byte, error)
)

// propFrameRTReader sits between ReadFrame and a countingReader. It records the cumulative byte count after each Read that
// returned bytes (ends) and counts the Read calls that had room for a byte and returned none with a nil error (zero).
type propFrameRTReader struct {
	cr   *countingReader
	ends []int
	zero int
}

func (r *propFrameRTReader) Read(p []byte) (int, error) {
	n, err := r.cr.Read(p)
	switch {
	case n > 0:
		r.ends = append(r.ends, r.cr.n)
	case err == nil && len(p) > 0:
		r.zero++
	}
	return n, err
}

// propFrameRTFirstDiff describes where got and want first differ, for a failure message.
func propFrameRTFirstDiff(got, want []byte) string {
	for i := range min(len(got), len(want)) {
		if got[i] != want[i] {
			return fmt.Sprintf("first difference at offset %d (got 0x%02x, want 0x%02x), lengths %d and %d", i, got[i], want[i], len(got), len(want))
		}
	}
	return fmt.Sprintf("one is a prefix of the other: got %d bytes, want %d", len(got), len(want))
}

// propFrameRTCuts reports whether any of the read end offsets lies strictly inside a Frame_Header or strictly inside a
// payload, given the Clean_Boundary offsets in bounds (as frameBoundaries returns them). ends must be increasing.
func propFrameRTCuts(bounds, ends []int) (inHeader, inPayload bool) {
	k := 0
	for _, e := range ends {
		for k+1 < len(bounds) && bounds[k+1] <= e {
			k++
		}
		if k+1 >= len(bounds) || e == bounds[k] {
			continue // at a Clean_Boundary, or past the data
		}
		switch {
		case e < bounds[k]+frameHeaderLen:
			inHeader = true
		case e > bounds[k]+frameHeaderLen:
			inPayload = true
		}
	}
	return inHeader, inPayload
}

// propFrameRTDiff runs one case of the property. It writes items with write, reads them back with read through a
// chunkedReader over sizes, and returns "" when everything the property demands holds, or a description of the first
// defect. It records the reach labels on tr (nil is allowed) when the case is clean.
func propFrameRTDiff(tr *reachTracker, items []frameItem, sizes []int, write propFrameRTWrite, read propFrameRTRead) string {
	w := &spyWriter{}
	for i, it := range items {
		if err := write(w, it.typ, it.payload); err != nil {
			return fmt.Sprintf("WriteFrame #%d (type %q, %d-byte payload) returned %v, want nil", i, byte(it.typ), len(it.payload), err)
		}
	}
	wire := w.joined()
	if want := frameEncodeSeq(items); !bytes.Equal(wire, want) {
		return "the bytes written differ from the oracle encoding: " + propFrameRTFirstDiff(wire, want)
	}

	rec := &propFrameRTReader{cr: newCountingReader(newChunkedReader(wire, sizes))}
	bounds := frameBoundaries(items)
	for k, it := range items {
		typ, payload, err := read(rec)
		if err != nil {
			return fmt.Sprintf("ReadFrame #%d returned error %v, want Frame (type %q, %d-byte payload)", k, err, byte(it.typ), len(it.payload))
		}
		if typ != it.typ {
			return fmt.Sprintf("ReadFrame #%d returned type %q, want %q", k, byte(typ), byte(it.typ))
		}
		if !bytes.Equal(payload, it.payload) {
			return fmt.Sprintf("ReadFrame #%d returned a payload that differs from the one written: %s", k, propFrameRTFirstDiff(payload, it.payload))
		}
		if got := rec.cr.n; got != bounds[k+1] {
			return fmt.Sprintf("after ReadFrame #%d the reader has served %d bytes in total, want %d: ReadFrame must have consumed exactly 5 plus the declared length for each Frame and no byte beyond", k, got, bounds[k+1])
		}
	}

	// The comparison with io.EOF is by identity on purpose: Requirement 4 criterion 1 says the error is io.EOF itself, and
	// a wrapped one would still satisfy errors.Is.
	typ, payload, err := read(rec)
	if err != io.EOF {
		return fmt.Sprintf("after %d Frames ReadFrame returned type %q, a %d-byte payload and error %v, want io.EOF itself", len(items), byte(typ), len(payload), err)
	}
	if rec.cr.n != len(wire) {
		return fmt.Sprintf("at the end the reader has served %d bytes, want %d", rec.cr.n, len(wire))
	}
	if _, _, err := read(rec); err != io.EOF {
		return fmt.Sprintf("a second ReadFrame call at the end returned error %v, want io.EOF itself", err)
	}

	switch len(items) {
	case 0:
		frameSeen(tr, propFrameRTReachEmptySeq)
	case 1:
		frameSeen(tr, propFrameRTReachOneFrame)
	}
	for _, it := range items {
		if len(it.payload) > 255 {
			frameSeen(tr, propFrameRTReachWide)
			break
		}
	}
	if inHeader, inPayload := propFrameRTCuts(bounds, rec.ends); inHeader || inPayload {
		if inHeader {
			frameSeen(tr, propFrameRTReachHeaderCut)
		}
		if inPayload {
			frameSeen(tr, propFrameRTReachPayloadCut)
		}
	}
	if rec.zero > 0 {
		frameSeen(tr, propFrameRTReachZeroServed)
	}
	return ""
}

// TestPropFrameRoundTrip is the property: a drawn sequence, a drawn partition, the real WriteFrame and the real ReadFrame.
func TestPropFrameRoundTrip(t *testing.T) {
	var tr reachTracker
	seq := genFrameSeq(&tr)
	rapid.Check(t, func(rt *rapid.T) {
		items := seq.Draw(rt, "frames")
		sizes := genFramePartition(len(frameEncodeSeq(items)), &tr).Draw(rt, "read sizes")
		if d := propFrameRTDiff(&tr, items, sizes, WriteFrame, ReadFrame); d != "" {
			rt.Fatalf("%s", d)
		}
	})
	tr.require(t,
		frameReachSeq2, frameReachEmptyPayload, frameReachSingleBytes, frameReachZeroRead,
		propFrameRTReachEmptySeq, propFrameRTReachOneFrame, propFrameRTReachWide,
		propFrameRTReachHeaderCut, propFrameRTReachPayloadCut, propFrameRTReachZeroServed,
	)
}

// propFrameRTSizeKind is a deterministic partition, for the example and harness tests.
type propFrameRTSizeKind struct {
	name  string
	sizes func(total int) []int
}

var propFrameRTSizeKinds = []propFrameRTSizeKind{
	{"single bytes", func(total int) []int { return slices.Repeat([]int{1}, total) }},
	{"whole string", func(total int) []int { return []int{total} }},
	{"zero-sized reads between single bytes", func(total int) []int {
		var out []int
		for range total {
			out = append(out, 0, 1)
		}
		return append(out, 0)
	}},
	{"ragged", func(total int) []int {
		cycle := []int{1, 2, 3, 5, 0, 8, 13, frameTestMaxPayload}
		var out []int
		for sum, i := 0, 0; sum < total; i++ {
			s := cycle[i%len(cycle)]
			out = append(out, s)
			sum += s
		}
		return out
	}},
}

// propFrameRTWorkload returns every Frame_Type with payloads of 0, 1, 5, 255, 256 and longest bytes, so every type, an
// empty payload, and both sides of the one-byte limit of the length field all appear. Payload bytes vary with position, type
// and length, so a payload cut or shifted by one byte changes the content.
func propFrameRTWorkload(longest int) []frameItem {
	lens := []int{0, 1, 5, 255, 256, longest}
	var out []frameItem
	for i, ft := range frameTestTypes {
		for j, n := range lens {
			p := make([]byte, n)
			for b := range p {
				p[b] = byte(b*13 + i*29 + j*7 + 1)
			}
			out = append(out, frameItem{typ: ft, payload: p})
		}
	}
	return out
}

// TestPropFrameRTEveryTypeAndLength runs the check on fixed data for each kind of partition, because a random run is not
// certain to draw every one of the 13 types at the lengths around the edges of the range.
func TestPropFrameRTEveryTypeAndLength(t *testing.T) {
	items := propFrameRTWorkload(frameTestMaxPayload)
	total := len(frameEncodeSeq(items))
	for _, k := range propFrameRTSizeKinds {
		t.Run(k.name, func(t *testing.T) {
			if d := propFrameRTDiff(nil, items, k.sizes(total), WriteFrame, ReadFrame); d != "" {
				t.Fatal(d)
			}
		})
	}
}

// TestPropFrameRTEdgeSequences covers the sequences at the ends of the range: none, one empty Frame, one tiny Frame, twenty
// Frames, and twenty Frames with the longest payload.
func TestPropFrameRTEdgeSequences(t *testing.T) {
	long := bytes.Repeat([]byte{0xA5}, frameTestMaxPayload)
	var empties, longs []frameItem
	for i := range frameTestMaxSeq {
		empties = append(empties, frameItem{typ: frameTestTypes[i%len(frameTestTypes)], payload: []byte{}})
		longs = append(longs, frameItem{typ: frameTestTypes[i%len(frameTestTypes)], payload: long})
	}
	tests := []struct {
		name  string
		items []frameItem
	}{
		{"no Frames", nil},
		{"one Frame with an empty payload", []frameItem{{'R', []byte{}}}},
		{"one Frame with a 1-byte payload", []frameItem{{'F', []byte{0x00}}}},
		{"two Frames, both empty", []frameItem{{'S', []byte{}}, {'S', []byte{}}}},
		{"twenty empty Frames", empties},
		{"twenty Frames with the longest payload", longs},
	}
	for _, tc := range tests {
		for _, k := range propFrameRTSizeKinds {
			t.Run(tc.name+"/"+k.name, func(t *testing.T) {
				total := len(frameEncodeSeq(tc.items))
				if d := propFrameRTDiff(nil, tc.items, k.sizes(total), WriteFrame, ReadFrame); d != "" {
					t.Fatal(d)
				}
			})
		}
	}
}

// ---- harness tests: each shows that a check above can fail ----

// Writers with one defect each.

func propFrameRTWriteFails(io.Writer, FrameType, []byte) error { return errors.New("disk full") }

// propFrameRTWriteDropLast cuts the last payload byte off the Frame and leaves the length field alone.
func propFrameRTWriteDropLast(w io.Writer, t FrameType, payload []byte) error {
	buf := frameEncode(t, payload)
	if len(payload) > 0 {
		buf = buf[:len(buf)-1]
	}
	_, err := w.Write(buf)
	return err
}

// propFrameRTWriteLittleEndian writes the length field little-endian.
func propFrameRTWriteLittleEndian(w io.Writer, t FrameType, payload []byte) error {
	buf := make([]byte, frameHeaderLen+len(payload))
	buf[0] = byte(t)
	binary.LittleEndian.PutUint32(buf[1:frameHeaderLen], uint32(len(payload)))
	copy(buf[frameHeaderLen:], payload)
	_, err := w.Write(buf)
	return err
}

// Readers with one defect each.

// propFrameRTReadLittleEndian is the reader that matches propFrameRTWriteLittleEndian. The pair round trips with each
// other, so only the comparison with the oracle encoding can catch them.
func propFrameRTReadLittleEndian(r io.Reader) (FrameType, []byte, error) {
	var hdr [frameHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, binary.LittleEndian.Uint32(hdr[1:]))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return FrameType(hdr[0]), payload, nil
}

// propFrameRTReadShortPayload hands back one byte less than the Frame carried.
func propFrameRTReadShortPayload(r io.Reader) (FrameType, []byte, error) {
	t, p, err := ReadFrame(r)
	if err == nil && len(p) > 0 {
		p = p[:len(p)-1]
	}
	return t, p, err
}

// propFrameRTReadOverread takes one byte more than the Frame holds.
func propFrameRTReadOverread(r io.Reader) (FrameType, []byte, error) {
	t, p, err := ReadFrame(r)
	if err != nil {
		return t, p, err
	}
	var extra [1]byte
	if _, rerr := r.Read(extra[:]); rerr != nil && !errors.Is(rerr, io.EOF) {
		return 0, nil, rerr
	}
	return t, p, nil
}

// propFrameRTReadEOFAsUnexpected reports a clean end of input as a truncation.
func propFrameRTReadEOFAsUnexpected(r io.Reader) (FrameType, []byte, error) {
	t, p, err := ReadFrame(r)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return t, p, err
}

// propFrameRTReadWrappedEOF wraps the clean end of input, so errors.Is still matches it but it is not io.EOF itself.
func propFrameRTReadWrappedEOF(r io.Reader) (FrameType, []byte, error) {
	t, p, err := ReadFrame(r)
	if err == io.EOF {
		err = fmt.Errorf("proto: no more frames: %w", io.EOF)
	}
	return t, p, err
}

// propFrameRTReadEOFAtTypeW ends the input in the middle of the sequence, at the first Frame of type W.
func propFrameRTReadEOFAtTypeW(r io.Reader) (FrameType, []byte, error) {
	t, p, err := ReadFrame(r)
	if err == nil && t == 'W' {
		return 0, nil, io.EOF
	}
	return t, p, err
}

// propFrameRTReadSingleRead takes the header and the payload with one Read call each, as a reader that forgot a read can
// return fewer bytes than asked for (io.ReadFull is what the real one uses).
func propFrameRTReadSingleRead(r io.Reader) (FrameType, []byte, error) {
	var hdr [frameHeaderLen]byte
	n, err := r.Read(hdr[:])
	if n == 0 && err != nil {
		return 0, nil, err
	}
	if n < frameHeaderLen {
		return 0, nil, io.ErrUnexpectedEOF
	}
	payload := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
	if len(payload) > 0 {
		if n, _ = r.Read(payload); n < len(payload) {
			return 0, nil, io.ErrUnexpectedEOF
		}
	}
	return FrameType(hdr[0]), payload, nil
}

// TestPropFrameRTControls shows that the harness data is clean for the real functions, for every kind of partition, so
// what the detection tests find comes from the defect and not from the data.
func TestPropFrameRTControls(t *testing.T) {
	items := propFrameRTWorkload(1024)
	total := len(frameEncodeSeq(items))
	for _, k := range propFrameRTSizeKinds {
		if d := propFrameRTDiff(nil, items, k.sizes(total), WriteFrame, ReadFrame); d != "" {
			t.Errorf("%s: %s", k.name, d)
		}
	}
}

// TestPropFrameRTDetectsDefects feeds propFrameRTDiff a writer or a reader with one defect and requires a report, with
// the named text in it, for every kind of partition.
func TestPropFrameRTDetectsDefects(t *testing.T) {
	items := propFrameRTWorkload(1024)
	total := len(frameEncodeSeq(items))
	const zeroOne = "zero-sized reads between single bytes"
	tests := []struct {
		name  string
		write propFrameRTWrite
		read  propFrameRTRead
		want  string // text the report must contain, or "" for any report
		// blind names the partition kind in which the defect cannot show, and why. The test requires a clean result there,
		// so the exception cannot hide a check that stopped working.
		blind, why string
	}{
		{name: "WriteFrame returns an error", write: propFrameRTWriteFails, read: ReadFrame, want: "WriteFrame #0"},
		{name: "the last payload byte is dropped on write", write: propFrameRTWriteDropLast, read: ReadFrame, want: "oracle"},
		{name: "the length is written little-endian", write: propFrameRTWriteLittleEndian, read: ReadFrame, want: "oracle"},
		{name: "a reader and a writer that agree on a wrong layout", write: propFrameRTWriteLittleEndian, read: propFrameRTReadLittleEndian, want: "oracle"},
		{name: "the payload comes back one byte short", write: WriteFrame, read: propFrameRTReadShortPayload, want: "payload"},
		{
			name: "the reader takes one byte too many", write: WriteFrame, read: propFrameRTReadOverread,
			blind: zeroOne,
			why:   "this partition serves a byte only on odd entries and a read ends right after its last byte, so the extra 1-byte read always lands on the next entry, a zero, and takes nothing",
		},
		{name: "a clean end is reported as a truncation", write: WriteFrame, read: propFrameRTReadEOFAsUnexpected, want: "io.EOF itself"},
		{name: "a clean end is reported wrapped", write: WriteFrame, read: propFrameRTReadWrappedEOF, want: "io.EOF itself"},
		{name: "the input ends early at the first Frame of type W", write: WriteFrame, read: propFrameRTReadEOFAtTypeW, want: "want Frame"},
	}
	for _, tc := range tests {
		for _, k := range propFrameRTSizeKinds {
			t.Run(tc.name+"/"+k.name, func(t *testing.T) {
				d := propFrameRTDiff(nil, items, k.sizes(total), tc.write, tc.read)
				if k.name == tc.blind {
					if d != "" {
						t.Fatalf("the defect is reported in a partition where it should be invisible (%s): %s", tc.why, d)
					}
					return
				}
				if d == "" {
					t.Fatal("the defect was not reported")
				}
				if !strings.Contains(d, tc.want) {
					t.Fatalf("report %q does not contain %q", d, tc.want)
				}
			})
		}
	}
}

// TestPropFrameRTDetectsOverreadByCount pins the report for a reader that takes one byte too many to the byte count, using
// partitions in which that extra byte is certain to be served at the first Frame.
func TestPropFrameRTDetectsOverreadByCount(t *testing.T) {
	items := propFrameRTWorkload(1024)
	total := len(frameEncodeSeq(items))
	for _, k := range propFrameRTSizeKinds[:2] { // single bytes, whole string
		d := propFrameRTDiff(nil, items, k.sizes(total), WriteFrame, propFrameRTReadOverread)
		if !strings.Contains(d, "no byte beyond") {
			t.Errorf("%s: report %q does not name the byte count", k.name, d)
		}
	}
}

// TestPropFrameRTDetectsMishandledPartialRead shows that a reader that takes the header and the payload with one Read call
// each fails exactly when the partition cuts reads short, which is the defect the partition generator exists to catch. With
// the whole string in one read, that reader passes, so it is the partition and not the data that finds the defect.
func TestPropFrameRTDetectsMishandledPartialRead(t *testing.T) {
	items := propFrameRTWorkload(1024)
	total := len(frameEncodeSeq(items))
	wantReport := map[string]bool{
		"single bytes":                          true,
		"whole string":                          false,
		"zero-sized reads between single bytes": true,
		"ragged":                                true,
	}
	for _, k := range propFrameRTSizeKinds {
		d := propFrameRTDiff(nil, items, k.sizes(total), WriteFrame, propFrameRTReadSingleRead)
		want, ok := wantReport[k.name]
		if !ok {
			t.Fatalf("no expectation for the partition kind %q", k.name)
		}
		if got := d != ""; got != want {
			t.Errorf("%s: reported = %v (%q), want %v", k.name, got, d, want)
		}
	}
}

// TestPropFrameRTDiffReach checks the reach labels that propFrameRTDiff records, with hand-built cases, so a change that
// stops recording one makes a test fail and does not just make TestPropFrameRoundTrip fail with a vague message.
func TestPropFrameRTDiffReach(t *testing.T) {
	// "R" with 3 bytes, an empty "S", and "T" with 300 bytes: Clean_Boundaries at 0, 8, 13 and 318.
	items := []frameItem{{'R', []byte("abc")}, {'S', []byte{}}, {'T', bytes.Repeat([]byte{7}, 300)}}
	total := len(frameEncodeSeq(items))
	if total != 318 {
		t.Fatalf("test data has %d bytes, want 318", total)
	}
	tests := []struct {
		name  string
		items []frameItem
		sizes []int
		want  []string
		not   []string
	}{
		{"empty sequence", nil, nil, []string{propFrameRTReachEmptySeq}, []string{propFrameRTReachOneFrame, propFrameRTReachWide}},
		{"one Frame", items[:1], []int{8}, []string{propFrameRTReachOneFrame}, []string{propFrameRTReachEmptySeq, propFrameRTReachWide}},
		{"wide payload", items, []int{total}, []string{propFrameRTReachWide}, []string{propFrameRTReachHeaderCut, propFrameRTReachPayloadCut, propFrameRTReachZeroServed}},
		{"read cut inside a header", items[:1], []int{2}, []string{propFrameRTReachHeaderCut}, []string{propFrameRTReachPayloadCut}},
		// The header read takes 5 bytes; the payload read then gets 1 byte from the entry and the other 2 from the buffer size.
		{"read cut inside a payload", items[:1], []int{5, 1}, []string{propFrameRTReachPayloadCut}, []string{propFrameRTReachHeaderCut}},
		{"read cut right after a header is not a cut", items[:1], []int{5, 3}, nil, []string{propFrameRTReachHeaderCut, propFrameRTReachPayloadCut}},
		{"zero-sized read served", items[:1], []int{0, 8}, []string{propFrameRTReachZeroServed}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var tr reachTracker
			if d := propFrameRTDiff(&tr, tc.items, tc.sizes, WriteFrame, ReadFrame); d != "" {
				t.Fatal(d)
			}
			if m := tr.missing(tc.want...); len(m) > 0 {
				t.Errorf("labels not recorded: %q", m)
			}
			for _, l := range tc.not {
				if m := tr.missing(l); len(m) == 0 {
					t.Errorf("label %q recorded, want it absent", l)
				}
			}
		})
	}
}
