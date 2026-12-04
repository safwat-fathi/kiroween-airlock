package proto

import (
	"unicode/utf8"
)

// csiBufferCap is the CSI_Buffer_Cap: the most CSI_Body bytes (the bytes between "ESC [" and the final byte) that a
// TermFilter accepts in one sequence.
const csiBufferCap = 64

// filterState is the Filter_State of a TermFilter.
type filterState uint8

const (
	stGround          filterState = iota // between sequences; plain text and UTF-8
	stESC                                // after ESC
	stESCIntermediate                    // after ESC and one or more bytes of 0x20 to 0x2F
	stCSI                                // after ESC [, collecting the CSI_Body
	stString                             // inside an OSC, DCS, APC, PM or SOS string
	stStringESC                          // inside a string, after an ESC that may start "ESC \"
)

// TermFilter filters the output of the guest's terminal before it reaches the real terminal. One value filters the output
// of one run, chunk by chunk, with the same result however the output is cut into chunks. It is a state machine over
// bytes. Everything the guest sends is untrusted, so it only lets through a short list of tokens (see Filter) and drops the
// rest whole.
//
// A TermFilter holds, between calls, its state, at most 64 bytes of a CSI_Body, one flag and at most 3 bytes of a UTF-8
// encoding that a chunk ended inside of. It holds no byte of the content of a string sequence. The zero value is not
// usable: call NewTermFilter. A TermFilter is not safe for concurrent use.
type TermFilter struct {
	state   filterState
	csiBody []byte // the CSI_Body so far, at most csiBufferCap bytes; its storage is allocated once
	csiDrop bool   // the CSI sequence in progress is already known to be dropped; csiBody is empty
	held    [3]byte
	nheld   int // bytes of held in use; non-zero only in stGround
}

// NewTermFilter returns a TermFilter in the ground state, holding no byte.
func NewTermFilter() *TermFilter {
	return &TermFilter{csiBody: make([]byte, 0, csiBufferCap)}
}

// Filter takes the next chunk of guest output, of any length (0 too), and returns the bytes to write to the terminal for
// it. The result is a new slice. Filter neither aliases chunk nor keeps it.
//
// The result is a concatenation of these tokens and nothing else: a byte of 0x20 to 0x7E; BEL, BS, TAB, LF, VT, FF or CR;
// the valid UTF-8 encoding of one scalar value of U+00A0 or above; ESC and one of 7 8 = > D E M; or one CSI sequence that
// the allow-list of csiAllowed passes. Every other byte is dropped. A sequence or an encoding is emitted whole, when its
// last byte arrives, or not at all: nothing is emitted for one that the input leaves incomplete. Only bytes of the input
// are emitted, unchanged and in order.
func (f *TermFilter) Filter(chunk []byte) []byte {
	out := make([]byte, 0, len(chunk))
	for _, b := range chunk {
		out = f.step(b, out)
	}
	return out
}

// step applies one byte to the state machine and returns out with whatever the byte completes appended.
func (f *TermFilter) step(b byte, out []byte) []byte {
	switch f.state {
	case stESC:
		return f.stepESC(b, out)
	case stESCIntermediate:
		switch {
		case b >= 0x20 && b <= 0x2F:
		case b >= 0x30 && b <= 0x7E:
			f.state = stGround
		case b == 0x1B:
			f.state = stESC
		case b == 0x18 || b == 0x1A:
			f.state = stGround
		default:
			f.state = stGround
			return f.ground(b, out)
		}
		return out
	case stCSI:
		return f.stepCSI(b, out)
	case stString:
		switch b {
		case 0x07, 0x18, 0x1A:
			f.state = stGround
		case 0x1B:
			f.state = stStringESC
		}
		return out
	case stStringESC:
		if b == '\\' {
			f.state = stGround
			return out
		}
		// The string ended with ESC and b is processed as the byte after an ESC.
		f.state = stESC
		return f.stepESC(b, out)
	default:
		// stGround. A value that is not a state cannot occur; it is treated as ground.
		f.state = stGround
		return f.ground(b, out)
	}
}

// stepESC handles a byte in the ESC state (Requirement 13 criteria 1 to 6).
func (f *TermFilter) stepESC(b byte, out []byte) []byte {
	switch {
	case isESCFinal(b):
		f.state = stGround
		return append(out, 0x1B, b)
	case b == '[':
		f.state = stCSI
		f.csiBody = f.csiBody[:0]
		f.csiDrop = false
	case b == ']' || b == 'P' || b == '_' || b == '^' || b == 'X':
		f.state = stString
	case b >= 0x20 && b <= 0x2F:
		f.state = stESCIntermediate
	case b >= 0x30 && b <= 0x7E:
		f.state = stGround
	case b == 0x1B:
		// The earlier ESC is dropped and this one starts a new sequence.
	case b == 0x18 || b == 0x1A:
		f.state = stGround
	default:
		f.state = stGround
		return f.ground(b, out)
	}
	return out
}

// isESCFinal reports whether b completes an allowed two-byte ESC sequence: one of 7 8 = > D E M.
func isESCFinal(b byte) bool {
	switch b {
	case '7', '8', '=', '>', 'D', 'E', 'M':
		return true
	}
	return false
}

// stepCSI handles a byte in the CSI state (Requirement 14 criteria 1 to 4).
func (f *TermFilter) stepCSI(b byte, out []byte) []byte {
	switch {
	case b >= 0x20 && b <= 0x3F:
		if f.csiDrop {
			return out
		}
		afterIntermediate := len(f.csiBody) > 0 && f.csiBody[len(f.csiBody)-1] <= 0x2F
		if len(f.csiBody) >= csiBufferCap || (b >= 0x30 && afterIntermediate) {
			// Over the cap, or a parameter byte after an intermediate byte: the sequence is dropped through its final byte.
			f.csiDrop = true
			f.csiBody = f.csiBody[:0]
			return out
		}
		f.csiBody = append(f.csiBody, b)
	case b >= 0x40 && b <= 0x7E:
		f.state = stGround
		if !f.csiDrop && csiAllowed(f.csiBody, b) {
			out = append(out, 0x1B, '[')
			out = append(out, f.csiBody...)
			out = append(out, b)
		}
		f.csiBody = f.csiBody[:0]
		f.csiDrop = false
	case b == 0x1B:
		f.state = stESC
		f.csiBody = f.csiBody[:0]
		f.csiDrop = false
	case b == 0x18 || b == 0x1A:
		f.state = stGround
		f.csiBody = f.csiBody[:0]
		f.csiDrop = false
	default:
		// Any other byte, outside 0x20 to 0x7E, ends the sequence and is processed in ground.
		f.state = stGround
		f.csiBody = f.csiBody[:0]
		f.csiDrop = false
		return f.ground(b, out)
	}
	return out
}

// ground handles a byte in the ground state (Requirement 12). A UTF-8 encoding that an earlier call began is held and
// decided by unicode/utf8, so that a validity judgment never depends on where the input was cut (Requirement 12 criterion 9).
func (f *TermFilter) ground(b byte, out []byte) []byte {
	if f.nheld > 0 {
		var cand [utf8.UTFMax]byte
		n := copy(cand[:], f.held[:f.nheld])
		cand[n] = b
		n++
		if !utf8.FullRune(cand[:n]) {
			// Still the start of a valid encoding.
			f.held[f.nheld] = b
			f.nheld++
			return out
		}
		f.nheld = 0
		r, size := utf8.DecodeRune(cand[:n])
		if r == utf8.RuneError && size == 1 {
			// b cannot continue the held bytes: they are dropped and b starts again.
			return f.groundByte(b, out)
		}
		if r >= 0xA0 {
			out = append(out, cand[:n]...)
		}
		return out // a complete encoding of U+0080 to U+009F (C2 80 to C2 9F) is dropped whole
	}
	return f.groundByte(b, out)
}

// groundByte handles a byte in ground with no held bytes.
func (f *TermFilter) groundByte(b byte, out []byte) []byte {
	switch {
	case b == 0x1B:
		f.state = stESC
	case b >= 0x20 && b <= 0x7E, b >= 0x07 && b <= 0x0D:
		// Printable_ASCII, and the Allowed_C0 bytes BEL BS TAB LF VT FF CR.
		out = append(out, b)
	case b >= 0x80:
		if !utf8.FullRune([]byte{b}) {
			f.held[0] = b
			f.nheld = 1
		}
		// else b is a byte that no valid encoding contains: dropped
	}
	// Every other byte of 0x00 to 0x1F, and DEL, is dropped.
	return out
}

// privateModes are the Allowed_Private_Modes as exact decimal text.
var privateModes = [...]string{
	"1", "7", "12", "25", "47", "1000", "1002", "1003", "1004", "1006", "1047", "1048", "1049", "2004", "2026", "2027",
}

// csiAllowed reports whether the CSI sequence "ESC [ body final" may reach the terminal (Requirement 14 criteria 5 to 9).
// body holds the bytes between "ESC [" and final: parameter bytes (0x30 to 0x3F) and then intermediate bytes (0x20 to
// 0x2F). A sequence is allowed when it has:
//
//   - no intermediate byte, no Private_Marker (< = > ?) and a final byte in @ A-M P X Z \ a d e f m r s u, with any parameters;
//   - no intermediate byte, no Private_Marker, the final byte S or T, and at most 6 parameter bytes, none of them ; or :;
//   - no intermediate byte, no Private_Marker, the final byte b, and at most 4 parameter bytes;
//   - a body of zero or more digits and then one space, and the final byte q;
//   - a body of ? and then items separated by ;, and the final byte h or l, where each item is exactly the decimal text of
//     one Allowed_Private_Mode.
//
// No parameter value of an allowed final is treated specially, CSI 3 J included, and the final byte \ stays as the
// requirements write it. Anything else is not allowed.
func csiAllowed(body []byte, final byte) bool {
	switch final {
	case 'q':
		return isDigitsThenSpace(body)
	case 'h', 'l':
		return isPrivateModeList(body)
	}
	if !isPlainParams(body) {
		return false
	}
	switch final {
	case 'S', 'T':
		return len(body) <= 6 && !containsAny(body, ";:")
	case 'b':
		return len(body) <= 4
	case '@', 'P', 'X', 'Z', '\\', 'a', 'd', 'e', 'f', 'm', 'r', 's', 'u':
		return true
	}
	return final >= 'A' && final <= 'M'
}

// isPlainParams reports whether every byte of body is a parameter byte (0x30 to 0x3F) other than a Private_Marker.
func isPlainParams(body []byte) bool {
	for _, c := range body {
		if c < 0x30 || c > 0x3B {
			return false
		}
	}
	return true
}

// containsAny reports whether body holds one of the bytes of set.
func containsAny(body []byte, set string) bool {
	for _, c := range body {
		for i := 0; i < len(set); i++ {
			if c == set[i] {
				return true
			}
		}
	}
	return false
}

// isDigitsThenSpace reports whether body is zero or more decimal digits and then one SP.
func isDigitsThenSpace(body []byte) bool {
	if len(body) == 0 || body[len(body)-1] != ' ' {
		return false
	}
	for _, c := range body[:len(body)-1] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isPrivateModeList reports whether body is ? and then one or more items separated by ;, each exactly the decimal text of
// an Allowed_Private_Mode. The items are compared as text, so a sign, a leading zero or an empty item never matches.
func isPrivateModeList(body []byte) bool {
	if len(body) < 2 || body[0] != '?' {
		return false
	}
	rest := body[1:]
	for {
		end := 0
		for end < len(rest) && rest[end] != ';' {
			end++
		}
		if !isPrivateMode(rest[:end]) {
			return false
		}
		if end == len(rest) {
			return true
		}
		rest = rest[end+1:]
	}
}

// isPrivateMode reports whether item is exactly the text of one Allowed_Private_Mode.
func isPrivateMode(item []byte) bool {
	for _, m := range privateModes {
		if string(item) == m {
			return true
		}
	}
	return false
}
