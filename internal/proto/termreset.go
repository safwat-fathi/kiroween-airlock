package proto

// TermReset puts back the terminal modes that a guest could have changed through the sequences that TermFilter lets pass,
// and nothing else. cmd/airlock writes it on every exit path of a run that had a tty. It is a string constant, so no
// importing code can change it. It holds, in this order:
//
//   - for each of the 16 Allowed_Private_Modes in the order 1 7 12 25 47 1000 1002 1003 1004 1006 1047 1048 1049 2004 2026
//     2027, one "ESC [ ? <mode> h" for modes 7 and 25 (autowrap and cursor visible are on by default) or one
//     "ESC [ ? <mode> l" for the other 14;
//   - "ESC [ 0 m" (reset the character attributes), "ESC [ 0 SP q" (the default cursor style) and "ESC >" (numeric keypad).
//
// It has no "CSI r": a bare CSI r also moves the cursor to the home position on most terminals, which would overwrite the
// user's screen. cmd/airlock restores the scroll region itself, with a separate write.
//
// A new TermFilter returns exactly TermReset when given it, in one chunk or one byte at a time.
const TermReset = "" +
	"\x1b[?1l" +
	"\x1b[?7h" +
	"\x1b[?12l" +
	"\x1b[?25h" +
	"\x1b[?47l" +
	"\x1b[?1000l" +
	"\x1b[?1002l" +
	"\x1b[?1003l" +
	"\x1b[?1004l" +
	"\x1b[?1006l" +
	"\x1b[?1047l" +
	"\x1b[?1048l" +
	"\x1b[?1049l" +
	"\x1b[?2004l" +
	"\x1b[?2026l" +
	"\x1b[?2027l" +
	"\x1b[0m" +
	"\x1b[0 q" +
	"\x1b>"
