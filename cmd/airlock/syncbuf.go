package main

import "sync"

const defaultConsoleMaxBytes = 64 << 10

// syncBuf is a thread-safe byte buffer retaining at most max trailing bytes (0 = unbounded).
type syncBuf struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newSyncBuf(max int) *syncBuf {
	return &syncBuf{max: max}
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max > 0 && len(p) >= b.max {
		b.buf = append(b.buf[:0], p[len(p)-b.max:]...)
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	if b.max > 0 && len(b.buf) > b.max {
		drop := len(b.buf) - b.max
		copy(b.buf, b.buf[drop:])
		b.buf = b.buf[:b.max]
	}
	return len(p), nil
}

func (b *syncBuf) Tail(n int) []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n <= 0 || n >= len(b.buf) {
		out := make([]byte, len(b.buf))
		copy(out, b.buf)
		return out
	}
	start := len(b.buf) - n
	out := make([]byte, n)
	copy(out, b.buf[start:])
	return out
}
