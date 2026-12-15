package exec

import "sync"

const maxCaptureBytes = 16 * 1024

// boundedBuffer streams the last max bytes in chronological order. Once
// allocated the backing array never grows, even for a single oversized write.
type boundedBuffer struct {
	mu   sync.Mutex
	max  int
	data []byte
	next int
	size int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if n == 0 || b.max <= 0 {
		return n, nil
	}
	if b.data == nil {
		b.data = make([]byte, b.max)
	}
	if n >= b.max {
		copy(b.data, p[n-b.max:])
		b.next, b.size = 0, b.max
		return n, nil
	}
	written := copy(b.data[b.next:], p)
	copy(b.data, p[written:])
	b.next = (b.next + n) % b.max
	b.size = min(b.max, b.size+n)
	return n, nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.size < b.max || b.next == 0 {
		return string(b.data[:b.size])
	}
	return string(b.data[b.next:]) + string(b.data[:b.next])
}
