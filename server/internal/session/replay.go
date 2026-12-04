package session

import "errors"

var ErrReplay = errors.New("error replay")

type ReplayWindow struct {
	highest uint64
	bitmap  uint64
	seen    bool
}

func (w *ReplayWindow) Check(counter uint64) bool {
	if !w.seen {
		return true // nothing yet, anything is fine
	}
	if counter > w.highest {
		return true // new highest
	}
	offset := w.highest - counter
	if offset >= 64 {
		return false // too old
	}
	return w.bitmap&(uint64(1)<<offset) == 0 //true only if not seen yet
}

func (w *ReplayWindow) Accept(counter uint64) {
	if !w.Check(counter) {
		return
	}
	switch {
	case !w.seen:
		w.bitmap = 1
		w.highest = counter
		w.seen = true
	case counter > w.highest:
		d := counter - w.highest
		if d >= 64 {
			w.bitmap = 0
		} else {
			w.bitmap <<= d
		}
		w.bitmap |= 1
		w.highest = counter
	default: // counter <= highest and new from Check
		w.bitmap |= uint64(1) << (w.highest - counter)
	}
}
