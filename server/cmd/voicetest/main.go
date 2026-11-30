// voicetest: throwaway tool that checks the VOICE relay.
//
//	go run ./cmd/voicetest
//
// Three clients (three sockets = three source addresses):
//
//	A and B join room 3, C joins room 5.
//	A sends one VOICE packet.
//
// Assumes a fresh server, so that A (the first to join) gets id 1. Restart the
// server, or wait 10 s for old clients to time out, before running.

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"time"
)

const (
	typeVoice = 0x10
	typePing  = 0x11
	headerLen = 11 // type(1) + id(2) + counter(8)
	tagLen    = 16 // dummy for now

	wantSpeakerID = 1
)

var voicePayload = []byte{0x12, 0x34, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}

type packet struct {
	typ     byte
	id      uint16
	counter uint64
	payload []byte
}

type peer struct {
	name    string
	conn    net.Conn
	counter uint64
}

func newPeer(name string) *peer {
	conn, err := net.Dial("udp", "127.0.0.1:24682")
	if err != nil {
		log.Fatal(err)
	}
	return &peer{name: name, conn: conn}
}

// send builds header + payload + dummy tag and writes it.
func (p *peer) send(typ byte, payload []byte) {
	pkt := make([]byte, headerLen, headerLen+len(payload)+tagLen)
	pkt[0] = typ
	binary.BigEndian.PutUint16(pkt[1:3], 0)
	binary.BigEndian.PutUint64(pkt[3:11], p.counter)
	p.counter++
	pkt = append(pkt, payload...)
	pkt = append(pkt, make([]byte, tagLen)...)
	if _, err := p.conn.Write(pkt); err != nil {
		log.Fatal(err)
	}
}

func (p *peer) ping(room byte) {
	payload := make([]byte, 5)
	binary.BigEndian.PutUint32(payload[0:4], 0xAABBCCDD) // token
	payload[4] = room
	p.send(typePing, payload)
}

// drain reads every packet that arrives until `wait` passes with silence.
func (p *peer) drain(wait time.Duration) []packet {
	var out []packet
	buf := make([]byte, 1500)
	for {
		p.conn.SetReadDeadline(time.Now().Add(wait))
		n, err := p.conn.Read(buf)
		if err != nil {
			return out
		}
		if n < headerLen+tagLen {
			continue
		}
		out = append(out, packet{
			typ:     buf[0],
			id:      binary.BigEndian.Uint16(buf[1:3]),
			counter: binary.BigEndian.Uint64(buf[3:11]),
			payload: append([]byte(nil), buf[headerLen:n-tagLen]...),
		})
	}
}

func voiceOnly(pp []packet) []packet {
	var out []packet
	for _, p := range pp {
		if p.typ == typeVoice {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	a, b, c := newPeer("A"), newPeer("B"), newPeer("C")

	// Join: A and B in room 3, C in room 5. hands out ids 1, 2, 3
	a.ping(3)
	time.Sleep(100 * time.Millisecond)
	b.ping(3)
	time.Sleep(100 * time.Millisecond)
	c.ping(5)
	time.Sleep(100 * time.Millisecond)

	// Throw away the PONGs and rosters.
	for _, p := range []*peer{a, b, c} {
		p.drain(300 * time.Millisecond)
	}

	fmt.Printf("A sends VOICE payload %X\n", voicePayload)
	a.send(typeVoice, voicePayload)

	gotA := voiceOnly(a.drain(300 * time.Millisecond))
	gotB := voiceOnly(b.drain(300 * time.Millisecond))
	gotC := voiceOnly(c.drain(300 * time.Millisecond))

	for _, r := range []struct {
		name string
		got  []packet
	}{{"A", gotA}, {"B", gotB}, {"C", gotC}} {
		for _, p := range r.got {
			fmt.Printf("%s got VOICE: id=%d counter=%d payload=%X\n", r.name, p.id, p.counter, p.payload)
		}
	}

	ok := true
	check := func(cond bool, msg string) {
		if cond {
			fmt.Println("PASS:", msg)
		} else {
			fmt.Println("FAIL:", msg)
			ok = false
		}
	}

	check(len(gotB) == 1, "B (same room) got exactly one VOICE packet")
	if len(gotB) == 1 {
		check(gotB[0].id == wantSpeakerID, fmt.Sprintf("B's copy carries the speaker's id (%d)", wantSpeakerID))
		check(bytes.Equal(gotB[0].payload, voicePayload), "B's payload is unchanged")
	}
	check(len(gotA) == 0, "A (the speaker) hears no echo")
	check(len(gotC) == 0, "C (other room) hears nothing")

	if !ok {
		os.Exit(1)
	}
}
