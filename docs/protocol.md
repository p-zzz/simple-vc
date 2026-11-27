# Voice chat protocol, version 1 (draft)

A small voice chat protocol over UDP. One server, many clients, voice relayed between clients that are in the same room.

This is a draft. Anything marked **TBD** is not decided yet.

## 1. Basics

- Transport: UDP only. Default server port: **24682**.
- One UDP datagram is one packet. A datagram is never longer than **1200 bytes**. Longer datagrams are dropped.
- All multi-byte numbers are big-endian.
- Fields are written one by one into the buffer.
- Audio: Opus, 48 kHz, mono, **20 ms** frames, one frame per voice packet.

## 2. Words used here

| Word | Meaning |
|---|---|
| client | the voice app a person runs |
| server | the relay everyone connects to |
| room | a numbered group. Voice only goes to clients in the same room |
| id | a u16 the server gives each connected client. `0` is never used |
| link | the connection between the server and one client, one direction at a time |
| counter | a u64 that goes up by one for every packet sent on a link, never repeated |
| frame_seq | a u16 the speaker puts on each audio frame, so listeners can put frames in order |

## 3. Two kinds of packets

The first byte of every packet is the **type**.

- Types **below 16** are *handshake* packets. They are not encrypted. They are used only to connect (section 7).
- Types **16 and above** are *session* packets. They are always encrypted and authenticated. This includes pings and leaving.

| Type | Name | Kind | Direction |
|---|---|---|---|
| 0x01 | HELLO | handshake | client to server |
| 0x02 | CHALLENGE | handshake | server to client |
| 0x03 | WELCOME | handshake | server to client |
| 0x04 | REJECT | handshake | server to client |
| 0x10 | VOICE | session | both |
| 0x11 | PING | session | client to server |
| 0x12 | PONG | session | server to client |
| 0x13 | BYE | session | client to server |
| 0x14 | ROSTER | session | server to client |

Unknown types are dropped without a reply.

## 4. Session packet layout

Every session packet looks like this:

```
byte  0        type
bytes 1-2      id        (u16)
bytes 3-10     counter   (u64)
bytes 11..end  ciphertext, followed by a 16-byte authentication tag
```

The first 11 bytes (the header) are readable by anyone but cannot be changed without the packet being rejected. Everything after them is encrypted. The payloads in section 5 describe what is inside the ciphertext.

What `id` means:

- Client to server: the id of the client sending the packet. The server uses it to find the right key, so a client whose address or port changes in the middle of a call keeps working as long as its packets decrypt.
- Server to client: for VOICE, the id of the client who is speaking. For every other type, `0`.

Per-packet overhead is 27 bytes (11 header + 16 tag), plus 3 more inside a VOICE packet.

## 5. Session packet payloads

These are the bytes inside the ciphertext.

### VOICE (0x10)

| Field | Size | Meaning |
|---|---|---|
| frame_seq | u16 | goes up by one per frame from this speaker, wraps from 65535 to 0 |
| flags | u8 | bit 0 (`0x01`) = END, the last frame of this talk. Bits 1 to 7 are reserved: senders write 0, receivers ignore them |
| opus | rest of the packet | one Opus frame. May be empty if END is set |

- Client to server: the speaker's own audio.
- Server to client: the server forwards the frame to every other client in the same room. **Never back to the sender.** `frame_seq` and `flags` are copied unchanged. Each forwarded packet has the recipient's own counter and is encrypted with the recipient's key. The header `id` is the speaker's id.
- `frame_seq` ordering must be wrap-aware. A frame is "newer" if it is less than half the range (32768) ahead of the current one.
- END tells the listener to stop waiting for frames and flush its buffer, instead of playing concealment for a speaker who simply stopped.

### PING (0x11)

| Field | Size | Meaning |
|---|---|---|
| token | u32 | any number the client picks. Echoed back untouched |
| room | u8 | the room this client is in |

PING is the heartbeat and the way to say where you are. There is no separate "join" packet. This is the *soft state* idea: the client repeats its state regularly, so a lost packet fixes itself on the next one.

- The client sends PING every **2 seconds**, and immediately when it changes room.
- On a valid PING the server records the client's room and the time, and answers with PONG.
- If `room` is not a room the server has, the server keeps the old room.

### PONG (0x12)

| Field | Size | Meaning |
|---|---|---|
| token | u32 | the token from the PING |

The client uses it to measure round-trip time and to know the server is still there.

### BYE (0x13)

Empty. The ciphertext is just the 16-byte tag. The server removes the client straight away. If BYE is lost, the timeout in section 8 removes the client anyway.

### ROSTER (0x14)

Who is connected. The server sends it to a client when something changes and also every **5 seconds**.

| Field | Size | Meaning |
|---|---|---|
| count | u8 | number of entries |
| entries | count times: | |
| - id | u16 | |
| - room | u8 | |
| - name_len | u8 | at most 32 |
| - name | name_len bytes | UTF-8 |

Limits so it always fits in one packet: at most **32 clients** and names of at most 32 bytes.

## 6. Encryption

Status: proposed, to be confirmed in the Encryption phase.

- Algorithm: ChaCha20-Poly1305 (the IETF version: 12-byte nonce, 16-byte tag).
- Nonce: 4 zero bytes followed by the 8-byte counter, big-endian.
- Authenticated but not encrypted data: the 11-byte header.
- **Separate keys for each direction** on a link (client to server, server to client). The server therefore never encrypts and decrypts with the same key, and a counter value is never used twice under one key.
- The server holds one pair of keys per client. It decrypts each incoming packet, then encrypts it again for each recipient with that recipient's key and the server's own counter for that recipient. The server can therefore read the audio. This is the same model as Mumble and TeamSpeak.
- Replay protection: the receiver remembers the highest counter it has accepted and a window of the previous **64**. A packet is dropped if its counter is older than the window, or has been seen. The window is updated only after the packet has been successfully decrypted.
- A packet that fails authentication is dropped silently, with no reply.

## 7. Connecting (handshake)

**TBD.** Byte layouts for HELLO, CHALLENGE, WELCOME and REJECT are not decided. What they must achieve:

1. The client sends its protocol version (a u8, `1` for this document) and proves it is allowed in (a key per client).
2. The server checks that the client really can receive packets at the address it claims, before it allocates anything.
3. HELLO is padded to a minimum size, and the server's replies to an unverified address are never larger than the HELLO.
4. Both sides end up with two directional keys.
5. The server gives the client its **id**, and this policy:
   - maximum Opus bitrate in bits per second (the client chooses its own bitrate below this; Opus frames describe themselves, so nothing else needs agreeing)
   - maximum clients and number of rooms
6. A different protocol version is answered with REJECT and a reason code.

## 8. Timing and limits

| What | Value |
|---|---|
| client PING interval | 2 s |
| ROSTER interval | 5 s |
| server drops a client after no valid packet for | 10 s |
| client treats the server as gone after nothing received for | 10 s |
| largest datagram | 1200 bytes |
| replay window | 64 packets |
| largest roster | 32 clients, names up to 32 bytes |

A well-behaved client sends no more than about 50 VOICE packets per second. Clients that send far more can be rate-limited by the server.

## 9. Example

A VOICE packet from the client with id 3, sending its 420th packet on that link (`0x1A4`):

```
10                       type VOICE
00 03                    id = 3
00 00 00 00 00 00 01 A4  counter = 420
...                      ciphertext + 16-byte tag
```

Inside the ciphertext, frame_seq 7, no flags, then the Opus bytes:

```
00 07   00   <opus frame>
```

## 10. Not decided yet

- The handshake byte layouts and how keys are agreed.
- Encryption algorithm. It must be an algorithm both libsodium (client) and Go's `x/crypto` (server) provide.
- The minimum HELLO size.
- The REJECT reason codes.
