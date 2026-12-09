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
| id | a u16 the server gives each connected client. `0` is never given to a client: in a header it means the server |
| link | the connection between the server and one client, one direction at a time |
| counter | a u64 that goes up by one for every packet sent on a link, never repeated |
| frame_seq | a u16 the speaker puts on each audio frame, so listeners can put frames in order |

## 3. Two kinds of packets

The first byte of every packet is the **type**.

- Types **below 16** are *handshake* packets. They are used only to connect (section 7). HELLO, CHALLENGE and REJECT are plain. CONNECT, ACCEPT and FINISH carry Noise messages, which protect themselves.
- Types **16 and above** are *session* packets. They are always encrypted and authenticated. This includes pings, leaving, and the WELCOME that ends the handshake.

| Type | Name | Kind | Direction |
|---|---|---|---|
| 0x01 | HELLO | handshake | client to server |
| 0x02 | CHALLENGE | handshake | server to client |
| 0x03 | reserved | | was WELCOME in an earlier draft, never reused |
| 0x04 | REJECT | handshake | server to client |
| 0x05 | CONNECT | handshake | client to server |
| 0x06 | ACCEPT | handshake | server to client |
| 0x07 | FINISH | handshake | client to server |
| 0x10 | VOICE | session | both |
| 0x11 | PING | session | client to server |
| 0x12 | PONG | session | server to client |
| 0x13 | BYE | session | client to server |
| 0x14 | ROSTER | session | server to client |
| 0x15 | WELCOME | session | server to client |

Unknown types are dropped without a reply. So is a packet of a known type that may not travel in that direction, for example a PONG sent by a client.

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
- If `room` is not a room the server has (rooms are numbered 0 to `rooms` minus 1, see WELCOME), the server keeps the old room and **still answers with PONG**. PONG is also how the client knows the server is there, so a bad room number must not silence it.

### PONG (0x12)

| Field | Size | Meaning |
|---|---|---|
| token | u32 | the token from the PING |

The client uses it to measure round-trip time and to know the server is still there.

### BYE (0x13)

Empty. The ciphertext is just the 16-byte tag. Like every session packet it is authenticated, so nobody else can remove a client by sending a BYE for it. The server removes the client straight away. If BYE is lost, the timeout in section 8 removes the client anyway.

### ROSTER (0x14)

Who is connected. The server sends it to **every connected client, whatever its room**, when something changes (a client joins, leaves, times out or changes room, so also right after a WELCOME) and also every **5 seconds**.

| Field | Size | Meaning |
|---|---|---|
| count | u8 | number of entries |
| entries | count times: | |
| - id | u16 | |
| - room | u8 | |
| - name_len | u8 | at most 32 |
| - name | name_len bytes | UTF-8 |

Limits so it always fits in one packet: at most **32 clients** and names of at most 32 bytes.

### WELCOME (0x15)

Sent once, by the server, as the last step of the handshake. Its fields are in section 7.5.

## 6. Encryption

Status: implemented and tested on the Go side (server). Nonce format and key order confirmed against flynn/noise. Still to check on the C++ side: reading the handshake hash and raw keys, and byte-identical output (see section 10).

### 6.1 Algorithm and keys

- Algorithm: ChaCha20-Poly1305 (the IETF version: 12-byte nonce, 16-byte tag). After the handshake, call it directly (Seal and Open), not through Noise's cipher state.
- The two keys come from Noise's Split at the end of the handshake (section 7), and are new for every connection. State 1 is **client to server**. State 2 is **server to client**. Each key is used in one direction only, so a counter value is never used twice under one key.

### 6.2 Packet layout

```
header (11 bytes)  |  ciphertext (same length as the plaintext)  |  tag (16 bytes)
```

- The header is `type (1) | id (2) | counter (8)`, as in section 4. It is sent in clear, but it is **authenticated**: it is the associated data of every packet, so changing the type, id or counter makes the packet fail.
- The plaintext is the payload from section 5. Its maximum is 1200 − 11 − 16 = **1173 bytes**.
- The smallest valid session packet is 27 bytes (an empty payload). Anything shorter is dropped.

### 6.3 Counter and nonce

- Each sender keeps **one counter per key**. It starts at **0** for each new key and goes up by exactly one for every session packet sent, whatever its type. Counters are never reused and never wrap. If a counter would reach its maximum (2^64 − 1), the session ends and the client reconnects.
- Starting again at 0 is safe only because every handshake gives new keys. Counters must never restart under an old key.
- The counter is carried in the header **big-endian**, like every number in this protocol. The **nonce** is 4 zero bytes followed by the counter as 8 bytes **little-endian**:

```
nonce = 00 00 00 00 | counter (u64, little-endian)
```

  The receiver reads the counter from the header as a number and writes that number into the nonce. The header bytes are not copied into the nonce as they are.

### 6.4 The server and its clients

- The server holds one pair of keys per client. It decrypts each incoming packet and then encrypts it again for each recipient, with that recipient's key and the server's own counter for that recipient. These counters are independent of the speaker's counter, and the same counter covers everything the server sends to that client.
- The server can therefore read the audio.
- Header `id`: from a client it is the client's own id. From the server it is the speaker's id for VOICE and 0 for every other packet.

### 6.5 Replay protection

- The receiver keeps, per key, the highest counter it has accepted and a window of the previous **64**.
- Before any packet has been accepted, nothing has been seen, so counter 0 is valid. (Do not initialise "highest" to 0 for this: that would reject the first packet.)
- A packet is dropped if its counter is older than the window, or has been seen already.
- The window is updated **only after** the packet has been successfully decrypted.

### 6.6 Order of checks on receive

1. The type is at least 0x10 and the datagram is at least 27 bytes. Otherwise drop.
2. Find the client by `id`. Unknown id: drop.
3. Optional cheap check of the counter against the window, to drop obvious replays before decrypting.
4. Decrypt with the header as associated data. Authentication failure: drop silently.
5. Only now update the replay window, and then the client's address if it has changed (section 7.7).
6. The type must be one a client may send (VOICE, PING or BYE). The server drops any other.

## 7. Connecting (handshake)

### 7.1 What it has to do

1. Let only enrolled friends in, and let a friend enroll the first time with the server password.
2. Let the client check that it is talking to the real server, even on the very first connection.
3. Make sure the sender of a handshake can really receive packets at the address it claims, before the server allocates anything. This stops forged source addresses from using the server against someone else.
4. End with two fresh keys, one per direction, different on every connection (this gives forward secrecy: a stolen key cannot decrypt past calls).
5. Give the client its id and the server's policy.

### 7.2 Building blocks

- **Noise**, pattern **XX**, named `Noise_XX_25519_ChaChaPoly_BLAKE2b`. Both sides have a long-term key pair (X25519) and also make a fresh one for each connection. XX sends the long-term public keys *encrypted*.
- **Prologue** (mixed into the handshake so both sides must agree): the ASCII bytes `svc-voice-1`.
- **Password key** `K_pw` (32 bytes) = Argon2id(password, salt, t = 2, m = 64 MiB, p = 1). The salt is 16 random bytes made once by the server and sent to the client in CHALLENGE. These parameters are constants of protocol version 1. The server computes `K_pw` once at start-up. The client computes it only when enrolling. An empty password is allowed: it just means everybody knows it.
- **Proofs**: keyed BLAKE2b with a 32-byte output, `proof = BLAKE2b-256(key = K_pw, label || h)`, where `h` is a Noise handshake hash (7.6).

### 7.3 What each side keeps

- **Server**: its long-term key pair; the password salt; the list of enrolled clients (public key, name, banned or not); the enrollment on/off switch. Per client while connected: the two session keys, counters, the replay window.
- **Client**, per server: its own long-term key pair (made on first use, never leaves the machine), the server's long-term public key (pinned after the first successful enrollment), the server address, the chosen display name.

### 7.4 The flow

```
client                                         server
  |-- HELLO (padded) ------------------------->|   nothing stored
  |<-------------------------- CHALLENGE ------|   cookie + password salt
  |-- CONNECT (cookie, Noise msg 1) ---------->|   cookie checked, then state stored
  |<------------------------ ACCEPT -----------|   Noise msg 2
  |-- FINISH (Noise msg 3 + mode, name, proof)->|   server decides: let in, or REJECT
  |<-------------------------- WELCOME -------|   first session packet, encrypted
  |==== VOICE / PING / ... (session packets) ==|
```

A client that is already enrolled uses the same flow with `mode = 0` and no password.

### 7.5 Packet layouts

Handshake packets (types below 16) are single datagrams. All numbers are big-endian. Parse errors of any handshake packet are dropped silently, with no reply. (The one exception is a FINISH whose Noise message decrypts but whose payload cannot be read: see 7.7.)

**HELLO (0x01), client to server**

| Bytes | Field |
|---|---|
| 0 | type = 0x01 |
| 1 | version (u8, `1`) |
| 2 to end | padding (zeros) |

The whole datagram must be **at least 128 bytes**. Shorter ones are dropped. A HELLO with an unknown version gets REJECT(bad_version).

**CHALLENGE (0x02), server to client**

| Bytes | Field |
|---|---|
| 0 | type = 0x02 |
| 1 | cookie_len (u8) |
| 2.. | cookie (cookie_len bytes, opaque to the client) |
| next 16 | password salt |

Always shorter than 128 bytes, so an unverified address never gets more back than it sent.

**CONNECT (0x05), client to server**

| Bytes | Field |
|---|---|
| 0 | type = 0x05 |
| 1 | cookie_len (u8) |
| 2.. | cookie (copied from CHALLENGE) |
| next 32 | Noise message 1 (the client's fresh public key) |

**ACCEPT (0x06), server to client**

| Bytes | Field |
|---|---|
| 0 | type = 0x06 |
| 1 to 96 | Noise message 2 (96 bytes) |

**FINISH (0x07), client to server**

| Bytes | Field |
|---|---|
| 0 | type = 0x07 |
| 1.. | Noise message 3 (the client's long-term key, encrypted, and the payload below, encrypted) |

Payload of Noise message 3, before it is encrypted:

| Field | Size | Meaning |
|---|---|---|
| mode | u8 | `0` = connect (already enrolled), `1` = enroll |
| name_len | u8 | 0 when mode is 0. When enrolling, 1 to 32 |
| name | name_len bytes | UTF-8, the display name the roster will show |
| proof | 32 bytes | only when mode is 1: the client's password proof |

**WELCOME (0x15), server to client.** This is a **session packet** (section 4 layout), sent with the new server-to-client key, counter 0, header `id` 0.

| Field | Size | Meaning |
|---|---|---|
| id | u16 | the client's id for this connection |
| max_bitrate | u32 | maximum Opus bitrate, bits per second |
| max_clients | u8 | |
| rooms | u8 | rooms are numbered 0 to rooms minus 1 |
| proof | 32 bytes | only if the client enrolled: the server's password proof |

**REJECT (0x04), server to client**

| Bytes | Field |
|---|---|
| 0 | type = 0x04 |
| 1 | reason (u8) |

| Reason | Name | Meaning |
|---|---|---|
| 0x01 | bad_version | version not supported |
| 0x02 | server_full | |
| 0x03 | not_enrolled | this key is not on the list. The client should offer to enroll |
| 0x04 | banned | |
| 0x05 | enrollment_closed | |
| 0x06 | bad_password | |
| 0x07 | bad_name | invalid (empty, longer than 32 bytes, not UTF-8, a control character, or a space at either end) or already taken (compared ignoring upper and lower case) |
| 0x08 | too_many_attempts | rate limit, try later |
| 0x09 | try_again | the server lost this handshake, or could not read the client's FINISH. Start again from HELLO |

REJECT is not authenticated, so anyone who can forge the server's address can send one. It can only stop a connection attempt, never anything after WELCOME.

### 7.6 Cookie, proofs and keys

**Cookie.** The server makes it from the client's address, so it needs no memory of the client. Suggested construction: `time (u32, seconds) || first 16 bytes of keyed BLAKE2b(server cookie secret, client IP (16 bytes) || client port (u16) || time)`, 20 bytes in all. The cookie secret is random at every server start. A cookie is valid for **30 seconds**. A CONNECT with a bad or old cookie is answered with a new CHALLENGE. The client treats the cookie as opaque, so the server can change the construction later.

**Server proof and client proof.** Only used when `mode = 1`.

- Client proof, inside Noise message 3: `BLAKE2b-256(key = K_pw, "client" || h2)`, where `h2` is the Noise handshake hash after message 2 (both sides know it at that point).
- Server proof, inside WELCOME: `BLAKE2b-256(key = K_pw, "server" || h3)`, where `h3` is the handshake hash after message 3.

Using the handshake hash ties each proof to this one handshake, so a proof cannot be moved into another one. The server proof is what tells a first-time client that it reached the real server. If it does not match, the client stops and stores nothing.

**Session keys.** Noise's final step (`Split`) gives two 32-byte keys. State 1 is for client to server, state 2 for server to client (checked in the Go spike). They are the keys of section 6, and section 6 says how packets are built from them. Every connection has new keys, so the counters of section 6 start again at 0 each time.

### 7.7 What the server does

On **CONNECT** (cookie valid): runs Noise message 1, answers with ACCEPT, and keeps the state for **10 seconds**. At most 128 handshakes at once, and at most 4 per source IP. The server saves its last reply, so if the client repeats a message it gets the same reply again.

On **FINISH**: a FINISH shorter than 67 bytes (type 1 + client key 48 + smallest payload 2 + tag 16) is dropped. Otherwise the server runs Noise message 3, which gives the client's long-term public key. All checks are made before anything is changed, so a client that is rejected is never added to the list. In this order:

- If Noise message 3 does not decrypt, the packet is dropped silently and the handshake in progress is deleted (the client starts again from HELLO). If it decrypts but the payload cannot be read, the server answers REJECT(bad_name) for a bad name and REJECT(try_again) for anything else (wrong length, unknown mode).
- `mode = 0`: the key must be on the list. Not found is REJECT(not_enrolled). Banned is REJECT(banned).
- `mode = 1` and the key is **not** on the list: enrollment must be on (else REJECT(enrollment_closed)). The proof must match (compare in constant time, else REJECT(bad_password)). The name must be valid (1 to 32 bytes of UTF-8, no control characters, no space at either end) and not used by anyone else, ignoring upper and lower case (else REJECT(bad_name)). Only then are the key and name added to the list.
- `mode = 1` and the key is **already** on the list: treated as a normal connect. Banned is REJECT(banned). Otherwise the name and proof in the message are not checked and the list does not change, so it still works when enrollment has been closed since. The WELCOME still carries the server proof, because the client sent a password proof and is waiting for the server's.
- Then: if the server is full, REJECT(server_full). A key that is already connected does not count against the limit, because its old session is about to be replaced.
- If the same key is already connected, the **old session is dropped and replaced** (the friend reconnected from a new network). The server picks the smallest free id, makes the session keys and sends WELCOME, and the roster changes, so every client gets a new ROSTER.

After sending WELCOME, the server keeps the finished handshake for **10 more seconds**, only to answer a repeated FINISH (the client did not get the WELCOME) with **the same WELCOME bytes** again. It does not build a new packet: same bytes, same counter 0, so no nonce is ever used for two different messages.

The name shown in the roster is the one stored on the server, so you can rename a friend by editing the list.

**Rate limit.** Failed password proofs: at most about 5 per source IP per minute. After that the server stays silent for that address until the minute is over. (Online guessing is limited only by this, so it is not optional.)

**After the handshake, the server looks clients up by id** (section 4), not by address. If a packet with a known id decrypts correctly from a new address, the server updates the client's address. Never update it before the packet has been authenticated.

### 7.8 What the client does

- Resend HELLO, CONNECT and FINISH if no reply comes within 1 second, up to 5 times. After that, give up and report it.
- On a CHALLENGE, always use the newest cookie.
- Enrolling (first time on this server): needs the password. Compute `K_pw`, send `mode = 1`. **Check the server proof in WELCOME** before trusting anything. Only then pin the server's long-term key and save the client's own.
- Connecting (already enrolled): send `mode = 0`. After message 2, compare the server's long-term key with the pinned one. **If they differ, stop and tell the user the server's identity has changed.** Do not connect automatically.
- **If nothing comes back for 10 seconds** (no PONG, no ROSTER, no VOICE) after WELCOME, the connection is lost. This also happens when the server restarts and no longer knows the client: it silently drops packets with an unknown id and sends nothing. The client then starts again from HELLO. It does a full new handshake with new keys, and never continues with the old keys or counters.
- Send no session packets before WELCOME. The first counter in each direction is 0, so WELCOME uses the server's 0 and the client's first packet uses its own 0.

### 7.9 What this protects, and what it does not

Protects against: anyone who is not enrolled; an impostor server on first connect (it cannot make the server proof); recorded calls being decrypted after a key is stolen; replays; forged source addresses; the server being used for amplification.

Does not protect against:

- **A weak password.** Someone pretending to be the server during a friend's first connect can try password guesses offline against the client's proof. Argon2id makes each guess expensive, but a short password still falls. This is why enrollment can be switched off.
- **Banning by key only.** A banned person who still knows the password can enroll again with a new key while enrollment is open. To keep someone out, change the password or close enrollment.
- The server reading audio (it is not end-to-end encrypted), traffic timing and sizes, and malware on a client's PC.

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
| smallest HELLO | 128 bytes |
| cookie valid for | 30 s |
| server keeps a handshake in progress for | 10 s |
| server keeps a finished handshake (to repeat its WELCOME) for | 10 s |
| client resends HELLO, CONNECT or FINISH after no reply for | 1 s, up to 5 times |
| handshakes in progress | at most 128, at most 4 per source IP |
| failed password proofs | about 5 per source IP per minute |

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

## 10. Still open

- **The C++ side of the crypto.** The client's Noise library must give out the handshake hash (after messages 2 and 3), the peer's long-term key and the raw keys from `Split`, and must produce byte-identical messages to the Go side. Needs to be tested against the official Noise test vectors first, then against own vectors for the proofs, the cookie and each packet in section 7.5.
- **The Argon2id cost.** t = 2, m = 64 MiB, p = 1 is a first guess and is a constant of protocol version 1. To be measured on a slow client PC before freezing.
- **Rate limiting of VOICE.** The how is not decided yet.
