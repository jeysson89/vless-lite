package main

// ChaCha20-Poly1305 AEAD (RFC 8439) implemented on top of the standard library
// only: the cipher is not part of crypto/*, but Shadowsocks commonly uses
// chacha20-ietf-poly1305, so a compact implementation lives here.

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math/bits"
)

type chacha20poly1305 struct {
	key [32]byte
}

func newChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("chacha20poly1305: bad key length")
	}
	c := &chacha20poly1305{}
	copy(c.key[:], key)
	return c, nil
}

func (c *chacha20poly1305) NonceSize() int { return 12 }
func (c *chacha20poly1305) Overhead() int  { return 16 }

func quarterRound(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 16)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 12)
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 8)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 7)
	return a, b, c, d
}

// chachaBlock computes one 64-byte ChaCha20 block.
func chachaBlock(key *[32]byte, counter uint32, nonce *[12]byte) [64]byte {
	var s [16]uint32
	s[0] = 0x61707865
	s[1] = 0x3320646e
	s[2] = 0x79622d32
	s[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	s[12] = counter
	for i := 0; i < 3; i++ {
		s[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	x := s
	for i := 0; i < 10; i++ {
		x[0], x[4], x[8], x[12] = quarterRound(x[0], x[4], x[8], x[12])
		x[1], x[5], x[9], x[13] = quarterRound(x[1], x[5], x[9], x[13])
		x[2], x[6], x[10], x[14] = quarterRound(x[2], x[6], x[10], x[14])
		x[3], x[7], x[11], x[15] = quarterRound(x[3], x[7], x[11], x[15])
		x[0], x[5], x[10], x[15] = quarterRound(x[0], x[5], x[10], x[15])
		x[1], x[6], x[11], x[12] = quarterRound(x[1], x[6], x[11], x[12])
		x[2], x[7], x[8], x[13] = quarterRound(x[2], x[7], x[8], x[13])
		x[3], x[4], x[9], x[14] = quarterRound(x[3], x[4], x[9], x[14])
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], x[i]+s[i])
	}
	return out
}

// chachaXOR writes src^keystream into dst (dst may alias src).
func chachaXOR(dst, src []byte, key *[32]byte, counter uint32, nonce *[12]byte) {
	var ks [64]byte
	for len(src) > 0 {
		ks = chachaBlock(key, counter, nonce)
		counter++
		n := len(src)
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ ks[i]
		}
		dst = dst[n:]
		src = src[n:]
	}
}

func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// poly1305Sum computes the 16-byte Poly1305 tag of msg under key.
func poly1305Sum(msg []byte, key *[32]byte) [16]byte {
	var (
		h0, h1, h2, h3, h4 uint32
	)
	r0 := le32(key[0:4]) & 0x3ffffff
	r1 := (le32(key[3:7]) >> 2) & 0x3ffff03
	r2 := (le32(key[6:10]) >> 4) & 0x3ffc0ff
	r3 := (le32(key[9:13]) >> 6) & 0x3f03fff
	r4 := (le32(key[12:16]) >> 8) & 0x00fffff
	s1, s2, s3, s4 := r1*5, r2*5, r3*5, r4*5

	mul := func() {
		d0 := uint64(h0)*uint64(r0) + uint64(h1)*uint64(s4) + uint64(h2)*uint64(s3) + uint64(h3)*uint64(s2) + uint64(h4)*uint64(s1)
		d1 := uint64(h0)*uint64(r1) + uint64(h1)*uint64(r0) + uint64(h2)*uint64(s4) + uint64(h3)*uint64(s3) + uint64(h4)*uint64(s2)
		d2 := uint64(h0)*uint64(r2) + uint64(h1)*uint64(r1) + uint64(h2)*uint64(r0) + uint64(h3)*uint64(s4) + uint64(h4)*uint64(s3)
		d3 := uint64(h0)*uint64(r3) + uint64(h1)*uint64(r2) + uint64(h2)*uint64(r1) + uint64(h3)*uint64(r0) + uint64(h4)*uint64(s4)
		d4 := uint64(h0)*uint64(r4) + uint64(h1)*uint64(r3) + uint64(h2)*uint64(r2) + uint64(h3)*uint64(r1) + uint64(h4)*uint64(r0)

		c := d0 >> 26
		h0 = uint32(d0) & 0x3ffffff
		d1 += c
		c = d1 >> 26
		h1 = uint32(d1) & 0x3ffffff
		d2 += c
		c = d2 >> 26
		h2 = uint32(d2) & 0x3ffffff
		d3 += c
		c = d3 >> 26
		h3 = uint32(d3) & 0x3ffffff
		d4 += c
		c = d4 >> 26
		h4 = uint32(d4) & 0x3ffffff
		h0 += uint32(c) * 5
		c = uint64(h0) >> 26
		h0 &= 0x3ffffff
		h1 += uint32(c)
	}

	for len(msg) >= 16 {
		h0 += le32(msg[0:4]) & 0x3ffffff
		h1 += (le32(msg[3:7]) >> 2) & 0x3ffffff
		h2 += (le32(msg[6:10]) >> 4) & 0x3ffffff
		h3 += (le32(msg[9:13]) >> 6) & 0x3ffffff
		h4 += (le32(msg[12:16]) >> 8) | (1 << 24)
		mul()
		msg = msg[16:]
	}
	if len(msg) > 0 {
		var buf [16]byte
		copy(buf[:], msg)
		buf[len(msg)] = 1
		h0 += le32(buf[0:4]) & 0x3ffffff
		h1 += (le32(buf[3:7]) >> 2) & 0x3ffffff
		h2 += (le32(buf[6:10]) >> 4) & 0x3ffffff
		h3 += (le32(buf[9:13]) >> 6) & 0x3ffffff
		h4 += le32(buf[12:16]) >> 8
		mul()
	}

	// Full carry.
	c := h1 >> 26
	h1 &= 0x3ffffff
	h2 += c
	c = h2 >> 26
	h2 &= 0x3ffffff
	h3 += c
	c = h3 >> 26
	h3 &= 0x3ffffff
	h4 += c
	c = h4 >> 26
	h4 &= 0x3ffffff
	h0 += c * 5
	c = h0 >> 26
	h0 &= 0x3ffffff
	h1 += c

	// h + -p
	g0 := h0 + 5
	c = g0 >> 26
	g0 &= 0x3ffffff
	g1 := h1 + c
	c = g1 >> 26
	g1 &= 0x3ffffff
	g2 := h2 + c
	c = g2 >> 26
	g2 &= 0x3ffffff
	g3 := h3 + c
	c = g3 >> 26
	g3 &= 0x3ffffff
	g4 := h4 + c - (1 << 26)

	mask := (g4 >> 31) - 1 // 0xffffffff if h >= p, else 0
	g0 &= mask
	g1 &= mask
	g2 &= mask
	g3 &= mask
	g4 &= mask
	mask = ^mask
	h0 = (h0 & mask) | g0
	h1 = (h1 & mask) | g1
	h2 = (h2 & mask) | g2
	h3 = (h3 & mask) | g3
	h4 = (h4 & mask) | g4

	// Serialize h (130 bits) into 128 bits.
	h0 = h0 | (h1 << 26)
	h1 = (h1 >> 6) | (h2 << 20)
	h2 = (h2 >> 12) | (h3 << 14)
	h3 = (h3 >> 18) | (h4 << 8)

	// tag = (h + s) mod 2^128
	f := uint64(h0) + uint64(le32(key[16:20]))
	h0 = uint32(f)
	f = uint64(h1) + uint64(le32(key[20:24])) + (f >> 32)
	h1 = uint32(f)
	f = uint64(h2) + uint64(le32(key[24:28])) + (f >> 32)
	h2 = uint32(f)
	f = uint64(h3) + uint64(le32(key[28:32])) + (f >> 32)
	h3 = uint32(f)

	var tag [16]byte
	binary.LittleEndian.PutUint32(tag[0:4], h0)
	binary.LittleEndian.PutUint32(tag[4:8], h1)
	binary.LittleEndian.PutUint32(tag[8:12], h2)
	binary.LittleEndian.PutUint32(tag[12:16], h3)
	return tag
}

// poly1305MAC builds the AEAD MAC input: aad || pad16 || ct || pad16 ||
// le64(aadLen) || le64(ctLen).
func poly1305MAC(aad, ct []byte, key *[32]byte) [16]byte {
	n := len(aad) + pad16Len(len(aad)) + len(ct) + pad16Len(len(ct)) + 16
	buf := make([]byte, 0, n)
	buf = append(buf, aad...)
	buf = append(buf, make([]byte, pad16Len(len(aad)))...)
	buf = append(buf, ct...)
	buf = append(buf, make([]byte, pad16Len(len(ct)))...)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	buf = append(buf, lens[:]...)
	return poly1305Sum(buf, key)
}

func pad16Len(n int) int { return (16 - n%16) % 16 }

func (c *chacha20poly1305) Seal(dst, nonce, plaintext, aad []byte) []byte {
	var n [12]byte
	copy(n[:], nonce)
	first := chachaBlock(&c.key, 0, &n)
	var otk [32]byte
	copy(otk[:], first[:32])

	ret, out := sliceForAppend(dst, len(plaintext)+16)
	chachaXOR(out, plaintext, &c.key, 1, &n)
	tag := poly1305MAC(aad, out[:len(plaintext)], &otk)
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (c *chacha20poly1305) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < 16 {
		return nil, errors.New("chacha20poly1305: message too short")
	}
	var n [12]byte
	copy(n[:], nonce)
	first := chachaBlock(&c.key, 0, &n)
	var otk [32]byte
	copy(otk[:], first[:32])

	ct := ciphertext[:len(ciphertext)-16]
	want := poly1305MAC(aad, ct, &otk)
	var got [16]byte
	copy(got[:], ciphertext[len(ciphertext)-16:])
	diff := 0
	for i := 0; i < 16; i++ {
		diff |= int(want[i] ^ got[i])
	}
	if diff != 0 {
		return nil, errors.New("chacha20poly1305: authentication failed")
	}
	ret, out := sliceForAppend(dst, len(ct))
	chachaXOR(out, ct, &c.key, 1, &n)
	return ret, nil
}

// sliceForAppend mirrors crypto/cipher's helper.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}
