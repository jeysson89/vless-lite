package main

// BLAKE3 (RFC-less, https://github.com/BLAKE3-team/BLAKE3-specs) — minimal
// single-chunk implementation with keyed hashing and derive_key modes. That is
// all Shadowsocks 2022 needs: its session subkey is
// blake3::derive_key("shadowsocks 2022 session subkey", psk||salt).
//
// One chunk covers up to 1024 bytes, which is far more than a PSK plus salt,
// so no tree hashing (parent nodes, stack) is required here.

import (
	"encoding/binary"
	"math/bits"
)

const (
	b3ChunkStart = 1 << 0
	b3ChunkEnd   = 1 << 1
	b3Root       = 1 << 3
	b3KeyedHash  = 1 << 4
	b3DeriveCtx  = 1 << 5
	b3FlagKey    = 1 << 6
)

var b3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var b3Perm = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func b3G(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = bits.RotateLeft32(s[d]^s[a], -16)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -12)
	s[a] = s[a] + s[b] + my
	s[d] = bits.RotateLeft32(s[d]^s[a], -8)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -7)
}

func b3Compress(cv [8]uint32, block [16]uint32, counter uint64, blockLen, flags uint32) [16]uint32 {
	s := [16]uint32{
		cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
		b3IV[0], b3IV[1], b3IV[2], b3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	m := block
	for r := 0; r < 7; r++ {
		b3G(&s, 0, 4, 8, 12, m[0], m[1])
		b3G(&s, 1, 5, 9, 13, m[2], m[3])
		b3G(&s, 2, 6, 10, 14, m[4], m[5])
		b3G(&s, 3, 7, 11, 15, m[6], m[7])
		b3G(&s, 0, 5, 10, 15, m[8], m[9])
		b3G(&s, 1, 6, 11, 12, m[10], m[11])
		b3G(&s, 2, 7, 8, 13, m[12], m[13])
		b3G(&s, 3, 4, 9, 14, m[14], m[15])
		if r < 6 {
			var n [16]uint32
			for i := range n {
				n[i] = m[b3Perm[i]]
			}
			m = n
		}
	}
	var out [16]uint32
	for i := 0; i < 8; i++ {
		out[i] = s[i] ^ s[i+8]
		out[i+8] = s[i+8] ^ cv[i]
	}
	return out
}

// b3Hash hashes up to 1024 bytes in one chunk. key must be nil or 32 bytes.
func b3Hash(input, key []byte, baseFlags uint32) [32]byte {
	var cv [8]uint32
	if key != nil {
		for i := 0; i < 8; i++ {
			cv[i] = binary.LittleEndian.Uint32(key[i*4:])
		}
	} else {
		cv = b3IV
	}
	var out [32]byte
	for off := 0; ; {
		end := off + 64
		if end > len(input) {
			end = len(input)
		}
		var tmp [64]byte
		copy(tmp[:], input[off:end])
		var block [16]uint32
		for i := 0; i < 16; i++ {
			block[i] = binary.LittleEndian.Uint32(tmp[i*4:])
		}
		f := baseFlags
		if off == 0 {
			f |= b3ChunkStart
		}
		last := end == len(input)
		if last {
			f |= b3ChunkEnd | b3Root
		}
		o := b3Compress(cv, block, 0, uint32(end-off), f)
		if last {
			for i := 0; i < 8; i++ {
				binary.LittleEndian.PutUint32(out[i*4:], o[i])
			}
			return out
		}
		copy(cv[:], o[:8])
		off = end
	}
}

// b3DeriveKey mirrors blake3::derive_key: context is hashed with
// DERIVE_KEY_CONTEXT, then the key material with the resulting key.
func b3DeriveKey(context string, material []byte) [32]byte {
	ctxKey := b3Hash([]byte(context), nil, b3DeriveCtx)
	return b3Hash(material, ctxKey[:], b3FlagKey)
}

// b3Keyed is a keyed BLAKE3 hash with a 32-byte key.
func b3Keyed(key, input []byte) [32]byte {
	return b3Hash(input, key, b3KeyedHash)
}
