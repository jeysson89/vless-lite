package main

import (
	"encoding/hex"
	"testing"
)

const (
	b3TestKey     = "whats the Elvish word for friend"
	b3TestContext = "BLAKE3 2019-12-27 16:29:52 test vectors context"
)

func b3TestInput(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func TestBlake3Vectors(t *testing.T) {
	for _, c := range b3Cases {
		in := b3TestInput(c.n)

		h := b3Hash(in, nil, 0)
		if got := hex.EncodeToString(h[:]); got != c.hash {
			t.Fatalf("n=%d hash=%s want %s", c.n, got, c.hash)
		}

		k := b3Keyed([]byte(b3TestKey), in)
		if got := hex.EncodeToString(k[:]); got != c.keyed {
			t.Fatalf("n=%d keyed=%s want %s", c.n, got, c.keyed)
		}

		d := b3DeriveKey(b3TestContext, in)
		if got := hex.EncodeToString(d[:]); got != c.derive {
			t.Fatalf("n=%d derive=%s want %s", c.n, got, c.derive)
		}
	}
}
