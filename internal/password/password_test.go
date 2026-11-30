package password

import (
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	const plain = "  original password #  "
	first, second := Hash(plain), Hash(plain)
	if first == second || strings.Contains(first, plain) || !strings.HasPrefix(first, "$argon2id$v=19$") {
		t.Error("expected distinct salted, versioned Argon2id hashes")
	}
	if match, err := Verify(plain, first); !match || err != nil {
		t.Errorf("original password did not verify: %v", err)
	}
	if match, err := Verify(strings.TrimSpace(plain), first); match || err != nil {
		t.Errorf("changed password should not verify: %v", err)
	}
	for _, malformed := range []string{first[:len(first)-1], strings.Replace(first, "m=65536", "m=645360", 1)} {
		if match, err := Verify(plain, malformed); match || err == nil {
			t.Error("accepted malformed or unbounded password hash")
		}
	}
}
