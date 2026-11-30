package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// RFC 9106's second recommended Argon2id profile.
const (
	memory      = 64 * 1024
	iterations  = 3
	parallelism = 4
	saltBytes   = 16
	hashBytes   = 32
)

var (
	encoding = base64.RawStdEncoding.Strict()
	prefix   = fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$", argon2.Version, memory, iterations, parallelism)
)

func Hash(plain string) string {
	var salt [saltBytes]byte
	rand.Read(salt[:])
	digest := derive(plain, salt[:])
	return prefix + encoding.EncodeToString(salt[:]) + "$" + encoding.EncodeToString(digest)
}

func Verify(plain, encoded string) (bool, error) {
	// Only accept the current profile so a stored hash cannot increase the
	// memory or work required to verify a password.
	salt, digest, err := decode(encoded)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(derive(plain, salt), digest) == 1, nil
}

// VerifyUnknown performs the same hashing work as Verify for a missing account.
func VerifyUnknown(plain string) {
	var salt [saltBytes]byte
	derive(plain, salt[:])
}

func derive(plain string, salt []byte) []byte {
	return argon2.IDKey([]byte(plain), salt, iterations, memory, parallelism, hashBytes)
}

func decode(encoded string) ([]byte, []byte, error) {
	body, ok := strings.CutPrefix(encoded, prefix)
	encodedSalt, encodedHash, found := strings.Cut(body, "$")
	if !ok || !found || len(encodedSalt) != encoding.EncodedLen(saltBytes) ||
		len(encodedHash) != encoding.EncodedLen(hashBytes) {
		return nil, nil, errors.New("unsupported password hash format")
	}
	salt, saltErr := encoding.DecodeString(encodedSalt)
	digest, digestErr := encoding.DecodeString(encodedHash)
	if saltErr != nil || digestErr != nil || len(salt) != saltBytes || len(digest) != hashBytes {
		return nil, nil, errors.New("invalid password hash encoding")
	}
	return salt, digest, nil
}
