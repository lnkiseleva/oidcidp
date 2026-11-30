package web

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

const (
	maxAttempts         = 60
	maxAttemptsPerIP    = 12
	attemptWindow       = time.Minute
	maxConcurrentHashes = 2
	maxSessions         = 1024
	sessionLifetime     = 8 * time.Hour
	tokenBytes          = 32
)

type attempts struct {
	mu      sync.Mutex
	started time.Time
	total   int
	perIP   map[string]int
}

func (a *attempts) allow(ip string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.started.Add(attemptWindow)) {
		a.started = now
		a.total = 0
		clear(a.perIP)
	}
	if a.total >= maxAttempts || a.perIP[ip] >= maxAttemptsPerIP {
		return false
	}
	a.total++
	a.perIP[ip]++
	return true
}

type session struct {
	accountID string
	expiresAt time.Time
}

type sessions struct {
	mu     sync.Mutex
	tokens map[string]session
}

func (s *sessions) create(accountID string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tokens) >= maxSessions {
		for token, session := range s.tokens {
			if !now.Before(session.expiresAt) {
				delete(s.tokens, token)
			}
		}
	}
	if len(s.tokens) >= maxSessions {
		return "", false
	}
	token := newToken()
	s.tokens[token] = session{accountID: accountID, expiresAt: now.Add(sessionLifetime)}
	return token, true
}

func (s *sessions) accountID(token string, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.tokens[token]
	if !ok {
		return ""
	}
	if !now.Before(session.expiresAt) {
		delete(s.tokens, token)
		return ""
	}
	return session.accountID
}

func newToken() string {
	var data [tokenBytes]byte
	rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}

func validToken(token string) bool {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return false
	}
	var data [tokenBytes]byte
	length, err := base64.RawURLEncoding.Strict().Decode(data[:], []byte(token))
	return err == nil && length == tokenBytes
}
