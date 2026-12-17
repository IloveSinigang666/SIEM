// Package auth provides password hashing, JWT sessions and API key generation.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// ---- passwords ----

func HashPassword(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(b), nil
}

func VerifyPassword(hash, plain string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

// ---- JWT sessions ----

type Claims struct {
	UserID string `json:"uid"`
	Email  string `json:"email"`
	Role   string `json:"role"`
	jwt.RegisteredClaims
}

// IssueJWT signs a session token for a user.
func IssueJWT(secret, userID, email, role string, ttl time.Duration) (string, time.Time, error) {
	exp := time.Now().Add(ttl)
	claims := &Claims{
		UserID: userID,
		Email:  email,
		Role:   role,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "aegis",
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte(secret))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign jwt: %w", err)
	}
	return signed, exp, nil
}

// ParseJWT validates a session token and returns its claims.
func ParseJWT(secret, tokenStr string) (*Claims, error) {
	claims := &Claims{}
	tok, err := jwt.ParseWithClaims(tokenStr, claims,
		func(t *jwt.Token) (any, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, errors.New("unexpected signing method")
			}
			return []byte(secret), nil
		},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithIssuer("aegis"),
	)
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid or expired token")
	}
	return claims, nil
}

// ---- API keys ----

const apiKeyPrefix = "aeg_live_"

// NewAPIKey generates a fresh plaintext secret plus its storage form.
// The plaintext is shown to the user exactly once; only the SHA-256 hash is
// persisted.
func NewAPIKey() (secret, prefix, hash string, err error) {
	raw := make([]byte, 24)
	if _, err = rand.Read(raw); err != nil {
		return "", "", "", fmt.Errorf("generate api key: %w", err)
	}
	secret = apiKeyPrefix + hex.EncodeToString(raw)
	prefix = secret[:len(apiKeyPrefix)+8] // e.g. aeg_live_7f3a2c91
	hash = HashAPIKey(secret)
	return secret, prefix, hash, nil
}

// HashAPIKey derives the stored form of a plaintext key.
func HashAPIKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ValidScopes is the set of scopes a key may carry.
var ValidScopes = map[string]bool{
	"ingest:write": true,
	"events:read":  true,
	"alerts:read":  true,
}

// NormalizeScopes trims and validates a scope list, defaulting to ingest only.
func NormalizeScopes(in []string) []string {
	if len(in) == 0 {
		return []string{"ingest:write"}
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if ValidScopes[s] {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{"ingest:write"}
	}
	return out
}
