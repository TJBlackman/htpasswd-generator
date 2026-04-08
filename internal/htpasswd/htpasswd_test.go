package htpasswd

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/tredoe/crypt"
	"golang.org/x/crypto/bcrypt"
)

func TestValidateUsername(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		username string
		wantErr  bool
	}{
		{name: "valid", username: "alice"},
		{name: "empty", username: "", wantErr: true},
		{name: "colon", username: "alice:admin", wantErr: true},
		{name: "newline", username: "alice\nadmin", wantErr: true},
		{name: "control", username: "alice\tadmin", wantErr: true},
		{name: "too long", username: strings.Repeat("a", 256), wantErr: true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateUsername(tc.username)
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
		})
	}
}

func TestGenerateBcryptLine(t *testing.T) {
	t.Parallel()

	line, err := GenerateLine("alice", []byte("correct horse battery staple"), Options{
		Algorithm:  AlgBcrypt,
		BcryptCost: 10,
	})
	if err != nil {
		t.Fatalf("GenerateLine returned error: %v", err)
	}
	if !strings.HasPrefix(line, "alice:$2a$10$") {
		t.Fatalf("unexpected bcrypt line: %q", line)
	}

	hash := strings.TrimPrefix(line, "alice:")
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("correct horse battery staple")); err != nil {
		t.Fatalf("bcrypt hash verification failed: %v", err)
	}
}

func TestGenerateAPR1Hash(t *testing.T) {
	t.Parallel()

	hash, err := GenerateHash([]byte("secret"), Options{Algorithm: AlgAPR1})
	if err != nil {
		t.Fatalf("GenerateHash returned error: %v", err)
	}
	if !strings.HasPrefix(hash, "$apr1$") {
		t.Fatalf("unexpected APR1 hash: %q", hash)
	}
	if err := crypt.New(crypt.APR1).Verify(hash, []byte("secret")); err != nil {
		t.Fatalf("APR1 verification failed: %v", err)
	}
}

func TestGenerateSHA1Hash(t *testing.T) {
	t.Parallel()

	hash, err := GenerateHash([]byte("secret"), Options{Algorithm: AlgSHA1})
	if err != nil {
		t.Fatalf("GenerateHash returned error: %v", err)
	}
	if !strings.HasPrefix(hash, "{SHA}") {
		t.Fatalf("unexpected SHA-1 hash: %q", hash)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hash, "{SHA}"))
	if err != nil {
		t.Fatalf("failed to decode SHA-1 payload: %v", err)
	}
	if len(decoded) != 20 {
		t.Fatalf("unexpected SHA-1 payload length: %d", len(decoded))
	}
}

func TestGenerateSHA256CryptHash(t *testing.T) {
	t.Parallel()

	hash, err := GenerateHash([]byte("secret"), Options{
		Algorithm:  AlgSHA256C,
		SHA2Rounds: 7000,
	})
	if err != nil {
		t.Fatalf("GenerateHash returned error: %v", err)
	}
	if !strings.HasPrefix(hash, "$5$rounds=7000$") {
		t.Fatalf("unexpected SHA-256 crypt hash: %q", hash)
	}
	if err := crypt.New(crypt.SHA256).Verify(hash, []byte("secret")); err != nil {
		t.Fatalf("SHA-256 crypt verification failed: %v", err)
	}
}

func TestGenerateSHA512CryptHash(t *testing.T) {
	t.Parallel()

	hash, err := GenerateHash([]byte("secret"), Options{
		Algorithm:  AlgSHA512C,
		SHA2Rounds: DefaultSHA2Rounds,
	})
	if err != nil {
		t.Fatalf("GenerateHash returned error: %v", err)
	}
	if !strings.HasPrefix(hash, "$6$") {
		t.Fatalf("unexpected SHA-512 crypt hash: %q", hash)
	}
	if err := crypt.New(crypt.SHA512).Verify(hash, []byte("secret")); err != nil {
		t.Fatalf("SHA-512 crypt verification failed: %v", err)
	}
}

func TestBcryptPasswordLengthLimit(t *testing.T) {
	t.Parallel()

	_, err := GenerateHash([]byte(strings.Repeat("a", MaxBcryptBytes+1)), Options{Algorithm: AlgBcrypt})
	if err == nil {
		t.Fatal("expected bcrypt length validation error")
	}
}
