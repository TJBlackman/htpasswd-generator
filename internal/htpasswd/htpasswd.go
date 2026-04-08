package htpasswd

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/tredoe/crypt"
	_ "github.com/tredoe/crypt/apr1_crypt"
	_ "github.com/tredoe/crypt/sha256_crypt"
	_ "github.com/tredoe/crypt/sha512_crypt"
	"golang.org/x/crypto/bcrypt"
)

type Algorithm string

const (
	AlgBcrypt  Algorithm = "bcrypt"
	AlgAPR1    Algorithm = "apr1"
	AlgSHA1    Algorithm = "sha1"
	AlgSHA256C Algorithm = "sha256c"
	AlgSHA512C Algorithm = "sha512c"
)

const (
	MinBcryptCost     = 4
	MaxBcryptCost     = 17
	DefaultBcryptCost = 10

	DefaultSHA2Rounds = 5000
	MinSHA2Rounds     = 1000
	MaxSHA2Rounds     = 999999999

	MaxUsernameBytes = 255
	MaxBcryptBytes   = 72
)

var (
	ErrUnsupportedAlgorithm = errors.New("unsupported algorithm")
	ErrPasswordRequired     = errors.New("password is required")
)

type Options struct {
	Algorithm  Algorithm
	BcryptCost int
	SHA2Rounds int
}

func (o Options) Normalize() Options {
	if o.BcryptCost == 0 {
		o.BcryptCost = DefaultBcryptCost
	}
	if o.SHA2Rounds == 0 {
		o.SHA2Rounds = DefaultSHA2Rounds
	}
	return o
}

func ValidateUsername(username string) error {
	if username == "" {
		return errors.New("username is required")
	}
	if len([]byte(username)) > MaxUsernameBytes {
		return fmt.Errorf("username must be %d bytes or fewer", MaxUsernameBytes)
	}
	if strings.Contains(username, ":") {
		return errors.New("username must not contain ':'")
	}
	if strings.ContainsAny(username, "\r\n") {
		return errors.New("username must not contain newlines or carriage returns")
	}
	for _, r := range username {
		if r < 0x20 || r == 0x7f {
			return errors.New("username must not contain control characters")
		}
	}
	return nil
}

func ValidatePassword(password []byte, algorithm Algorithm) error {
	if len(password) == 0 {
		return ErrPasswordRequired
	}
	if algorithm == AlgBcrypt && len(password) > MaxBcryptBytes {
		return fmt.Errorf("bcrypt passwords must be %d bytes or fewer", MaxBcryptBytes)
	}
	return nil
}

func ValidateOptions(options Options) error {
	options = options.Normalize()

	switch options.Algorithm {
	case AlgBcrypt:
		if options.BcryptCost < MinBcryptCost || options.BcryptCost > MaxBcryptCost {
			return fmt.Errorf("bcrypt cost must be between %d and %d", MinBcryptCost, MaxBcryptCost)
		}
	case AlgAPR1, AlgSHA1:
		return nil
	case AlgSHA256C, AlgSHA512C:
		if options.SHA2Rounds < MinSHA2Rounds || options.SHA2Rounds > MaxSHA2Rounds {
			return fmt.Errorf("SHA-crypt rounds must be between %d and %d", MinSHA2Rounds, MaxSHA2Rounds)
		}
	default:
		return ErrUnsupportedAlgorithm
	}

	return nil
}

func GenerateLine(username string, password []byte, options Options) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	if err := ValidatePassword(password, options.Algorithm); err != nil {
		return "", err
	}

	hash, err := GenerateHash(password, options)
	if err != nil {
		return "", err
	}
	return username + ":" + hash, nil
}

func GenerateHash(password []byte, options Options) (string, error) {
	options = options.Normalize()

	if err := ValidateOptions(options); err != nil {
		return "", err
	}
	if err := ValidatePassword(password, options.Algorithm); err != nil {
		return "", err
	}

	switch options.Algorithm {
	case AlgBcrypt:
		hash, err := bcrypt.GenerateFromPassword(password, options.BcryptCost)
		if err != nil {
			return "", err
		}
		return string(hash), nil
	case AlgAPR1:
		return crypt.New(crypt.APR1).Generate(password, nil)
	case AlgSHA1:
		sum := sha1.Sum(password)
		return "{SHA}" + base64.StdEncoding.EncodeToString(sum[:]), nil
	case AlgSHA256C:
		return generateSHA2Hash(crypt.SHA256, "$5$", password, options.SHA2Rounds)
	case AlgSHA512C:
		return generateSHA2Hash(crypt.SHA512, "$6$", password, options.SHA2Rounds)
	default:
		return "", ErrUnsupportedAlgorithm
	}
}

func generateSHA2Hash(kind crypt.Crypt, prefix string, password []byte, rounds int) (string, error) {
	crypter := crypt.New(kind)
	if rounds == DefaultSHA2Rounds {
		return crypter.Generate(password, nil)
	}

	salt, err := randomSalt(16)
	if err != nil {
		return "", err
	}

	return crypter.Generate(password, []byte(fmt.Sprintf("%srounds=%d$%s", prefix, rounds, salt)))
}

const saltAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func randomSalt(length int) (string, error) {
	if length <= 0 {
		return "", errors.New("salt length must be positive")
	}

	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = saltAlphabet[int(buf[i])%len(saltAlphabet)]
	}
	return string(buf), nil
}
