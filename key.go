/*
#
# Copyright Usman Malik - https://github.com/imusmanmalik
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
*/

package randomizer

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"regexp"
	"strings"
)

const (
	alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

	// 30 characters from 62 give 178 bits of entropy, so a single SHA-256 is
	// enough for storage and a slow password hash is not needed.
	randomLength = 30

	// 62^6 is greater than 2^32, so every CRC-32 value fits.
	checksumLength = 6

	maxPrefixLength = 32
)

// ErrInvalidKey is returned by [KeyFormat.Parse] for text that is not a
// well-formed key. It never contains the rejected text.
var ErrInvalidKey = errors.New("randomizer: invalid key")

var validPrefix = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// KeyFormat issues and parses API keys that share one prefix. Create it with
// [NewKeyFormat] or [MustKeyFormat]. It is safe for concurrent use.
//
// A key is the prefix, an underscore, 30 random base62 characters and a 6
// character checksum. The checksum catches typos and false matches in secret
// scanners. It is public, so it does not prove that a key was issued by you.
// Only a comparison with a stored hash does.
type KeyFormat struct {
	prefix string
}

// NewKeyFormat returns the format for a prefix such as "acme_live". A prefix
// has 2 to 32 lowercase letters, digits and single underscores. It starts with
// a letter and does not end with an underscore.
func NewKeyFormat(prefix string) (KeyFormat, error) {
	if len(prefix) < 2 || len(prefix) > maxPrefixLength || !validPrefix.MatchString(prefix) {
		return KeyFormat{}, fmt.Errorf("randomizer: invalid key prefix %q", prefix)
	}
	return KeyFormat{prefix: prefix}, nil
}

// MustKeyFormat is like [NewKeyFormat] but panics if the prefix is invalid.
func MustKeyFormat(prefix string) KeyFormat {
	format, err := NewKeyFormat(prefix)
	if err != nil {
		panic(err)
	}
	return format
}

// New issues a random key. It panics if f is the zero KeyFormat.
func (f KeyFormat) New() Key {
	f.mustHavePrefix()
	body := f.prefix + "_" + randomText(randomLength)
	return f.key(body + checksum(body))
}

// Parse checks the prefix, length, alphabet and checksum of text. A nil error
// means that text is well-formed, not that the key exists or is still valid.
func (f KeyFormat) Parse(text string) (Key, error) {
	random, found := strings.CutPrefix(text, f.prefix+"_")
	if f.prefix == "" || !found || len(random) != randomLength+checksumLength {
		return Key{}, ErrInvalidKey
	}
	for i := 0; i < len(random); i++ {
		if strings.IndexByte(alphabet, random[i]) < 0 {
			return Key{}, ErrInvalidKey
		}
	}
	split := len(text) - checksumLength
	if checksum(text[:split]) != text[split:] {
		return Key{}, ErrInvalidKey
	}
	return f.key(text), nil
}

// Pattern returns a regular expression that matches keys of this format. It has
// no anchors, so it works as a GitHub secret scanning custom pattern. It panics
// if f is the zero KeyFormat.
func (f KeyFormat) Pattern() string {
	f.mustHavePrefix()
	return fmt.Sprintf("%s_[0-9A-Za-z]{%d}", f.prefix, randomLength+checksumLength)
}

// GitleaksRule returns a TOML rule for a gitleaks configuration file. The
// entropy limit skips placeholders such as a prefix followed by "xxxx". It
// panics if f is the zero KeyFormat.
func (f KeyFormat) GitleaksRule() string {
	return fmt.Sprintf(`[[rules]]
id = "%s-key"
description = "Key with the prefix %s_"
regex = '''\b(%s)\b'''
entropy = 3
keywords = ["%s_"]
`, strings.ReplaceAll(f.prefix, "_", "-"), f.prefix, f.Pattern(), f.prefix)
}

func (f KeyFormat) mustHavePrefix() {
	if f.prefix == "" {
		panic("randomizer: KeyFormat was not created with NewKeyFormat")
	}
}

func (f KeyFormat) key(text string) Key {
	return Key{prefix: f.prefix, text: &text}
}

// Key is a well-formed API key. Printing or logging it shows only the prefix.
// Use [Key.Reveal] to get the full text and [Key.Matches] to check a key. Keys
// cannot be compared with ==.
type Key struct {
	// Copies of one key can hold different pointers, so == would report equal
	// keys as different. A func field turns that mistake into a compile error.
	_ [0]func()

	prefix string

	// fmt cannot call Format on a Key in an unexported field and prints the
	// fields instead. A pointer prints as an address, not as the secret.
	text *string
}

// Reveal returns the full key. Show it to the user once and do not store it.
func (k Key) Reveal() string {
	if k.text == nil {
		return ""
	}
	return *k.text
}

// Hash returns the SHA-256 of the full key as 64 lowercase hexadecimal
// characters. Store this value and look keys up by it. The zero Key has an
// empty hash.
func (k Key) Hash() string {
	if k.text == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(*k.text))
	return hex.EncodeToString(sum[:])
}

// Matches reports whether storedHash is the [Key.Hash] of k. The comparison
// takes constant time and is case-sensitive, so an uppercase hash does not
// match. The zero Key matches nothing.
func (k Key) Matches(storedHash string) bool {
	return k.text != nil && subtle.ConstantTimeCompare([]byte(k.Hash()), []byte(storedHash)) == 1
}

// Hint returns the prefix and the last 4 characters, such as
// "acme_live_...TgoG". Store it next to the hash to show users which key is
// which. The 4 characters belong to the checksum, not to the random part.
func (k Key) Hint() string {
	if k.text == nil {
		return ""
	}
	return k.prefix + "_..." + (*k.text)[len(*k.text)-4:]
}

// String returns the prefix followed by "[REDACTED]".
func (k Key) String() string {
	return k.prefix + "_[REDACTED]"
}

// Format implements [fmt.Formatter], so that no verb prints the secret.
func (k Key) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, k.String())
}

// LogValue implements [slog.LogValuer].
func (k Key) LogValue() slog.Value {
	return slog.StringValue(k.String())
}

func randomText(length int) string {
	// Bytes from 248 up are dropped, because 256 is not a multiple of 62 and
	// keeping them would make the first 8 characters more frequent.
	const limit = 256 - 256%len(alphabet)

	text := make([]byte, 0, length)
	buffer := make([]byte, length)
	for len(text) < length {
		// Read never returns an error since Go 1.24.
		_, _ = rand.Read(buffer)
		for _, b := range buffer {
			if int(b) < limit && len(text) < length {
				text = append(text, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return string(text)
}

func checksum(body string) string {
	remaining := crc32.ChecksumIEEE([]byte(body))
	var encoded [checksumLength]byte
	for i := checksumLength - 1; i >= 0; i-- {
		encoded[i] = alphabet[remaining%uint32(len(alphabet))]
		remaining /= uint32(len(alphabet))
	}
	return string(encoded[:])
}
