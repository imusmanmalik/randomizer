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
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Computed outside this package from the format described in the README.
const (
	knownKey     = "acme_live_0123456789ABCDEFGHIJKLMNOPQRST4MTgoG"                   // gitleaks:allow
	knownKeyHash = "aab302ae044dad160baf5620d6d6a1b551f01bb0702323e2d991fb3c70475964" // gitleaks:allow

	knownKeyPaddedChecksum = "acme_live_00000000000000000000000000001500UjQV" // gitleaks:allow
)

func TestNewKeyFormatPrefix(t *testing.T) {
	valid := []string{"ab", "acme", "acme_live", "a1_b2_c3", strings.Repeat("a", 32)}
	for _, prefix := range valid {
		if _, err := NewKeyFormat(prefix); err != nil {
			t.Errorf("NewKeyFormat(%q): %v", prefix, err)
		}
	}

	invalid := []string{
		"", "a", "1acme", "_acme", "acme_", "acme__live", "Acme", "acme-live",
		"acme.live", "acme live", "acme\n", "'''", "\u00e4cme", strings.Repeat("a", 33),
	}
	for _, prefix := range invalid {
		if _, err := NewKeyFormat(prefix); err == nil {
			t.Errorf("NewKeyFormat(%q) returned no error", prefix)
		}
	}
}

func TestMustKeyFormatPanicsOnBadPrefix(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("MustKeyFormat did not panic")
		}
	}()
	MustKeyFormat("Not Valid")
}

func TestNewKeyParses(t *testing.T) {
	format := MustKeyFormat("acme_live")
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		key := format.New()
		parsed, err := format.Parse(key.Reveal())
		if err != nil {
			t.Fatalf("Parse(%q): %v", key.Reveal(), err)
		}
		if parsed.Reveal() != key.Reveal() {
			t.Fatalf("parsed key is %q, want %q", parsed.Reveal(), key.Reveal())
		}
		seen[key.Reveal()] = true
	}
	if len(seen) != 1000 {
		t.Errorf("got %d distinct keys out of 1000", len(seen))
	}
}

func TestNewKeyUsesAlphabetEvenly(t *testing.T) {
	format := MustKeyFormat("acme")
	const keys = 20000
	counts := map[rune]int{}
	for i := 0; i < keys; i++ {
		random := strings.TrimPrefix(format.New().Reveal(), "acme_")[:30]
		for _, c := range random {
			counts[c]++
		}
	}
	if len(counts) != 62 {
		t.Fatalf("random part uses %d characters, want 62", len(counts))
	}
	// Plain modulo makes 8 of the 62 characters 25% more frequent. The standard
	// deviation here is about 1%, so 10% separates the two.
	want := float64(keys*30) / 62
	for c, n := range counts {
		if ratio := float64(n) / want; ratio < 0.9 || ratio > 1.1 {
			t.Errorf("%q appears %.2f times as often as expected", c, ratio)
		}
	}
}

func TestParseKnownKeys(t *testing.T) {
	format := MustKeyFormat("acme_live")
	for _, text := range []string{knownKey, knownKeyPaddedChecksum} {
		if _, err := format.Parse(text); err != nil {
			t.Errorf("Parse(%q): %v", text, err)
		}
	}
}

func TestParseRejectsInvalidKeys(t *testing.T) {
	format := MustKeyFormat("acme_live")
	invalid := map[string]string{
		"empty":               "",
		"prefix only":         "acme_live_",
		"no underscore":       "acmelive",
		"other prefix":        strings.Replace(knownKey, "live", "test", 1),
		"typo":                strings.Replace(knownKey, "ABC", "ABD", 1),
		"swapped characters":  strings.Replace(knownKey, "ABC", "ACB", 1),
		"wrong checksum":      knownKey[:len(knownKey)-1] + "H",
		"truncated":           knownKey[:len(knownKey)-1],
		"extended":            knownKey + "0",
		"trailing newline":    knownKey + "\n",
		"leading space":       " " + knownKey,
		"outside alphabet":    strings.Replace(knownKey, "ABC", "A-C", 1),
		"non-ASCII same size": strings.Replace(knownKey, "ABC", "A\u00e4", 1),
	}
	for name, text := range invalid {
		if _, err := format.Parse(text); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: Parse(%q) error is %v, want ErrInvalidKey", name, text, err)
		}
	}
}

func TestZeroKeyFormatIsUnusable(t *testing.T) {
	var format KeyFormat
	// A correct checksum, so only the missing prefix can cause the rejection.
	random := "_" + strings.Repeat("0", 30)
	if _, err := format.Parse(random + checksum(random)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Parse on zero KeyFormat: %v, want ErrInvalidKey", err)
	}

	calls := map[string]func(){
		"New":          func() { format.New() },
		"Pattern":      func() { format.Pattern() },
		"GitleaksRule": func() { format.GitleaksRule() },
	}
	for name, call := range calls {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s on zero KeyFormat did not panic", name)
				}
			}()
			call()
		}()
	}
}

func TestKeyHashAndMatches(t *testing.T) {
	format := MustKeyFormat("acme_live")
	key, err := format.Parse(knownKey)
	if err != nil {
		t.Fatal(err)
	}
	if key.Hash() != knownKeyHash {
		t.Errorf("Hash() = %q, want %q", key.Hash(), knownKeyHash)
	}
	if !key.Matches(knownKeyHash) {
		t.Error("key does not match its own hash")
	}
	for _, hash := range []string{"", knownKeyHash[:63], format.New().Hash()} {
		if key.Matches(hash) {
			t.Errorf("key matches foreign hash %q", hash)
		}
	}
}

func TestZeroKeyMatchesNothing(t *testing.T) {
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	var key Key
	if key.Matches(emptyHash) || key.Matches("") {
		t.Error("zero Key matches a hash")
	}
	if key.Reveal() != "" {
		t.Errorf("zero Key reveals %q", key.Reveal())
	}
	if key.Hash() != "" {
		t.Errorf("zero Key has hash %q", key.Hash())
	}
	if key.Hint() != "" {
		t.Errorf("zero Key has hint %q", key.Hint())
	}
	_ = key.String()
}

func TestKeyHintShowsPrefixAndLastFourCharacters(t *testing.T) {
	key, err := MustKeyFormat("acme_live").Parse(knownKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := "acme_live_...TgoG"; key.Hint() != want {
		t.Errorf("Hint() = %q, want %q", key.Hint(), want)
	}
}

// Two parsed copies of one key hold different pointers, so == would be false.
func TestKeyCannotBeComparedWithEquals(t *testing.T) {
	if reflect.TypeOf(Key{}).Comparable() {
		t.Error("Key is comparable")
	}
}

func TestKeyIsRedactedWhenPrinted(t *testing.T) {
	key, err := MustKeyFormat("acme_live").Parse(knownKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := "acme_live_[REDACTED]"; key.String() != want {
		t.Errorf("String() = %q, want %q", key.String(), want)
	}

	secret := strings.TrimPrefix(knownKey, "acme_live_")
	hexSecret := fmt.Sprintf("%x", secret)
	type config struct {
		Exported   Key
		unexported Key
	}
	values := []any{key, &key, config{key, key}, []Key{key}, map[string]Key{"k": key}}
	for _, value := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			printed := fmt.Sprintf(verb, value)
			if strings.Contains(printed, secret) || strings.Contains(strings.ToLower(printed), hexSecret) {
				t.Errorf("%s of %T prints the secret: %s", verb, value, printed)
			}
		}
	}

	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("text", "key", key)
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("json", "key", key)
	if strings.Contains(logged.String(), secret) {
		t.Errorf("slog prints the secret: %s", logged.String())
	}
	if n := strings.Count(logged.String(), "acme_live_[REDACTED]"); n != 2 {
		t.Errorf("slog printed the redacted key %d times, want 2: %s", n, logged.String())
	}
}

func TestPatternMatchesGeneratedKeys(t *testing.T) {
	format := MustKeyFormat("acme_live")
	pattern := regexp.MustCompile("^" + format.Pattern() + "$")
	for i := 0; i < 1000; i++ {
		if key := format.New().Reveal(); !pattern.MatchString(key) {
			t.Fatalf("pattern %s does not match %q", pattern, key)
		}
	}
	if pattern.MatchString(format.New().Reveal()[1:]) {
		t.Error("pattern matches a truncated key")
	}
}

func TestGitleaksRule(t *testing.T) {
	want := `[[rules]]
id = "acme-live-key"
description = "Key with the prefix acme_live_"
regex = '''\b(acme_live_[0-9A-Za-z]{36})\b'''
entropy = 3
keywords = ["acme_live_"]
`
	if got := MustKeyFormat("acme_live").GitleaksRule(); got != want {
		t.Errorf("GitleaksRule() =\n%s\nwant\n%s", got, want)
	}
}

func FuzzParse(f *testing.F) {
	format := MustKeyFormat("acme_live")
	f.Add(knownKey)
	f.Add("")
	f.Add("acme_live_")
	f.Fuzz(func(t *testing.T, text string) {
		key, err := format.Parse(text)
		if err == nil && key.Reveal() != text {
			t.Errorf("Parse(%q) accepted a different key %q", text, key.Reveal())
		}
	})
}

func ExampleKeyFormat() {
	keys := MustKeyFormat("acme_live")

	// Issue a key. Show key.Reveal() to the user once and store only the hash.
	key := keys.New()
	storedHash := key.Hash()

	// Check a key from a request.
	received, err := keys.Parse(key.Reveal())
	if err != nil {
		fmt.Println("malformed key, no database lookup needed")
		return
	}
	fmt.Println(received.Matches(storedHash))
	fmt.Println(received)
	// Output:
	// true
	// acme_live_[REDACTED]
}
