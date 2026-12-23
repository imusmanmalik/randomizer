# randomizer

[![Coverage Status](https://coveralls.io/repos/github/imusmanmalik/randomizer/badge.svg?branch=main)](https://coveralls.io/github/imusmanmalik/randomizer?branch=main) [![CI Build](https://github.com/imusmanmalik/randomizer/actions/workflows/build.yaml/badge.svg)](https://github.com/imusmanmalik/randomizer/actions/workflows/build.yaml) [![CI Test](https://github.com/imusmanmalik/randomizer/actions/workflows/test.yaml/badge.svg)](https://github.com/imusmanmalik/randomizer/actions/workflows/test.yaml) [![CI Scan](https://github.com/imusmanmalik/randomizer/actions/workflows/scan.yaml/badge.svg)](https://github.com/imusmanmalik/randomizer/actions/workflows/scan.yaml) [![CI Release](https://github.com/imusmanmalik/randomizer/actions/workflows/release.yaml/badge.svg)](https://github.com/imusmanmalik/randomizer/actions/workflows/release.yaml) [![Go Reference](https://pkg.go.dev/badge/github.com/imusmanmalik/randomizer.svg)](https://pkg.go.dev/github.com/imusmanmalik/randomizer)

API keys for Go services, in the style of GitHub tokens. The library issues a key, checks its checksum before you query the database, and writes the secret scanner rule that finds the key when it leaks. It uses only the Go standard library.

```
acme_live_0123456789ABCDEFGHIJKLMNOPQRST4MTgoG
```

## Installation

You need Go 1.24 or later.

```shell
go get github.com/imusmanmalik/randomizer
```

## Issue and check keys

```go
var keys = randomizer.MustKeyFormat("acme_live")

func issue() string {
	key := keys.New()
	save(key.Hash(), key.Hint()) // store these, never the key
	return key.Reveal()          // show the key to the user once
}

func authenticate(token string) (User, error) {
	key, err := keys.Parse(token)
	if err != nil {
		return User{}, err // typo or junk, no database query needed
	}
	return findUserByHash(key.Hash())
}
```

`save`, `findUserByHash` and `User` are your own code. Put a unique index on the hash column. The hint looks like `acme_live_...TgoG` and lets users tell their keys apart in a list. For an `Authorization` header, remove `Bearer ` before you call `Parse`. If you look keys up by something other than the hash, compare with `key.Matches(storedHash)`, which takes constant time.

`Parse` tells you that a key is well-formed. It does not tell you that you issued it, because anyone can compute the checksum. Always look up the hash.

Printing or logging a `Key` gives `acme_live_[REDACTED]`. Only `Reveal` returns the full text.

## Find leaked keys

Print the rule and add it to your `.gitleaks.toml`.

```go
fmt.Print(keys.GitleaksRule())
```

```toml
[[rules]]
id = "acme-live-key"
description = "Key with the prefix acme_live_"
regex = '''\b(acme_live_[0-9A-Za-z]{36})\b'''
entropy = 3
keywords = ["acme_live_"]
```

A config file with only this rule turns off the default gitleaks rules. To keep them, put this at the top of the file.

```toml
[extend]
useDefault = true
```

For a GitHub secret scanning custom pattern, use the output of `keys.Pattern()`. Neither scanner can check the checksum from a pattern, so pass a match to `keys.Parse` to drop false hits.

## Key format

| Part | Length | Content |
|---|---|---|
| Prefix | 2 to 32 | Lowercase letters, digits and single underscores, starting with a letter |
| Separator | 1 | `_` |
| Random | 30 | Base62, 178 bits of entropy |
| Checksum | 6 | CRC-32 (IEEE) of everything before it, in base62, padded on the left with `0` |

The base62 alphabet is `0-9`, `A-Z`, `a-z`, in that order. The stored hash is the SHA-256 of the full key in lowercase hexadecimal. The key at the top of this page has the hash `aab302ae044dad160baf5620d6d6a1b551f01bb0702323e2d991fb3c70475964`, which you can use to test an implementation in another language.

## Random values

`RandomInt(min, max)` returns a secure integer in an inclusive range, and `RandomBytes(length)` returns secure bytes. `RandomString` is deprecated because it returns raw bytes that are not readable text. Use `rand.Text` from `crypto/rand` instead.

## Testing

```shell
go test ./...
```

## Contributing

Contributions are welcome! If you find a bug or have an idea for a new feature, please open an issue or submit a pull request on GitHub.

## License

This library is licensed under Apache 2.0 License. See the [LICENSE file](https://github.com/imusmanmalik/randomizer/blob/main/LICENSE) for details.

## Acknowledgments

The key format follows [the GitHub token format](https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/).
