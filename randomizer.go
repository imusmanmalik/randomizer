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
	"fmt"
	"math/big"
)

// RandomInt returns a cryptographically secure random integer between min and max, inclusive.
// It returns an error if min is greater than max.
func RandomInt(min, max int64) (int64, error) {
	if min > max {
		return 0, fmt.Errorf("randomizer: min %d is greater than max %d", min, max)
	}

	// max - min + 1 can overflow int64, so the range is computed as a big.Int.
	low := big.NewInt(min)
	rangeSize := new(big.Int).Sub(big.NewInt(max), low)
	rangeSize.Add(rangeSize, big.NewInt(1))

	offset, err := rand.Int(rand.Reader, rangeSize)
	if err != nil {
		return 0, err
	}

	return offset.Add(offset, low).Int64(), nil
}

// RandomBytes returns length cryptographically secure random bytes.
// It returns an error if length is negative.
func RandomBytes(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("randomizer: negative length %d", length)
	}

	randomBytes := make([]byte, length)
	if _, err := rand.Read(randomBytes); err != nil {
		return nil, err
	}

	return randomBytes, nil
}

// RandomString returns length random bytes as a string. The bytes are not
// printable text and are almost never valid UTF-8.
//
// Deprecated: Use [crypto/rand.Text] for a random text string, or [KeyFormat]
// for an API key.
func RandomString(length int) (string, error) {
	randomBytes, err := RandomBytes(length)
	if err != nil {
		return "", err
	}

	return string(randomBytes), nil
}
