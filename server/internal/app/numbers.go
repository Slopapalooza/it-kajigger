package app

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// PostgreSQL stores a jsonb number with all its digits: the eight characters 1e131071 become 131,072, and 1e-16383
// becomes 16,385. A float64 holds neither, so a cast or a reader that expects one fails.

// StorableNumbers returns a device's JSON with null in place of every number of 1e30 or more, which nothing on a device
// reaches, and 0 in place of one closer to zero than 1e-30. The rest of the report stays as it is.
func StorableNumbers(raw []byte) []byte {
	return replaceNumbers(raw, func(number string) string {
		f, err := strconv.ParseFloat(number, 64)
		switch {
		case err != nil || math.Abs(f) >= 1e30:
			return "null"
		case math.Abs(f) < 1e-30:
			return "0"
		}
		return number
	})
}

// shortNumbers returns JSON with a text like "1e+400" in place of every number too large for a float64.
func shortNumbers(raw []byte) []byte {
	return replaceNumbers(raw, func(number string) string {
		digits := strings.TrimPrefix(number, "-")
		whole := strings.IndexAny(digits, ".eE")
		if whole < 0 {
			whole = len(digits)
		}
		if whole <= 309 { // a longer one is too large, and to parse it takes milliseconds
			if _, err := strconv.ParseFloat(number, 64); err == nil {
				return number
			}
		}
		if whole > 30 {
			number = fmt.Sprintf("%s%ce+%d", number[:len(number)-len(digits)], digits[0], whole-1)
		}
		return `"` + number + `"`
	})
}

// replaceNumbers returns valid JSON with what replace makes of every number that has an exponent or more than 30
// characters. Any other number is ordinary.
func replaceNumbers(raw []byte, replace func(number string) string) []byte {
	var out []byte
	done := 0 // raw is in out up to here
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case c == '"':
			for i++; i < len(raw) && raw[i] != '"'; i++ {
				if raw[i] == '\\' {
					i++
				}
			}
		case c == '-' || c >= '0' && c <= '9':
			start, exponent := i, false
			for ; i < len(raw); i++ {
				if d := raw[i]; d == 'e' || d == 'E' {
					exponent = true
				} else if (d < '0' || d > '9') && d != '.' && d != '+' && d != '-' {
					break
				}
			}
			if number := string(raw[start:i]); exponent || len(number) > 30 {
				if other := replace(number); other != number {
					out = append(append(out, raw[done:start]...), other...)
					done = i
				}
			}
			i-- // the character after the number is next
		}
	}
	if done == 0 {
		return raw
	}
	return append(out, raw[done:]...)
}
