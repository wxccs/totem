package otp

// steamAlphabet is the 26-character Steam Guard code alphabet (no 0, 1,
// vowels, S or Z).
const steamAlphabet = "23456789BCDFGHJKMNPQRTVWXY"

// Steam generates a five-character Steam Guard code for the given Unix
// timestamp in milliseconds, adjusted by serverTimeDiffMs.
func Steam(secret []byte, unixMs, serverTimeDiffMs int64) (string, error) {
	counter, err := timeCounter(unixMs, serverTimeDiffMs, 30)
	if err != nil {
		return "", err
	}
	full, err := fullCode(secret, counter, SHA1, true)
	if err != nil {
		return "", err
	}

	code := make([]byte, 5)
	for i := range code {
		code[i] = steamAlphabet[full%26]
		full /= 26
	}
	return string(code), nil
}

// BattleNet generates an eight-digit Battle.net code for the given Unix
// timestamp in milliseconds, adjusted by serverTimeDiffMs.
func BattleNet(secret []byte, unixMs, serverTimeDiffMs int64) (string, error) {
	counter, err := timeCounter(unixMs, serverTimeDiffMs, 30)
	if err != nil {
		return "", err
	}
	full, err := fullCode(secret, counter, SHA1, true)
	if err != nil {
		return "", err
	}
	return decimalCode(full, 8), nil
}

// Trion generates a six-digit Trion/Glyph code for the given Unix timestamp
// in milliseconds, adjusted by serverTimeDiffMs. The secret is used as
// literal bytes: callers pass the ASCII text key, not a Base32 decode. The
// Trion variant does not mask the sign bit and keeps the first six digits
// of the eight-digit result.
func Trion(secret []byte, unixMs, serverTimeDiffMs int64) (string, error) {
	counter, err := timeCounter(unixMs, serverTimeDiffMs, 30)
	if err != nil {
		return "", err
	}
	full, err := fullCode(secret, counter, SHA1, false)
	if err != nil {
		return "", err
	}
	code := decimalCode(full%100_000_000, 8)
	return code[:6], nil
}
