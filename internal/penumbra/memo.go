// Package penumbra encodes Spore pointers for an encrypted Penumbra
// transaction memo. A memo can be shared by multiple outputs: use a
// dedicated transaction and never treat the return address as a pin.
package penumbra

import (
	"encoding/base64"
	"errors"
	"strings"

	"github.com/liqdmetal/spore/internal/chain"
	"github.com/liqdmetal/spore/internal/ratchetwire"
)

const prefix = "spore:e2:"

func EncodeMemo(p chain.Payload) (string, error) {
	if _, err := ratchetwire.ParsePointerPayload(p); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(p), nil
}
func DecodeMemo(text string) (chain.Payload, error) {
	data, ok := strings.CutPrefix(text, prefix)
	if ok && (len(data) == 99 || len(data) == 142) {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(data)
		if err == nil {
			canonical, err := EncodeMemo(raw)
			if err == nil && canonical == text {
				return raw, nil
			}
		}
	}
	return nil, errors.New("penumbra: invalid Spore memo")
}
