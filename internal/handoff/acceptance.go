package handoff

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/liqdmetal/spore/internal/secure"
)

const AcceptanceProtocol = "spore.work-acceptance/v1"

// Acceptance is a buyer's portable attestation to a single accepted work result.
// Contact addresses, session IDs, provider identity and private content stay local.
type Acceptance struct {
	Protocol    string `json:"protocol"`
	ObjectiveID string `json:"objective_id"`
	PolicyHash  string `json:"policy_hash"`
	ResultHash  string `json:"result_hash"`
	BuyerPub    string `json:"buyer_pub"`
	Signature   string `json:"signature"`
}

func (a Acceptance) transcript() ([]byte, error) {
	if a.Protocol != AcceptanceProtocol || !utf8.ValidString(a.ObjectiveID) || strings.TrimSpace(a.ObjectiveID) == "" ||
		len(a.ObjectiveID) > 256 || strings.IndexFunc(a.ObjectiveID, unicode.IsControl) >= 0 ||
		!validHash(a.PolicyHash) || !validHash(a.ResultHash) || !validHex(a.BuyerPub, ed25519.PublicKeySize) {
		return nil, errors.New("handoff: invalid acceptance fields")
	}
	return []byte(strings.Join([]string{a.Protocol, a.ObjectiveID, a.PolicyHash, a.ResultHash, a.BuyerPub}, "\x00")), nil
}

func ExportAcceptance(r Record, identity []byte) (Acceptance, error) {
	if err := validateRecord(r); err != nil {
		return Acceptance{}, err
	}
	m := r.Latest()
	if m.Kind != "accept" || r.Local != m.Terms.Buyer || m.Terms.Registration.Source != "" {
		return Acceptance{}, errors.New("handoff: only the buyer can export an accepted work result")
	}
	key, err := secure.SigKeypairOf(identity)
	if err != nil {
		return Acceptance{}, err
	}
	defer clear(key)
	o := m.Terms.Registration.Objective
	a := Acceptance{Protocol: AcceptanceProtocol, ObjectiveID: o.ObjectiveID, PolicyHash: o.PolicyHash,
		ResultHash: m.ResultHash, BuyerPub: m.Terms.Buyer.Pinned}
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != a.BuyerPub {
		return Acceptance{}, errors.New("handoff: acceptance requires the buyer's local identity")
	}
	data, err := a.transcript()
	if err != nil {
		return Acceptance{}, err
	}
	a.Signature = hex.EncodeToString(ed25519.Sign(key, data))
	return a, nil
}

// Verify checks independent expectations as well as the signature. A key taken
// from the offered file cannot establish which buyer the caller intended.
func (a Acceptance) Verify(objectiveID, policyHash, resultHash, buyerPub string) error {
	if a.ObjectiveID != objectiveID || a.PolicyHash != policyHash || a.ResultHash != resultHash || a.BuyerPub != buyerPub {
		return errors.New("handoff: acceptance differs from expected objective, policy, result or buyer")
	}
	data, err := a.transcript()
	if err != nil {
		return err
	}
	pub, _ := hex.DecodeString(a.BuyerPub)
	sig, err := hex.DecodeString(a.Signature)
	if err != nil || !validHex(a.Signature, ed25519.SignatureSize) || !ed25519.Verify(pub, data, sig) {
		return errors.New("handoff: invalid acceptance signature")
	}
	return nil
}
