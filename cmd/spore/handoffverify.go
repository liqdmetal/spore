package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/liqdmetal/spore/internal/bounds"
	"github.com/liqdmetal/spore/internal/handoff"
)

func verifyHandoffArtifact(fs *flag.FlagSet, operation string, args []string, out io.Writer) error {
	input := fs.String("in", "", "signed artifact JSON")
	objective := fs.String("objective-id", "", "expected objective ID")
	policy := fs.String("policy-hash", "", "expected policy commitment")
	result := fs.String("result-hash", "", "expected deliverable commitment")
	buyer := fs.String("buyer-pub", "", "independently pinned buyer signing key")
	var provider string
	if operation == "verify-delivery" {
		fs.StringVar(&provider, "provider-pub", "", "independently pinned provider signing key")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || *input == "" || *objective == "" || *policy == "" || *result == "" || *buyer == "" {
		return errors.New("handoff verification requires a file, objective, policy, result and buyer pin")
	}
	if operation == "verify-delivery" {
		if provider == "" {
			return errors.New("handoff: verify-delivery requires an independent provider pin")
		}
		raw, err := bounds.ReadBound(*input, handoff.MaxMessage)
		if err != nil {
			return err
		}
		e, err := handoff.Decode(raw)
		if err != nil {
			return err
		}
		m := e.Message
		o := m.Terms.Registration.Objective
		if m.Kind != "deliver" || m.Terms.Registration.Source != "" || m.Terms.Provider.Pinned != provider || m.Terms.Buyer.Pinned != *buyer || o.ObjectiveID != *objective || o.PolicyHash != *policy || m.ResultHash != *result {
			return errors.New("handoff: signed delivery differs from expected terms or signers")
		}
		return json.NewEncoder(out).Encode(map[string]bool{"provider_delivery_verified": true})
	}
	raw, err := bounds.ReadBound(*input, 4096)
	if err != nil {
		return err
	}
	var a handoff.Acceptance
	if err := handoff.DecodeJSON(raw, &a, 4096); err != nil {
		return err
	}
	if err := a.Verify(*objective, *policy, *result, *buyer); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]bool{"buyer_acceptance_verified": true})
}
