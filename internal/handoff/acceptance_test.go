package handoff

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestPortableRepairAcceptance(t *testing.T) {
	brief, buyer, provider := fixtures(t)
	brief.Message.Terms.ID = "00000000000000000000000000000001"
	brief.Message.EventID = "00000000000000000000000000000002"
	brief.Message.Terms.Registration.ObservedAt = 1700000000
	brief.Message.Terms.ExpiresAt = 1700604800
	brief.Message.Terms.Registration.Objective.ObjectiveID = "repair:demo"
	brief.Message.Policy = []byte("Buyer accepts after the repair passes inspection.\n")
	brief.Message.Terms.Registration.Objective.PolicyHash = Commitment(brief.Message.Policy)
	brief, err := Sign(brief.Message, buyer)
	must(t, err)
	delivery := next(t, brief, "deliver", provider)
	delivery.Message.EventID = "00000000000000000000000000000003"
	delivery.Message.Content = []byte("Pump seal replaced; pressure test passed.\n")
	delivery.Message.ResultHash = Commitment(delivery.Message.Content)
	delivery, err = Sign(delivery.Message, provider)
	must(t, err)
	decision := next(t, delivery, "accept", buyer)
	r := Record{Local: brief.Message.Terms.Buyer, Session: "0011223344556677", Events: []Envelope{brief, delivery, decision}}
	a, err := ExportAcceptance(r, buyer)
	must(t, err)
	must(t, a.Verify("repair:demo", Commitment(brief.Message.Policy), Commitment(delivery.Message.Content), r.Local.Pinned))
	raw, err := json.MarshalIndent(a, "", "  ")
	must(t, err)
	vector, err := os.ReadFile("testdata/repair-acceptance.json")
	if err != nil || !bytes.Equal(append(raw, '\n'), vector) {
		t.Errorf("repair acceptance vector mismatch (read error: %v):\n%s", err, raw)
	}
	raw, err = json.MarshalIndent(delivery, "", "  ")
	must(t, err)
	vector, err = os.ReadFile("testdata/repair-delivery.json")
	if err != nil || !bytes.Equal(append(raw, '\n'), vector) {
		t.Errorf("repair delivery vector mismatch (read error: %v):\n%s", err, raw)
	}
	for _, altered := range []func(*Acceptance){
		func(v *Acceptance) { v.ObjectiveID += "2" },
		func(v *Acceptance) { v.PolicyHash = Commitment([]byte("different policy")) },
		func(v *Acceptance) { v.ResultHash = Commitment([]byte("different result")) },
		func(v *Acceptance) { v.BuyerPub = brief.Message.Terms.Provider.Pinned },
		func(v *Acceptance) { v.Signature = delivery.Signature },
	} {
		bad := a
		altered(&bad)
		if bad.Verify(a.ObjectiveID, a.PolicyHash, a.ResultHash, a.BuyerPub) == nil ||
			bad.Verify(bad.ObjectiveID, bad.PolicyHash, bad.ResultHash, bad.BuyerPub) == nil {
			t.Fatal("accepted an altered attestation")
		}
	}
	if _, err := ExportAcceptance(r, provider); err == nil {
		t.Fatal("provider exported buyer acceptance")
	}
	r.Events[2] = next(t, delivery, "reject", buyer)
	if _, err := ExportAcceptance(r, buyer); err == nil {
		t.Fatal("exported rejected handoff")
	}
	r.Events[2] = decision
	r.Events[1].Signature = brief.Signature
	if _, err := ExportAcceptance(r, buyer); err == nil {
		t.Fatal("exported tampered private history")
	}
}
