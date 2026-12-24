package boringfail

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestParseMode(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  Mode
		ok    bool
	}{
		{"", ModeValidity, true},
		{"validity", ModeValidity, true},
		{" TBS-Only ", ModeTBSOnly, true},
		{"other", "", false},
	} {
		got, err := ParseMode(tc.value)
		if (err == nil) != tc.ok || got != tc.want {
			t.Fatalf("ParseMode(%q) = %q, %v; want %q, ok=%v", tc.value, got, err, tc.want, tc.ok)
		}
	}
}

func TestBuildMalformedLeafValidityMode(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	malformed, leaf, err := BuildMalformedLeaf("fixture.invalid", key, ModeValidity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(malformed); err == nil {
		t.Fatal("validity-corrupted leaf was parsed by the strict X.509 parser")
	}
	if !bytes.Contains(malformed, []byte("XXXXXXXX")) {
		t.Fatal("validity times were not corrupted")
	}
	assertOuterFields(t, malformed, 3)
	if leaf == nil || leaf.VerifyHostname("fixture.invalid") != nil {
		t.Fatal("leaf template does not match host")
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("attacker key does not match leaf public key")
	}
}

func TestBuildMalformedLeafTBSOnlyMode(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	malformed, leaf, err := BuildMalformedLeaf("127.0.0.1", key, ModeTBSOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(malformed); err == nil {
		t.Fatal("TBS-only leaf was parsed by the strict X.509 parser")
	}
	assertOuterFields(t, malformed, 1)
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(malformed, &outer)
	if err != nil || len(rest) != 0 || outer.Tag != 16 {
		t.Fatal("TBS-only leaf is not an outer SEQUENCE")
	}
	var tbs asn1.RawValue
	if _, err := asn1.Unmarshal(outer.Bytes, &tbs); err != nil || tbs.Tag != 16 {
		t.Fatal("first field is not TBSCertificate")
	}
	if leaf == nil || leaf.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("IP leaf template does not match host")
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("attacker key does not match leaf public key")
	}
}

func assertOuterFields(t *testing.T, der []byte, want int) {
	t.Helper()
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 || outer.Class != 0 || outer.Tag != 16 || !outer.IsCompound {
		t.Fatal("malformed leaf is not a structurally valid outer SEQUENCE")
	}
	fields := 0
	for rest = outer.Bytes; len(rest) > 0; fields++ {
		var field asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			t.Fatal(err)
		}
	}
	if fields != want {
		t.Fatalf("outer SEQUENCE has %d fields, want %d", fields, want)
	}
}

func TestBuildMalformedLeafInputErrors(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildMalformedLeaf("", key, ModeValidity); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, _, err := BuildMalformedLeaf("fixture.invalid", nil, ModeValidity); err == nil {
		t.Fatal("nil key accepted")
	}
	if _, _, err := BuildMalformedLeaf("fixture.invalid", key, Mode("bogus")); err == nil {
		t.Fatal("unsupported mode accepted")
	}
}
