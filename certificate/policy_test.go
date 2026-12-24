package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"testing"
)

func TestStaticAndDynamicCertificateSelection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	source, err := OpenDynamic(dir)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := source.Leaf("one.fixture.invalid")
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	static := Pair{
		Cert:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})),
		Key:     string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		Domains: []string{"one.fixture.invalid"},
	}
	// Static leaves work with a public-only root, without access to its signing key.
	config := Config{CA: &Pair{Cert: string(source.PublicPEM())}, Sites: []Pair{static}}
	material, err := Load(config, dir)
	if err != nil {
		t.Fatal(err)
	}
	if material.Authority != nil || !bytes.Equal(material.Public, source.PublicPEM()) {
		t.Fatal("public-only CA was not preserved")
	}
	selected, err := material.Lookup("one.fixture.invalid")
	if err != nil || selected == nil || !bytes.Equal(selected.Certificate[0], leaf.Certificate[0]) {
		t.Fatal("static certificate not returned")
	}
	if cert, err := material.Lookup("other.fixture.invalid"); cert != nil || err != nil {
		t.Fatal("missing certificate must return nil without automatic signing")
	}
	material.Authority = source
	if cert, err := material.Lookup("other.fixture.invalid"); cert != nil || err != nil {
		t.Fatal("having CA key must not implicitly enable signing")
	}
	material.AutoGenerate = true
	selected, err = material.Lookup("other.fixture.invalid")
	if err != nil || selected == nil || selected.Leaf.VerifyHostname("other.fixture.invalid") != nil {
		t.Fatal("explicit automatic signing did not issue certificate")
	}
	selected, err = material.Lookup("one.fixture.invalid")
	if err != nil || selected == nil || !bytes.Equal(selected.Certificate[0], leaf.Certificate[0]) {
		t.Fatal("static certificate must take precedence")
	}
	config.Sites[0].Domains = []string{"not-covered.invalid"}
	if _, err := Load(config, dir); err == nil {
		t.Fatal("site scope outside certificate SAN accepted")
	}
}
