package certificate

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"path/filepath"
	"testing"
)

func TestAuthorityPersistsAndIssuesScopedLeaf(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "instance")
	first, err := Open(dir, []string{"fixture.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Leaf("other.invalid"); err == nil {
		t.Fatal("issued a leaf beyond the approved scope")
	}
	leaf, err := first.Leaf("fixture.invalid")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(first.PublicPEM()) {
		t.Fatal("invalid public root")
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "fixture.invalid"}); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "other.invalid"}); err == nil {
		t.Fatal("leaf verifies for another DNS name")
	}
	second, err := Open(dir, []string{"fixture.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.PublicPEM(), second.PublicPEM()) {
		t.Fatal("instance root changed on restart")
	}
}

func TestDynamicLeafCacheIsBounded(t *testing.T) {
	dynamic, err := OpenDynamic(filepath.Join(t.TempDir(), "instance"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := dynamic.Leaf("first.fixture.invalid")
	if err != nil {
		t.Fatal(err)
	}
	again, err := dynamic.Leaf("first.fixture.invalid")
	if err != nil || first != again {
		t.Fatal("active leaf was not reused")
	}
	for i := range MaxHosts {
		if _, err := dynamic.Leaf(fmt.Sprintf("host-%d.fixture.invalid", i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(dynamic.leaves) != MaxHosts {
		t.Fatal("dynamic cache exceeded its bound")
	}
	if _, has := dynamic.leaves["first.fixture.invalid"]; has {
		t.Fatal("oldest leaf was not evicted")
	}
}
