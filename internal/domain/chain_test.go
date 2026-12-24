package domain_test

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

func TestParseBundleKeepsUnrelatedCertificatesRatherThanDroppingThem(t *testing.T) {
	t.Parallel()
	// A Secret can accumulate a stale intermediate after a CA rotation. Silently
	// discarding it would change what reaches Application Gateway without any
	// signal, so anything that does not link into the chain is preserved at the
	// end instead.
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	stranger := testutil.NewRootCA(t, "unrelated authority")

	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})
	certPEM := append(leaf.CertPEM(t), testutil.EncodeCertPEM(t, stranger.Cert)...)

	bundle, err := domain.ParseBundle(certPEM, leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	if len(bundle.Chain) != 2 {
		t.Fatalf("chain = %d certificates, want the intermediate plus the stray one", len(bundle.Chain))
	}
	// The real issuer must still come first: Application Gateway needs the leaf
	// topmost and the chain in issuer order.
	if !bundle.Chain[0].Equal(inter.Cert) {
		t.Error("the issuing intermediate should lead the chain")
	}
	if !bundle.Chain[1].Equal(stranger.Cert) {
		t.Error("the unrelated certificate should be preserved at the end")
	}
}

func TestParseBundleIsStableForAGivenInput(t *testing.T) {
	t.Parallel()
	// An unstable chain order would change the chain digest on every reconcile
	// and mint a new permanent Key Vault version each time.
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	strayA := testutil.NewRootCA(t, "stray a")
	strayB := testutil.NewRootCA(t, "stray b")

	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})
	certPEM := leaf.CertPEM(t)
	certPEM = append(certPEM, testutil.EncodeCertPEM(t, strayA.Cert)...)
	certPEM = append(certPEM, testutil.EncodeCertPEM(t, strayB.Cert)...)

	first, err := domain.ParseBundle(certPEM, leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	for i := range 10 {
		next, err := domain.ParseBundle(certPEM, leaf.KeyPEM(t, testutil.PKCS8))
		if err != nil {
			t.Fatalf("ParseBundle: %v", err)
		}
		if first.ChainDigest() != next.ChainDigest() {
			t.Fatalf("chain digest changed on iteration %d: %s vs %s",
				i, first.ChainDigest(), next.ChainDigest())
		}
	}
}

func TestParseBundleOrdersALongChain(t *testing.T) {
	t.Parallel()
	authority := testutil.NewRootCA(t, "ca 0")
	want := []*x509.Certificate{authority.Cert}
	for i := range 9 {
		authority = authority.Intermediate(t, fmt.Sprintf("ca %d", i+1))
		want = slices.Insert(want, 0, authority.Cert)
	}
	leaf := authority.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}}).WithChain(want...)

	bundle, err := domain.ParseBundle(leaf.CertPEMReversed(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if !slices.EqualFunc(bundle.Chain, want, (*x509.Certificate).Equal) {
		t.Error("ten links are not in issuer order")
	}
}

func TestParseBundleStopsWalkingAfterTenLinks(t *testing.T) {
	t.Parallel()
	// Every link can cost a signature check for each certificate in the Secret. One
	// that is full of CA certificates with the same name would keep the operator
	// busy for minutes, and no other certificate would be synced meanwhile.
	root := testutil.NewRootCA(t, "same name")
	issuer := root.Intermediate(t, "same name")
	leaf := issuer.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})
	certPEM := leaf.CertPEM(t)
	for range 30 {
		certPEM = append(certPEM, testutil.EncodeCertPEM(t, root.Intermediate(t, "same name").Cert)...)
	}

	bundle, err := domain.ParseBundle(certPEM, leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if len(bundle.Chain) != 31 {
		t.Fatalf("chain = %d certificates, want all 31", len(bundle.Chain))
	}
	if !bundle.Chain[0].Equal(issuer.Cert) {
		t.Error("the issuer should lead the chain")
	}
	// Whatever is not walked is appended in this order. The walk itself would have
	// followed the order of the Secret.
	byContent := func(a, b *x509.Certificate) int { return bytes.Compare(a.Raw, b.Raw) }
	if !slices.IsSortedFunc(bundle.Chain[10:], byContent) {
		t.Error("the walk went on after ten links")
	}
}

func TestParseBundleChecksFewSignatures(t *testing.T) {
	t.Parallel()
	// A signature check against a huge key takes minutes.
	root := testutil.NewRootCA(t, "same name")
	for name, tc := range map[string]struct {
		issuer *testutil.Authority
		others int
		found  bool
	}{
		"the tenth certificate with the name":    {root, 9, true},
		"the eleventh certificate with the name": {root, 10, false},
		"an RSA key with 8192 bits":              {testutil.NewRSACA(t, "same name", 8192), 1, true},
		"a larger RSA key":                       {testutil.NewRSACA(t, "same name", 9216), 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var chain []*x509.Certificate
			for range tc.others {
				chain = append(chain, testutil.NewRootCA(t, "same name").Cert)
			}
			want := chain[0] // The first one with the right name is the best guess.
			if tc.found {
				want = tc.issuer.Cert
			}
			leaf := tc.issuer.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}}).
				WithChain(append(chain, tc.issuer.Cert)...)

			bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
			if err != nil {
				t.Fatalf("ParseBundle: %v", err)
			}
			if len(bundle.Chain) != tc.others+1 {
				t.Errorf("chain = %d certificates, want %d", len(bundle.Chain), tc.others+1)
			}
			if !bundle.Chain[0].Equal(want) {
				t.Errorf("the wrong certificate leads the chain, the issuer has to be found: %v", tc.found)
			}
		})
	}
}

// A root ends the chain, and the others are sorted behind it. But whether it is one, only its
// own key can tell.
func TestParseBundleDoesNotCheckAHugeRoot(t *testing.T) {
	t.Parallel()
	huge := testutil.NewRSACA(t, "same name", 9216)
	first, second := testutil.NewRootCA(t, "same name").Cert, testutil.NewRootCA(t, "same name").Cert
	if bytes.Compare(first.Raw, second.Raw) < 0 {
		first, second = second, first
	}
	leaf := huge.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}}).WithChain(huge.Cert, first, second)

	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if !bundle.Chain[0].Equal(huge.Cert) || !bundle.Chain[1].Equal(first) {
		t.Error("the chain ends at the huge root, so its signature was checked")
	}
}

func TestParseBundleHandlesALeafOnlySecret(t *testing.T) {
	t.Parallel()
	// Valid input, though Application Gateway wants intermediates too. It must
	// parse rather than fail, so the operator can report the real problem.
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})

	bundle, err := domain.ParseBundle(leaf.LeafOnlyPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if len(bundle.Chain) != 0 {
		t.Errorf("chain = %d certificates, want none", len(bundle.Chain))
	}
	if bundle.ChainDigest() == "" {
		t.Error("chain digest should still be computed from the leaf alone")
	}
}

func TestBundleAccessors(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	notBefore := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	notAfter := time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second)

	leaf := root.Issue(t, testutil.LeafOptions{
		DNSNames:  []string{"*.x.com", "x.com"},
		NotBefore: notBefore,
		NotAfter:  notAfter,
	})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	if !bundle.NotBefore().Equal(notBefore) {
		t.Errorf("NotBefore() = %s, want %s", bundle.NotBefore(), notBefore)
	}
	if !bundle.NotAfter().Equal(notAfter) {
		t.Errorf("NotAfter() = %s, want %s", bundle.NotAfter(), notAfter)
	}
	// The serial is stamped as a Key Vault tag, so it must be renderable.
	if serial := bundle.SerialHex(); serial == "" || strings.ContainsAny(serial, "ghijklmnopqrstuvwxyz") {
		t.Errorf("SerialHex() = %q, want lowercase hex", serial)
	}
	if got := bundle.DNSNames(); len(got) != 2 {
		t.Errorf("DNSNames() = %v, want both names", got)
	}
	// The hex thumbprint is what lands in status; it must match the raw bytes.
	if len(bundle.ThumbprintHex()) != 40 {
		t.Errorf("ThumbprintHex() = %q, want 40 hex characters for a SHA-1", bundle.ThumbprintHex())
	}
}
