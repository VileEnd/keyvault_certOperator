package domain_test

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- test asserts the identifier Azure uses.
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

func TestParseBundleAcceptsEveryKeyEncoding(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")

	// Certbot <=3.0.1 and >=3.2.0 emit PKCS#8, Certbot 3.1.0 emitted PKCS#1, and
	// cert-manager defaults to PKCS#1. All three must parse.
	tests := []struct {
		name     string
		keyType  testutil.KeyType
		encoding testutil.KeyEncoding
	}{
		{"RSA PKCS#8", testutil.RSA2048, testutil.PKCS8},
		{"RSA PKCS#1", testutil.RSA2048, testutil.PKCS1},
		{"ECDSA PKCS#8", testutil.ECDSAP256, testutil.PKCS8},
		{"ECDSA SEC1", testutil.ECDSAP256, testutil.SEC1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			leaf := inter.Issue(t, testutil.LeafOptions{
				DNSNames: []string{"*.example.com", "example.com"},
				KeyType:  tc.keyType,
			})

			bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, tc.encoding))
			if err != nil {
				t.Fatalf("ParseBundle: %v", err)
			}
			if !bundle.Leaf.Equal(leaf.Cert) {
				t.Error("wrong certificate selected as leaf")
			}
			if len(bundle.Chain) != 1 || !bundle.Chain[0].Equal(inter.Cert) {
				t.Errorf("chain = %d certs, want the intermediate", len(bundle.Chain))
			}
		})
	}
}

func TestParseBundleIdentifiesLeafRegardlessOfOrder(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.example.com"}}).
		WithChain(inter.Cert, root.Cert)

	// "kubectl create secret tls" performs almost no validation, so the order in
	// tls.crt cannot be trusted. The leaf is the certificate matching the key.
	for _, tc := range []struct {
		name string
		pem  []byte
	}{
		{"leaf first", leaf.CertPEM(t)},
		{"leaf last", leaf.CertPEMReversed(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bundle, err := domain.ParseBundle(tc.pem, leaf.KeyPEM(t, testutil.PKCS8))
			if err != nil {
				t.Fatalf("ParseBundle: %v", err)
			}
			if !bundle.Leaf.Equal(leaf.Cert) {
				t.Fatal("leaf not identified by key match")
			}
			// Application Gateway needs leaf then intermediate then root.
			if len(bundle.Chain) != 2 {
				t.Fatalf("chain = %d certs, want 2", len(bundle.Chain))
			}
			if !bundle.Chain[0].Equal(inter.Cert) {
				t.Error("intermediate should come first in the chain")
			}
			if !bundle.Chain[1].Equal(root.Cert) {
				t.Error("root should come last in the chain")
			}
		})
	}
}

func TestParseBundleErrors(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	leafA := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"a.example.com"}})
	leafB := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"b.example.com"}})
	edwards := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"c.example.com"}, KeyType: testutil.Ed25519})
	garbled := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})

	tests := []struct {
		name    string
		certPEM []byte
		keyPEM  []byte
		want    error
		text    string
	}{
		{"no certificates", []byte("not a pem"), leafA.KeyPEM(t, testutil.PKCS8), domain.ErrNoCertificates, ""},
		{"no certificate in a certificate block", garbled, leafA.KeyPEM(t, testutil.PKCS8), nil, "parsing certificate"},
		{"no private key", leafA.CertPEM(t), []byte("not a pem"), domain.ErrNoPrivateKey, ""},
		{"key does not match", leafA.CertPEM(t), leafB.KeyPEM(t, testutil.PKCS8), domain.ErrKeyMismatch, ""},
		// cert-manager issues it, and Key Vault would refuse it with its own words.
		{"a key that Key Vault does not take", edwards.CertPEM(t), edwards.KeyPEM(t, testutil.PKCS8),
			domain.ErrUnsupportedKey, "RSA and ECDSA"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := domain.ParseBundle(tc.certPEM, tc.keyPEM)
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if !errors.Is(err, domain.ErrInvalidSource) || !strings.Contains(err.Error(), tc.text) {
				t.Errorf("err = %v, want ErrInvalidSource with %q in it", err, tc.text)
			}
		})
	}
}

func TestParsePrivateKeyRefusesNumbersThatAreTooLarge(t *testing.T) {
	t.Parallel()
	// Go computes with the numbers of an RSA key before it compares them. With a made-up key it
	// would do that for minutes to days, and nothing stops it.
	type prime struct{ Prime, Exp, Coeff *big.Int }
	type rsaKey struct {
		Version              int
		N                    *big.Int
		E                    int
		D, P, Q, Dp, Dq, Inv *big.Int
		More                 []prime `asn1:"optional,omitempty"`
	}
	number := func(bits uint) *big.Int { return new(big.Int).SetBit(big.NewInt(1), int(bits-1), 1) }
	key := func(change func(*rsaKey)) []byte {
		small := number(1024)
		k := rsaKey{N: small, E: 65537, D: small, P: small, Q: small, Dp: small, Dq: small, Inv: small}
		change(&k)
		der, err := asn1.Marshal(k)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	wrapped := func(der []byte) []byte {
		der, err := asn1.Marshal(struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}}, Key: der})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	for name, tc := range map[string]struct {
		der      []byte
		tooLarge bool
	}{
		// They are made up as well, but Key Vault takes keys of this size.
		"every number is as large as allowed": {key(func(k *rsaKey) { k.N, k.D, k.P, k.Q = number(4096), number(4096), number(4096), number(4096) }), false},
		"N":                                   {key(func(k *rsaKey) { k.N = number(4097) }), true},
		"D":                                   {key(func(k *rsaKey) { k.D = number(4097) }), true},
		"P":                                   {key(func(k *rsaKey) { k.P = number(4097) }), true},
		"Q":                                   {key(func(k *rsaKey) { k.Q = number(4097) }), true},
		"P in PKCS#8":                         {wrapped(key(func(k *rsaKey) { k.P = number(4097) })), true},
		"many primes": {key(func(k *rsaKey) {
			k.Version, k.More = 1, slices.Repeat([]prime{{number(1024), number(1024), number(1024)}}, 10)
		}), true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := domain.ErrNoPrivateKey
			if tc.tooLarge {
				want = domain.ErrUnsupportedKey
			}
			_, err := domain.ParsePrivateKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: tc.der}))
			if !errors.Is(err, want) || strings.Contains(err.Error(), "4096 bits") != tc.tooLarge {
				t.Errorf("err = %v, want %v, and the largest size if it is too large: %v", err, want, tc.tooLarge)
			}
		})
	}
}

func TestParsePrivateKeyFindsTheKeyBehindALargeBlock(t *testing.T) {
	t.Parallel()
	leaf := testutil.SelfSigned(t, testutil.LeafOptions{DNSNames: []string{"a.example.com"}, KeyType: testutil.ECDSAP256})
	request := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: make([]byte, 5000)})
	if _, err := domain.ParsePrivateKey(slices.Concat(request, leaf.KeyPEM(t, testutil.PKCS8))); err != nil {
		t.Errorf("ParsePrivateKey: %v", err)
	}
}

func TestParsePrivateKeyTriesTenBlocks(t *testing.T) {
	t.Parallel()
	leaf := testutil.SelfSigned(t, testutil.LeafOptions{DNSNames: []string{"a.example.com"}, KeyType: testutil.ECDSAP256})
	key, certificate := leaf.KeyPEM(t, testutil.SEC1), leaf.CertPEM(t)
	// openssl writes such a block in front of the key.
	other := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte("not a key")})

	file := slices.Concat(bytes.Repeat(certificate, 20), bytes.Repeat(other, 9), key)
	if _, err := domain.ParsePrivateKey(file); err != nil {
		t.Errorf("the key is the tenth block that is no certificate: %v", err)
	}
	if _, err := domain.ParsePrivateKey(slices.Concat(other, file)); !errors.Is(err, domain.ErrNoPrivateKey) {
		t.Errorf("err = %v, want %v: every made-up key costs time", err, domain.ErrNoPrivateKey)
	}
}

func TestThumbprintMatchesAzureX5T(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.example.com"}})

	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	// Key Vault's X509Thumbprint is the SHA-1 of the leaf DER. Matching it
	// exactly is what lets one GetCertificate decide whether to import.
	want := sha1.Sum(leaf.Cert.Raw) // #nosec G401 -- identifier, not a security primitive.
	if !bytes.Equal(bundle.Thumbprint(), want[:]) {
		t.Errorf("Thumbprint() = %x, want %x", bundle.Thumbprint(), want)
	}
}

func TestChainDigestDetectsIntermediateRotation(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "intermediate R10")
	rotated := root.Intermediate(t, "intermediate R11")

	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.example.com"}})

	original, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	// Same leaf, different chain: exactly what a CA intermediate rotation looks
	// like. The thumbprint cannot see it, so the chain digest must.
	reissued, err := domain.ParseBundle(
		append(leaf.LeafOnlyPEM(t), testutil.EncodeCertPEM(t, rotated.Cert)...),
		leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	if !bytes.Equal(original.Thumbprint(), reissued.Thumbprint()) {
		t.Fatal("precondition failed: leaf thumbprints should be identical")
	}
	if original.ChainDigest() == reissued.ChainDigest() {
		t.Error("ChainDigest() did not change when the intermediate rotated")
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	now := time.Now()

	tests := []struct {
		name string
		opts testutil.LeafOptions
		want error
	}{
		{
			name: "valid",
			opts: testutil.LeafOptions{DNSNames: []string{"*.example.com"}},
		},
		{
			// Key Vault rejects expired certificates with an opaque 400, so we
			// fail locally with something a user can act on.
			name: "expired",
			opts: testutil.LeafOptions{
				DNSNames:  []string{"*.example.com"},
				NotBefore: now.Add(-48 * time.Hour),
				NotAfter:  now.Add(-time.Hour),
			},
			want: domain.ErrExpired,
		},
		{
			name: "not yet valid",
			opts: testutil.LeafOptions{
				DNSNames:  []string{"*.example.com"},
				NotBefore: now.Add(time.Hour),
				NotAfter:  now.Add(48 * time.Hour),
			},
			want: domain.ErrNotYetValid,
		},
		{
			name: "no DNS names",
			opts: testutil.LeafOptions{},
			want: domain.ErrNoDNSNames,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			leaf := root.Issue(t, tc.opts)
			bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
			if err != nil {
				t.Fatalf("ParseBundle: %v", err)
			}
			if err := bundle.Validate(now); !errors.Is(err, tc.want) {
				t.Errorf("Validate() = %v, want %v", err, tc.want)
			}
		})
	}
}
