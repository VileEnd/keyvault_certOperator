package pkcs12_test

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"

	gopkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/pkcs12"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

func TestEncodeRoundTripsTheFullChain(t *testing.T) {
	t.Parallel()
	// Application Gateway requires the complete chain with the leaf topmost, and
	// names an incomplete chain as a leading cause of certificate failures. Every
	// profile must therefore preserve leaf and intermediates alike.
	profiles := []pkcs12.Profile{pkcs12.ProfileLegacy, pkcs12.ProfilePasswordless, pkcs12.ProfileModern}

	for _, profile := range profiles {
		t.Run(string(profile), func(t *testing.T) {
			t.Parallel()
			root := testutil.NewRootCA(t, "test root")
			inter := root.Intermediate(t, "test intermediate")
			leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com", "x.com"}}).
				WithChain(inter.Cert, root.Cert)

			bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
			if err != nil {
				t.Fatalf("ParseBundle: %v", err)
			}

			encoder, err := pkcs12.NewEncoder(profile)
			if err != nil {
				t.Fatalf("NewEncoder: %v", err)
			}
			blob, password, err := encoder.Encode(bundle)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}

			key, cert, caCerts, err := gopkcs12.DecodeChain(blob, password)
			if err != nil {
				t.Fatalf("DecodeChain: %v", err)
			}
			if key == nil {
				t.Error("private key missing; Application Gateway requires it")
			}
			if !cert.Equal(leaf.Cert) {
				t.Error("decoded certificate is not the leaf")
			}
			if len(caCerts) != 2 {
				t.Fatalf("chain = %d certificates, want the intermediate and the root", len(caCerts))
			}
		})
	}
}

func TestEncodeNormalisesPKCS1KeysToPKCS8(t *testing.T) {
	t.Parallel()
	// Key Vault accepts only PKCS#8 private keys. Certbot 3.1.0 and cert-manager
	// both emit PKCS#1, so this normalisation is what makes those sources work
	// at all. go-pkcs12 always marshals PKCS#8 inside the archive.
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{
		DNSNames: []string{"*.x.com"},
		KeyType:  testutil.RSA2048,
	})

	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS1))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	encoder, err := pkcs12.NewEncoder(pkcs12.ProfileLegacy)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	blob, password, err := encoder.Encode(bundle)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, _, _, err := gopkcs12.DecodeChain(blob, password); err != nil {
		t.Fatalf("DecodeChain: %v", err)
	}
}

func TestPasswordlessProfileUsesAnEmptyPassword(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	encoder, err := pkcs12.NewEncoder(pkcs12.ProfilePasswordless)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	_, password, err := encoder.Encode(bundle)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if password != "" {
		t.Errorf("password = %q, want empty -- the passwordless encoder requires it", password)
	}
}

func TestNewEncoder(t *testing.T) {
	t.Parallel()
	// An empty profile must default rather than fail, so the CRD field is optional.
	encoder, err := pkcs12.NewEncoder("")
	if err != nil {
		t.Fatalf("NewEncoder(\"\"): %v", err)
	}
	if encoder.ContentType() != app.ContentTypePKCS12 {
		t.Errorf("content type = %q, want %q", encoder.ContentType(), app.ContentTypePKCS12)
	}
	if _, err := pkcs12.NewEncoder("des3-but-fancy"); err == nil {
		t.Error("expected an error for an unknown profile")
	}
}

func TestEncodeRejectsANilBundle(t *testing.T) {
	t.Parallel()
	encoder, err := pkcs12.NewEncoder(pkcs12.ProfileLegacy)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	if _, _, err := encoder.Encode(nil); !errors.Is(err, domain.ErrNoCertificates) {
		t.Errorf("Encode(nil) = %v, want ErrNoCertificates", err)
	}
}

func TestModernProfileUsesAHighEntropyPassword(t *testing.T) {
	t.Parallel()
	// Modern2023 applies real encryption, so a low-entropy password would be a
	// genuine weakness rather than a formality. Two encodings must also not
	// reuse the same password.
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	encoder, err := pkcs12.NewEncoder(pkcs12.ProfileModern)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}

	_, first, err := encoder.Encode(bundle)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	_, second, err := encoder.Encode(bundle)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	if len(first) < 32 {
		t.Errorf("password length = %d, want a high-entropy value", len(first))
	}
	if first == second {
		t.Error("the same password was reused across encodings")
	}
}

func TestLegacyProfileIsTheDefault(t *testing.T) {
	t.Parallel()
	// The default must be the 3DES/SHA-1 profile: Azure's Application Gateway
	// troubleshooting guidance names TripleDES-SHA1 as the maximum-compatibility
	// encoding and warns that some Azure services cannot parse AES-256-CBC.
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	defaulted, err := pkcs12.NewEncoder("")
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	explicit, err := pkcs12.NewEncoder(pkcs12.ProfileLegacy)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}

	blob, defaultedPassword, err := defaulted.Encode(bundle)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	_, explicitPassword, err := explicit.Encode(bundle)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if defaultedPassword != explicitPassword {
		t.Errorf("the empty profile did not default to legacy: %q vs %q", defaultedPassword, explicitPassword)
	}
	// The archive names its algorithms in the clear: once for the certificates and
	// once for the key. RC2 has the same password, and would encrypt only the key
	// with 3DES.
	tripleDES, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3})
	if err != nil {
		t.Fatal(err)
	}
	if got := bytes.Count(blob, tripleDES); got != 2 {
		t.Errorf("the archive names 3DES %d times, want 2", got)
	}
}
