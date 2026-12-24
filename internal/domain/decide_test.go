package domain_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

// reasons names the warnings, in order.
func reasons(warnings []domain.Warning) []string {
	var out []string
	for _, warning := range warnings {
		out = append(out, warning.Reason)
	}
	return out
}

func TestDecide(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "intermediate")
	rotated := root.Intermediate(t, "intermediate")
	now := time.Now()

	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com", "x.com"}})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	other := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com"}, NotAfter: leaf.Cert.NotAfter})
	otherBundle, err := domain.ParseBundle(other.CertPEM(t), other.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	// Same leaf, and the CA issued its intermediate again.
	reissued, err := domain.ParseBundle(
		append(leaf.LeafOnlyPEM(t), testutil.EncodeCertPEM(t, rotated.Cert)...),
		leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	current := domain.VaultSnapshot{
		Exists:      true,
		Thumbprint:  bundle.Thumbprint(),
		ChainDigest: bundle.ChainDigest(),
		Enabled:     true,
		NotAfter:    bundle.NotAfter(),
	}
	disabled := current
	disabled.Enabled = false

	tests := []struct {
		name         string
		desired      *domain.Bundle
		snapshot     domain.VaultSnapshot
		wantAction   domain.Action
		wantReason   string
		wantWarnings []string
	}{
		{
			// The case that matters most. ImportCertificate is not idempotent:
			// every call mints a permanent version, so an unchanged certificate
			// must produce no API call at all.
			name:       "unchanged certificate is not re-imported",
			desired:    bundle,
			snapshot:   current,
			wantAction: domain.ActionNone,
			wantReason: domain.ReasonUpToDate,
		},
		{
			name:       "absent from the vault",
			desired:    bundle,
			snapshot:   domain.VaultSnapshot{Exists: false},
			wantAction: domain.ActionImport,
			wantReason: domain.ReasonAbsentInVault,
		},
		{
			name:       "renewed leaf",
			desired:    otherBundle,
			snapshot:   current,
			wantAction: domain.ActionImport,
			wantReason: domain.ReasonLeafChanged,
		},
		{
			// The leaf thumbprint cannot see an intermediate rotation, which is
			// why the chain digest is compared as well.
			name:       "rotated intermediate with an identical leaf",
			desired:    reissued,
			snapshot:   current,
			wantAction: domain.ActionImport,
			wantReason: domain.ReasonChainChanged,
		},
		{
			// Reported, not repaired: re-importing would mint a version per
			// reconcile and undo a deliberate act on a security-sensitive object.
			name:         "disabled and unchanged",
			desired:      bundle,
			snapshot:     disabled,
			wantAction:   domain.ActionNone,
			wantReason:   domain.ReasonUpToDate,
			wantWarnings: []string{domain.ReasonDisabledInVault},
		},
		{
			// The import is enabled, so afterwards nothing is disabled any more.
			name:         "renewed leaf over a disabled version",
			desired:      otherBundle,
			snapshot:     disabled,
			wantAction:   domain.ActionImport,
			wantReason:   domain.ReasonLeafChanged,
			wantWarnings: []string{domain.ReasonReplacedDisabledVersion},
		},
		{
			name:         "rotated intermediate over a disabled version",
			desired:      reissued,
			snapshot:     disabled,
			wantAction:   domain.ActionImport,
			wantReason:   domain.ReasonChainChanged,
			wantWarnings: []string{domain.ReasonReplacedDisabledVersion},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := domain.Decide(tc.desired, tc.snapshot, now)
			if err != nil {
				t.Fatalf("Decide: %v", err)
			}
			if got.Action != tc.wantAction {
				t.Errorf("action = %q, want %q", got.Action, tc.wantAction)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", got.Reason, tc.wantReason)
			}
			if !slices.Equal(reasons(got.Warnings), tc.wantWarnings) {
				t.Errorf("warnings = %+v, want %v", got.Warnings, tc.wantWarnings)
			}
			for _, warning := range got.Warnings {
				testutil.NoDestructiveAdvice(t, warning.Message)
			}
		})
	}
}

func TestDecideRejectsExpiredCertificates(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	now := time.Now()
	leaf := root.Issue(t, testutil.LeafOptions{
		DNSNames:  []string{"*.x.com"},
		NotBefore: now.Add(-48 * time.Hour),
		NotAfter:  now.Add(-time.Hour),
	})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	// Key Vault refuses expired certificates with an opaque 400; catching it
	// here produces an actionable condition instead.
	if _, err := domain.Decide(bundle, domain.VaultSnapshot{}, now); !errors.Is(err, domain.ErrExpired) {
		t.Errorf("Decide() = %v, want ErrExpired", err)
	}
}

func TestDecideWarnsOnExpiryRegression(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	now := time.Now()

	leaf := root.Issue(t, testutil.LeafOptions{
		DNSNames: []string{"*.x.com"},
		NotAfter: now.Add(10 * 24 * time.Hour),
	})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	// Key Vault holds something newer than the cluster does. The cluster stays
	// the source of truth, so we still import, but this is nearly always a
	// mistake and must be visible. A second warning must not hide it.
	for enabled, want := range map[bool][]string{
		true:  {domain.ReasonExpiryRegression},
		false: {domain.ReasonExpiryRegression, domain.ReasonReplacedDisabledVersion},
	} {
		got, err := domain.Decide(bundle, domain.VaultSnapshot{
			Exists:     true,
			Enabled:    enabled,
			Thumbprint: []byte("different"),
			NotAfter:   now.Add(60 * 24 * time.Hour),
		}, now)
		if err != nil {
			t.Fatalf("Decide: %v", err)
		}
		if got.Action != domain.ActionImport {
			t.Errorf("enabled: %v: action = %q, want Import", enabled, got.Action)
		}
		if !slices.Equal(reasons(got.Warnings), want) {
			t.Errorf("enabled: %v: warnings = %+v, want %v", enabled, got.Warnings, want)
		}
	}
}

func TestDecideSaysHowToRepairADisabledCertificate(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	leaf := root.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com", "x.com"}})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}

	decision, err := domain.Decide(bundle, domain.VaultSnapshot{
		Exists: true, Thumbprint: bundle.Thumbprint(), ChainDigest: bundle.ChainDigest(), NotAfter: bundle.NotAfter(),
	}, time.Now())
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if len(decision.Warnings) != 1 {
		t.Fatalf("warnings = %+v, want exactly one", decision.Warnings)
	}

	// Enabling it again is the whole repair. Deleting it would take down what
	// still works and leave the name soft-deleted, so that no import succeeds.
	for _, part := range []string{
		"re-enable it (az keyvault certificate set-attributes --enabled true)",
		"Do not delete it",
		"next renewal is imported as a new, enabled version",
	} {
		if message := decision.Warnings[0].Message; !strings.Contains(message, part) {
			t.Errorf("the warning does not contain %q: %s", part, message)
		}
	}
}

func TestDecideWarnsWhenTheIssuerIsNotInTheSecret(t *testing.T) {
	t.Parallel()
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	options := testutil.LeafOptions{DNSNames: []string{"*.x.com"}}
	leaf := func() *testutil.Leaf { return inter.Issue(t, options) }

	tests := []struct {
		name string
		leaf *testutil.Leaf
		want []string
	}{
		{"the intermediate", leaf(), nil},
		{"the intermediate and the root", leaf().WithChain(root.Cert, inter.Cert), nil},
		{"nothing else", leaf().WithChain(), []string{domain.ReasonIncompleteChain}},
		{"the root only", leaf().WithChain(root.Cert), []string{domain.ReasonIncompleteChain}},
		{"a leaf that needs no issuer", testutil.SelfSigned(t, options), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bundle, err := domain.ParseBundle(tc.leaf.CertPEM(t), tc.leaf.KeyPEM(t, testutil.PKCS8))
			if err != nil {
				t.Fatalf("ParseBundle: %v", err)
			}
			// Before the first import and after it.
			for action, snapshot := range map[domain.Action]domain.VaultSnapshot{
				domain.ActionImport: {},
				domain.ActionNone: {
					Exists: true, Enabled: true, Thumbprint: bundle.Thumbprint(), ChainDigest: bundle.ChainDigest(),
				},
			} {
				got, err := domain.Decide(bundle, snapshot, time.Now())
				if err != nil {
					t.Fatalf("Decide: %v", err)
				}
				if got.Action != action || !slices.Equal(reasons(got.Warnings), tc.want) {
					t.Errorf("action = %q with %+v, want %q with %v", got.Action, got.Warnings, action, tc.want)
				}
				for _, warning := range got.Warnings {
					if !strings.Contains(warning.Message, `"CN=test intermediate" is not in tls.crt`) {
						t.Errorf("the warning does not name the missing issuer: %s", warning.Message)
					}
				}
			}
		})
	}
}
