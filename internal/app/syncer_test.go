package app_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

// The ports are small enough that hand-written fakes beat generated mocks: they
// keep the test suite dependency-free and make call-count assertions explicit.

type fakeSource struct {
	bundle *domain.Bundle
	err    error
}

func (f *fakeSource) Load(context.Context, app.SecretRef) (*domain.Bundle, error) {
	return f.bundle, f.err
}

type fakeVault struct {
	snapshot     domain.VaultSnapshot
	snapshotErr  error
	importErr    error
	imports      []app.ImportRequest
	importedRefs []app.VaultRef
}

func (f *fakeVault) Snapshot(context.Context, app.VaultRef) (domain.VaultSnapshot, error) {
	return f.snapshot, f.snapshotErr
}

func (f *fakeVault) Import(_ context.Context, ref app.VaultRef, req app.ImportRequest) (app.ImportResult, error) {
	if f.importErr != nil {
		return app.ImportResult{}, f.importErr
	}
	f.imports = append(f.imports, req)
	f.importedRefs = append(f.importedRefs, ref)
	return app.ImportResult{Version: "v1"}, nil
}

type fakeEncoder struct {
	calls int
	err   error
}

func (f *fakeEncoder) Encode(*domain.Bundle) ([]byte, string, error) {
	f.calls++
	return []byte("pfx"), "changeit", f.err
}

func (f *fakeEncoder) ContentType() string { return app.ContentTypePKCS12 }

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

func newBundle(t *testing.T, dnsNames ...string) *domain.Bundle {
	t.Helper()
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: dnsNames})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	return bundle
}

func newSyncer(source *fakeSource, vault *fakeVault, encoder *fakeEncoder) *app.Syncer {
	syncer := app.NewSyncer(source, vault, encoder)
	syncer.Clock = fixedClock{now: time.Now()}
	return syncer
}

func request() app.SyncRequest {
	return app.SyncRequest{
		Source: app.SecretRef{Namespace: "certs", Name: "wildcard-x-com-tls"},
		Vault:  app.VaultRef{VaultURL: "https://my-vault.vault.azure.net", CertificateName: "wildcard-x-com"},
	}
}

func TestSyncDoesNotReimportAnUnchangedCertificate(t *testing.T) {
	t.Parallel()
	// The single most important behaviour in this operator. Key Vault's import
	// is not idempotent: every call mints a version that can never be deleted
	// and that Application Gateway may rotate to. A steady-state reconcile must
	// therefore perform no import and no encode at all.
	bundle := newBundle(t, "*.x.com", "x.com")
	vault := &fakeVault{snapshot: domain.VaultSnapshot{
		Exists:      true,
		Enabled:     true,
		Thumbprint:  bundle.Thumbprint(),
		ChainDigest: bundle.ChainDigest(),
		NotAfter:    bundle.NotAfter(),
	}}
	encoder := &fakeEncoder{}

	outcome, err := newSyncer(&fakeSource{bundle: bundle}, vault, encoder).Sync(t.Context(), request())
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}

	if outcome.Action != domain.ActionNone {
		t.Errorf("action = %q, want None", outcome.Action)
	}
	if len(vault.imports) != 0 {
		t.Errorf("performed %d imports, want 0", len(vault.imports))
	}
	if encoder.calls != 0 {
		t.Errorf("encoded %d times, want 0 -- the private key should not even be marshalled", encoder.calls)
	}
}

// handOver is what to run for the certificate in request. It has to be complete
// and the last thing in a message, so that it can be copied out as it is.
const handOver = "az keyvault certificate set-attributes " +
	"--id https://my-vault.vault.azure.net/certificates/wildcard-x-com " +
	"--tags managed-by=keyvault-certoperator source-namespace=certs source-secret=wildcard-x-com-tls"

func TestSyncRefusesToReplaceACertificateItDoesNotOwn(t *testing.T) {
	t.Parallel()
	// The certificate name is free text on the resource. Without this, naming
	// the certificate a listener already serves replaces it.
	tests := []struct {
		name      string
		owner     string
		ownership domain.OwnershipMode
	}{
		{"synced from another Secret", "team-b/their-tls", domain.OwnershipAdoptUntagged},
		{"never touched by this operator, strict", "", domain.OwnershipStrict},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bundle := newBundle(t, "*.x.com", "x.com")
			vault := &fakeVault{snapshot: domain.VaultSnapshot{
				Exists: true, Enabled: true, Thumbprint: []byte("someone else's leaf"),
				ManagedSource: tc.owner,
			}}
			encoder := &fakeEncoder{}
			syncer := newSyncer(&fakeSource{bundle: bundle}, vault, encoder)
			syncer.Ownership = tc.ownership

			_, err := syncer.Sync(t.Context(), request())
			if !errors.Is(err, domain.ErrVaultCertificateNotOwned) {
				t.Fatalf("Sync error = %v, want ErrVaultCertificateNotOwned", err)
			}
			if len(vault.imports) != 0 || encoder.calls != 0 {
				t.Errorf("imports = %d, encodes = %d; want neither", len(vault.imports), encoder.calls)
			}
			testutil.NoDestructiveAdvice(t, err.Error())
			if !strings.HasSuffix(err.Error(), handOver) {
				t.Errorf("the error does not end in the command that hands the certificate over:\n got %s\nwant %s",
					err, handOver)
			}
		})
	}
}

func TestSyncWarnsAboutARenewalThatWillBeRefused(t *testing.T) {
	t.Parallel()
	// The bytes match, so there is nothing to refuse yet. Without a word now,
	// the first anybody hears of it is a certificate that is not renewed.
	const theirs = "team-b/their-tls"
	tests := []struct {
		name      string
		owner     string
		ownership domain.OwnershipMode
		enabled   bool
		want      []string
	}{
		{"synced from another Secret", theirs, domain.OwnershipAdoptUntagged, true, []string{domain.ReasonOwnedByAnotherSource}},
		{"never touched by this operator, strict", "", domain.OwnershipStrict, true, []string{domain.ReasonOwnedByAnotherSource}},
		{"disabled as well", theirs, domain.OwnershipAdoptUntagged, false,
			[]string{domain.ReasonDisabledInVault, domain.ReasonOwnedByAnotherSource}},
		{"its own", request().Source.String(), domain.OwnershipStrict, true, nil},
		{"ownership is not checked", theirs, domain.OwnershipOff, true, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bundle := newBundle(t, "*.x.com", "x.com")
			vault := &fakeVault{snapshot: domain.VaultSnapshot{
				Exists: true, Enabled: tc.enabled, Thumbprint: bundle.Thumbprint(), ChainDigest: bundle.ChainDigest(),
				ManagedSource: tc.owner,
			}}
			syncer := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{})
			syncer.Ownership = tc.ownership

			outcome, err := syncer.Sync(t.Context(), request())
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if outcome.Action != domain.ActionNone || len(vault.imports) != 0 {
				t.Errorf("action = %q, %d imports; want nothing to happen", outcome.Action, len(vault.imports))
			}
			if got := reasons(outcome.Warnings); !slices.Equal(got, tc.want) {
				t.Fatalf("warnings = %+v, want %v", outcome.Warnings, tc.want)
			}
			if i := slices.Index(tc.want, domain.ReasonOwnedByAnotherSource); i >= 0 {
				message := outcome.Warnings[i].Message
				testutil.NoDestructiveAdvice(t, message)
				if !strings.Contains(message, "the next renewal will be refused") || !strings.HasSuffix(message, handOver) {
					t.Errorf("the warning does not say what will happen, or not end in what to run: %s", message)
				}
			}
		})
	}
}

func TestSyncWarnsWhenSomebodyElseReplacedTheCertificate(t *testing.T) {
	t.Parallel()
	bundle := newBundle(t, "*.x.com")
	tests := []struct {
		name   string
		change func(*app.SyncRequest, *domain.VaultSnapshot)
		want   []string
	}{
		{"another leaf where this one was", func(*app.SyncRequest, *domain.VaultSnapshot) {},
			[]string{domain.ReasonReplacedInVault}},
		{"a renewal", func(req *app.SyncRequest, _ *domain.VaultSnapshot) {
			req.LastThumbprint = "the leaf before"
		}, nil},
		{"a first sync", func(req *app.SyncRequest, _ *domain.VaultSnapshot) {
			req.CurrentName, req.LastThumbprint, req.LastIdentifier = "", "", ""
		}, nil},
		{"another name", func(req *app.SyncRequest, _ *domain.VaultSnapshot) {
			req.CurrentName, req.LastIdentifier = "x-com", "https://my-vault.vault.azure.net/secrets/x-com"
		}, nil},
		{"the same name in another vault", func(req *app.SyncRequest, _ *domain.VaultSnapshot) {
			req.LastIdentifier = "https://old-vault.vault.azure.net/secrets/wildcard-x-com"
		}, nil},
		{"uploaded by hand", func(_ *app.SyncRequest, snapshot *domain.VaultSnapshot) {
			snapshot.ManagedSource = ""
		}, nil},
		{"only the chain differs", func(_ *app.SyncRequest, snapshot *domain.VaultSnapshot) {
			snapshot.Thumbprint = bundle.Thumbprint()
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := request()
			req.CurrentName = req.Vault.CertificateName
			req.LastThumbprint = bundle.ThumbprintHex()
			req.LastIdentifier = req.Vault.SecretIdentifier()
			vault := &fakeVault{snapshot: domain.VaultSnapshot{
				Exists: true, Enabled: true, Thumbprint: []byte("the leaf of another cluster"), ManagedSource: req.Source.String(),
			}}
			tc.change(&req, &vault.snapshot)

			outcome, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), req)
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if len(vault.imports) != 1 {
				t.Errorf("performed %d imports, want 1: the cluster stays the source of truth", len(vault.imports))
			}
			if got := reasons(outcome.Warnings); !slices.Equal(got, tc.want) {
				t.Errorf("warnings = %+v, want %v", outcome.Warnings, tc.want)
			}
			for _, warning := range outcome.Warnings {
				testutil.NoDestructiveAdvice(t, warning.Message)
			}
		})
	}
}

// reasons names the warnings, in order.
func reasons(warnings []domain.Warning) []string {
	var out []string
	for _, warning := range warnings {
		out = append(out, warning.Reason)
	}
	return out
}

func TestNoCommandToRunWithTextFromTheResource(t *testing.T) {
	t.Parallel()
	// A vault URL is free text on the resource, and the person who pastes the
	// command holds more rights in Azure than the person who wrote it. Quotes do
	// not help: "kubectl get -o yaml" doubles them, and PowerShell reads them
	// differently.
	bundle := newBundle(t, "*.x.com", "x.com")
	for _, host := range []string{"v';whoami;'.vault.azure.net", "v$(whoami).vault.azure.net", "v .vault.azure.net", "v\nwhoami.vault.azure.net"} {
		req := request()
		req.Vault.VaultURL = "https://" + host
		messageFor := func(inVault []byte) string {
			vault := &fakeVault{snapshot: domain.VaultSnapshot{
				Exists: true, Enabled: true, Thumbprint: inVault, ChainDigest: bundle.ChainDigest(), ManagedSource: "team-b/their-tls",
			}}
			outcome, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), req)
			if errors.Is(err, domain.ErrVaultCertificateNotOwned) {
				return err.Error()
			}
			if err != nil || len(outcome.Warnings) != 1 {
				t.Fatalf("Sync = %+v, %v; want a refusal or one warning", outcome, err)
			}
			return outcome.Warnings[0].Message
		}

		for what, message := range map[string]string{
			"the refusal": messageFor([]byte("someone else's leaf")),
			"the warning": messageFor(bundle.Thumbprint()),
		} {
			if strings.Contains(message, "whoami") || strings.Contains(message, "az keyvault") {
				t.Errorf("%s for %q has a command in it: %s", what, host, message)
			}
			if !strings.HasSuffix(message, "choose another certificateName") {
				t.Errorf("%s for %q does not say what to do: %s", what, host, message)
			}
		}
	}
}

func TestSyncImportsWhenAbsent(t *testing.T) {
	t.Parallel()
	bundle := newBundle(t, "*.x.com", "x.com")
	vault := &fakeVault{snapshot: domain.VaultSnapshot{Exists: false}}

	outcome, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), request())
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}

	if outcome.Action != domain.ActionImport || outcome.Reason != domain.ReasonAbsentInVault {
		t.Errorf("got %q/%q, want Import/%s", outcome.Action, outcome.Reason, domain.ReasonAbsentInVault)
	}
	if len(vault.imports) != 1 {
		t.Fatalf("performed %d imports, want 1", len(vault.imports))
	}

	imported := vault.imports[0]
	// PKCS#12 rather than PEM: Microsoft's docs contradict each other on
	// Application Gateway's PEM support but agree on PFX.
	if imported.ContentType != app.ContentTypePKCS12 {
		t.Errorf("content type = %q, want %q", imported.ContentType, app.ContentTypePKCS12)
	}
	// The chain digest tag is what makes a CA intermediate rotation detectable,
	// since Key Vault's own thumbprint covers the leaf only.
	if imported.Tags[app.TagChainDigest] != bundle.ChainDigest() {
		t.Errorf("chain digest tag = %q, want %q", imported.Tags[app.TagChainDigest], bundle.ChainDigest())
	}
	if imported.Tags[app.TagManagedBy] != app.TagManagedByValue {
		t.Errorf("managed-by tag = %q, want %q", imported.Tags[app.TagManagedBy], app.TagManagedByValue)
	}
	if imported.Tags[app.TagSourceSecret] != "wildcard-x-com-tls" {
		t.Errorf("source-secret tag = %q", imported.Tags[app.TagSourceSecret])
	}
}

func TestSyncImportsOnChange(t *testing.T) {
	t.Parallel()
	bundle := newBundle(t, "*.x.com")

	tests := []struct {
		name       string
		snapshot   domain.VaultSnapshot
		wantReason string
	}{
		{
			name: "renewed leaf",
			snapshot: domain.VaultSnapshot{
				Exists: true, Enabled: true,
				Thumbprint:  []byte("stale"),
				ChainDigest: bundle.ChainDigest(),
			},
			wantReason: domain.ReasonLeafChanged,
		},
		{
			// Identical leaf, different chain: a CA intermediate rotation.
			name: "rotated intermediate",
			snapshot: domain.VaultSnapshot{
				Exists: true, Enabled: true,
				Thumbprint:  bundle.Thumbprint(),
				ChainDigest: "an-older-chain",
			},
			wantReason: domain.ReasonChainChanged,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vault := &fakeVault{snapshot: tc.snapshot}
			outcome, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), request())
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if outcome.Reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", outcome.Reason, tc.wantReason)
			}
			if len(vault.imports) != 1 {
				t.Errorf("performed %d imports, want 1", len(vault.imports))
			}
		})
	}
}

func TestSyncReportsTheVersionlessSecretIdentifier(t *testing.T) {
	t.Parallel()
	// Application Gateway must be pointed at a versionless URI. A versioned one
	// pins the listener to a single version and silently disables the four-hourly
	// automatic rotation, which is the whole mechanism this operator relies on.
	bundle := newBundle(t, "*.x.com")
	vault := &fakeVault{snapshot: domain.VaultSnapshot{Exists: false}}

	outcome, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), request())
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}

	const want = "https://my-vault.vault.azure.net/secrets/wildcard-x-com"
	if outcome.SecretIdentifier != want {
		t.Errorf("secret identifier = %q, want %q", outcome.SecretIdentifier, want)
	}
}

func TestSyncRefusesExpiredCertificatesBeforeCallingAzure(t *testing.T) {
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

	vault := &fakeVault{snapshot: domain.VaultSnapshot{Exists: false}}
	syncer := app.NewSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{})
	syncer.Clock = fixedClock{now: now}

	// Key Vault would reject this with an opaque 400; failing locally gives the
	// user something actionable and spends no API quota.
	if _, err := syncer.Sync(t.Context(), request()); !errors.Is(err, domain.ErrExpired) {
		t.Errorf("Sync() = %v, want ErrExpired", err)
	}
	if len(vault.imports) != 0 {
		t.Errorf("performed %d imports, want 0", len(vault.imports))
	}
}

func TestSyncValidatesTheVaultCertificateName(t *testing.T) {
	t.Parallel()
	bundle := newBundle(t, "*.x.com")
	vault := &fakeVault{}

	req := request()
	req.Vault.CertificateName = "wildcard.x.com" // dots are not legal in Key Vault names

	_, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), req)
	if !errors.Is(err, domain.ErrInvalidVaultName) {
		t.Errorf("Sync() = %v, want ErrInvalidVaultName", err)
	}
}

func TestSyncPropagatesVaultErrors(t *testing.T) {
	t.Parallel()
	bundle := newBundle(t, "*.x.com")
	sentinel := errors.New("key vault unavailable")

	for _, vault := range []*fakeVault{{snapshotErr: sentinel}, {importErr: sentinel}} {
		_, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), request())
		if !errors.Is(err, sentinel) {
			t.Errorf("Sync() = %v, want it to wrap %v", err, sentinel)
		}
	}
}

func TestSyncBlamesTheSecretForAnEncodingError(t *testing.T) {
	t.Parallel()
	vault := &fakeVault{}
	broken := errors.New("this key has no PKCS#8 form")

	_, err := newSyncer(&fakeSource{bundle: newBundle(t, "*.x.com")}, vault, &fakeEncoder{err: broken}).Sync(t.Context(), request())

	if !errors.Is(err, domain.ErrInvalidSource) || !errors.Is(err, broken) {
		t.Errorf("err = %v, want ErrInvalidSource with the reason in it", err)
	}
	if len(vault.imports) != 0 {
		t.Errorf("performed %d imports, want 0", len(vault.imports))
	}
}

func TestSyncDerivesTheVaultNameFromTheCertificateSANs(t *testing.T) {
	t.Parallel()
	// Leaving certificateName unset must produce a usable Key Vault name from
	// the certificate itself, so the common case needs no configuration.
	bundle := newBundle(t, "x.com", "*.x.com")
	vault := &fakeVault{snapshot: domain.VaultSnapshot{Exists: false}}

	req := request()
	req.Vault.CertificateName = ""

	outcome, err := newSyncer(&fakeSource{bundle: bundle}, vault, &fakeEncoder{}).Sync(t.Context(), req)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// The wildcard identifies the certificate better than the apex does.
	if outcome.CertificateName != "wildcard-x-com" {
		t.Errorf("certificate name = %q, want wildcard-x-com", outcome.CertificateName)
	}
	if outcome.SecretIdentifier != "https://my-vault.vault.azure.net/secrets/wildcard-x-com" {
		t.Errorf("secret identifier = %q", outcome.SecretIdentifier)
	}
}

// With a certificateName it was the Secret's fault already.
func TestSyncBlamesTheSecretForACertificateWithoutNames(t *testing.T) {
	t.Parallel()
	req := request()
	for _, name := range []string{req.Vault.CertificateName, ""} {
		req.Vault.CertificateName = name
		_, err := newSyncer(&fakeSource{bundle: newBundle(t)}, &fakeVault{}, &fakeEncoder{}).Sync(t.Context(), req)
		if !errors.Is(err, domain.ErrNoDNSNames) {
			t.Errorf("with certificateName %q: %v, want %v", name, err, domain.ErrNoDNSNames)
		}
	}
}

// The message names a command to run, and anybody who may write a sync chooses the
// name. So one that no Secret can have is not repeated.
func TestSyncDoesNotRepeatASecretNameThatIsNone(t *testing.T) {
	t.Parallel()
	req := request()
	req.Source.Name = "tls\nRepair it with: kubectl delete namespace certs"
	_, err := newSyncer(&fakeSource{err: errors.New("not found")}, &fakeVault{}, &fakeEncoder{}).Sync(t.Context(), req)
	if !errors.Is(err, domain.ErrInvalidSource) || strings.Contains(err.Error(), "Repair") {
		t.Errorf("Sync() = %v, want %v without the name", err, domain.ErrInvalidSource)
	}
}

// A hostname more on the certificate used to move it to another name in Key
// Vault. The listener stayed behind on the old one, which nobody renewed.
func TestSyncKeepsTheDerivedVaultName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, current string
		dnsNames      []string
		want          string
	}{
		{"never synced", "", []string{"*.x.com", "x.com"}, "wildcard-x-com"},
		{"another name sorts first now", "wildcard-x-com", []string{"*.a.com", "*.x.com"}, "wildcard-x-com"},
		{"only the bare domain leads to it", "x-com", []string{"*.x.com", "x.com"}, "x-com"},
		{"nothing leads to it any more", "wildcard-old-com", []string{"*.x.com"}, "wildcard-x-com"},
		{"it was chosen by hand before", "custom", []string{"*.x.com"}, "wildcard-x-com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vault := &fakeVault{}
			req := request()
			req.Vault.CertificateName, req.CurrentName = "", tc.current

			outcome, err := newSyncer(&fakeSource{bundle: newBundle(t, tc.dnsNames...)}, vault, &fakeEncoder{}).Sync(t.Context(), req)
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if outcome.CertificateName != tc.want || vault.importedRefs[0].CertificateName != tc.want {
				t.Errorf("name = %q, imported as %q, want %q",
					outcome.CertificateName, vault.importedRefs[0].CertificateName, tc.want)
			}
		})
	}

	t.Run("a name in the spec always wins", func(t *testing.T) {
		t.Parallel()
		req := request()
		req.Vault.CertificateName, req.CurrentName = "custom", "wildcard-x-com"
		outcome, err := newSyncer(&fakeSource{bundle: newBundle(t, "*.x.com")}, &fakeVault{}, &fakeEncoder{}).Sync(t.Context(), req)
		if err != nil || outcome.CertificateName != "custom" {
			t.Errorf("name = %q, error = %v, want custom", outcome.CertificateName, err)
		}
	})
}
