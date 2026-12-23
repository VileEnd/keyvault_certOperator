package azure_test

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	azfake "github.com/Azure/azure-sdk-for-go/sdk/azcore/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates/fake"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/pkcs12"
	"github.com/VileEnd/keyvault_certOperator/internal/testutil"
)

const testVaultURL = "https://my-vault.vault.azure.net"

func testRef() app.VaultRef {
	return app.VaultRef{VaultURL: testVaultURL, CertificateName: "wildcard-x-com"}
}

// newRepository wires the real repository against the SDK's own fake server
// transport, so the adapter is exercised through the genuine client pipeline --
// serialisation, the challenge policy and error shapes included -- with no
// Azure account involved.
func newRepository(t *testing.T, server *fake.Server) *azure.Repository {
	t.Helper()
	return azure.NewRepository(func(vaultURL string) (*azcertificates.Client, error) {
		return azcertificates.NewClient(vaultURL, &azfake.TokenCredential{}, &azcertificates.ClientOptions{
			ClientOptions: azcore.ClientOptions{Transport: checkedTransport{t, fake.NewServerTransport(server)}},
		})
	})
}

// apiVersion is the Key Vault API version the library asks for. A routine update
// of the library can change it, and nothing here talks to a real vault. When this
// fails, read what Azure changed and mention the new version in CHANGELOG.md.
const apiVersion = "2026-04-01"

type checkedTransport struct {
	t    *testing.T
	next *fake.ServerTransport
}

func (c checkedTransport) Do(req *http.Request) (*http.Response, error) {
	if got := req.URL.Query().Get("api-version"); got != apiVersion {
		c.t.Errorf("%s asks for Key Vault API version %q, want %q", req.Method, got, apiVersion)
	}
	return c.next.Do(req)
}

func TestSnapshotTreatsAMissingCertificateAsAbsent(t *testing.T) {
	t.Parallel()
	// First run against an empty vault is a normal state, not a failure.
	server := &fake.Server{
		GetCertificate: func(_ testContext, _, _ string, _ *azcertificates.GetCertificateOptions) (
			resp azfake.Responder[azcertificates.GetCertificateResponse], errResp azfake.ErrorResponder) {
			errResp.SetResponseError(http.StatusNotFound, "CertificateNotFound")
			return
		},
	}

	snapshot, err := newRepository(t, server).Snapshot(t.Context(), testRef())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snapshot.Exists {
		t.Error("expected Exists to be false for a missing certificate")
	}
}

func TestSnapshotReadsThumbprintAndChainDigest(t *testing.T) {
	t.Parallel()
	expires := time.Now().Add(60 * 24 * time.Hour).UTC().Truncate(time.Second)
	digest := "abc123"
	enabled := true

	server := &fake.Server{
		GetCertificate: func(_ testContext, _, _ string, _ *azcertificates.GetCertificateOptions) (
			resp azfake.Responder[azcertificates.GetCertificateResponse], errResp azfake.ErrorResponder) {
			resp.SetResponse(http.StatusOK, azcertificates.GetCertificateResponse{
				Certificate: azcertificates.Certificate{
					X509Thumbprint: []byte{0x01, 0x02, 0x03},
					Tags:           map[string]*string{app.TagChainDigest: &digest},
					Attributes:     &azcertificates.CertificateAttributes{Enabled: &enabled, Expires: &expires},
				},
			}, nil)
			return
		},
	}

	snapshot, err := newRepository(t, server).Snapshot(t.Context(), testRef())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !snapshot.Exists {
		t.Fatal("expected Exists to be true")
	}
	if string(snapshot.Thumbprint) != string([]byte{0x01, 0x02, 0x03}) {
		t.Errorf("thumbprint = %x", snapshot.Thumbprint)
	}
	// The chain digest comes from a tag, which is what lets one GetCertificate
	// detect a CA intermediate rotation without ever reading the private key.
	if snapshot.ChainDigest != digest {
		t.Errorf("chain digest = %q, want %q", snapshot.ChainDigest, digest)
	}
	if !snapshot.NotAfter.Equal(expires) {
		t.Errorf("not after = %s, want %s", snapshot.NotAfter, expires)
	}
}

func TestSnapshotReportsWhichSecretACertificateWasSyncedFrom(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	ours := map[string]*string{
		app.TagManagedBy:       str(app.TagManagedByValue),
		app.TagSourceNamespace: str("certs"),
		app.TagSourceSecret:    str("wildcard-x-com-tls"),
	}
	tests := []struct {
		name string
		tags map[string]*string
		want string
	}{
		{"imported by this operator", ours, "certs/wildcard-x-com-tls"},
		// Uploaded by hand: nothing to say whose it is.
		{"untagged", nil, ""},
		// Someone else's convention using the same tag names is not ours.
		{"foreign managed-by", map[string]*string{
			app.TagManagedBy: str("terraform"), app.TagSourceNamespace: str("certs"), app.TagSourceSecret: str("x"),
		}, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server := &fake.Server{
				GetCertificate: func(_ testContext, _, _ string, _ *azcertificates.GetCertificateOptions) (
					resp azfake.Responder[azcertificates.GetCertificateResponse], errResp azfake.ErrorResponder) {
					resp.SetResponse(http.StatusOK, azcertificates.GetCertificateResponse{
						Certificate: azcertificates.Certificate{Tags: tc.tags},
					}, nil)
					return
				},
			}
			snapshot, err := newRepository(t, server).Snapshot(t.Context(), testRef())
			if err != nil {
				t.Fatalf("Snapshot: %v", err)
			}
			if snapshot.ManagedSource != tc.want {
				t.Errorf("ManagedSource = %q, want %q", snapshot.ManagedSource, tc.want)
			}
		})
	}
}

func TestImportSendsBase64PayloadContentTypeAndTags(t *testing.T) {
	t.Parallel()
	var got azcertificates.ImportCertificateParameters
	id := azcertificates.ID(testVaultURL + "/certificates/wildcard-x-com/abc123")

	server := &fake.Server{
		ImportCertificate: func(_ testContext, _ string, params azcertificates.ImportCertificateParameters,
			_ *azcertificates.ImportCertificateOptions) (
			resp azfake.Responder[azcertificates.ImportCertificateResponse], errResp azfake.ErrorResponder) {
			got = params
			resp.SetResponse(http.StatusOK, azcertificates.ImportCertificateResponse{
				Certificate: azcertificates.Certificate{ID: &id},
			}, nil)
			return
		},
	}

	result, err := newRepository(t, server).Import(t.Context(), testRef(), app.ImportRequest{
		Blob:        []byte("pretend-pfx"),
		Password:    "changeit",
		ContentType: app.ContentTypePKCS12,
		Tags:        map[string]string{app.TagChainDigest: "digest", app.TagManagedBy: app.TagManagedByValue},
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}

	if result.Version != "abc123" {
		t.Errorf("version = %q, want abc123", result.Version)
	}
	if got.Base64EncodedCertificate == nil ||
		*got.Base64EncodedCertificate != base64.StdEncoding.EncodeToString([]byte("pretend-pfx")) {
		t.Error("payload was not base64-encoded as Key Vault requires")
	}
	// Application Gateway rejects a Key Vault secret whose content type is not
	// application/x-pkcs12 or application/x-pem-file.
	if got.CertificatePolicy == nil || got.CertificatePolicy.SecretProperties == nil ||
		got.CertificatePolicy.SecretProperties.ContentType == nil ||
		*got.CertificatePolicy.SecretProperties.ContentType != app.ContentTypePKCS12 {
		t.Error("content type was not set to application/x-pkcs12 in the certificate policy")
	}
	// Left unset so Key Vault's default puts the leaf at index 0, which is what
	// Application Gateway requires.
	if got.PreserveCertOrder != nil {
		t.Error("PreserveCertOrder should be left unset")
	}
	if got.Tags[app.TagChainDigest] == nil || *got.Tags[app.TagChainDigest] != "digest" {
		t.Error("chain digest tag was not sent")
	}
}

func TestImportReportsAConflictAsItsOwnError(t *testing.T) {
	t.Parallel()
	// A soft-deleted certificate reads as absent and then refuses the import
	// with 409. Left as a generic failure it is retried forever with nothing to
	// say what to do about it.
	server := &fake.Server{
		ImportCertificate: func(_ testContext, _ string, _ azcertificates.ImportCertificateParameters,
			_ *azcertificates.ImportCertificateOptions) (
			resp azfake.Responder[azcertificates.ImportCertificateResponse], errResp azfake.ErrorResponder) {
			errResp.SetResponseError(http.StatusConflict, "Conflict")
			return
		},
	}

	_, err := newRepository(t, server).Import(t.Context(), testRef(), app.ImportRequest{Blob: []byte("pretend-pfx")})
	if !errors.Is(err, domain.ErrVaultConflict) {
		t.Fatalf("Import error = %v, want ErrVaultConflict", err)
	}
	if !strings.Contains(err.Error(), "az keyvault certificate recover") {
		t.Errorf("the error does not say how to recover the certificate: %v", err)
	}
	testutil.NoDestructiveAdvice(t, err.Error())
}

// vaultModel is as much of Key Vault as a sync depends on: one certificate, of
// which an import replaces the leaf and the tags.
type vaultModel struct {
	bundle  *domain.Bundle
	stored  *azcertificates.Certificate // nil while the vault is empty
	imports int
}

func newVaultModel(t *testing.T) *vaultModel {
	t.Helper()
	root := testutil.NewRootCA(t, "test root")
	inter := root.Intermediate(t, "test intermediate")
	leaf := inter.Issue(t, testutil.LeafOptions{DNSNames: []string{"*.x.com", "x.com"}})
	bundle, err := domain.ParseBundle(leaf.CertPEM(t), leaf.KeyPEM(t, testutil.PKCS8))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	return &vaultModel{bundle: bundle}
}

// syncer returns the production wiring in front of the model: the real use case,
// repository and encoder, through the genuine client pipeline.
func (v *vaultModel) syncer(t *testing.T) *app.Syncer {
	t.Helper()
	id := azcertificates.ID(testVaultURL + "/certificates/wildcard-x-com/v1")
	server := &fake.Server{
		GetCertificate: func(_ testContext, _, _ string, _ *azcertificates.GetCertificateOptions) (
			resp azfake.Responder[azcertificates.GetCertificateResponse], errResp azfake.ErrorResponder) {
			if v.stored == nil {
				errResp.SetResponseError(http.StatusNotFound, "CertificateNotFound")
				return
			}
			resp.SetResponse(http.StatusOK, azcertificates.GetCertificateResponse{Certificate: *v.stored}, nil)
			return
		},
		ImportCertificate: func(_ testContext, _ string, params azcertificates.ImportCertificateParameters,
			_ *azcertificates.ImportCertificateOptions) (
			resp azfake.Responder[azcertificates.ImportCertificateResponse], errResp azfake.ErrorResponder) {
			v.imports++
			v.stored = &azcertificates.Certificate{
				ID:             &id,
				X509Thumbprint: v.bundle.Thumbprint(),
				Tags:           params.Tags,
			}
			resp.SetResponse(http.StatusOK, azcertificates.ImportCertificateResponse{Certificate: *v.stored}, nil)
			return
		},
	}

	encoder, err := pkcs12.NewEncoder(pkcs12.ProfileLegacy)
	if err != nil {
		t.Fatalf("NewEncoder: %v", err)
	}
	return app.NewSyncer(staticSource{v.bundle}, newRepository(t, server), encoder)
}

// wantOneImport runs two passes: the first imports, the second changes nothing.
func (v *vaultModel) wantOneImport(t *testing.T, syncer *app.Syncer) {
	t.Helper()
	for pass, want := range []domain.Action{domain.ActionImport, domain.ActionNone} {
		outcome, err := syncer.Sync(t.Context(), testRequest())
		if err != nil {
			t.Fatalf("pass %d: Sync: %v", pass+1, err)
		}
		if outcome.Action != want {
			t.Errorf("pass %d: action = %q, want %q", pass+1, outcome.Action, want)
		}
	}
	if v.imports != 1 {
		t.Errorf("ImportCertificate called %d times, want exactly 1", v.imports)
	}
}

func testRequest() app.SyncRequest {
	return app.SyncRequest{
		Source: app.SecretRef{Namespace: "certs", Name: "wildcard-x-com-tls"},
		Vault:  testRef(),
	}
}

func TestSyncAgainstTheVaultImportsOnceThenStops(t *testing.T) {
	t.Parallel()
	// The end-to-end guarantee, exercised through the real client pipeline:
	// the first pass imports, and a second pass over unchanged input performs no
	// import at all. Every import mints a permanent Key Vault version and is a
	// candidate Application Gateway rotation, so a loop that re-imported would
	// steadily degrade the vault.
	vault := newVaultModel(t)
	vault.wantOneImport(t, vault.syncer(t))
}

func TestTheHandOverCommandEndsInExactlyOneImport(t *testing.T) {
	t.Parallel()
	// The refusal tells people what to run, so running it has to work: with the
	// tags from the command in place of the old ones, the next pass imports once
	// and the pass after it finds nothing left to do.
	str := func(s string) *string { return &s }
	tests := []struct {
		name      string
		tags      map[string]*string
		ownership domain.OwnershipMode
	}{
		{"synced from another Secret", map[string]*string{
			app.TagManagedBy:       str(app.TagManagedByValue),
			app.TagSourceNamespace: str("team-b"),
			app.TagSourceSecret:    str("their-tls"),
			app.TagChainDigest:     str("their chain"),
		}, domain.OwnershipAdoptUntagged},
		{"never touched by this operator, strict", nil, domain.OwnershipStrict},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			vault := newVaultModel(t)
			vault.stored = &azcertificates.Certificate{X509Thumbprint: []byte("another leaf"), Tags: tc.tags}
			syncer := vault.syncer(t)
			syncer.Ownership = tc.ownership

			_, err := syncer.Sync(t.Context(), testRequest())
			if !errors.Is(err, domain.ErrVaultCertificateNotOwned) {
				t.Fatalf("Sync error = %v, want ErrVaultCertificateNotOwned", err)
			}
			_, words, found := strings.Cut(err.Error(), " --tags ")
			if !found {
				t.Fatalf("the refusal names no tags to set: %v", err)
			}

			vault.stored.Tags = map[string]*string{}
			for _, word := range strings.Fields(words) {
				key, value, _ := strings.Cut(word, "=")
				vault.stored.Tags[key] = &value
			}
			vault.wantOneImport(t, syncer)
		})
	}
}
