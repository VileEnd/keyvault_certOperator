package azure

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// ClientFactory builds a Key Vault certificates client for one vault URL.
// It is an injection point: tests supply a client backed by the SDK's fake
// server transport, production supplies NewClientFactory.
type ClientFactory func(vaultURL string) (*azcertificates.Client, error)

// NewClientFactory returns a ClientFactory that authenticates with cred.
func NewClientFactory(cred azcore.TokenCredential, opts *azcertificates.ClientOptions) ClientFactory {
	return func(vaultURL string) (*azcertificates.Client, error) {
		return azcertificates.NewClient(vaultURL, cred, opts)
	}
}

// maxClients is how many clients are kept. Each vault needs one.
const maxClients = 100

// Repository implements app.VaultRepository against Azure Key Vault.
//
// Clients are cached per vault URL because each one carries its own
// authentication pipeline and challenge-policy state; rebuilding them per
// reconcile would re-run the Key Vault auth challenge every time.
type Repository struct {
	newClient ClientFactory

	mu      sync.Mutex
	clients map[string]*azcertificates.Client
}

// NewRepository wires a Repository around a client factory.
func NewRepository(factory ClientFactory) *Repository {
	return &Repository{newClient: factory, clients: map[string]*azcertificates.Client{}}
}

// Snapshot reports what the vault holds for this certificate.
//
// Exactly one GetCertificate is issued. That single call yields both the leaf
// thumbprint and our chain-digest tag, which together are enough to decide
// whether an import is needed -- so the steady-state cost of a reconcile is one
// cheap read and no write.
func (r *Repository) Snapshot(ctx context.Context, ref app.VaultRef) (domain.VaultSnapshot, error) {
	client, err := r.clientFor(ref.VaultURL)
	if err != nil {
		return domain.VaultSnapshot{}, err
	}

	// An empty version means "the current one".
	resp, err := client.GetCertificate(ctx, ref.CertificateName, "", nil)
	if err != nil {
		if hasStatus(err, http.StatusNotFound) { // Normal before the first import.
			return domain.VaultSnapshot{Exists: false}, nil
		}
		return domain.VaultSnapshot{}, fmt.Errorf("getting certificate %q: %w", ref.CertificateName, err)
	}

	snapshot := domain.VaultSnapshot{
		Exists:     true,
		Thumbprint: resp.X509Thumbprint,
		Enabled:    true,
	}
	// The chain digest is read from a tag rather than from the stored chain.
	// Fetching the chain itself would mean reading the addressable secret, which
	// needs secrets/getSecret -- a permission this operator deliberately never
	// requests, since it would also expose the private key.
	if value, ok := resp.Tags[app.TagChainDigest]; ok && value != nil {
		snapshot.ChainDigest = *value
	}
	snapshot.ManagedSource = managedSource(resp.Tags)
	if resp.ID != nil {
		snapshot.Version = resp.ID.Version()
	}
	if attrs := resp.Attributes; attrs != nil {
		if attrs.Enabled != nil {
			snapshot.Enabled = *attrs.Enabled
		}
		if attrs.Expires != nil {
			snapshot.NotAfter = *attrs.Expires
		}
	}
	return snapshot, nil
}

// Import uploads a new version of the certificate.
//
// PreserveCertOrder is deliberately left unset. Its default of false makes Key
// Vault normalise the leaf to index 0, which is a free safety net for
// Application Gateway's requirement that the leaf be topmost.
func (r *Repository) Import(ctx context.Context, ref app.VaultRef, req app.ImportRequest) (app.ImportResult, error) {
	client, err := r.clientFor(ref.VaultURL)
	if err != nil {
		return app.ImportResult{}, err
	}

	encoded := base64.StdEncoding.EncodeToString(req.Blob)
	params := azcertificates.ImportCertificateParameters{
		Base64EncodedCertificate: &encoded,
		CertificatePolicy: &azcertificates.CertificatePolicy{
			SecretProperties: &azcertificates.SecretProperties{ContentType: &req.ContentType},
		},
		Tags: toAzureTags(req.Tags),
	}
	// Key Vault discards the password on import and re-encodes the certificate,
	// so this value is never persisted anywhere.
	if req.Password != "" {
		params.Password = &req.Password
	}

	// An error or a lost answer does not say that nothing was stored, and a second
	// request would then store a second version, for good. Only a throttled request
	// is safe to send again. After any other failure the next pass reads first.
	ctx = policy.WithRetryOptions(ctx, policy.RetryOptions{ShouldRetry: func(resp *http.Response, _ error) bool {
		return resp != nil && resp.StatusCode == http.StatusTooManyRequests
	}})
	resp, err := client.ImportCertificate(ctx, ref.CertificateName, params, nil)
	if err != nil {
		if hasStatus(err, http.StatusBadRequest) {
			return app.ImportResult{}, fmt.Errorf("%w: Key Vault does not take the certificate: %w", domain.ErrInvalidSource, err)
		}
		// The name cannot be written to, and trying again at once does not change that.
		if hasStatus(err, http.StatusConflict) {
			// Kept short: Azure's own text follows, with the vault and the name in
			// it, and an event holds no more than 1,024 bytes.
			return app.ImportResult{}, fmt.Errorf("%w. Either the name is soft-deleted: "+
				"recover it (az keyvault certificate recover), then re-enable it or hand it over. "+
				"Or a key or secret already uses the name. Or another operation on it is still running. "+
				"The next try is within about 66 minutes, unless resyncInterval says otherwise. "+
				"Key Vault says: %w", domain.ErrVaultConflict, err)
		}
		return app.ImportResult{}, fmt.Errorf("importing certificate %q: %w", ref.CertificateName, err)
	}

	result := app.ImportResult{Thumbprint: resp.X509Thumbprint}
	if resp.ID != nil {
		result.Version = resp.ID.Version()
	}
	return result, nil
}

func (r *Repository) clientFor(vaultURL string) (*azcertificates.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if client, ok := r.clients[vaultURL]; ok {
		return client, nil
	}
	client, err := r.newClient(vaultURL)
	if err != nil {
		return nil, fmt.Errorf("creating Key Vault client for %q: %w", vaultURL, err)
	}
	// Whoever may write a sync resource can name any vault, or one in many spellings. A call that is
	// still running keeps its client.
	if len(r.clients) >= maxClients {
		clear(r.clients)
	}
	r.clients[vaultURL] = client
	return client, nil
}

// hasStatus reports whether Key Vault answered with this status code.
func hasStatus(err error, code int) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == code
}

// managedSource recovers which Secret this operator imported a certificate
// from, or "" when the tags that record it are missing or incomplete.
func managedSource(tags map[string]*string) string {
	get := func(key string) string {
		if value := tags[key]; value != nil {
			return *value
		}
		return ""
	}
	namespace, name := get(app.TagSourceNamespace), get(app.TagSourceSecret)
	if get(app.TagManagedBy) != app.TagManagedByValue || namespace == "" || name == "" {
		return ""
	}
	return app.SecretRef{Namespace: namespace, Name: name}.String()
}

func toAzureTags(tags map[string]string) map[string]*string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string]*string, len(tags))
	for key, value := range tags {
		out[key] = &value
	}
	return out
}
