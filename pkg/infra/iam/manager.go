package iam

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-logr/logr"

	gcpiam "github.com/openshift-online/gcp-hcp-ctl/pkg/gcp/iam"
)

//go:embed iam-bindings.json
var defaultServiceAccountsJSON []byte

const (
	defaultOIDCAudience      = "openshift"
	workloadIdentityUserRole = "roles/iam.workloadIdentityUser"
)

// IngressServiceAccountName is the definition name of the optional
// ingress-operator service account. Its email in a create output enables the
// cluster Ingress capability.
const IngressServiceAccountName = "ingress-op"

// ServiceAccountDefinition defines a Google Service Account to be created and its role bindings.
type ServiceAccountDefinition struct {
	Name               string                 `json:"name"`
	DisplayName        string                 `json:"displayName"`
	Description        string                 `json:"description"`
	Roles              []string               `json:"roles"`
	K8sServiceAccounts []K8sServiceAccountRef `json:"k8sServiceAccounts,omitempty"`
}

// K8sServiceAccountRef identifies a Kubernetes ServiceAccount for WIF binding.
type K8sServiceAccountRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// ServiceAccountsConfig is the root structure for the service accounts JSON file.
type ServiceAccountsConfig struct {
	ServiceAccounts []ServiceAccountDefinition `json:"serviceAccounts"`
}

// LoadServiceAccountDefinitions loads and parses the service accounts configuration
// from the embedded JSON file.
func LoadServiceAccountDefinitions() ([]ServiceAccountDefinition, error) {
	var config ServiceAccountsConfig
	if err := json.Unmarshal(defaultServiceAccountsJSON, &config); err != nil {
		return nil, fmt.Errorf("failed to parse service accounts configuration: %w", err)
	}

	if len(config.ServiceAccounts) == 0 {
		return nil, fmt.Errorf("service accounts configuration is empty")
	}

	return config.ServiceAccounts, nil
}

// iamClient is the immutable set of GCP IAM calls the Manager makes. It exists
// so the teardown path can be tested without a GCP project; *gcpiam.Client is
// the only production implementation. Creation goes through the catalog-driven
// engine (preview.go/apply.go), not the Manager.
type iamClient interface {
	DeleteWorkloadIdentityPool(ctx context.Context, resource string) error
	DeleteWorkloadIdentityProvider(ctx context.Context, resource string) error
	DeleteServiceAccount(ctx context.Context, resource string) error
	RemoveProjectRoleGrants(ctx context.Context, grants []gcpiam.ProjectRoleGrant) (map[string][]string, error)
}

// Manager orchestrates IAM teardown using the GCP IAM client.
type Manager struct {
	projectID string
	infraID   string

	client iamClient
	logger logr.Logger
}

func NewManager(ctx context.Context, projectID string, infraID string, logger logr.Logger) (*Manager, error) {
	if infraID == "" {
		return nil, fmt.Errorf("infraID is required")
	}
	if projectID == "" {
		return nil, fmt.Errorf("projectID is required")
	}

	client, err := gcpiam.NewClient(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("failed to create IAM client: %w", err)
	}

	return &Manager{
		projectID: projectID,
		infraID:   infraID,
		client:    client,
		logger:    logger,
	}, nil
}

// ============================================================================
// Destroy Methods
// ============================================================================

// DeleteWorkloadIdentityPool deletes the Workload Identity Pool for this cluster.
func (m *Manager) DeleteWorkloadIdentityPool(ctx context.Context) error {
	poolID := m.formatPoolID()
	parent := fmt.Sprintf("projects/%s/locations/global", m.projectID)
	poolResource := m.formatPoolResource(parent, poolID)

	m.logger.Info("Deleting Workload Identity Pool", "poolID", poolID)

	if err := m.client.DeleteWorkloadIdentityPool(ctx, poolResource); err != nil {
		if isNotFoundError(err) {
			m.logger.V(1).Info("Workload Identity Pool not found, skipping", "poolID", poolID)
			return nil
		}
		return fmt.Errorf("failed to delete Workload Identity Pool: %w", err)
	}

	m.logger.Info("Deleted Workload Identity Pool", "poolID", poolID)
	return nil
}

// DeleteOIDCProvider deletes the OIDC Provider for this cluster.
func (m *Manager) DeleteOIDCProvider(ctx context.Context) error {
	providerID := m.formatProviderID()
	providerResource := m.formatProviderResource()

	m.logger.Info("Deleting OIDC Provider", "providerID", providerID)

	if err := m.client.DeleteWorkloadIdentityProvider(ctx, providerResource); err != nil {
		if isNotFoundError(err) {
			m.logger.V(1).Info("OIDC Provider not found, skipping", "providerID", providerID)
			return nil
		}
		return fmt.Errorf("failed to delete OIDC Provider: %w", err)
	}

	m.logger.Info("Deleted OIDC Provider", "providerID", providerID)
	return nil
}

// DeleteServiceAccounts deletes all Google Service Accounts defined for this
// cluster, including optional definitions such as the ingress-operator account.
// The optional accounts are deleted whether or not they were created: a delete
// of a missing service account is tolerated. This keeps teardown complete
// without requiring the enable flag at destroy time. Role-binding removal
// failures are reported alongside account-deletion failures, because leaving a
// project binding behind means teardown did not finish.
func (m *Manager) DeleteServiceAccounts(ctx context.Context) error {
	definitions, err := LoadServiceAccountDefinitions()
	if err != nil {
		return fmt.Errorf("failed to load service account definitions: %w", err)
	}

	var deleteErrors []error

	// Remove every project role binding in one policy update before deleting the
	// accounts. One update instead of one per account avoids an ETag conflict per
	// account when several teardowns run in the same project.
	grants := make([]gcpiam.ProjectRoleGrant, 0, len(definitions))
	for _, def := range definitions {
		if len(def.Roles) == 0 {
			continue
		}
		grants = append(grants, gcpiam.ProjectRoleGrant{
			Member: m.formatServiceAccountMember(m.formatServiceAccountEmail(def.Name)),
			Roles:  def.Roles,
		})
	}
	if len(grants) > 0 {
		if err := retryWithBackoff(ctx, m.logger, "removeRoleGrants", func() error {
			return m.removeRoleGrants(ctx, grants)
		}); err != nil {
			deleteErrors = append(deleteErrors, fmt.Errorf("failed to remove project role bindings: %w", err))
		}
	}

	for _, def := range definitions {
		email := m.formatServiceAccountEmail(def.Name)
		m.logger.V(1).Info("Deleting service account", "name", def.Name, "email", email)

		resource := m.formatServiceAccountResource(email)
		if err := m.client.DeleteServiceAccount(ctx, resource); err != nil {
			if !isNotFoundError(err) {
				deleteErrors = append(deleteErrors, fmt.Errorf("failed to delete service account %s: %w", email, err))
				continue
			}
			m.logger.V(1).Info("Service account not found, skipping", "email", email)
		} else {
			m.logger.V(1).Info("Deleted service account", "email", email)
		}
	}

	if len(deleteErrors) > 0 {
		return errors.Join(deleteErrors...)
	}

	return nil
}

func (m *Manager) removeRoleGrants(ctx context.Context, grants []gcpiam.ProjectRoleGrant) error {
	if len(grants) == 0 {
		return nil
	}

	m.logger.V(1).Info("Removing project IAM roles", "members", len(grants))

	removed, err := m.client.RemoveProjectRoleGrants(ctx, grants)
	if err != nil {
		return fmt.Errorf("failed to remove roles: %w", err)
	}

	for _, grant := range grants {
		if len(removed[grant.Member]) > 0 {
			m.logger.V(1).Info("Removed project IAM role bindings", "member", grant.Member, "removed", removed[grant.Member])
		} else {
			m.logger.V(1).Info("No role bindings found to remove", "member", grant.Member)
		}
	}
	return nil
}

// ============================================================================
// Formatting Helpers
// ============================================================================

func (m *Manager) formatPoolID() string {
	return fmt.Sprintf("%s-wi-pool", m.infraID)
}

func (m *Manager) formatProviderID() string {
	return fmt.Sprintf("%s-k8s-provider", m.infraID)
}

func (m *Manager) formatServiceAccountEmail(componentName string) string {
	return fmt.Sprintf("%s-%s@%s.iam.gserviceaccount.com", m.infraID, componentName, m.projectID)
}

func (m *Manager) formatServiceAccountResource(serviceAccountEmail string) string {
	return fmt.Sprintf("projects/%s/serviceAccounts/%s", m.projectID, serviceAccountEmail)
}

func (m *Manager) formatServiceAccountMember(serviceAccountEmail string) string {
	return fmt.Sprintf("serviceAccount:%s", serviceAccountEmail)
}

func (m *Manager) formatPoolResource(parent, poolID string) string {
	return fmt.Sprintf("%s/workloadIdentityPools/%s", parent, poolID)
}

func (m *Manager) formatPoolParent() string {
	return fmt.Sprintf("projects/%s/locations/global/workloadIdentityPools/%s", m.projectID, m.formatPoolID())
}

func (m *Manager) formatProviderResource() string {
	return fmt.Sprintf("%s/providers/%s", m.formatPoolParent(), m.formatProviderID())
}
