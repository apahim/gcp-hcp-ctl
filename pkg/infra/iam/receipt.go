package iam

import (
	"fmt"
	"sync"

	"github.com/go-logr/logr"
	"github.com/openshift-online/gcp-hcp-ctl/pkg/infra/iam/plan"
)

// Receipt statuses. The receipt is emitted on every exit path; consumers gate
// on the status field — only a complete receipt may be wired into a cluster.
const (
	// ReceiptComplete means every planned resource and grant converged.
	ReceiptComplete = "complete"
	// ReceiptPartial means the run stopped mid-way: finished items are
	// recorded, the rest are pending. Re-running the same create converges.
	ReceiptPartial = "partial"
	// ReceiptBlocked means preflight refused the plan: nothing was created.
	ReceiptBlocked = "blocked"
)

// Receipt resource kinds.
const (
	ReceiptCustomRole = "customRole"
	ReceiptAccount    = "serviceAccount"
	ReceiptPool       = "workloadIdentityPool"
	ReceiptProvider   = "workloadIdentityProvider"
	ReceiptGrant      = "grant"
)

// Receipt resource states.
const (
	// ReceiptCreated means the resource was created by this run.
	ReceiptCreated = "created"
	// ReceiptPreexisting means the resource already existed with the planned
	// content (or, for accounts and federation resources, the planned name)
	// and was converged onto rather than recreated.
	ReceiptPreexisting = "preexisting"
	// ReceiptUpdated means the resource already existed and this run changed
	// it to reach the planned content: a custom role whose permissions were
	// grown to the rendered union. Growth only — a run never removes content
	// from a converged resource.
	ReceiptUpdated = "updated"
)

// ReceiptResource records one planned resource and how the run converged it.
type ReceiptResource struct {
	// Kind is the resource kind (customRole, serviceAccount,
	// workloadIdentityPool, workloadIdentityProvider).
	Kind string `json:"kind"`
	// ID is the rendered resource identifier (role ID, account email, pool or
	// provider ID).
	ID string `json:"id"`
	// State is created or preexisting.
	State string `json:"state"`
	// UniqueID is the service-account unique ID when recorded.
	UniqueID string `json:"uniqueId,omitempty"`
}

// Receipt is the single artifact a catalog-driven create produces: the
// handover document for `cluster create --iam-config-file` and the ownership
// record for later verify/update/destroy. It embeds the legacy CreateOutput
// shape so existing consumers keep working unchanged, and adds the contract
// pinning (reference and plan fingerprint) and per-resource results.
//
// The receipt is built before any cloud write and emitted on every exit path,
// so a well-formed JSON document is always produced: complete on success,
// blocked when preflight refused (nothing was created), partial when the run
// stopped mid-way. A hard kill emits nothing; re-running the same create
// converges, so the receipt is a recovery convenience, never a correctness
// dependency.
type Receipt struct {
	// CreateOutput is embedded for JSON compatibility with the legacy
	// `iam create --output-file` consumers (`cluster create
	// --iam-config-file`): projectId, projectNumber, infraId,
	// workloadIdentityPool{poolId,providerId,audience} and the
	// serviceAccounts component-to-email map are promoted to top-level keys.
	// (encoding/json promotes embedded struct fields automatically.)
	CreateOutput
	// Status is complete, partial or blocked.
	Status string `json:"status"`
	// Version is the release the contract was resolved from.
	Version string `json:"version"`
	// ChannelGroup is the release channel group.
	ChannelGroup string `json:"channelGroup"`
	// ContractName, ContractUID and ContractDigest pin the exact catalog
	// contract the plan rendered.
	ContractName   string `json:"contractName"`
	ContractUID    string `json:"contractUid"`
	ContractDigest string `json:"contractDigest"`
	// PlanFingerprint is the stable fingerprint of the rendered plan. Later
	// verify/update runs recompute and compare it for drift detection.
	PlanFingerprint string `json:"planFingerprint"`
	// Plan is the full rendered plan, including every grant as planned — the
	// only provenance for nameless IAM policy bindings.
	Plan *plan.Plan `json:"plan"`
	// Resources records per-resource convergence results.
	Resources []ReceiptResource `json:"resources"`
	// Blocking lists the preflight findings when status is blocked.
	Blocking []string `json:"blocking,omitempty"`
	// Warnings lists non-blocking preflight findings on every exit path, so a
	// complete receipt durably records conditions such as TESTING custom-role
	// support on granted permissions.
	Warnings []string `json:"warnings,omitempty"`

	// mu guards the mutable fields against the interrupt handler, which
	// flushes a partial receipt while apply may still be recording. The
	// emitted flag makes the flush idempotent: exactly one receipt document
	// is written per run. writeErr records that document's write failure,
	// if any, so the failure survives later no-op flushes and stays visible
	// to every goroutine through the same lock.
	mu       sync.Mutex
	emitted  bool
	writeErr error
}

// newReceipt builds the receipt skeleton from a completed preview, before any
// cloud write. All planned resources start pending (absent from Resources);
// apply marks them as they converge.
func newReceipt(preview *Preview) *Receipt {
	receipt := &Receipt{
		CreateOutput: CreateOutput{
			ProjectID:     preview.ProjectID,
			ProjectNumber: preview.ProjectNumber,
			InfraID:       preview.InfraID,
			WorkloadIdentityPool: WorkloadIdentityConfig{
				PoolID:     preview.Plan.WorkloadIdentityPool,
				ProviderID: preview.Plan.WorkloadIdentityProvider.ID,
				Audience: fmt.Sprintf(
					"//iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/providers/%s",
					preview.ProjectNumber, preview.Plan.WorkloadIdentityPool, preview.Plan.WorkloadIdentityProvider.ID),
			},
			ServiceAccounts: make(map[string]string, len(preview.Plan.ServiceAccounts)),
		},
		Version:         preview.Version,
		ChannelGroup:    preview.ChannelGroup,
		ContractName:    preview.ContractName,
		ContractUID:     preview.ContractUID,
		ContractDigest:  preview.ContractDigest,
		PlanFingerprint: preview.Fingerprint,
		Plan:            preview.Plan,
		Blocking:        preview.Blocking,
		Warnings:        preview.Warnings,
	}
	for _, account := range preview.Plan.ServiceAccounts {
		receipt.ServiceAccounts[account.Component] = account.Email
	}
	return receipt
}

// record appends one converged resource to the receipt.
func (r *Receipt) record(kind, id, state, uniqueID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Resources = append(r.Resources, ReceiptResource{Kind: kind, ID: id, State: state, UniqueID: uniqueID})
}

// pendingLocked reports whether any planned resource has not been recorded
// yet, i.e. the run did not finish. The caller must hold the receipt lock.
func (r *Receipt) pendingLocked() bool {
	planned := len(r.Plan.CustomRoles) + len(r.Plan.ServiceAccounts) + 2 // pool + provider
	return len(r.Resources) < planned
}

// flush writes the receipt exactly once. status, when non-empty, is stamped
// on the document; write is invoked under the receipt lock so it never
// observes a half-recorded resource. A write failure is returned — and
// logged — and recorded under the same lock, so it survives later write-once
// no-op flushes and remains readable by any goroutine through WriteError.
func (r *Receipt) flush(status string, write func(*Receipt) error, logger logr.Logger) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.emitted {
		return nil
	}
	r.emitted = true
	if status != "" {
		r.Status = status
	}
	if err := write(r); err != nil {
		r.writeErr = err
		logger.Error(err, "Failed to write receipt")
		return err
	}
	return nil
}

// WriteError returns the recorded receipt-write failure, if any. It is safe
// to call from any goroutine, and the failure remains reported after later
// no-op flushes, so a run's exit path can always surface it — including a
// failure recorded by the interrupt handler while the main flow was still
// converging.
func (r *Receipt) WriteError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.writeErr
}

// IngressServiceAccountName is the component name of the optional
// ingress-operator service account. Its email in a create output enables the
// cluster Ingress capability.
const IngressServiceAccountName = "ingress-op"
