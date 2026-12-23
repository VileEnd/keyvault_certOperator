package controller

import (
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	"github.com/VileEnd/keyvault_certOperator/api/v1alpha1"
	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
)

// One warning must not hide another, and only a disabled certificate is one that
// no listener can serve.
func TestApplyOutcomeReportsEveryWarning(t *testing.T) {
	t.Parallel()
	const available = "certificate is available at https://v/secrets/c"
	disabled := domain.Warning{Reason: domain.ReasonDisabledInVault, Message: "it is disabled"}
	one := domain.Warning{Reason: "One", Message: "look at this"}
	two := domain.Warning{Reason: "Two", Message: "and at that"}

	tests := []struct {
		name     string
		warnings []domain.Warning
		ready    metav1.ConditionStatus
		reason   string
		message  string
		events   []string
	}{
		{"none", nil, metav1.ConditionTrue, ReasonSynced, available, nil},
		{
			"two, and a listener can serve it", []domain.Warning{one, two},
			metav1.ConditionTrue, ReasonSynced, available + "; One: look at this; Two: and at that",
			[]string{"Warning One look at this", "Warning Two and at that"},
		},
		{
			"disabled, and not the first in the list", []domain.Warning{one, disabled},
			metav1.ConditionFalse, domain.ReasonDisabledInVault, "One: look at this; DisabledInVault: it is disabled",
			[]string{"Warning One look at this", "Warning DisabledInVault it is disabled"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			recorder := events.NewFakeRecorder(10)
			sync := &v1alpha1.KeyVaultCertificateSync{}
			(&KeyVaultCertificateSyncReconciler{Clock: fixedClock{}, Recorder: recorder}).applyOutcome(sync, app.SyncOutcome{
				Action: domain.ActionNone, SecretIdentifier: "https://v/secrets/c", Warnings: tc.warnings,
			})

			if !meta.IsStatusConditionTrue(sync.Status.Conditions, v1alpha1.ConditionSynced) {
				t.Errorf("Synced is not True, although the vault holds the certificate: %+v", sync.Status.Conditions)
			}
			ready := meta.FindStatusCondition(sync.Status.Conditions, v1alpha1.ConditionReady)
			if ready == nil || ready.Status != tc.ready || ready.Reason != tc.reason || ready.Message != tc.message {
				t.Errorf("Ready = %+v\nwant %s, %s, %q", ready, tc.ready, tc.reason, tc.message)
			}
			if got := (&cluster{recorder: recorder}).recorded(); !slices.Equal(got, tc.events) {
				t.Errorf("events = %q, want %q", got, tc.events)
			}
		})
	}
}
