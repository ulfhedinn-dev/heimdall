package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// OverrideDecision is what an operator decided about a finding.
// +kubebuilder:validation:Enum=Accept;Reject;NotAffected
type OverrideDecision string

// Override decisions.
const (
	// OverrideAccept applies a NotAffected verdict Heimdall only suggested, retiring the finding.
	OverrideAccept OverrideDecision = "Accept"
	// OverrideReject keeps the finding Affected, whatever Heimdall's rules concluded.
	OverrideReject OverrideDecision = "Reject"
	// OverrideNotAffected records a manual NotAffected verdict and retires the finding.
	OverrideNotAffected OverrideDecision = "NotAffected"
)

// Label is the word people read for the decision (UI, Slack, logs). The
// stored values stay Accept/Reject/NotAffected for compatibility; see
// docs/terminology.md.
func (d OverrideDecision) Label() string {
	switch d {
	case OverrideAccept:
		return "Confirm"
	case OverrideReject:
		return "Keep open"
	case OverrideNotAffected:
		return "Dismiss"
	}
	return string(d)
}

// VerdictOverrideSpec is an operator's decision about one finding.
type VerdictOverrideSpec struct {
	// ImageDigest is the sha256 digest the decision applies to.
	// +kubebuilder:validation:Pattern=`^sha256:[a-f0-9]{64}$`
	ImageDigest string `json:"imageDigest"`

	// VulnID is the vulnerability the decision applies to.
	// +kubebuilder:validation:MinLength=1
	VulnID string `json:"vulnID"`

	// PackageName narrows the decision to one package. Empty means every
	// package of the image with this vulnerability.
	// +optional
	PackageName string `json:"packageName,omitempty"`

	// Decision is what the operator decided.
	Decision OverrideDecision `json:"decision"`

	// Justification is the OpenVEX justification. Required for NotAffected.
	// +optional
	// +kubebuilder:validation:Enum=component_not_present;vulnerable_code_not_present;vulnerable_code_not_in_execute_path;vulnerable_code_cannot_be_controlled_by_adversary;inline_mitigations_already_exist
	Justification string `json:"justification,omitempty"`

	// Reason is the operator's free-text explanation.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason"`

	// Actor is who made the decision (set by the UI from the verified identity).
	// +kubebuilder:validation:MinLength=1
	Actor string `json:"actor"`

	// ExpiresAt, when set, ends the decision: afterwards Heimdall's own verdict stands.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster,shortName=verdictoverride
// +kubebuilder:printcolumn:name="Vuln",type="string",JSONPath=".spec.vulnID"
// +kubebuilder:printcolumn:name="Decision",type="string",JSONPath=".spec.decision"
// +kubebuilder:printcolumn:name="Actor",type="string",JSONPath=".spec.actor"
// +kubebuilder:printcolumn:name="Expires",type="date",JSONPath=".spec.expiresAt"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:validation:XValidation:rule="self.spec.decision != 'NotAffected' || has(self.spec.justification)",message="justification is required for a NotAffected decision"

// VerdictOverride records an operator's decision about a finding. It takes
// precedence over Heimdall's rule-based verdict while it has not expired.
type VerdictOverride struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec VerdictOverrideSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// VerdictOverrideList is a collection of VerdictOverride objects.
type VerdictOverrideList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []VerdictOverride `json:"items"`
}

func init() {
	SchemeBuilder.Register(&VerdictOverride{}, &VerdictOverrideList{})
}
