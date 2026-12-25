package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// WorkloadRef identifies the top-level owner of pods running this image.
type WorkloadRef struct {
	// Kind is the owner resource kind (e.g. ReplicaSet, StatefulSet, DaemonSet, Job).
	Kind string `json:"kind"`
	// Name is the name of the owner.
	Name string `json:"name"`
	// Namespace of the owning workload.
	Namespace string `json:"namespace"`
	// UID of the owning workload.
	UID string `json:"uid"`
}

// OwnerRecord is a top-level workload (Deployment, StatefulSet, DaemonSet,
// CronJob, ...) that has run an image, with when it was first and last seen
// doing so. Unlike spec.workloads it survives the image going Idle.
type OwnerRecord struct {
	WorkloadRef `json:",inline"`
	// FirstSeen is when this owner was first observed running the image.
	FirstSeen metav1.Time `json:"firstSeen"`
	// LastSeen is the last time this owner was observed running the image.
	LastSeen metav1.Time `json:"lastSeen"`
	// Inferred is true when the owner was derived from a name (a legacy Job
	// or ReplicaSet entry collapsed to its CronJob or Deployment) rather than
	// read from ownerReferences.
	// +optional
	Inferred bool `json:"inferred,omitempty"`
}

// PodRef identifies a Pod that is running a particular image.
type PodRef struct {
	// Namespace of the pod.
	Namespace string `json:"namespace"`
	// Name of the pod.
	Name string `json:"name"`
	// UID of the pod, used to disambiguate recreated pods with the same name.
	UID string `json:"uid"`
	// ContainerName is the name of the container inside the pod that is running this image.
	ContainerName string `json:"containerName"`
	// ContainerKind indicates which part of the pod spec the container came from.
	// +kubebuilder:validation:Enum=container;initContainer;ephemeralContainer
	ContainerKind string `json:"containerKind"`
}

// ImageInventorySpec defines the desired state of an ImageInventory record.
type ImageInventorySpec struct {
	// ImageRef is a human-readable image reference such as `registry/repo:tag`.
	ImageRef string `json:"imageRef"`

	// ImageDigest is the resolved sha256 digest of the image, including the `sha256:` prefix.
	// +kubebuilder:validation:Pattern=`^sha256:[a-f0-9]{64}$`
	ImageDigest string `json:"imageDigest"`

	// Pods is the current set of pods running this image. When empty, the inventory entry
	// is retained as historical data and marked inactive.
	// +optional
	Pods []PodRef `json:"pods,omitempty"`

	// Workloads is the set of workload owners (ReplicaSet, StatefulSet, etc.)
	// currently running this image, derived from pod owner references.
	// +optional
	Workloads []WorkloadRef `json:"workloads,omitempty"`

	// ImageRepository is the registry+repo part of the image reference with
	// tag and digest stripped (e.g. "docker.io/nginx"). Used to group
	// inventory entries for the same image across versions.
	// +optional
	ImageRepository string `json:"imageRepository,omitempty"`
}

// ScanResult is the summary verdict of the most recent scan.
// +kubebuilder:validation:Enum=Pending;Clean;Vulnerable;Error
type ScanResult string

// Scan results reported in ImageInventory status.
const (
	ScanResultPending    ScanResult = "Pending"
	ScanResultClean      ScanResult = "Clean"
	ScanResultVulnerable ScanResult = "Vulnerable"
	ScanResultError      ScanResult = "Error"
)

// InventoryState says whether an image is still in use.
// +kubebuilder:validation:Enum=Active;Idle;Stale
type InventoryState string

// Inventory states reported in ImageInventory status.
const (
	StateActive InventoryState = "Active"
	StateIdle   InventoryState = "Idle"
	StateStale  InventoryState = "Stale"
)

// Exposure is the SLA position of an image's fixable CRITICAL and HIGH findings.
type Exposure struct {
	// SLAStartedAt is when the SLA timer of the finding closest to (or past)
	// its deadline started: that finding's first detection. It is never reset.
	// +optional
	SLAStartedAt *metav1.Time `json:"slaStartedAt,omitempty"`

	// SLABreached is true when a fixable finding is older than its SLA.
	SLABreached bool `json:"slaBreached"`
}

// ImageInventoryStatus defines the observed state of an ImageInventory record.
type ImageInventoryStatus struct {
	// LastScannedAt is the timestamp of the most recent completed scan attempt.
	// +optional
	LastScannedAt *metav1.Time `json:"lastScannedAt,omitempty"`

	// ScanResult is the summary of the most recent scan.
	// +optional
	ScanResult ScanResult `json:"scanResult,omitempty"`

	// CriticalCount is the number of CRITICAL findings in the most recent scan.
	CriticalCount int `json:"criticalCount"`

	// HighCount is the number of HIGH findings in the most recent scan.
	HighCount int `json:"highCount"`

	// MediumCount is the number of MEDIUM findings in the most recent scan.
	// +optional
	MediumCount int `json:"mediumCount,omitempty"`

	// LowCount is the number of LOW findings in the most recent scan.
	// +optional
	LowCount int `json:"lowCount,omitempty"`

	// NotAffectedCount is the number of findings retired as not affected in
	// the most recent scan. They are not included in the severity counts.
	// +optional
	NotAffectedCount int `json:"notAffectedCount,omitempty"`

	// SuggestedNotAffectedCount is the number of findings in the most recent
	// scan with a NotAffected verdict that was only suggested. They are
	// included in the severity counts.
	// +optional
	SuggestedNotAffectedCount int `json:"suggestedNotAffectedCount,omitempty"`

	// Active is true when at least one pod is currently running this image.
	Active bool `json:"active"`

	// State is Active (a pod runs the image), Idle (no pod, but seen within
	// the grace window, so it is expected to run again) or Stale (not seen for
	// longer than the grace window).
	// +optional
	State InventoryState `json:"state,omitempty"`

	// FirstSeen is when a pod was first observed using this image.
	// +optional
	FirstSeen *metav1.Time `json:"firstSeen,omitempty"`

	// LastSeen is the last time a pod was observed using this image.
	// +optional
	LastSeen *metav1.Time `json:"lastSeen,omitempty"`

	// LastSeenWorkload is the top-level owner (for example a CronJob or
	// Deployment) of the pod where the image was last seen.
	// +optional
	LastSeenWorkload *WorkloadRef `json:"lastSeenWorkload,omitempty"`

	// Owners are the top-level workloads that have run this image, newest
	// first. They are deduplicated by namespace, kind and name, kept while the
	// image is Idle or Stale, and capped to the most recently seen.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=20
	Owners []OwnerRecord `json:"owners,omitempty"`

	// Sightings holds the start times of the most recent runs (transitions from
	// no pods to at least one pod), oldest first. The observed cadence of
	// periodic workloads is derived from the gaps between them.
	// +optional
	Sightings []metav1.Time `json:"sightings,omitempty"`

	// StaleAfterOverride is the raw value of the
	// heimdall.ulfhedinn.dev/stale-after annotation last seen on a pod.
	// +optional
	StaleAfterOverride string `json:"staleAfterOverride,omitempty"`

	// GraceWindow is how long the image may go unseen before it becomes Stale.
	// Unset when the image is pinned with the "never" override.
	// +optional
	GraceWindow *metav1.Duration `json:"graceWindow,omitempty"`

	// StaleSince is when the image became Stale. Unset while Active or Idle.
	// +optional
	StaleSince *metav1.Time `json:"staleSince,omitempty"`

	// Exposure tracks the CVE-resolution SLA for findings that have a fix.
	// +optional
	Exposure *Exposure `json:"exposure,omitempty"`

	// LastError is the most recent scan error, if any.
	// +optional
	LastError string `json:"lastError,omitempty"`

	// Conditions represent the current status of the inventory entry.
	// +optional
	// +patchMergeKey=type
	// +patchStrategy=merge
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=iinv
// +kubebuilder:printcolumn:name="Image",type="string",JSONPath=".spec.imageRef"
// +kubebuilder:printcolumn:name="Digest",type="string",JSONPath=".spec.imageDigest",priority=1
// +kubebuilder:printcolumn:name="Result",type="string",JSONPath=".status.scanResult"
// +kubebuilder:printcolumn:name="Critical",type="integer",JSONPath=".status.criticalCount"
// +kubebuilder:printcolumn:name="High",type="integer",JSONPath=".status.highCount"
// +kubebuilder:printcolumn:name="State",type="string",JSONPath=".status.state"
// +kubebuilder:printcolumn:name="LastSeen",type="date",JSONPath=".status.lastSeen"
// +kubebuilder:printcolumn:name="LastScan",type="date",JSONPath=".status.lastScannedAt"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// ImageInventory tracks a unique container image observed on the cluster and summarizes the
// results of the most recent vulnerability scan.
type ImageInventory struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ImageInventorySpec   `json:"spec,omitempty"`
	Status ImageInventoryStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ImageInventoryList is a collection of ImageInventory objects.
type ImageInventoryList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ImageInventory `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ImageInventory{}, &ImageInventoryList{})
}
