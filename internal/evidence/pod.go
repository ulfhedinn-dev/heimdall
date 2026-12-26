package evidence

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	heimdallv1alpha1 "github.com/ulfhedinn-dev/heimdall/api/v1alpha1"
)

// PodResult is what the pods running an image show for one rule.
type PodResult struct {
	Hits        []Hit
	UnknownHits []Hit
	Gaps        []string
	Pods        []string // namespace/name/container inspected
	Namespaces  []string // namespaces of the inspected pods, sorted
	Secrets     int      // Secrets searched
	ConfigMaps  int      // ConfigMaps searched
}

// PodInspector searches the configuration a container gets from Kubernetes:
// its command, args and environment, and the ConfigMaps (and, when enabled,
// Secrets) it reads through env, envFrom or volume mounts.
type PodInspector struct {
	// Pods reads pods (the manager's cached client is fine).
	Pods client.Reader
	// Objects reads ConfigMaps and Secrets. Use an uncached reader so
	// Heimdall does not watch every ConfigMap and Secret in the cluster.
	Objects client.Reader
	// ReadSecrets allows searching the Secrets a container reads. Only
	// whether a pattern matched is recorded, never a value. When false, a
	// container that reads a Secret gets an Unknown verdict.
	ReadSecrets bool
}

// vaultInjectAnnotation is set on pods whose config the Vault agent injects.
const vaultInjectAnnotation = "vault.hashicorp.com/agent-inject"

// Inspect searches the configuration of every container in refs.
func (p *PodInspector) Inspect(ctx context.Context, refs []heimdallv1alpha1.PodRef, rule *Rule) PodResult {
	pi := &podInspection{PodInspector: p, ctx: ctx, rule: rule, match: rule.matcher(), seen: map[string]bool{}}
	namespaces := map[string]bool{}
	done := map[string]bool{}
	for _, ref := range refs {
		if ref.ContainerKind == "ephemeralContainer" {
			continue // debug containers don't serve the application
		}
		id := ref.Namespace + "/" + ref.Name + "/" + ref.ContainerName
		if done[id] {
			continue
		}
		done[id] = true
		var pod corev1.Pod
		if err := p.Pods.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &pod); err != nil {
			if !apierrors.IsNotFound(err) {
				pi.gap("pod %s/%s: %v", ref.Namespace, ref.Name, err)
			}
			continue
		}
		c := findContainer(&pod, ref.ContainerName)
		if c == nil {
			continue
		}
		pi.container(&pod, c)
		pi.res.Pods = append(pi.res.Pods, id)
		namespaces[ref.Namespace] = true
	}
	for ns := range namespaces {
		pi.res.Namespaces = append(pi.res.Namespaces, ns)
	}
	sort.Strings(pi.res.Namespaces)
	return pi.res
}

type podInspection struct {
	*PodInspector
	ctx   context.Context
	rule  *Rule
	match *matcher
	seen  map[string]bool // objects already searched
	res   PodResult
}

func findContainer(pod *corev1.Pod, name string) *corev1.Container {
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			return &pod.Spec.Containers[i]
		}
	}
	for i := range pod.Spec.InitContainers {
		if pod.Spec.InitContainers[i].Name == name {
			return &pod.Spec.InitContainers[i]
		}
	}
	return nil
}

func (pi *podInspection) container(pod *corev1.Pod, c *corev1.Container) {
	where := fmt.Sprintf("pod %s/%s container %s", pod.Namespace, pod.Name, c.Name)
	if strings.EqualFold(pod.Annotations[vaultInjectAnnotation], "true") {
		pi.gap("%s: Vault agent injects files at runtime", where)
	}
	pi.text(strings.Join(c.Command, " "), where+" command")
	pi.text(strings.Join(c.Args, " "), where+" args")
	// Probes and lifecycle hooks run commands in the container too.
	for _, p := range []struct {
		name  string
		probe *corev1.Probe
	}{{"livenessProbe", c.LivenessProbe}, {"readinessProbe", c.ReadinessProbe}, {"startupProbe", c.StartupProbe}} {
		if p.probe != nil && p.probe.Exec != nil {
			pi.text(strings.Join(p.probe.Exec.Command, " "), where+" "+p.name)
		}
	}
	if l := c.Lifecycle; l != nil {
		for _, h := range []struct {
			name string
			hook *corev1.LifecycleHandler
		}{{"postStart", l.PostStart}, {"preStop", l.PreStop}} {
			if h.hook != nil && h.hook.Exec != nil {
				pi.text(strings.Join(h.hook.Exec.Command, " "), where+" "+h.name)
			}
		}
	}
	for _, e := range c.Env {
		pi.text(e.Name+"="+e.Value, where+" env "+e.Name)
		if e.ValueFrom == nil {
			continue
		}
		if e.ValueFrom.FieldRef != nil {
			pi.podMetadata(pod)
		}
		if ref := e.ValueFrom.ConfigMapKeyRef; ref != nil {
			pi.configMap(pod.Namespace, ref.Name, ref.Optional)
		}
		if ref := e.ValueFrom.SecretKeyRef; ref != nil {
			pi.secret(pod.Namespace, ref.Name, ref.Optional)
		}
	}
	for _, src := range c.EnvFrom {
		if src.ConfigMapRef != nil {
			pi.configMap(pod.Namespace, src.ConfigMapRef.Name, src.ConfigMapRef.Optional)
		}
		if src.SecretRef != nil {
			pi.secret(pod.Namespace, src.SecretRef.Name, src.SecretRef.Optional)
		}
		if src.Prefix != "" {
			pi.text(src.Prefix, where+" envFrom prefix")
		}
	}
	volumes := map[string]*corev1.Volume{}
	for i := range pod.Spec.Volumes {
		volumes[pod.Spec.Volumes[i].Name] = &pod.Spec.Volumes[i]
	}
	for _, m := range c.VolumeMounts {
		v := volumes[m.Name]
		if v == nil {
			continue
		}
		switch {
		case v.ConfigMap != nil:
			pi.configMap(pod.Namespace, v.ConfigMap.Name, v.ConfigMap.Optional)
		case v.Secret != nil:
			pi.secret(pod.Namespace, v.Secret.SecretName, v.Secret.Optional)
		case v.DownwardAPI != nil:
			pi.podMetadata(pod)
		case v.Projected != nil:
			for _, s := range v.Projected.Sources {
				switch {
				case s.ConfigMap != nil:
					pi.configMap(pod.Namespace, s.ConfigMap.Name, s.ConfigMap.Optional)
				case s.Secret != nil:
					pi.secret(pod.Namespace, s.Secret.Name, s.Secret.Optional)
				case s.DownwardAPI != nil:
					pi.podMetadata(pod)
				case s.ServiceAccountToken != nil, s.ClusterTrustBundle != nil:
					// Credentials and CA bundles, not configuration.
				default:
					pi.gap("%s: projected volume %s has a source that is not inspected", where, v.Name)
				}
			}
		case v.EmptyDir != nil:
			// Scratch space written by the application itself, whose code
			// is in the image, unless another container also mounts it and
			// may write configuration there (e.g. an init container).
			if other := otherMounter(pod, c.Name, v.Name); other != "" {
				pi.gap("%s: emptyDir %s is shared with container %s, which may write config at runtime", where, v.Name, other)
			}
		default:
			pi.gap("%s: %s volume %s not inspected", where, volumeType(v), v.Name)
		}
	}
}

// podMetadata searches the pod's labels and annotations, which env fieldRefs
// and Downward API volumes expose to the container.
func (pi *podInspection) podMetadata(pod *corev1.Pod) {
	key := "meta/" + pod.Namespace + "/" + pod.Name
	if pi.seen[key] {
		return
	}
	pi.seen[key] = true
	where := fmt.Sprintf("pod %s/%s ", pod.Namespace, pod.Name)
	for _, k := range sortedKeys(pod.Labels) {
		pi.text(k+"="+pod.Labels[k], where+"label "+k)
	}
	for _, k := range sortedKeys(pod.Annotations) {
		pi.text(k+"="+pod.Annotations[k], where+"annotation "+k)
	}
}

// otherMounter returns another container (init, regular or sidecar) that
// mounts the volume, or "".
func otherMounter(pod *corev1.Pod, self, volume string) string {
	for _, list := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
		for _, c := range list {
			if c.Name == self {
				continue
			}
			for _, m := range c.VolumeMounts {
				if m.Name == volume {
					return c.Name
				}
			}
		}
	}
	return ""
}

func volumeType(v *corev1.Volume) string {
	switch {
	case v.PersistentVolumeClaim != nil:
		return "persistentVolumeClaim"
	case v.HostPath != nil:
		return "hostPath"
	case v.NFS != nil:
		return "nfs"
	case v.CSI != nil:
		return "CSI (driver " + v.CSI.Driver + ")"
	case v.Ephemeral != nil:
		return "ephemeral"
	case v.Image != nil:
		return "image"
	}
	return "unsupported"
}

func (pi *podInspection) configMap(ns, name string, optional *bool) {
	key := "cm/" + ns + "/" + name
	if pi.seen[key] {
		return
	}
	pi.seen[key] = true
	var cm corev1.ConfigMap
	if !pi.get(ns, name, "ConfigMap", optional, &cm) {
		return
	}
	pi.res.ConfigMaps++
	where := fmt.Sprintf("ConfigMap %s/%s key ", ns, name)
	for _, k := range sortedKeys(cm.Data) {
		pi.text(k+"="+cm.Data[k], where+k)
	}
	for _, k := range sortedKeys(cm.BinaryData) {
		pi.text(k+"="+string(cm.BinaryData[k]), where+k)
	}
}

func (pi *podInspection) secret(ns, name string, optional *bool) {
	key := "secret/" + ns + "/" + name
	if pi.seen[key] {
		return
	}
	pi.seen[key] = true
	if !pi.ReadSecrets {
		pi.gap("reads Secret %s/%s; Secret inspection is off", ns, name)
		return
	}
	var s corev1.Secret
	if !pi.get(ns, name, "Secret", optional, &s) {
		return
	}
	pi.res.Secrets++
	where := fmt.Sprintf("Secret %s/%s key ", ns, name)
	for _, k := range sortedKeys(s.Data) {
		pi.text(k+"="+string(s.Data[k]), where+k)
	}
	for _, k := range sortedKeys(s.StringData) {
		pi.text(k+"="+s.StringData[k], where+k)
	}
}

// get reads an object; false when it is missing or unreadable. A missing
// object that is not optional is a gap: the container started with it, so its
// content may still be in use.
func (pi *podInspection) get(ns, name, kind string, optional *bool, obj client.Object) bool {
	err := pi.Objects.Get(pi.ctx, types.NamespacedName{Namespace: ns, Name: name}, obj)
	switch {
	case err == nil:
		return true
	case apierrors.IsNotFound(err) && optional != nil && *optional:
	case apierrors.IsNotFound(err):
		pi.gap("%s %s/%s not found", kind, ns, name)
	default:
		pi.gap("%s %s/%s: %v", kind, ns, name, err)
	}
	return false
}

// text searches one value. where never includes the value itself.
func (pi *podInspection) text(s, where string) {
	if s == "" {
		return
	}
	hits, unknown := pi.rule.classify(pi.match.scanBytes([]byte(s)), where)
	pi.res.Hits = append(pi.res.Hits, hits...)
	pi.res.UnknownHits = append(pi.res.UnknownHits, unknown...)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (pi *podInspection) gap(format string, args ...any) {
	pi.res.Gaps = append(pi.res.Gaps, fmt.Sprintf(format, args...))
}

// NodeInfo is a node running some of an image's pods.
type NodeInfo struct {
	Name string
	OS   string // status.nodeInfo.operatingSystem
	Arch string // status.nodeInfo.architecture
	Pods []string
}

// NodeResult is the nodes the pods running an image are on.
type NodeResult struct {
	Nodes      []NodeInfo // sorted by name
	Namespaces []string   // namespaces of the pods, sorted
	Gaps       []string
}

// Nodes looks up the node of every pod in refs. Nodes are read on demand
// through Objects (needs get on nodes).
func (p *PodInspector) Nodes(ctx context.Context, refs []heimdallv1alpha1.PodRef) NodeResult {
	var res NodeResult
	byNode := map[string]*NodeInfo{}
	namespaces := map[string]bool{}
	done := map[string]bool{}
	for _, ref := range refs {
		if ref.ContainerKind == "ephemeralContainer" {
			continue
		}
		id := ref.Namespace + "/" + ref.Name
		if done[id] {
			continue
		}
		done[id] = true
		var pod corev1.Pod
		if err := p.Pods.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &pod); err != nil {
			if !apierrors.IsNotFound(err) {
				res.Gaps = append(res.Gaps, fmt.Sprintf("pod %s: %v", id, err))
			}
			continue
		}
		if pod.Spec.NodeName == "" {
			res.Gaps = append(res.Gaps, fmt.Sprintf("pod %s is not scheduled to a node", id))
			continue
		}
		n := byNode[pod.Spec.NodeName]
		if n == nil {
			var node corev1.Node
			if err := p.Objects.Get(ctx, types.NamespacedName{Name: pod.Spec.NodeName}, &node); err != nil {
				res.Gaps = append(res.Gaps, fmt.Sprintf("node %s of pod %s: %v", pod.Spec.NodeName, id, err))
				continue
			}
			n = &NodeInfo{Name: node.Name, OS: node.Status.NodeInfo.OperatingSystem, Arch: node.Status.NodeInfo.Architecture}
			byNode[node.Name] = n
		}
		n.Pods = append(n.Pods, id)
		namespaces[ref.Namespace] = true
	}
	for _, name := range sortedKeys(byNode) {
		res.Nodes = append(res.Nodes, *byNode[name])
	}
	res.Namespaces = sortedKeys(namespaces)
	return res
}
