/*
Copyright The Ratify Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/notaryproject/ratify/v2/api/v2beta1"
)

const (
	groupLabel     = "ratify.sh/status-group"
	reportInterval = 10 * time.Second
	reportTTL      = 4 * reportInterval
)

type observation struct {
	uid  string
	load api.ExecutorLoad
}

// ReplicaReporter maintains one snapshot for both kinds. Cluster-scoped keys
// have an empty namespace, so they cannot collide with namespaced keys.
type ReplicaReporter struct {
	reader           client.Reader
	writer           client.Client
	pod              client.ObjectKey
	group, container string
	mu               sync.Mutex
	observations     map[client.ObjectKey]observation
}

// SetupReplicaStatus registers the publisher on every process and the reducer
// only on the elected manager. Use direct reads for namespace-scoped RBAC.
func SetupReplicaStatus(mgr ctrl.Manager, pod client.ObjectKey, group, container string) (*ReplicaReporter, error) {
	if pod.Name == "" || pod.Namespace == "" || group == "" || container == "" {
		return nil, errors.New("replica reporting requires pod, namespace, group and container")
	}
	r := &ReplicaReporter{
		reader: mgr.GetAPIReader(), writer: mgr.GetClient(),
		pod: pod, group: group, container: container,
		observations: make(map[client.ObjectKey]observation),
	}
	if err := mgr.Add(r); err != nil {
		return nil, err
	}
	return r, mgr.Add(&statusLeader{r})
}

func (r *ReplicaReporter) record(obj client.Object, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observations[client.ObjectKeyFromObject(obj)] = observation{
		uid:  string(obj.GetUID()),
		load: api.ExecutorLoad{Generation: obj.GetGeneration(), Succeeded: err == nil},
	}
}

func (r *ReplicaReporter) forget(key client.ObjectKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.observations, key)
}

func (r *ReplicaReporter) snapshot() map[string]api.ExecutorLoad {
	r.mu.Lock()
	defer r.mu.Unlock()
	loads := make(map[string]api.ExecutorLoad, len(r.observations))
	for _, o := range r.observations {
		loads[o.uid] = o.load
	}
	return loads
}

func (*ReplicaReporter) NeedLeaderElection() bool { return false }

func (r *ReplicaReporter) Start(ctx context.Context) error {
	wait.UntilWithContext(ctx, func(ctx context.Context) {
		if err := r.publish(ctx); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "Failed to publish executor replica report")
		}
	}, reportInterval)
	return nil
}

func containerID(p *v1.Pod, name string) string {
	for _, s := range p.Status.ContainerStatuses {
		if s.Name == name && s.State.Running != nil {
			return s.ContainerID
		}
	}
	return ""
}

func (r *ReplicaReporter) publish(ctx context.Context) error {
	var pod v1.Pod
	if err := r.reader.Get(ctx, r.pod, &pod); err != nil {
		return err
	}
	id := containerID(&pod, r.container)
	if id == "" || pod.Labels[groupLabel] != r.group || !pod.DeletionTimestamp.IsZero() {
		return fmt.Errorf("reporting container %s in pod %s is not active in group %s", r.container, r.pod, r.group)
	}

	key := client.ObjectKey{Namespace: pod.Namespace, Name: string(pod.UID)}
	var report api.ExecutorReplicaReport
	err := r.reader.Get(ctx, key, &report)
	create := apierrors.IsNotFound(err)
	if create {
		owner := metav1.NewControllerRef(&pod, v1.SchemeGroupVersion.WithKind("Pod"))
		// Garbage collect the report without requiring pods/finalizers permissions.
		owner.BlockOwnerDeletion = nil
		report.ObjectMeta = metav1.ObjectMeta{
			Namespace: key.Namespace, Name: key.Name,
			Labels:          map[string]string{groupLabel: r.group},
			OwnerReferences: []metav1.OwnerReference{*owner},
		}
	} else if err != nil {
		return err
	} else if !metav1.IsControlledBy(&report, &pod) {
		return fmt.Errorf("report %s is owned by another pod", key)
	}
	report.ContainerID = id
	report.Loads = r.snapshot()
	report.RenewTime = metav1.Now()
	if create {
		return r.writer.Create(ctx, &report)
	}
	return r.writer.Update(ctx, &report)
}

type statusLeader struct {
	*ReplicaReporter
}

func (*statusLeader) NeedLeaderElection() bool { return true }

func (l *statusLeader) Start(ctx context.Context) error {
	wait.UntilWithContext(ctx, func(ctx context.Context) {
		if err := l.sync(ctx); err != nil {
			ctrl.LoggerFrom(ctx).Error(err, "Failed to aggregate executor status")
		}
	}, reportInterval)
	return nil
}

// Missing, expired and old-container reports count against the denominator.
// Membership must come from Pods, not from the set of successful reporters.
func (l *statusLeader) members(ctx context.Context) ([]map[string]api.ExecutorLoad, error) {
	opts := []client.ListOption{client.InNamespace(l.pod.Namespace), client.MatchingLabels{groupLabel: l.group}}
	var pods v1.PodList
	if err := l.reader.List(ctx, &pods, opts...); err != nil {
		return nil, err
	}
	var reports api.ExecutorReplicaReportList
	if err := l.reader.List(ctx, &reports, opts...); err != nil {
		return nil, err
	}
	index := make(map[string]*api.ExecutorReplicaReport, len(reports.Items))
	for i := range reports.Items {
		report := &reports.Items[i]
		age := time.Since(report.RenewTime.Time)
		if report.DeletionTimestamp.IsZero() && age >= -reportInterval && age < reportTTL {
			index[report.Name] = report
		}
	}
	var members []map[string]api.ExecutorLoad
	for i := range pods.Items {
		p := &pods.Items[i]
		if !p.DeletionTimestamp.IsZero() || p.Status.Phase == v1.PodFailed || p.Status.Phase == v1.PodSucceeded {
			continue
		}
		var loads map[string]api.ExecutorLoad
		report := index[string(p.UID)]
		if report != nil && metav1.IsControlledBy(report, p) && report.ContainerID != "" && report.ContainerID == containerID(p, l.container) {
			loads = report.Loads
		}
		members = append(members, loads)
	}
	return members, nil
}

func aggregate(obj client.Object, members []map[string]api.ExecutorLoad) api.ExecutorStatus {
	st := api.ExecutorStatus{ObservedGeneration: obj.GetGeneration()}
	var failed int32
	for _, loads := range members {
		st.Replicas++
		if load, ok := loads[string(obj.GetUID())]; ok && load.Generation == st.ObservedGeneration {
			if load.Succeeded {
				st.ReadyReplicas++
			} else {
				failed++
			}
		}
	}
	st.Succeeded = st.Replicas > 0 && st.Replicas == st.ReadyReplicas
	if !st.Succeeded {
		st.BriefError = fmt.Sprintf("%d/%d replicas loaded generation %d", st.ReadyReplicas, st.Replicas, st.ObservedGeneration)
		if failed > 0 {
			st.Error = fmt.Sprintf("%s; %d failed", st.BriefError, failed)
		}
	}
	return st
}

func (l *statusLeader) sync(ctx context.Context) error {
	members, err := l.members(ctx)
	if err != nil {
		return err
	}
	var errs []error
	update := func(obj client.Object, status *api.ExecutorStatus) {
		next := aggregate(obj, members)
		if *status == next || !obj.GetDeletionTimestamp().IsZero() {
			return
		}
		*status = next
		// A concurrent spec update invalidates this snapshot. Recompute on
		// the next pass rather than retrying with a stale generation.
		if err := l.writer.Status().Update(ctx, obj); err != nil {
			errs = append(errs, fmt.Errorf("update %s: %w", client.ObjectKeyFromObject(obj), err))
		}
	}
	var cluster api.ExecutorList
	if err := l.writer.List(ctx, &cluster); err != nil {
		errs = append(errs, err)
	} else {
		for i := range cluster.Items {
			update(&cluster.Items[i], &cluster.Items[i].Status)
		}
	}
	var namespaced api.NamespacedExecutorList
	if err := l.writer.List(ctx, &namespaced); err != nil {
		errs = append(errs, err)
	} else {
		for i := range namespaced.Items {
			update(&namespaced.Items[i], &namespaced.Items[i].Status)
		}
	}
	return errors.Join(errs...)
}
