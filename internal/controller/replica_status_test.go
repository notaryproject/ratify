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
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/notaryproject/ratify/v2/api/v2beta1"
)

func replicaClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, v1.AddToScheme(s))
	require.NoError(t, api.AddToScheme(s))
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objects...).
		WithStatusSubresource(&api.Executor{}, &api.NamespacedExecutor{}).Build()
}

func replica(t *testing.T, c client.Client, name string) *ReplicaReporter {
	t.Helper()
	p := &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "provider", UID: types.UID("uid-" + name),
			Labels: map[string]string{groupLabel: "ratify"}},
		Status: v1.PodStatus{Phase: v1.PodRunning, ContainerStatuses: []v1.ContainerStatus{{
			Name: "provider", ContainerID: "container-" + name,
			State: v1.ContainerState{Running: &v1.ContainerStateRunning{}},
		}}},
	}
	require.NoError(t, c.Create(t.Context(), p))
	return &ReplicaReporter{reader: c, writer: c, pod: client.ObjectKeyFromObject(p),
		group: "ratify", container: "provider", observations: make(map[client.ObjectKey]observation)}
}

func TestReplicaStatusFollowerLoadsWithoutWritingStatus(t *testing.T) {
	ctx := t.Context()
	GlobalExecutorManager = newTestManager()
	t.Cleanup(func() { GlobalExecutorManager = newTestManager() })
	cluster := &api.Executor{
		ObjectMeta: metav1.ObjectMeta{Name: "demo", UID: "cluster", Generation: 1},
		Spec:       *newValidExecutor(),
	}
	ns := &api.NamespacedExecutor{
		ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "app", UID: "ns", Generation: 2},
		Spec:       *newValidExecutor(),
	}
	c := replicaClient(t, cluster, ns)
	r := replica(t, c, "follower")
	x := &ExecutorReconciler{Client: c, Reporter: r}
	y := &NamespacedExecutorReconciler{Client: c, Reporter: r}
	xReq := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cluster)}
	yReq := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ns)}
	_, err := x.Reconcile(ctx, xReq)
	require.NoError(t, err)
	_, err = y.Reconcile(ctx, yReq)
	require.NoError(t, err)
	require.NotNil(t, GlobalExecutorManager.GetExecutor(""))
	require.NotNil(t, GlobalExecutorManager.GetExecutor("app"))
	require.NotSame(t, GlobalExecutorManager.GetExecutor(""), GlobalExecutorManager.GetExecutor("app"))
	require.Equal(t, map[string]api.ExecutorLoad{
		"cluster": {Generation: 1, Succeeded: true},
		"ns":      {Generation: 2, Succeeded: true},
	}, r.snapshot())
	require.NoError(t, c.Get(ctx, xReq.NamespacedName, cluster))
	require.NoError(t, c.Get(ctx, yReq.NamespacedName, ns))
	require.Zero(t, cluster.Status)
	require.Zero(t, ns.Status)
	require.NoError(t, c.Delete(ctx, ns))
	_, err = y.Reconcile(ctx, yReq)
	require.NoError(t, err)
	require.NotContains(t, r.snapshot(), "ns")
	require.NoError(t, c.Delete(ctx, cluster))
	_, err = x.Reconcile(ctx, xReq)
	require.NoError(t, err)
	require.Empty(t, r.snapshot())
}

func TestReplicaStatusAggregation(t *testing.T) {
	ctx := t.Context()
	cluster := &api.Executor{ObjectMeta: metav1.ObjectMeta{Name: "same", UID: "cluster", Generation: 3}}
	ns := &api.NamespacedExecutor{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "same", UID: "namespaced", Generation: 5}}
	c := replicaClient(t, cluster, ns)
	a, b, d := replica(t, c, "a"), replica(t, c, "b"), replica(t, c, "d")
	leader := &statusLeader{a}
	require.False(t, b.NeedLeaderElection())
	require.True(t, leader.NeedLeaderElection())
	for _, r := range []*ReplicaReporter{a, b, d} {
		r.record(cluster, nil)
		r.record(ns, nil)
	}
	d.record(ns, errors.New("private provider error"))
	require.NoError(t, a.publish(ctx))
	require.NoError(t, b.publish(ctx))

	read := func() (api.Executor, api.NamespacedExecutor) {
		var x api.Executor
		var y api.NamespacedExecutor
		require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(cluster), &x))
		require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(ns), &y))
		return x, y
	}
	x, y := read()
	require.Zero(t, x.Status)
	require.Zero(t, y.Status)
	require.NoError(t, leader.sync(ctx))
	x, y = read()
	require.False(t, x.Status.Succeeded)
	require.EqualValues(t, 2, x.Status.ReadyReplicas)
	require.EqualValues(t, 3, x.Status.Replicas)
	require.Empty(t, y.Status.Error)

	require.NoError(t, d.publish(ctx))
	require.NoError(t, leader.sync(ctx))
	x, y = read()
	require.True(t, x.Status.Succeeded)
	require.EqualValues(t, 3, x.Status.ObservedGeneration)
	require.False(t, y.Status.Succeeded)
	require.EqualValues(t, 5, y.Status.ObservedGeneration)
	require.EqualValues(t, 2, y.Status.ReadyReplicas)
	require.Equal(t, "2/3 replicas loaded generation 5; 1 failed", y.Status.Error)
	d.record(ns, nil)
	require.NoError(t, d.publish(ctx))
	// A different leader can rebuild the aggregate without the old leader's state.
	leader = &statusLeader{b}
	require.NoError(t, leader.sync(ctx))
	next, recovered := read()
	require.Equal(t, x.ResourceVersion, next.ResourceVersion)
	require.True(t, recovered.Status.Succeeded)
	require.Empty(t, recovered.Status.Error)
	d.forget(client.ObjectKeyFromObject(ns))
	require.NoError(t, d.publish(ctx))
	require.NoError(t, leader.sync(ctx))
	_, y = read()
	require.False(t, y.Status.Succeeded)
	require.NoError(t, c.Delete(ctx, &v1.Pod{ObjectMeta: metav1.ObjectMeta{Name: d.pod.Name, Namespace: d.pod.Namespace}}))
	require.NoError(t, leader.sync(ctx))
	_, y = read()
	require.True(t, y.Status.Succeeded)
	require.EqualValues(t, 2, y.Status.Replicas)
}

func TestReplicaStatusRejectsStaleReports(t *testing.T) {
	ctx := t.Context()
	obj := &api.Executor{ObjectMeta: metav1.ObjectMeta{Name: "demo", UID: "current", Generation: 3}}
	c := replicaClient(t, obj)
	r := replica(t, c, "a")
	l := &statusLeader{r}
	require.False(t, aggregate(obj, nil).Succeeded)
	r.record(obj, nil)
	require.NoError(t, r.publish(ctx))
	members, err := l.members(ctx)
	require.NoError(t, err)
	require.True(t, aggregate(obj, members).Succeeded)
	changed := obj.DeepCopy()
	changed.Generation++
	require.False(t, aggregate(changed, members).Succeeded)
	recreated := obj.DeepCopy()
	recreated.UID = "replacement"
	require.False(t, aggregate(recreated, members).Succeeded)

	var report api.ExecutorReplicaReport
	key := client.ObjectKey{Namespace: "provider", Name: "uid-a"}
	require.NoError(t, c.Get(ctx, key, &report))
	require.Nil(t, report.OwnerReferences[0].BlockOwnerDeletion)
	for _, mutate := range []func(*api.ExecutorReplicaReport){
		func(x *api.ExecutorReplicaReport) { x.RenewTime = metav1.NewTime(time.Now().Add(-2 * reportTTL)) },
		func(x *api.ExecutorReplicaReport) { x.ContainerID = "old-container" },
		func(x *api.ExecutorReplicaReport) { x.OwnerReferences[0].UID = "other-pod" },
	} {
		var current api.ExecutorReplicaReport
		require.NoError(t, c.Get(ctx, key, &current))
		x := report.DeepCopy()
		x.ResourceVersion = current.ResourceVersion
		mutate(x)
		require.NoError(t, c.Update(ctx, x))
		members, err := l.members(ctx)
		require.NoError(t, err)
		require.Len(t, members, 1)
		require.False(t, aggregate(obj, members).Succeeded)
	}
	require.Error(t, r.publish(ctx))
}
