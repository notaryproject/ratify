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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	configv2beta1 "github.com/notaryproject/ratify/v2/api/v2beta1"
)

// ExecutorReconciler reconciles a Executor object
type ExecutorReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=config.ratify.sh,resources=executors,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=config.ratify.sh,resources=executors/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=config.ratify.sh,resources=executors/finalizers,verbs=update

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// TODO(user): Modify the Reconcile function to compare the state specified by
// the Executor object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/reconcile
func (r *ExecutorReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var executor configv2beta1.Executor
	log.Info("Reconciling Executor", "executor", req.Name)

	if err := r.Get(ctx, req.NamespacedName, &executor); err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("Executor resource not found, ignoring since object must be deleted")
			if err := GlobalExecutorManager.deleteExecutor(req.Namespace, req.Name); err != nil {
				log.Error(err, "Failed to delete Executor from GlobalExecutorManager", "executor", req.Name)
			}
		} else {
			log.Error(err, "Failed to get Executor", "executor", req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	err := GlobalExecutorManager.upsertExecutor(req.Namespace, req.Name, &executor.Spec)
	r.updateStatus(ctx, &executor, err)
	// Return the upsert error so that controller-runtime requeues the request
	// with backoff, since status and resync updates no longer trigger a retry.
	return ctrl.Result{}, err
}

// specChangedPredicate filters update events down to spec changes. Status and
// metadata-only updates, including the status writes made by the reconcilers
// themselves, do not bump metadata.generation and therefore no longer trigger a
// rebuild of all executors in the namespace on every replica. Create and delete
// events are not filtered, and failed reconciles are retried by returning the
// error from Reconcile.
func specChangedPredicate() predicate.Predicate {
	return predicate.GenerationChangedPredicate{}
}

// SetupWithManager sets up the controller with the Manager.
func (r *ExecutorReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&configv2beta1.Executor{}, builder.WithPredicates(specChangedPredicate())).
		Complete(r)
}

func (r *ExecutorReconciler) updateStatus(ctx context.Context, executor *configv2beta1.Executor, err error) {
	if err != nil {
		executor.Status.Succeeded = false
		executor.Status.Error = err.Error()
	} else {
		executor.Status.Succeeded = true
		executor.Status.Error = ""
	}
	if statusErr := r.Status().Update(ctx, executor); statusErr != nil {
		log := logf.FromContext(ctx)
		log.Error(statusErr, "Failed to update Executor status", "executor", executor.Name)
	}
}
