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

// revive:disable:dot-imports
package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/event"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv2beta1 "github.com/notaryproject/ratify/v2/api/v2beta1"
	e "github.com/notaryproject/ratify/v2/internal/executor"
)

var _ = Describe("Executor Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "",
		}
		executor := &configv2beta1.Executor{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind Executor")
			err := k8sClient.Get(ctx, typeNamespacedName, executor)
			if err != nil && errors.IsNotFound(err) {
				resource := &configv2beta1.Executor{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "",
					},
					Spec: configv2beta1.ExecutorSpec{
						Scopes: []string{"example.com"},
						Verifiers: []*configv2beta1.VerifierOptions{
							{
								Name: mockVerifierName,
								Type: mockVerifierType,
							},
						},
						Stores: []*configv2beta1.StoreOptions{
							{
								Type: mockStoreType,
							},
						},
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			// // TODO(user): Cleanup logic after each test, like removing the resource instance.
			resource := &configv2beta1.Executor{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
			GlobalExecutorManager = executorManager{
				opts: make(map[string]map[string]e.ScopedOptions),
			}
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ExecutorReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())
			updatedExecutor := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, updatedExecutor)).To(Succeed())
			Expect(updatedExecutor.Status.Succeeded).To(BeTrue())
		})
		It("should only pass update events for spec changes", func() {
			specChanged := specChangedPredicate()
			original := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, original)).To(Succeed())
			Expect(specChanged.Create(event.CreateEvent{Object: original})).To(BeTrue())

			By("writing the status through the reconciler")
			controllerReconciler := &ExecutorReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}
			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())
			statusUpdated := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, statusUpdated)).To(Succeed())
			Expect(statusUpdated.ResourceVersion).NotTo(Equal(original.ResourceVersion))
			Expect(statusUpdated.Generation).To(Equal(original.Generation))
			Expect(specChanged.Update(event.UpdateEvent{ObjectOld: original, ObjectNew: statusUpdated})).To(BeFalse())

			By("updating only the annotations")
			annotated := statusUpdated.DeepCopy()
			annotated.Annotations = map[string]string{"example.com/note": "metadata-only"}
			Expect(k8sClient.Update(ctx, annotated)).To(Succeed())
			Expect(annotated.Generation).To(Equal(statusUpdated.Generation))
			Expect(specChanged.Update(event.UpdateEvent{ObjectOld: statusUpdated, ObjectNew: annotated})).To(BeFalse())

			By("updating the spec")
			specUpdated := annotated.DeepCopy()
			specUpdated.Spec.Scopes = []string{"example.com", "example2.com"}
			Expect(k8sClient.Update(ctx, specUpdated)).To(Succeed())
			Expect(specUpdated.Generation).To(BeNumerically(">", annotated.Generation))
			Expect(specChanged.Update(event.UpdateEvent{ObjectOld: annotated, ObjectNew: specUpdated})).To(BeTrue())
		})
		It("should handle the case when the resource has been deleted and is not found", func() {
			By("Deleting the existing resource")
			resource := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, resource)).To(Succeed())
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())

			By("Reconciling after the resource deletion")
			controllerReconciler := &ExecutorReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}
			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			By("Verifying the resource no longer exists")
			err = k8sClient.Get(ctx, typeNamespacedName, &configv2beta1.Executor{})
			Expect(errors.IsNotFound(err)).To(BeTrue())

			resource = &configv2beta1.Executor{
				ObjectMeta: metav1.ObjectMeta{
					Name:      resourceName,
					Namespace: "",
				},
				Spec: configv2beta1.ExecutorSpec{
					Scopes: []string{"example.com"},
					Verifiers: []*configv2beta1.VerifierOptions{
						{
							Name: mockVerifierName,
							Type: mockVerifierType,
						},
					},
					Stores: []*configv2beta1.StoreOptions{
						{
							Type: mockStoreType,
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())
		})
		It("should return an error when Client.Get fails with a non-NotFound error", func() {
			By("cancelling the context to simulate an unexpected Client.Get failure")
			cancelledCtx, cancel := context.WithCancel(ctx)
			cancel()

			controllerReconciler := &ExecutorReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			_, err := controllerReconciler.Reconcile(cancelledCtx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})

			Expect(err).To(HaveOccurred())
			Expect(errors.IsNotFound(err)).To(BeFalse())
		})
		It("should keep store scopes and build an executor with a store per scope", func() {
			By("replacing the resource with one that has a store per scope")
			resource := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, resource)).To(Succeed())
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())

			resource = &configv2beta1.Executor{
				ObjectMeta: metav1.ObjectMeta{
					Name:      resourceName,
					Namespace: "",
				},
				Spec: configv2beta1.ExecutorSpec{
					Scopes: []string{"example.com", "example2.com"},
					Verifiers: []*configv2beta1.VerifierOptions{
						{
							Name: mockVerifierName,
							Type: mockVerifierType,
						},
					},
					Stores: []*configv2beta1.StoreOptions{
						{
							Type:   mockStoreType,
							Scopes: []string{"example.com"},
						},
						{
							Type:   mockStoreType,
							Scopes: []string{"example2.com"},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("verifying the API server kept the store scopes")
			created := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, created)).To(Succeed())
			Expect(created.Spec.Stores).To(HaveLen(2))
			Expect(created.Spec.Stores[0].Scopes).To(Equal([]string{"example.com"}))
			Expect(created.Spec.Stores[1].Scopes).To(Equal([]string{"example2.com"}))

			controllerReconciler := &ExecutorReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}
			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			updatedExecutor := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, updatedExecutor)).To(Succeed())
			Expect(updatedExecutor.Status.Error).To(BeEmpty())
			Expect(updatedExecutor.Status.Succeeded).To(BeTrue())
		})
		It("should set Status.Succeeded to false when GlobalExecutorManager.UpsertExecutor fails", func() {
			By("reconciling an invalid resource that fails to upsert")

			resource := &configv2beta1.Executor{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())

			resource = &configv2beta1.Executor{
				ObjectMeta: metav1.ObjectMeta{
					Name:      resourceName,
					Namespace: "",
				},
				Spec: configv2beta1.ExecutorSpec{
					Scopes: []string{"example.com"},
					Verifiers: []*configv2beta1.VerifierOptions{
						{
							Name: mockVerifierName,
							Type: "unsupported-verifier-type", // Intentionally unsupported type to trigger an error
						},
					},
					Stores: []*configv2beta1.StoreOptions{
						{
							Type: mockStoreType,
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			controllerReconciler := &ExecutorReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			_, err = controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})

			// the upsert error is returned so that the request is retried
			Expect(err).To(HaveOccurred())

			updatedExecutor := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, updatedExecutor)).To(Succeed())
			// the reconcile should have marked the execution as failed
			Expect(updatedExecutor.Status.Succeeded).To(BeFalse())
			// an error message from the failed upsert should be recorded
			Expect(updatedExecutor.Status.Error).NotTo(BeEmpty())
		})
		It("should recover on retry after a transient upsert failure", func() {
			By("replacing the resource with one whose verifier fails to initialize once")
			resource := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, resource)).To(Succeed())
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())

			resource = &configv2beta1.Executor{
				ObjectMeta: metav1.ObjectMeta{
					Name:      resourceName,
					Namespace: "",
				},
				Spec: configv2beta1.ExecutorSpec{
					Scopes: []string{"example.com"},
					Verifiers: []*configv2beta1.VerifierOptions{
						{
							Name: mockVerifierName,
							Type: flakyVerifierType,
						},
					},
					Stores: []*configv2beta1.StoreOptions{
						{
							Type: mockStoreType,
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			flakyVerifierFailures.Store(1)
			DeferCleanup(func() { flakyVerifierFailures.Store(0) })

			controllerReconciler := &ExecutorReconciler{
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}
			request := reconcile.Request{NamespacedName: typeNamespacedName}

			By("failing the first reconcile and returning the error for a retry")
			_, err := controllerReconciler.Reconcile(ctx, request)
			Expect(err).To(HaveOccurred())
			failed := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, failed)).To(Succeed())
			Expect(failed.Status.Succeeded).To(BeFalse())
			Expect(GlobalExecutorManager.GetExecutor("")).To(BeNil())

			By("recovering on the retried reconcile without a spec change")
			_, err = controllerReconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			recovered := &configv2beta1.Executor{}
			Expect(k8sClient.Get(ctx, typeNamespacedName, recovered)).To(Succeed())
			Expect(recovered.Generation).To(Equal(failed.Generation))
			Expect(recovered.Status.Succeeded).To(BeTrue())
			Expect(recovered.Status.Error).To(BeEmpty())
			Expect(GlobalExecutorManager.GetExecutor("")).NotTo(BeNil())
		})
	})
})

var _ = Describe("Executor controllers", func() {
	It("should register with a manager", func() {
		skipNameValidation := true
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:                 k8sClient.Scheme(),
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             ctrlconfig.Controller{SkipNameValidation: &skipNameValidation},
		})
		Expect(err).NotTo(HaveOccurred())

		Expect((&ExecutorReconciler{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
		}).SetupWithManager(mgr)).To(Succeed())
		Expect((&NamespacedExecutorReconciler{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
		}).SetupWithManager(mgr)).To(Succeed())
	})
})
