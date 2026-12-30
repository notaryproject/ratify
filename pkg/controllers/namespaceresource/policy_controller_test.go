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

package namespaceresource

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	configv1beta1 "github.com/ratify-project/ratify/api/v1beta1"
	re "github.com/ratify-project/ratify/errors"
	"github.com/ratify-project/ratify/pkg/controllers"
	"github.com/ratify-project/ratify/pkg/customresources/policies"
	_ "github.com/ratify-project/ratify/pkg/policyprovider/configpolicy"
	_ "github.com/ratify-project/ratify/pkg/policyprovider/regopolicy"
	test "github.com/ratify-project/ratify/pkg/utils"
	"github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	policyName1   = "policy1"
	policyName2   = "policy2"
	testNamespace = "testNamespace"
)

func TestPolicyAddOrReplace(t *testing.T) {
	testCases := []struct {
		name       string
		spec       configv1beta1.NamespacedPolicySpec
		policyName string
		expectErr  bool
	}{
		{
			name: "invalid spec",
			spec: configv1beta1.NamespacedPolicySpec{
				Type: policyName1,
			},
			expectErr: true,
		},
		{
			name: "valid spec",
			spec: configv1beta1.NamespacedPolicySpec{
				Parameters: runtime.RawExtension{
					Raw: []byte("{\"name\": \"configpolicy\"}"),
				},
				Type: "configpolicy",
			},
			expectErr: false,
		},
		{
			name: "rego policy with inline policy",
			spec: configv1beta1.NamespacedPolicySpec{
				Parameters: runtime.RawExtension{
					Raw: []byte(`{"policy": "package ratify.policy\ndefault valid := true"}`),
				},
				Type: "regopolicy",
			},
			expectErr: false,
		},
		{
			name: "rego policy with policyPath",
			spec: configv1beta1.NamespacedPolicySpec{
				Parameters: runtime.RawExtension{
					Raw: []byte(`{"policyPath": "/etc/hostname"}`),
				},
				Type: "regopolicy",
			},
			expectErr: true,
		},
		{
			name: "rego policy with policyPath in different case",
			spec: configv1beta1.NamespacedPolicySpec{
				Parameters: runtime.RawExtension{
					Raw: []byte(`{"POLICYPATH": "/etc/hostname"}`),
				},
				Type: "regopolicy",
			},
			expectErr: true,
		},
		{
			name: "rego policy with escaped policyPath key",
			spec: configv1beta1.NamespacedPolicySpec{
				Parameters: runtime.RawExtension{
					Raw: []byte(`{"policy\u0050ath": "/etc/hostname"}`),
				},
				Type: "regopolicy",
			},
			expectErr: true,
		},
		{
			name: "rego policy with both policy and policyPath",
			spec: configv1beta1.NamespacedPolicySpec{
				Parameters: runtime.RawExtension{
					Raw: []byte(`{"policy": "package ratify.policy\ndefault valid := true", "policyPath": "/etc/hostname"}`),
				},
				Type: "regopolicy",
			},
			expectErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := policyAddOrReplace(tc.spec, testNamespace)

			if tc.expectErr != (err != nil) {
				t.Fatalf("Expected error to be %t, got %t", tc.expectErr, err != nil)
			}
		})
	}
}

func TestPolicyAddedTwice(t *testing.T) {
	resetPolicyMap()
	spec1 := configv1beta1.NamespacedPolicySpec{
		Parameters: runtime.RawExtension{
			Raw: []byte("{\"name\": \"configpolicy\"}"),
		},
		Type: "configpolicy",
	}
	spec2 := configv1beta1.NamespacedPolicySpec{
		Type: "regopolicy",
		Parameters: runtime.RawExtension{
			Raw: []byte("{\"name\": \"regopolicy\", \"policy\": \"package ratify.policy\"}"),
		},
	}
	if err := policyAddOrReplace(spec1, testNamespace); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if err := policyAddOrReplace(spec2, testNamespace); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}

	policyType := controllers.NamespacedPolicies.GetPolicy(testNamespace).GetPolicyType(context.Background())
	if policyType != "regopolicy" {
		t.Fatalf("expected policy type to be regopolicy, got %s", policyType)
	}
}

func TestWritePolicyStatus(t *testing.T) {
	logger := logrus.WithContext(context.Background())
	testCases := []struct {
		name       string
		isSuccess  bool
		policy     *configv1beta1.NamespacedPolicy
		errString  string
		reconciler client.StatusClient
	}{
		{
			name:       "success status",
			isSuccess:  true,
			policy:     &configv1beta1.NamespacedPolicy{},
			reconciler: &test.MockStatusClient{},
		},
		{
			name:       "error status",
			isSuccess:  false,
			policy:     &configv1beta1.NamespacedPolicy{},
			errString:  "a long error string that exceeds the max length of 30 characters",
			reconciler: &test.MockStatusClient{},
		},
		{
			name:      "status update failed",
			isSuccess: true,
			policy:    &configv1beta1.NamespacedPolicy{},
			reconciler: &test.MockStatusClient{
				UpdateFailed: true,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(_ *testing.T) {
			err := re.ErrorCodeUnknown.WithDetail(tc.errString)
			writePolicyStatus(context.Background(), tc.reconciler, tc.policy, logger, tc.isSuccess, &err)
		})
	}
}

func TestPolicyReconcile(t *testing.T) {
	tests := []struct {
		name           string
		policy         *configv1beta1.NamespacedPolicy
		req            *reconcile.Request
		expectedErr    bool
		expectedPolicy bool
	}{
		{
			name: "nonexistent policy",
			req: &reconcile.Request{
				NamespacedName: types.NamespacedName{Name: "nonexistent"},
			},
			policy: &configv1beta1.NamespacedPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: testNamespace,
					Name:      policyName1,
				},
			},
			expectedErr:    false,
			expectedPolicy: false,
		},
		{
			name: "no policy parameters provided",
			policy: &configv1beta1.NamespacedPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: testNamespace,
					Name:      "ratify-policy",
				},
				Spec: configv1beta1.NamespacedPolicySpec{
					Type: "regopolicy",
				},
			},
			expectedErr:    true,
			expectedPolicy: false,
		},
		{
			name: "wrong policy name",
			policy: &configv1beta1.NamespacedPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: testNamespace,
					Name:      "ratify-policy2",
				},
				Spec: configv1beta1.NamespacedPolicySpec{
					Type: "regopolicy",
				},
			},
			expectedErr:    false,
			expectedPolicy: false,
		},
		{
			name: "invalid params",
			policy: &configv1beta1.NamespacedPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: testNamespace,
					Name:      "ratify-policy",
				},
				Spec: configv1beta1.NamespacedPolicySpec{
					Type: "regopolicy",
					Parameters: runtime.RawExtension{
						Raw: []byte("test"),
					},
				},
			},
			expectedErr:    true,
			expectedPolicy: false,
		},
		{
			name: "valid params",
			policy: &configv1beta1.NamespacedPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: testNamespace,
					Name:      "ratify-policy",
				},
				Spec: configv1beta1.NamespacedPolicySpec{
					Type: "configpolicy",
					Parameters: runtime.RawExtension{
						Raw: []byte("{\"passthroughEnabled:\": false}"),
					},
				},
			},
			expectedErr:    false,
			expectedPolicy: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetPolicyMap()
			scheme, err := test.CreateScheme()
			if err != nil {
				t.Fatalf("CreateScheme() expected no error, actual %v", err)
			}
			client := fake.NewClientBuilder().WithScheme(scheme)
			client.WithObjects(tt.policy)
			r := &PolicyReconciler{
				Scheme: scheme,
				Client: client.Build(),
			}
			var req reconcile.Request
			if tt.req != nil {
				req = *tt.req
			} else {
				req = reconcile.Request{
					NamespacedName: test.KeyFor(tt.policy),
				}
			}
			_, err = r.Reconcile(context.Background(), req)
			if tt.expectedErr != (err != nil) {
				t.Fatalf("Reconcile() expected error to be %t, actual %t", tt.expectedErr, err != nil)
			}
			test := controllers.NamespacedPolicies

			policy := test.GetPolicy(testNamespace)
			if (policy != nil) != tt.expectedPolicy {
				t.Fatalf("Expected policy to be %t, got %t", tt.expectedPolicy, policy != nil)
			}
		})
	}
}

func TestPolicyReconcileRejectsPolicyPath(t *testing.T) {
	resetPolicyMap()
	const secret = "super-secret-token-value"
	policyFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(policyFile, []byte(secret), 0600); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	scheme, err := test.CreateScheme()
	if err != nil {
		t.Fatalf("CreateScheme() expected no error, actual %v", err)
	}
	policy := &configv1beta1.NamespacedPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace,
			Name:      "ratify-policy",
		},
		Spec: configv1beta1.NamespacedPolicySpec{
			Type: "regopolicy",
			Parameters: runtime.RawExtension{
				Raw: []byte(fmt.Sprintf(`{"policyPath": %q}`, policyFile)),
			},
		},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(policy).WithStatusSubresource(policy).Build()
	r := &PolicyReconciler{
		Scheme: scheme,
		Client: k8sClient,
	}

	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: test.KeyFor(policy)}); err == nil {
		t.Fatal("Reconcile() expected error for policyPath, got nil")
	}
	if controllers.NamespacedPolicies.GetPolicy(testNamespace) != nil {
		t.Fatal("expected no policy to be added")
	}

	var got configv1beta1.NamespacedPolicy
	if err := k8sClient.Get(context.Background(), test.KeyFor(policy), &got); err != nil {
		t.Fatalf("failed to get policy: %v", err)
	}
	if got.Status.IsSuccess {
		t.Fatal("expected policy status to be unsuccessful")
	}
	if !strings.Contains(got.Status.Error, policyPathParameter) {
		t.Fatalf("expected status error to mention %s, got %q", policyPathParameter, got.Status.Error)
	}
	if strings.Contains(got.Status.Error, secret) || strings.Contains(got.Status.BriefError, secret) {
		t.Fatalf("status leaked file content: %q", got.Status.Error)
	}
}

func resetPolicyMap() {
	controllers.NamespacedPolicies = policies.NewActivePolicies()
}
