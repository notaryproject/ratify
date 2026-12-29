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

package v2beta1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// ExecutorLoad is one replica's result for a specific executor generation.
type ExecutorLoad struct {
	Generation int64 `json:"generation"`
	Succeeded  bool  `json:"succeeded"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Namespaced

// ExecutorReplicaReport is a Pod-owned snapshot, not a verification result.
type ExecutorReplicaReport struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	ContainerID string      `json:"containerID"`
	RenewTime   metav1.Time `json:"renewTime"`
	// Loads is keyed by resource UID, so recreating an executor invalidates its old result.
	Loads map[string]ExecutorLoad `json:"loads"`
}

// +kubebuilder:object:root=true

// ExecutorReplicaReportList contains one report per reporting Pod.
type ExecutorReplicaReportList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ExecutorReplicaReport `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ExecutorReplicaReport{}, &ExecutorReplicaReportList{})
}
