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

package cmd

import (
	"testing"
	"time"

	"github.com/ratify-project/ratify/httpserver"
)

func TestNewCmdServe_CacheFailureTTLFlag(t *testing.T) {
	cmd := NewCmdServe()
	flag := cmd.Flags().Lookup("cache-failure-ttl")
	if flag == nil {
		t.Fatal("expected --cache-failure-ttl flag to be registered")
	}
	if flag.DefValue != httpserver.CacheFailureTTLUseCacheTTL.String() {
		t.Fatalf("expected default %q, got %q", httpserver.CacheFailureTTLUseCacheTTL.String(), flag.DefValue)
	}
	if err := cmd.Flags().Set("cache-failure-ttl", "0s"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}
	got, err := cmd.Flags().GetDuration("cache-failure-ttl")
	if err != nil || got != 0*time.Second {
		t.Fatalf("expected 0s, got %v (err %v)", got, err)
	}
}
