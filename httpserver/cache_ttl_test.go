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

package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/open-policy-agent/frameworks/constraint/pkg/externaldata"
	"github.com/opencontainers/go-digest"

	"github.com/ratify-project/ratify/pkg/cache"
	exconfig "github.com/ratify-project/ratify/pkg/executor/config"
	"github.com/ratify-project/ratify/pkg/executor/core"
	exectypes "github.com/ratify-project/ratify/pkg/executor/types"
	"github.com/ratify-project/ratify/pkg/ocispecs"
	config "github.com/ratify-project/ratify/pkg/policyprovider/configpolicy"
	"github.com/ratify-project/ratify/pkg/policyprovider/types"
	"github.com/ratify-project/ratify/pkg/referrerstore"
	"github.com/ratify-project/ratify/pkg/referrerstore/mocks"
	"github.com/ratify-project/ratify/pkg/verifier"
)

const (
	recordingCacheType = "test-httpserver-recording-cache"
	nilCacheType       = "test-httpserver-nil-cache"
)

// recordingCache never reports a hit, so every request reaches the executor,
// and records the TTL of every entry the handler stores.
type recordingCache struct {
	mu      sync.Mutex
	ttls    map[string]time.Duration
	failSet bool
}

func (c *recordingCache) Get(context.Context, string) (string, bool) { return "", false }
func (c *recordingCache) Set(context.Context, string, interface{}) bool {
	return true
}
func (c *recordingCache) SetWithTTL(_ context.Context, key string, _ interface{}, ttl time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failSet {
		return false
	}
	c.ttls[key] = ttl
	return true
}
func (c *recordingCache) Delete(context.Context, string) bool { return true }

type recordingCacheFactory struct{ cache *recordingCache }

func (f *recordingCacheFactory) Create(context.Context, string, int) (cache.CacheProvider, error) {
	return f.cache, nil
}

type nilCacheFactory struct{}

func (nilCacheFactory) Create(context.Context, string, int) (cache.CacheProvider, error) {
	return nil, nil
}

var recordingFactory = &recordingCacheFactory{}

func init() {
	cache.Register(recordingCacheType, recordingFactory)
	cache.Register(nilCacheType, nilCacheFactory{})
}

// useRecordingCache installs a fresh recordingCache as the global cache provider
// and removes it when the test ends, so other tests keep running without a cache.
func useRecordingCache(t *testing.T) *recordingCache {
	t.Helper()
	recordingFactory.cache = &recordingCache{ttls: map[string]time.Duration{}}
	if _, err := cache.NewCacheProvider(context.Background(), recordingCacheType, "", cache.DefaultCacheSize); err != nil {
		t.Fatalf("failed to install recording cache: %v", err)
	}
	t.Cleanup(func() {
		if _, err := cache.NewCacheProvider(context.Background(), nilCacheType, "", cache.DefaultCacheSize); err != nil {
			t.Fatalf("failed to remove recording cache: %v", err)
		}
	})
	return recordingFactory.cache
}

func TestServer_verifyResultCacheTTL(t *testing.T) {
	const cacheTTL = 10 * time.Minute
	tests := []struct {
		name            string
		isSuccess       bool
		cacheFailureTTL time.Duration
		wantTTL         time.Duration
		wantCacheable   bool
	}{
		{"success uses cache ttl", true, time.Minute, cacheTTL, true},
		{"success is cached when failures are not", true, 0, cacheTTL, true},
		{"failure inherits cache ttl by default", false, CacheFailureTTLUseCacheTTL, cacheTTL, true},
		{"failure uses failure ttl", false, time.Minute, time.Minute, true},
		{"failure is not cached with zero failure ttl", false, 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &Server{CacheTTL: cacheTTL, CacheFailureTTL: tt.cacheFailureTTL}
			ttl, cacheable := server.verifyResultCacheTTL(exectypes.VerifyResult{IsSuccess: tt.isSuccess})
			if ttl != tt.wantTTL || cacheable != tt.wantCacheable {
				t.Fatalf("got (%v, %v), want (%v, %v)", ttl, cacheable, tt.wantTTL, tt.wantCacheable)
			}
		})
	}
}

func TestNewServer_CacheFailureTTLDefaultsToCacheTTL(t *testing.T) {
	server, err := NewServer(context.Background(), "localhost:5000", testGetExecutor, "", nil, time.Minute, false, "", 0)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	if server.CacheFailureTTL != CacheFailureTTLUseCacheTTL {
		t.Fatalf("expected CacheFailureTTL %v, got %v", CacheFailureTTLUseCacheTTL, server.CacheFailureTTL)
	}
}

func TestServer_Verify_CacheFailureTTL(t *testing.T) {
	const cacheTTL = 10 * time.Minute
	tests := []struct {
		name            string
		verifySucceeds  bool
		cacheFailureTTL time.Duration
		wantCached      bool
		wantTTL         time.Duration
		failSet         bool
	}{
		{"success is cached with cache ttl", true, 0, true, cacheTTL, false},
		{"failure is cached with cache ttl by default", false, CacheFailureTTLUseCacheTTL, true, cacheTTL, false},
		{"failure is cached with failure ttl", false, time.Minute, true, time.Minute, false},
		{"failure is not cached with zero failure ttl", false, 0, false, 0, false},
		{"a cache that refuses the entry does not fail the request", true, 0, false, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := useRecordingCache(t)
			recorder.failSet = tt.failSet

			body := new(bytes.Buffer)
			if err := json.NewEncoder(body).Encode(externaldata.NewProviderRequest([]string{testImageNameTagged})); err != nil {
				t.Fatalf("failed to encode request body: %v", err)
			}
			request := httptest.NewRequest(http.MethodPost, "/ratify/gatekeeper/v1/verify", bytes.NewReader(body.Bytes()))

			verifyTimeout := 5000
			ex := &core.Executor{
				PolicyEnforcer: config.PolicyEnforcer{
					ArtifactTypePolicies: map[string]types.ArtifactTypeVerifyPolicy{
						testArtifactType: types.AnyVerifySuccess,
					}},
				ReferrerStores: []referrerstore.ReferrerStore{&mocks.TestStore{
					References: []ocispecs.ReferenceDescriptor{{ArtifactType: testArtifactType}},
					ResolveMap: map[string]digest.Digest{"v1": digest.FromString("test")},
				}},
				Verifiers: []verifier.ReferenceVerifier{&core.TestVerifier{
					CanVerifyFunc: func(at string) bool { return at == testArtifactType },
					VerifyResult:  func(string) bool { return tt.verifySucceeds },
				}},
				Config: &exconfig.ExecutorConfig{VerificationRequestTimeout: &verifyTimeout},
			}
			server := &Server{
				GetExecutor:     func(context.Context) *core.Executor { return ex },
				Context:         request.Context(),
				CacheTTL:        cacheTTL,
				CacheFailureTTL: tt.cacheFailureTTL,
				keyMutex:        keyMutex{},
			}
			handler := contextHandler{
				context: server.Context,
				handler: processTimeout(server.verify, server.GetExecutor(nil).GetVerifyRequestTimeout(), false),
			}

			responseRecorder := httptest.NewRecorder()
			handler.ServeHTTP(responseRecorder, request)
			if responseRecorder.Code != http.StatusOK {
				t.Fatalf("want status %d, got %d", http.StatusOK, responseRecorder.Code)
			}

			ttl, cached := recorder.ttls["cache_ratify_verify_handler_"+testImageNameTagged]
			if cached != tt.wantCached || ttl != tt.wantTTL {
				t.Fatalf("got cached=%v ttl=%v, want cached=%v ttl=%v", cached, ttl, tt.wantCached, tt.wantTTL)
			}
		})
	}
}
