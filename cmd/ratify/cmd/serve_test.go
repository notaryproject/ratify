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
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ratify-project/ratify/httpserver"
	ef "github.com/ratify-project/ratify/pkg/executor/core"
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

func TestNewServer_SetsCacheFailureTTL(t *testing.T) {
	getExecutor := func(context.Context) *ef.Executor { return &ef.Executor{} }
	opts := serveCmdOptions{httpServerAddress: "localhost:6001", cacheTTL: 10 * time.Minute, cacheFailureTTL: time.Minute}
	server, err := newServer(opts, getExecutor)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	if server.CacheTTL != opts.cacheTTL || server.CacheFailureTTL != opts.cacheFailureTTL {
		t.Fatalf("expected cache ttl %v and failure ttl %v, got %v and %v", opts.cacheTTL, opts.cacheFailureTTL, server.CacheTTL, server.CacheFailureTTL)
	}

	if _, err := newServer(serveCmdOptions{}, getExecutor); err == nil {
		t.Fatal("expected an error without a server address")
	}
}

func TestNewCmdServe_HTTPIdleTimeoutFlag(t *testing.T) {
	cmd := NewCmdServe()
	flag := cmd.Flags().Lookup("http-idle-timeout")
	if flag == nil {
		t.Fatal("expected --http-idle-timeout flag to be registered")
	}
	if flag.DefValue != httpserver.DefaultIdleTimeout.String() {
		t.Fatalf("expected default %q, got %q", httpserver.DefaultIdleTimeout.String(), flag.DefValue)
	}
}

func TestNewServer_SetsIdleTimeout(t *testing.T) {
	getExecutor := func(context.Context) *ef.Executor { return &ef.Executor{} }
	opts := serveCmdOptions{httpServerAddress: "localhost:6001", httpIdleTimeout: 3 * time.Minute}
	server, err := newServer(opts, getExecutor)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	if server.IdleTimeout != opts.httpIdleTimeout {
		t.Fatalf("expected idle timeout %v, got %v", opts.httpIdleTimeout, server.IdleTimeout)
	}
}

func TestServe_RejectsNonPositiveIdleTimeout(t *testing.T) {
	for _, idleTimeout := range []time.Duration{0, -time.Second} {
		err := serve(serveCmdOptions{httpIdleTimeout: idleTimeout})
		if err == nil || !strings.Contains(err.Error(), "--http-idle-timeout must be positive") {
			t.Fatalf("IdleTimeout %s: expected a validation error, got %v", idleTimeout, err)
		}
	}
}
