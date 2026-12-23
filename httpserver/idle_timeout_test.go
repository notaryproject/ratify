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
	"context"
	"testing"
	"time"
)

// Clients such as Go's http.Transport and Gatekeeper's external data client drop idle
// connections after 90s. The server must wait longer, or a request sent on a pooled
// connection that the server is closing fails with EOF.
func TestDefaultIdleTimeout_OutlastsClientIdleTimeouts(t *testing.T) {
	const clientIdleConnTimeout = 90 * time.Second
	if DefaultIdleTimeout <= clientIdleConnTimeout {
		t.Fatalf("DefaultIdleTimeout %v must be longer than the clients' %v", DefaultIdleTimeout, clientIdleConnTimeout)
	}
}

func TestNewServer_IdleTimeoutDefault(t *testing.T) {
	server, err := NewServer(context.Background(), "localhost:5000", testGetExecutor, "", nil, time.Minute, false, "", 0)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	if server.IdleTimeout != DefaultIdleTimeout {
		t.Fatalf("expected IdleTimeout %v, got %v", DefaultIdleTimeout, server.IdleTimeout)
	}
	if got := server.newHTTPServer().IdleTimeout; got != DefaultIdleTimeout {
		t.Fatalf("expected http.Server IdleTimeout %v, got %v", DefaultIdleTimeout, got)
	}
}

func TestServer_NewHTTPServer(t *testing.T) {
	server, err := NewServer(context.Background(), "localhost:5000", testGetExecutor, "", nil, time.Minute, false, "", 0)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	server.IdleTimeout = 5 * time.Minute

	svr := server.newHTTPServer()
	if svr.IdleTimeout != 5*time.Minute {
		t.Fatalf("expected IdleTimeout %v, got %v", 5*time.Minute, svr.IdleTimeout)
	}
	if svr.ReadHeaderTimeout != readHeaderTimeout || svr.Addr != server.Address || svr.Handler != server.Router {
		t.Fatalf("unexpected http.Server settings: %+v", svr)
	}
}

func TestServer_NewHTTPServerDefaultsUnsetIdleTimeout(t *testing.T) {
	for _, idleTimeout := range []time.Duration{0, -time.Second} {
		server := &Server{IdleTimeout: idleTimeout}
		if got := server.newHTTPServer().IdleTimeout; got != DefaultIdleTimeout {
			t.Fatalf("IdleTimeout %s: expected http.Server.IdleTimeout %s, got %s", idleTimeout, DefaultIdleTimeout, got)
		}
	}
}
