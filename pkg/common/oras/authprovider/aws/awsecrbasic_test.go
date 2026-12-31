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

package aws

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr/types"
)

const (
	testUsername = "AWS"
	// #nosec G101 (Ref: https://github.com/securego/gosec/issues/295)
	testPassword              = "eyJwYXlsb2FkIjoiOThPNTFqemhaUmZWVG"
	testProxy                 = "PROXY_ENDPOINT"
	testHost                  = "123456789012.dkr.ecr.us-east-2.amazonaws.com"
	testArtifact              = testHost + "/foo:latest"
	testArtifactWithoutRegion = "public.ecr.aws/foo/foo:latest"
)

// Verifies that awsEcrBasicAuthProvider is properly constructed by mocking EcrAuthToken

func mockAuthProvider() *awsEcrBasicAuthProvider {
	// Setup
	ecrAuthToken := EcrAuthToken{}
	ecrAuthToken.AuthData = make(map[string]types.AuthorizationData)

	creds := []string{testUsername, testPassword}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(creds, ":")))

	expiry := aws.Time(time.Now().Add(time.Minute * 10))

	ecrAuthToken.AuthData[testHost] = types.AuthorizationData{
		AuthorizationToken: aws.String(encoded),
		ExpiresAt:          expiry,
		ProxyEndpoint:      aws.String(testProxy),
	}

	return &awsEcrBasicAuthProvider{
		ecrAuthToken: ecrAuthToken,
		providerName: awsEcrAuthProviderName,
	}
}

func TestAwsEcrBasicAuthProvider_Create(t *testing.T) {
	authProviderConfig := map[string]interface{}{
		"name": "awsEcrBasic",
	}

	factory := AwsEcrBasicProviderFactory{}
	_, err := factory.Create(authProviderConfig)

	if err != nil {
		t.Fatalf("create failed %v", err)
	}
}

func TestAwsEcrBasicAuthProvider_Enabled(t *testing.T) {
	authProvider := mockAuthProvider()

	ctx := context.Background()

	if !authProvider.Enabled(ctx) {
		t.Fatal("enabled should have returned true but returned false")
	}

	authProvider.providerName = ""
	if authProvider.Enabled(ctx) {
		t.Fatal("enabled should have returned false but returned true")
	}
}

func TestAwsEcrBasicAuthProvider_ProvidesWithArtifact(t *testing.T) {
	authProvider := mockAuthProvider()

	_, err := authProvider.Provide(context.TODO(), testArtifact)
	if err != nil {
		t.Fatalf("encountered error: %+v", err)
	}
}

func TestAwsEcrBasicAuthProvider_ProvidesWithHost(t *testing.T) {
	authProvider := mockAuthProvider()

	_, err := authProvider.Provide(context.TODO(), testHost)
	if err != nil {
		t.Fatalf("encountered error: %+v", err)
	}
}

func TestAwsEcrBasicAuthProvider_GetAuthTokenWithoutRegion(t *testing.T) {
	authProvider := mockAuthProvider()

	os.Setenv("AWS_REGION", "placeholder")
	os.Setenv("AWS_ROLE_ARN", "placeholder")
	os.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "placeholder")
	_, err := authProvider.getEcrAuthToken(testArtifactWithoutRegion)
	if err == nil {
		t.Fatalf("expected error: %+v", err)
	}

	expectedMessage := "failed to get region from image"
	if err.Error() != expectedMessage {
		t.Fatalf("expected message: %s, instead got error: %s", expectedMessage, err.Error())
	}
}

func testAuthData(validFor time.Duration) types.AuthorizationData {
	encoded := base64.StdEncoding.EncodeToString([]byte(testUsername + ":" + testPassword))
	return types.AuthorizationData{
		AuthorizationToken: aws.String(encoded),
		ExpiresAt:          aws.Time(time.Now().Add(validFor)),
		ProxyEndpoint:      aws.String(testProxy),
	}
}

// Concurrent verify requests reach Provide together when the cached credentials
// expire. Without synchronization each of them writes the token map, which the Go
// runtime aborts with "concurrent map writes"; run with -race to detect it reliably.
func TestAwsEcrBasicAuthProvider_ConcurrentProvide(t *testing.T) {
	tests := []struct {
		name    string
		initial *types.AuthorizationData
	}{
		{name: "no token yet"},
		{name: "token about to expire", initial: func() *types.AuthorizationData {
			data := testAuthData(time.Minute)
			return &data
		}()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authProvider := mockAuthProvider()
			delete(authProvider.ecrAuthToken.AuthData, testHost)
			if tt.initial != nil {
				authProvider.ecrAuthToken.AuthData[testHost] = *tt.initial
			}

			var fetches atomic.Int32
			authProvider.refreshToken = func(string) error {
				fetches.Add(1)
				// Keep the refresh in flight long enough for the other callers to arrive.
				time.Sleep(10 * time.Millisecond)
				authProvider.ecrAuthToken.AuthData[testHost] = testAuthData(12 * time.Hour)
				return nil
			}

			const callers = 50
			var wg sync.WaitGroup
			errs := make(chan error, callers)
			for i := 0; i < callers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					authConfig, err := authProvider.Provide(context.Background(), testArtifact)
					if err == nil && authConfig.Password != testPassword {
						t.Errorf("unexpected password %q", authConfig.Password)
					}
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)

			for err := range errs {
				if err != nil {
					t.Fatalf("Provide failed: %v", err)
				}
			}
			if got := fetches.Load(); got != 1 {
				t.Fatalf("expected callers to share one token refresh, got %d", got)
			}
		})
	}
}

func TestAwsEcrBasicAuthProvider_ProvideFailsWhenTokenCannotBeFetched(t *testing.T) {
	authProvider := mockAuthProvider()
	delete(authProvider.ecrAuthToken.AuthData, testHost)
	t.Setenv("AWS_REGION", "")

	_, err := authProvider.Provide(context.Background(), testArtifact)
	if err == nil || !strings.Contains(err.Error(), "could not get ECR auth token") {
		t.Fatalf("expected a token fetch error, got %v", err)
	}
}

func TestAwsEcrBasicAuthProvider_ProvideFailsWhenRefreshFails(t *testing.T) {
	authProvider := mockAuthProvider()
	authProvider.ecrAuthToken.AuthData[testHost] = testAuthData(time.Minute)
	authProvider.refreshToken = func(string) error { return errors.New("refresh failed") }

	_, err := authProvider.Provide(context.Background(), testArtifact)
	if err == nil || !strings.Contains(err.Error(), "could not refresh ECR auth token") {
		t.Fatalf("expected a token refresh error, got %v", err)
	}
}
