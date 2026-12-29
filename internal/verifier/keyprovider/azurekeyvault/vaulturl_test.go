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

package azurekeyvault

import (
	"testing"

	"github.com/notaryproject/ratify/v2/internal/verifier/keyprovider"
)

func TestValidateVaultURL(t *testing.T) {
	tests := []struct {
		name     string
		vaultURL string
		wantErr  bool
	}{
		{name: "public cloud", vaultURL: "https://myvault.vault.azure.net"},
		{name: "public cloud trailing slash", vaultURL: "https://myvault.vault.azure.net/"},
		{name: "upper case", vaultURL: "HTTPS://MyVault.Vault.Azure.Net/"},
		{name: "explicit 443", vaultURL: "https://myvault.vault.azure.net:443/"},
		{name: "managed hsm", vaultURL: "https://myhsm.managedhsm.azure.net/"},
		{name: "china without configuration", vaultURL: "https://myvault.vault.azure.cn/", wantErr: true},
		{name: "http", vaultURL: "http://myvault.vault.azure.net/", wantErr: true},
		{name: "no scheme", vaultURL: "myvault.vault.azure.net", wantErr: true},
		{name: "in-cluster service", vaultURL: "https://evil.ns.svc.cluster.local/", wantErr: true},
		{name: "in-cluster service over http with trailing dot", vaultURL: "http://evil.ns.svc.cluster.local./", wantErr: true},
		{name: "trailing dot", vaultURL: "https://myvault.vault.azure.net./", wantErr: true},
		{name: "suffix only", vaultURL: "https://vault.azure.net/", wantErr: true},
		{name: "empty label", vaultURL: "https://.vault.azure.net/", wantErr: true},
		{name: "look-alike suffix", vaultURL: "https://myvault.vault.azure.net.evil.com/", wantErr: true},
		{name: "look-alike label", vaultURL: "https://evilvault.azure.net/", wantErr: true},
		{name: "ip address", vaultURL: "https://10.0.0.1/", wantErr: true},
		{name: "user info", vaultURL: "https://evil.com@myvault.vault.azure.net/", wantErr: true},
		{name: "other port", vaultURL: "https://myvault.vault.azure.net:8443/", wantErr: true},
		{name: "path", vaultURL: "https://myvault.vault.azure.net/foo", wantErr: true},
		{name: "query", vaultURL: "https://myvault.vault.azure.net/?a=b", wantErr: true},
		{name: "empty query", vaultURL: "https://myvault.vault.azure.net/?", wantErr: true},
		{name: "fragment", vaultURL: "https://myvault.vault.azure.net/#a", wantErr: true},
		{name: "invalid url", vaultURL: "https://myvault.vault.azure.net:abc/", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateVaultURL(tt.vaultURL, allowedVaultDNSSuffixes())
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateVaultURL(%q) error = %v, wantErr %v", tt.vaultURL, err, tt.wantErr)
			}
		})
	}
}

func TestAllowedVaultDNSSuffixesFromEnv(t *testing.T) {
	const publicURI = "https://myvault.vault.azure.net/"
	const chinaURI = "https://myvault.vault.azure.cn/"
	for _, env := range []string{"", " , "} {
		t.Setenv(AllowedVaultDNSSuffixesEnvVar, env)
		suffixes := allowedVaultDNSSuffixes()
		if err := validateVaultURL(publicURI, suffixes); err != nil {
			t.Fatalf("env %q: expected public cloud suffixes by default, got %v", env, err)
		}
		if err := validateVaultURL(chinaURI, suffixes); err == nil {
			t.Fatalf("env %q: expected %q to be rejected by default", env, chinaURI)
		}
	}

	t.Setenv(AllowedVaultDNSSuffixesEnvVar, " , .Vault.Azure.CN. ,managedhsm.azure.cn")
	suffixes := allowedVaultDNSSuffixes()
	if err := validateVaultURL(chinaURI, suffixes); err != nil {
		t.Fatalf("expected %q to be accepted with configured suffixes, got %v", chinaURI, err)
	}
	if err := validateVaultURL("https://myhsm.managedhsm.azure.cn/", suffixes); err != nil {
		t.Fatalf("expected managed HSM to be accepted with configured suffixes, got %v", err)
	}
	if err := validateVaultURL(publicURI, suffixes); err == nil {
		t.Fatal("expected configured suffixes to replace the defaults")
	}
	if err := validateVaultURL("https://evil.ns.svc.cluster.local/", suffixes); err == nil {
		t.Fatal("expected in-cluster host to still be rejected")
	}
}

func TestCreateKeyProviderRejectsUntrustedVaultURL(t *testing.T) {
	_, err := keyprovider.CreateKeyProvider(azureKeyVaultProviderName, map[string]interface{}{
		"vaultURL":     "http://evil.ns.svc.cluster.local.",
		"certificates": []map[string]interface{}{{"name": "cert"}},
	})
	if err == nil {
		t.Fatal("expected CreateKeyProvider to reject a non Key Vault vaultURL")
	}
}
