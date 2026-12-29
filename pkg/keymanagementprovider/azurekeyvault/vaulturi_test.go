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

	"github.com/ratify-project/ratify/pkg/keymanagementprovider/azurekeyvault/types"
)

func TestValidateVaultURI(t *testing.T) {
	tests := []struct {
		name     string
		vaultURI string
		wantErr  bool
	}{
		{name: "public cloud", vaultURI: "https://myvault.vault.azure.net"},
		{name: "public cloud trailing slash", vaultURI: "https://myvault.vault.azure.net/"},
		{name: "upper case", vaultURI: "HTTPS://MyVault.Vault.Azure.Net/"},
		{name: "explicit 443", vaultURI: "https://myvault.vault.azure.net:443/"},
		{name: "managed hsm", vaultURI: "https://myhsm.managedhsm.azure.net/"},
		{name: "china without configuration", vaultURI: "https://myvault.vault.azure.cn/", wantErr: true},
		{name: "http", vaultURI: "http://myvault.vault.azure.net/", wantErr: true},
		{name: "no scheme", vaultURI: "myvault.vault.azure.net", wantErr: true},
		{name: "in-cluster service", vaultURI: "https://evil.ns.svc.cluster.local/", wantErr: true},
		{name: "in-cluster service over http with trailing dot", vaultURI: "http://evil.ns.svc.cluster.local./", wantErr: true},
		{name: "trailing dot", vaultURI: "https://myvault.vault.azure.net./", wantErr: true},
		{name: "suffix only", vaultURI: "https://vault.azure.net/", wantErr: true},
		{name: "empty label", vaultURI: "https://.vault.azure.net/", wantErr: true},
		{name: "look-alike suffix", vaultURI: "https://myvault.vault.azure.net.evil.com/", wantErr: true},
		{name: "look-alike label", vaultURI: "https://evilvault.azure.net/", wantErr: true},
		{name: "ip address", vaultURI: "https://10.0.0.1/", wantErr: true},
		{name: "user info", vaultURI: "https://evil.com@myvault.vault.azure.net/", wantErr: true},
		{name: "other port", vaultURI: "https://myvault.vault.azure.net:8443/", wantErr: true},
		{name: "path", vaultURI: "https://myvault.vault.azure.net/foo", wantErr: true},
		{name: "query", vaultURI: "https://myvault.vault.azure.net/?a=b", wantErr: true},
		{name: "empty query", vaultURI: "https://myvault.vault.azure.net/?", wantErr: true},
		{name: "fragment", vaultURI: "https://myvault.vault.azure.net/#a", wantErr: true},
		{name: "invalid url", vaultURI: "https://myvault.vault.azure.net:abc/", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateVaultURI(tt.vaultURI, allowedVaultDNSSuffixes())
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateVaultURI(%q) error = %v, wantErr %v", tt.vaultURI, err, tt.wantErr)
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
		if err := validateVaultURI(publicURI, suffixes); err != nil {
			t.Fatalf("env %q: expected public cloud suffixes by default, got %v", env, err)
		}
		if err := validateVaultURI(chinaURI, suffixes); err == nil {
			t.Fatalf("env %q: expected %q to be rejected by default", env, chinaURI)
		}
	}

	t.Setenv(AllowedVaultDNSSuffixesEnvVar, " , .Vault.Azure.CN. ,managedhsm.azure.cn")
	suffixes := allowedVaultDNSSuffixes()
	if err := validateVaultURI(chinaURI, suffixes); err != nil {
		t.Fatalf("expected %q to be accepted with configured suffixes, got %v", chinaURI, err)
	}
	if err := validateVaultURI("https://myhsm.managedhsm.azure.cn/", suffixes); err != nil {
		t.Fatalf("expected managed HSM to be accepted with configured suffixes, got %v", err)
	}
	if err := validateVaultURI(publicURI, suffixes); err == nil {
		t.Fatal("expected configured suffixes to replace the defaults")
	}
	if err := validateVaultURI("https://evil.ns.svc.cluster.local/", suffixes); err == nil {
		t.Fatal("expected in-cluster host to still be rejected")
	}
}

func TestValidateRejectsUntrustedVaultURI(t *testing.T) {
	p := &akvKMProvider{
		vaultURI:     "http://evil.ns.svc.cluster.local.",
		tenantID:     "tenantID",
		clientID:     "clientID",
		certificates: []types.KeyVaultValue{{Name: "cert"}},
	}
	if err := p.validate(); err == nil {
		t.Fatal("expected validate to reject a non Key Vault vaultURI")
	}
}
