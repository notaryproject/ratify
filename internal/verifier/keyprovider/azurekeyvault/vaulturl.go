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
	"fmt"
	"net/url"
	"os"
	"strings"
)

// AllowedVaultDNSSuffixesEnvVar is a comma-separated list of DNS suffixes
// (e.g. "vault.azure.cn,managedhsm.azure.cn") that are accepted for vaultURL.
// When it is unset or empty, the Azure public cloud Key Vault and Managed HSM
// suffixes are used.
const AllowedVaultDNSSuffixesEnvVar = "RATIFY_AKV_ALLOWED_VAULT_DNS_SUFFIXES"

// defaultVaultDNSSuffixes are the Key Vault and Managed HSM DNS suffixes of
// the Azure public cloud.
var defaultVaultDNSSuffixes = []string{
	"vault.azure.net",
	"managedhsm.azure.net",
}

func allowedVaultDNSSuffixes() []string {
	var suffixes []string
	for _, s := range strings.Split(os.Getenv(AllowedVaultDNSSuffixesEnvVar), ",") {
		s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
		if s != "" {
			suffixes = append(suffixes, s)
		}
	}
	if len(suffixes) == 0 {
		return append([]string{}, defaultVaultDNSSuffixes...)
	}
	return suffixes
}

// validateVaultURL makes sure vaultURL points at an Azure Key Vault or
// Managed HSM endpoint over HTTPS. The workload identity token is sent to this
// endpoint, so it must never be an arbitrary, possibly user-controlled, host.
func validateVaultURL(vaultURL string, allowedSuffixes []string) error {
	u, err := url.Parse(vaultURL)
	if err != nil {
		return fmt.Errorf("vaultURL %q is not a valid URL: %w", vaultURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("vaultURL %q must use the https scheme", vaultURL)
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("vaultURL %q must not contain user info, query or fragment", vaultURL)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("vaultURL %q must not contain a path", vaultURL)
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("vaultURL %q must not use a port other than 443", vaultURL)
	}

	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return fmt.Errorf("vaultURL %q has an invalid host", vaultURL)
	}
	for _, suffix := range allowedSuffixes {
		if strings.HasSuffix(host, "."+suffix) {
			return nil
		}
	}
	return fmt.Errorf("vaultURL %q is not an Azure Key Vault or Managed HSM endpoint; allowed DNS suffixes: %s (allowed suffixes can be configured via %s)", vaultURL, strings.Join(allowedSuffixes, ", "), AllowedVaultDNSSuffixesEnvVar)
}
