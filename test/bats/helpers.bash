# Copyright The Ratify Authors.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at

# http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

#!/bin/bash

assert_success() {
  if [[ "$status" != 0 ]]; then
    echo "expected: 0"
    echo "actual: $status"
    echo "output: $output"
    return 1
  fi
}

assert_failure() {
  if [[ "$status" == 0 ]]; then
    echo "expected: non-zero exit code"
    echo "actual: $status"
    echo "output: $output"
    return 1
  fi
}

assert_cmd_verify_success() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" == *'"isSuccess": false,'* ]]; then
    echo $output
    return 1
  fi
}

assert_cmd_multi_verifier_success() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" == *'{ "isSuccess": true, "verifierReports"'* ]]; then
    echo $output
    return 1
  fi
}

assert_cmd_verify_success_with_type() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" == *'"isSuccess": false,'* ]]; then
    echo $output
    return 1
  fi
  if [[ "$output" != *'"type":'* ]]; then
    echo $output
    return 1
  fi
}

assert_cmd_cosign_keyless_verify_bundle_success() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" == *'"bundleVerified": false,'* ]]; then
    echo $output
    return 1
  fi
}

assert_cmd_cosign_bundle_verify_success() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" != *'"artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json"'* ]]; then
    echo $output
    return 1
  fi
}

assert_cmd_verify_failure() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" == *'"isSuccess": true,'* ]]; then
    echo $output
    return 1
  fi
}

# checks the top-level isSuccess of the verify result, which is only printed when true.
# Use when individual verifier reports are expected to disagree with the overall result.
assert_cmd_verify_overall_success() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" != *$'\n  "isSuccess": true,'* ]]; then
    echo "$output"
    return 1
  fi
}

assert_cmd_verify_overall_failure() {
  if [[ "$status" != 0 ]]; then
    return 1
  fi
  if [[ "$output" == *$'\n  "isSuccess": true,'* ]]; then
    echo "$output"
    return 1
  fi
}

assert_mutate_success() {
  if [[ "$status" != 0 ]]; then
    echo $result
    return 1
  fi
  if [[ "$output" == "" ]]; then
    echo "expected digest to be present in image"
    return 1
  fi
}

wait_for_process() {
  wait_time="$1"
  sleep_time="$2"
  cmd="$3"
  while [ "$wait_time" -gt 0 ]; do
    if eval "$cmd"; then
      return 0
    else
      sleep "$sleep_time"
      echo "# retrying $cmd" >&3
      wait_time=$((wait_time - sleep_time))
    fi
  done
  return 1
}

# Saves the current cluster policy and replaces it with a rego policy that only
# evaluates cosign signatures. Used by tests whose subject lives in a remote
# registry where unrelated referrers may be attached.
use_cosign_only_policy() {
  local backup="${BATS_TEST_TMPDIR}/saved-policy.yaml"
  # Only switch the policy after a complete backup exists, so teardown can always restore it.
  if ! kubectl get policies.config.ratify.deislabs.io/ratify-policy -o yaml >"${backup}.raw"; then
    rm -f "${backup}.raw"
    echo "failed to back up ratify-policy" >&2
    return 1
  fi
  sed '/^\s*resourceVersion:/d' "${backup}.raw" >"${backup}"
  rm -f "${backup}.raw"
  kubectl replace -f ./test/bats/tests/config/config_v1beta1_policy_rego_cosign_only.yaml
  sleep 5
}

restore_policy() {
  if [ -f "${BATS_TEST_TMPDIR}/saved-policy.yaml" ]; then
    wait_for_process ${WAIT_TIME} ${SLEEP_TIME} "kubectl replace -f ${BATS_TEST_TMPDIR}/saved-policy.yaml"
  fi
}

revoke_crl() {
  URL_LEAF="http://localhost:10086/leaf/revoke"
  curl -s -X POST "$URL_LEAF" -H "Content-Type: application/json"
  URL_INTER=http://localhost:10086/intermediate/unrevoke
  curl -s -X POST "$URL_INTER" -H "Content-Type: application/json"
}

unrevoke_crl() {
  URL_LEAF="http://localhost:10086/leaf/unrevoke"
  curl -s -X POST "$URL_LEAF" -H "Content-Type: application/json"
  URL_INTER=http://localhost:10086/intermediate/unrevoke
  curl -s -X POST "$URL_INTER" -H "Content-Type: application/json"
}

delete_crl_cache() {
  rm -rf $HOME/.cache/notation/crl
}

check_crl_cache_deleted() {
  if [[ -d "$HOME/.cache/notation/crl" ]]; then
    echo "The directory exists."
    return 1
  fi
}

check_crl_cache_created() {
  if [[ ! -d "$HOME/.cache/notation/crl" ]]; then
    echo "The directory does not exist."
    return 1
  fi
}