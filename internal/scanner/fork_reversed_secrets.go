// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0
package scanner

import (
	"os"
	"slices"
)

// reversedSecretsEnv turns on matching of known secrets spelled backwards.
const reversedSecretsEnv = "PIPELOCK_REVERSED_SECRETS"

// The fork's own settings hold host names and flags. With dlp.scan_env on they
// would otherwise be matched as secrets and block ordinary traffic.
func init() {
	nonSecretEnvNames[reversedSecretsEnv] = struct{}{}
	nonSecretEnvNames["PIPELOCK_ISOLATED_HOSTS"] = struct{}{}
}

// withReversed adds each known secret spelled backwards when reversedSecretsEnv
// is 1, so the matchers and their encoded forms also catch a reversed copy.
func withReversed(secrets []string) []string {
	if os.Getenv(reversedSecretsEnv) != "1" {
		return secrets
	}
	seen := make(map[string]bool, 2*len(secrets))
	for _, secret := range secrets {
		seen[secret] = true
	}
	out := slices.Clip(secrets)
	for _, secret := range secrets {
		runes := []rune(secret)
		slices.Reverse(runes)
		if reversed := string(runes); !seen[reversed] {
			seen[reversed] = true
			out = append(out, reversed)
		}
	}
	return out
}
