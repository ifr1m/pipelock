// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0
package proxy

import (
	"net/url"
	"os"
	"strings"
)

// isolatedHostsEnv lists hosts, comma separated, whose cross-request history is
// kept apart from all other destinations. A secret split across requests to
// other hosts then does not block requests to these. A secret split between a
// listed host and another one is not reassembled.
const isolatedHostsEnv = "PIPELOCK_ISOLATED_HOSTS"

// ceeClientFor is the client identity under which a request's cross-request
// history is kept.
func ceeClientFor(targetURL, clientIP string) string {
	target, err := url.Parse(targetURL)
	if err != nil {
		return clientIP
	}
	host := strings.ToLower(target.Hostname())
	for _, listed := range strings.Split(os.Getenv(isolatedHostsEnv), ",") {
		if listed = strings.ToLower(strings.TrimSpace(listed)); listed != "" && listed == host {
			return clientIP + "|isolated|" + host
		}
	}
	return clientIP
}
