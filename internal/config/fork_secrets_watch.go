// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0
package config

import (
	"context"
	"os"
	"time"
)

const (
	secretsPoll = time.Second
	// secretsSettle must exceed the server's window for skipping an identical
	// config reload. A reload skipped inside that window then has already read
	// the new secrets.
	secretsSettle = 3 * time.Second
)

type fileStamp struct {
	modTime time.Time
	size    int64
}

func stampOf(path string) fileStamp {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{modTime: info.ModTime(), size: info.Size()}
}

// watchSecretsFile signals when the config's dlp.secrets_file has changed, so
// new known secrets apply without a restart. It polls, which also follows
// atomic replacement and a changed secrets_file path.
func watchSecretsFile(ctx context.Context, done <-chan struct{}, configPath string) <-chan struct{} {
	changed := make(chan struct{}, 1)
	go func() {
		ticker := time.NewTicker(secretsPoll)
		defer ticker.Stop()
		var configSeen, seen, signaled fileStamp
		var path string
		var seenAt time.Time
		for {
			if stamp := stampOf(configPath); stamp != configSeen {
				configSeen = stamp
				if cfg, err := Load(configPath); err == nil && cfg.DLP.SecretsFile != path {
					// The reload for this config change reads the new path.
					path = cfg.DLP.SecretsFile
					seen = stampOf(path)
					signaled = seen
				}
			}
			if path != "" {
				if stamp := stampOf(path); stamp != seen {
					seen, seenAt = stamp, time.Now()
				} else if seen != signaled && time.Since(seenAt) >= secretsSettle {
					signaled = seen
					select {
					case changed <- struct{}{}:
					default:
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	return changed
}
