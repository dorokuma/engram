//go:build !unix && !windows

package store

import "sync"

var fallbackInitMu sync.Mutex

func acquireInitLock(_ string) (func(), error) {
	fallbackInitMu.Lock()
	return fallbackInitMu.Unlock, nil
}
