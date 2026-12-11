//go:build ipsw_rd && cgo && ((darwin && arm64) || (linux && (arm64 || amd64))) && !ios

package main

import _ "github.com/blacktop/ipsw/pkg/ext/readers"
