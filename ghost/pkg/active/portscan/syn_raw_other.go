//go:build !linux

package portscan

import (
	"context"
	"errors"
)

func runRawSYNScan(ctx context.Context, ips []string, ports []int, initialRate int, onOpen func(ip string, port int)) (synDiscoveryResult, error) {
	return synDiscoveryResult{}, errors.New("raw SYN scan is only supported on Linux; falling back to TCP connect")
}
