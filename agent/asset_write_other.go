//go:build !windows

package agent

import "errors"

func RunAssetWrite() error { return errors.New("asset writeback requires Windows") }
