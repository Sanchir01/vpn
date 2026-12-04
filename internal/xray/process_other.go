//go:build !linux

package xray

import "syscall"

func sysProcAttr() *syscall.SysProcAttr { return nil }
