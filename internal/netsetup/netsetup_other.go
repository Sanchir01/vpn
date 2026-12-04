//go:build !linux

package netsetup

import (
	"errors"
	"log/slog"
)

// Configure: сервер поддерживается только на Linux. Для разработки API на
// других ОС выключите туннель: awg.enabled=false.
func Configure(Options, *slog.Logger) (Teardown, error) {
	return nil, errors.New("netsetup: VPN server networking is supported only on Linux (set awg.enabled=false for API-only dev mode)")
}
