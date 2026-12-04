package xray

import "syscall"

// sysProcAttr: если наш сервер убьют (даже SIGKILL), ядро завершит и Xray,
// иначе осиротевший процесс держал бы порт 443 и мешал перезапуску.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
