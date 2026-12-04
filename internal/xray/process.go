package xray

import (
	"bytes"
	"context"
	"log/slog"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// Process запускает бинарник Xray дочерним процессом и перезапускает его при падении.
// Если Xray запущен снаружи (systemd, docker), Process не нужен — достаточно Client.
type Process struct {
	Bin        string // путь к xray / xray.exe
	ConfigPath string
	Log        *slog.Logger
}

// Run держит Xray запущенным до отмены ctx, затем останавливает его.
func (p *Process) Run(ctx context.Context) {
	log := p.Log.With("component", "xray")
	backoff := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := p.runOnce(ctx, log)
		if ctx.Err() != nil {
			return
		}
		// Проработал долго — падение случайное, начинаем паузы сначала.
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		log.Error("Xray завершился, перезапуск", "err", err, "after", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (p *Process) runOnce(ctx context.Context, log *slog.Logger) error {
	cmd := exec.CommandContext(ctx, p.Bin, "run", "-c", p.ConfigPath)
	out := &lineLogger{log: log}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = sysProcAttr()
	cmd.Cancel = func() error {
		// На Windows сигналы не поддерживаются — только Kill.
		if runtime.GOOS == "windows" {
			return cmd.Process.Kill()
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.WaitDelay = 5 * time.Second

	log.Info("запуск Xray", "bin", p.Bin, "config", p.ConfigPath)
	err := cmd.Run()
	out.flush()
	return err
}

// lineLogger пересылает вывод Xray построчно в slog.
type lineLogger struct {
	log *slog.Logger
	mu  sync.Mutex
	buf []byte
}

func (l *lineLogger) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, b...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		if line := bytes.TrimRight(l.buf[:i], "\r"); len(line) > 0 {
			l.log.Info(string(line))
		}
		l.buf = l.buf[i+1:]
	}
	return len(b), nil
}

func (l *lineLogger) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 {
		l.log.Info(string(l.buf))
		l.buf = nil
	}
}
