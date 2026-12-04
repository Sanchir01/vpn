package xray

import (
	"context"
	"log/slog"
	"time"
)

// Uptimer — то, что умеет сообщать время работы Xray (*Client).
type Uptimer interface {
	Uptime(ctx context.Context) (time.Duration, error)
}

// Watch следит за Xray и вызывает resync после каждого его (пере)запуска.
// Пользователи, добавленные через API, живут только в памяти Xray, поэтому после
// рестарта их нужно загрузить из БД заново. Перезапуск определяется по уменьшению uptime.
// Блокируется до отмены ctx.
func Watch(ctx context.Context, x Uptimer, resync func(context.Context) error, interval time.Duration, log *slog.Logger) {
	log = log.With("component", "xray-watch")
	var (
		synced   bool
		lastUp   time.Duration
		reported bool // чтобы не спамить логом, пока Xray лежит
	)
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		callCtx, cancel := context.WithTimeout(ctx, interval)
		up, err := x.Uptime(callCtx)
		cancel()

		switch {
		case err != nil:
			if !reported {
				log.Warn("Xray API недоступен, жду", "err", err)
				reported = true
			}
			synced = false
		case !synced || up < lastUp:
			if synced {
				log.Warn("Xray перезапущен, загружаю пользователей заново", "uptime", up)
			}
			if err := resync(ctx); err != nil {
				log.Error("синхронизация пользователей Xray", "err", err)
			} else {
				synced, reported = true, false
			}
			lastUp = up
		default:
			lastUp = up
		}

		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
