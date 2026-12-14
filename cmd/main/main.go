package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/Sanchir01/vpn/internal/awg"
	"github.com/Sanchir01/vpn/internal/config"
	"github.com/Sanchir01/vpn/internal/feature/user"
	"github.com/Sanchir01/vpn/internal/httpserver"
	"github.com/Sanchir01/vpn/internal/ipam"
	"github.com/Sanchir01/vpn/internal/netsetup"
	"github.com/Sanchir01/vpn/internal/pq"
	"github.com/Sanchir01/vpn/internal/storage/pg"
	"github.com/Sanchir01/vpn/internal/xray"
)

func main() {
	if err := run(); err != nil {
		slog.Error("сервер остановлен с ошибкой", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load("")
	if err != nil {
		return err
	}
	log := newLogger(cfg.Env)

	// Ctrl+C / SIGTERM отменяют контекст и запускают корректное завершение.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Фоновые горутины: процесс Xray и его watcher.
	var bg sync.WaitGroup

	// БД: подключение + миграции.
	pool, err := pg.Connect(ctx, cfg.Postgres.DSN)
	if err != nil {
		return err
	}
	defer pool.Close()

	// Постоянные личности серверов (ключи + маскировка). Создаются один раз.
	awgID, err := pg.NewIdentityRepo(pool).GetOrCreate(ctx, awg.GenerateIdentity)
	if err != nil {
		return fmt.Errorf("awg identity: %w", err)
	}
	// I1 нужен только отправителю и в БД не хранится.
	awgID.Obfuscation.I1 = cfg.AWG.I1
	xrayID, err := pg.NewXrayIdentityRepo(pool).GetOrCreate(ctx, xray.GenerateIdentity)
	if err != nil {
		return fmt.Errorf("xray identity: %w", err)
	}
	log.Info("личность сервера",
		"awg_public_key", awgID.PrivateKey.PublicKey().String(),
		"reality_public_key", xrayID.PublicKey())

	// Постквантовый ключ сервера (X25519 + ML-KEM-768): тоже создаётся один раз.
	var pqKey *pq.ServerKey
	if cfg.PQ.Enabled {
		if pqKey, err = pg.NewPQIdentityRepo(pool).GetOrCreate(ctx); err != nil {
			return fmt.Errorf("pq identity: %w", err)
		}
		log.Info("постквантовый ключ сервера (X25519 + ML-KEM-768)", "fingerprint", pqKey.Public().Fingerprint())
	}

	pool4, err := ipam.New(cfg.AWG.Subnet)
	if err != nil {
		return fmt.Errorf("ipam: %w", err)
	}

	// Туннель AWG: настоящий или заглушка для разработки без root.
	tunnel, teardown, err := startTunnel(cfg, awgID, pool4, log)
	if err != nil {
		return err
	}
	defer func() {
		if err := teardown(); err != nil {
			log.Error("откат сети", "err", err)
		}
		if err := tunnel.Close(); err != nil {
			log.Error("закрытие туннеля", "err", err)
		}
	}()

	// Xray: конфиг, процесс и gRPC-клиент, или заглушка.
	proxy, xclient, err := startXray(ctx, &bg, cfg, xrayID, log)
	if err != nil {
		return err
	}
	if xclient != nil {
		defer xclient.Close()
	}
	// Defer'ы идут в обратном порядке: сначала останавливаем фоновые горутины
	// (и процесс Xray), и только потом закрываем клиента, туннель и БД.
	defer func() {
		stop()
		bg.Wait()
	}()

	svc, err := newUserService(cfg, pg.NewUserRepo(pool), tunnel, proxy, pool4, awgID, xrayID, pqKey, log)
	if err != nil {
		return err
	}

	// Userspace-устройство после старта пустое — загружаем включённых пиров из БД.
	if err := svc.SyncAWG(ctx); err != nil {
		return err
	}
	// Xray тоже стартует пустым; Watch загружает пользователей после каждого его запуска.
	if xclient != nil {
		bg.Go(func() { xray.Watch(ctx, xclient, svc.SyncVLESS, 5*time.Second, log) })
	} else if err := svc.SyncVLESS(ctx); err != nil {
		return err
	}

	bg.Go(func() { svc.TrackActivity(ctx, time.Minute) })

	srv := &http.Server{
		Addr:              cfg.HTTP.Addr,
		Handler:           httpserver.New(svc, cfg.HTTP.Token, cfg.ServerLabel, log),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("HTTP API запущен", "addr", cfg.HTTP.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		log.Info("получен сигнал завершения")
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("http: %w", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("остановка HTTP", "err", err)
	}
	return nil
}

// startTunnel поднимает AWG-устройство и сеть ОС, либо NoopTunnel при AWG_ENABLED=false.
func startTunnel(cfg *config.Config, id awg.Identity, pool4 *ipam.Pool, log *slog.Logger) (awg.Tunnel, netsetup.Teardown, error) {
	noTeardown := func() error { return nil }

	if !cfg.AWG.Enabled {
		log.Warn("AWG_ENABLED=false: туннель не поднимается, используется заглушка")
		return awg.NewNoopTunnel(), noTeardown, nil
	}

	eng, err := awg.StartEngine(awg.EngineOptions{
		Interface:   cfg.AWG.Interface,
		MTU:         cfg.AWG.MTU,
		ListenPort:  cfg.AWG.ListenPort,
		PrivateKey:  id.PrivateKey,
		Obfuscation: id.Obfuscation,
		Verbose:     cfg.AWG.Verbose,
		Logger:      log,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("start awg: %w", err)
	}

	teardown, err := netsetup.Configure(netsetup.Options{
		Interface:    eng.Name(),
		ServerPrefix: pool4.ServerPrefix(),
		Subnet:       pool4.Subnet(),
		WAN:          cfg.AWG.WANInterface,
	}, log)
	if err != nil {
		_ = eng.Close()
		return nil, nil, fmt.Errorf("netsetup: %w", err)
	}

	log.Info("AWG запущен", "interface", eng.Name(), "port", cfg.AWG.ListenPort, "subnet", pool4.Subnet())
	return eng, teardown, nil
}

// startXray пишет конфиг Xray, при XRAY_BIN запускает процесс и возвращает gRPC-клиента.
// При XRAY_ENABLED=false — заглушка и nil-клиент.
func startXray(ctx context.Context, bg *sync.WaitGroup, cfg *config.Config, id xray.Identity, log *slog.Logger) (xray.Proxy, *xray.Client, error) {
	if !cfg.Xray.Enabled {
		log.Warn("XRAY_ENABLED=false: Xray не используется, заглушка")
		return xray.NewNoopProxy(), nil, nil
	}

	err := xray.WriteConfig(cfg.Xray.ConfigPath, xray.ServerConfig{
		Listen:      cfg.Xray.Listen,
		Port:        cfg.Xray.Port,
		APIAddr:     cfg.Xray.APIAddr,
		Target:      cfg.Xray.RealityTarget,
		ServerNames: cfg.XrayServerNames(),
		Identity:    id,
		LogLevel:    cfg.Xray.LogLevel,
	})
	if err != nil {
		return nil, nil, err
	}
	log.Info("конфиг Xray записан", "path", cfg.Xray.ConfigPath)

	client, err := xray.Dial(cfg.Xray.APIAddr)
	if err != nil {
		return nil, nil, err
	}

	if cfg.Xray.Bin != "" {
		p := &xray.Process{Bin: cfg.Xray.Bin, ConfigPath: cfg.Xray.ConfigPath, Log: log}
		bg.Go(func() { p.Run(ctx) })
	} else {
		log.Info("XRAY_BIN не задан: ожидается внешний Xray с этим конфигом (перезапустите его после изменения конфига)",
			"api", cfg.Xray.APIAddr)
	}
	return client, client, nil
}

func newUserService(
	cfg *config.Config, repo user.Repo, tunnel awg.Tunnel, proxy xray.Proxy,
	pool4 *ipam.Pool, awgID awg.Identity, xrayID xray.Identity, pqKey *pq.ServerKey, log *slog.Logger,
) (*user.Service, error) {
	host, port, err := cfg.XrayEndpoint()
	if err != nil {
		return nil, err
	}
	// По умолчанию новым пользователям выдаём только включённые протоколы.
	var defaults []user.Protocol
	if cfg.AWG.Enabled {
		defaults = append(defaults, user.AWG)
	}
	if cfg.Xray.Enabled {
		defaults = append(defaults, user.VLESS)
	}

	return user.NewService(user.Deps{
		Repo:   repo,
		Tunnel: tunnel,
		Proxy:  proxy,
		Pool:   pool4,
		AWG: user.AWGProfile{
			ServerPublic: awgID.PrivateKey.PublicKey(),
			Obfuscation:  awgID.Obfuscation,
			Endpoint:     cfg.AWG.Endpoint,
			DNS:          cfg.AWG.Client.DNS,
			MTU:          cfg.AWG.Client.MTU,
			AllowedIPs:   cfg.AWG.Client.AllowedIPs,
			Keepalive:    cfg.AWG.Client.Keepalive,
		},
		VLESS: xray.LinkParams{
			Host:        host,
			Port:        port,
			PublicKey:   xrayID.PublicKey(),
			ShortID:     xrayID.ShortID,
			SNIs:        cfg.XrayServerNames(),
			Fingerprint: cfg.Xray.Fingerprint,
			Label:       cfg.ServerLabel,
		},
		PQ:               pqKey,
		DefaultProtocols: defaults,
		Log:              log,
	}), nil
}

func newLogger(env string) *slog.Logger {
	if env == "prod" {
		return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
}
