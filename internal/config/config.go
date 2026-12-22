package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/ilyakaznacheev/cleanenv"
)

type Config struct {
	Env string `yaml:"env" env:"ENV" env-default:"dev"`
	// ServerLabel — подпись сервера (например «🇩🇪 Германия»): префикс названия в vless://-ссылках
	// и, без не-ASCII символов, имя скачиваемого .conf.
	ServerLabel string   `yaml:"server_label" env:"SERVER_LABEL"`
	HTTP        HTTP     `yaml:"http"`
	Postgres    Postgres `yaml:"postgres"`
	AWG         AWG      `yaml:"awg"`
	Xray        Xray     `yaml:"xray"`
}

// Xray — VLESS + REALITY + XTLS-Vision.
type Xray struct {
	// Enabled=false — Xray не запускается, используется заглушка (ссылки всё равно выдаются).
	Enabled bool `yaml:"enabled" env:"XRAY_ENABLED" env-default:"false"`
	// Bin — путь к бинарнику xray; сервер сам запускает и перезапускает его.
	// Пусто — Xray запущен снаружи (systemd/docker) и читает ConfigPath.
	Bin        string `yaml:"bin" env:"XRAY_BIN"`
	ConfigPath string `yaml:"config_path" env:"XRAY_CONFIG_PATH" env-default:"xray/config.json"`
	Listen     string `yaml:"listen" env:"XRAY_LISTEN" env-default:"0.0.0.0"`
	Port       int    `yaml:"port" env:"XRAY_PORT" env-default:"443"`
	// XHTTPPort — дополнительный inbound VLESS+REALITY поверх XHTTP; 0 — выключен.
	// Путь XHTTP детерминированно выводится из публичного ключа REALITY (у каждого сервера свой).
	XHTTPPort int `yaml:"xhttp_port" env:"XRAY_XHTTP_PORT"`
	// APIAddr — gRPC API Xray. Только localhost: API даёт полный контроль над сервером.
	APIAddr string `yaml:"api_addr" env:"XRAY_API_ADDR" env-default:"127.0.0.1:10085"`
	// RealityTarget — настоящий иностранный сайт с TLS 1.3 и HTTP/2, под который маскируемся.
	// Лучше в той же сети/регионе, что и сервер; не Cloudflare и не заблокированный.
	RealityTarget string `yaml:"reality_target" env:"XRAY_REALITY_TARGET" env-default:"www.microsoft.com:443"`
	// RealityServerNames — допустимые SNI; пусто — хост из RealityTarget. На каждый выдаётся своя ссылка,
	// и все они должны обслуживаться сайтом RealityTarget (например, поддомены одного сервиса).
	RealityServerNames []string `yaml:"reality_server_names" env:"XRAY_REALITY_SERVER_NAMES" env-separator:","`
	// Endpoint — host:port в vless://-ссылках; пусто — хост из AWG_ENDPOINT и Port.
	Endpoint    string `yaml:"endpoint" env:"XRAY_ENDPOINT"`
	Fingerprint string `yaml:"fingerprint" env:"XRAY_FINGERPRINT" env-default:"chrome"`
	LogLevel    string `yaml:"log_level" env:"XRAY_LOG_LEVEL" env-default:"warning"`
}

// XrayEndpoint — публичный адрес для vless://-ссылок.
func (c *Config) XrayEndpoint() (host string, port int, err error) {
	if c.Xray.Endpoint == "" {
		host, _, err = net.SplitHostPort(c.AWG.Endpoint)
		if err != nil {
			return "", 0, fmt.Errorf("awg.endpoint: %w", err)
		}
		return host, c.Xray.Port, nil
	}
	host, p, err := net.SplitHostPort(c.Xray.Endpoint)
	if err != nil {
		return "", 0, fmt.Errorf("xray.endpoint: %w", err)
	}
	port, err = strconv.Atoi(p)
	if err != nil {
		return "", 0, fmt.Errorf("xray.endpoint: bad port %q", p)
	}
	return host, port, nil
}

// XrayServerNames — допустимые SNI REALITY.
func (c *Config) XrayServerNames() []string {
	if len(c.Xray.RealityServerNames) > 0 {
		return c.Xray.RealityServerNames
	}
	host, _, _ := net.SplitHostPort(c.Xray.RealityTarget)
	return []string{host}
}

type HTTP struct {
	Addr string `yaml:"addr" env:"HTTP_ADDR" env-default:":8080"`
	// Token — Bearer-токен для API управления. Обязателен.
	Token string `yaml:"token" env:"HTTP_TOKEN"`
}

type Postgres struct {
	DSN string `yaml:"dsn" env:"POSTGRES_DSN" env-default:"postgres://postgres:postgres@localhost:5435/vpn?sslmode=disable"`
}

type AWG struct {
	// Enabled=false — режим разработки API без туннеля (работает на любой ОС без root).
	Enabled    bool   `yaml:"enabled" env:"AWG_ENABLED" env-default:"true"`
	Interface  string `yaml:"interface" env:"AWG_INTERFACE" env-default:"awg0"`
	ListenPort int    `yaml:"listen_port" env:"AWG_LISTEN_PORT" env-default:"51820"`
	MTU        int    `yaml:"mtu" env:"AWG_MTU" env-default:"1420"`
	Subnet     string `yaml:"subnet" env:"AWG_SUBNET" env-default:"10.8.0.0/24"`
	// WANInterface — внешний интерфейс для NAT; пусто — автоопределение.
	WANInterface string `yaml:"wan_interface" env:"AWG_WAN_INTERFACE"`
	// Endpoint — публичный host:port сервера, попадает в конфиги клиентов.
	Endpoint string `yaml:"endpoint" env:"AWG_ENDPOINT"`
	Verbose  bool   `yaml:"verbose" env:"AWG_VERBOSE"`
	// I1 — пакет-"подпись" AmneziaWG, который отправитель шлёт перед handshake (теги amneziawg-go).
	// По умолчанию ПУСТО: дефолт AmneziaVPN (QUIC Initial) распознаётся фильтром.
	// Нужен только отправителю, поэтому смена не ломает уже выданные конфиги.
	I1 string `yaml:"i1" env:"AWG_I1"`

	Client Client `yaml:"client"`
}

// Client — значения по умолчанию для выдаваемых клиентских конфигов.
type Client struct {
	DNS        []string `yaml:"dns" env:"AWG_CLIENT_DNS" env-separator:"," env-default:"1.1.1.1,8.8.8.8"`
	MTU        int      `yaml:"mtu" env:"AWG_CLIENT_MTU" env-default:"1280"`
	AllowedIPs []string `yaml:"allowed_ips" env:"AWG_CLIENT_ALLOWED_IPS" env-separator:"," env-default:"0.0.0.0/0,::/0"`
	// Keepalive — число секунд или диапазон: в AWG 3 клиент выбирает интервал случайно.
	// Не оставляйте дефолт AmneziaVPN 25-35 на всех серверах: меняйте на свой диапазон.
	Keepalive string `yaml:"keepalive" env:"AWG_CLIENT_KEEPALIVE" env-default:"18-43"`
}

// Load читает YAML (путь из аргумента или CONFIG_PATH), переменные окружения имеют приоритет.
// Без файла конфиг собирается только из env.
func Load(path string) (*Config, error) {
	if path == "" {
		path = os.Getenv("CONFIG_PATH")
	}
	var cfg Config
	var err error
	if path != "" {
		err = cleanenv.ReadConfig(path, &cfg)
	} else {
		err = cleanenv.ReadEnv(&cfg)
	}
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	return &cfg, cfg.validate()
}

func (c *Config) validate() error {
	var errs []error
	if c.HTTP.Token == "" {
		errs = append(errs, errors.New("http.token (HTTP_TOKEN) is required"))
	}
	if c.AWG.Endpoint == "" {
		errs = append(errs, errors.New("awg.endpoint (AWG_ENDPOINT) is required: public host:port for client configs"))
	}
	if c.AWG.ListenPort <= 0 || c.AWG.ListenPort > 65535 {
		errs = append(errs, errors.New("awg.listen_port must be 1..65535"))
	}
	if c.Xray.Port <= 0 || c.Xray.Port > 65535 {
		errs = append(errs, errors.New("xray.port must be 1..65535"))
	}
	if c.Xray.XHTTPPort != 0 && (c.Xray.XHTTPPort < 0 || c.Xray.XHTTPPort > 65535 || c.Xray.XHTTPPort == c.Xray.Port) {
		errs = append(errs, errors.New("xray.xhttp_port must be 0 (off) or 1..65535 and differ from xray.port"))
	}
	if c.AWG.Endpoint != "" {
		if _, _, err := c.XrayEndpoint(); err != nil {
			errs = append(errs, err)
		}
	}
	if host, _, err := net.SplitHostPort(c.Xray.RealityTarget); err != nil || host == "" {
		errs = append(errs, fmt.Errorf("xray.reality_target %q must be host:port", c.Xray.RealityTarget))
	}
	return errors.Join(errs...)
}
