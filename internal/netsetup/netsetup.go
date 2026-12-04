// Package netsetup настраивает сеть ОС вокруг VPN-интерфейса:
// адрес, подъём интерфейса, IP forwarding и NAT (MASQUERADE) наружу.
package netsetup

import "net/netip"

// Options — параметры серверной сети.
type Options struct {
	Interface    string       // имя TUN-интерфейса (awg0)
	ServerPrefix netip.Prefix // адрес сервера в туннеле с маской (10.8.0.1/24)
	Subnet       netip.Prefix // VPN-подсеть клиентов (10.8.0.0/24)
	WAN          string       // внешний интерфейс; пусто — определить по маршруту по умолчанию
}

// Teardown откатывает изменения, сделанные Configure (правила iptables).
type Teardown func() error
