package awg

import (
	"fmt"
	"net/netip"
	"strings"
)

// ClientConfig — всё, что нужно для .conf, который импортируется в
// AmneziaVPN / AmneziaWG (Windows, macOS, Android, iOS, Linux awg-quick).
type ClientConfig struct {
	PrivateKey   Key
	Address      netip.Prefix
	DNS          []string
	MTU          int
	Obfuscation  Obfuscation
	ServerPublic Key
	PresharedKey Key
	// PSKFromPQ — PSK не выдаётся сервером: клиент выводит его сам из постквантового обмена,
	// поэтому в .conf вместо ключа остаётся комментарий-подсказка.
	PSKFromPQ  bool
	Endpoint   string
	AllowedIPs []string
	// Keepalive — интервал PersistentKeepalive в секундах, число или диапазон "25-35".
	Keepalive string
}

// Render возвращает текст конфигурации в формате awg-quick.
func (c ClientConfig) Render() string {
	var b strings.Builder
	o := c.Obfuscation

	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", c.Address)
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.DNS, ", "))
	}
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\n", o.Jc, o.Jmin, o.Jmax)
	fmt.Fprintf(&b, "S1 = %d\nS2 = %d\nS3 = %d\nS4 = %d\n", o.S1, o.S2, o.S3, o.S4)
	fmt.Fprintf(&b, "H1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\n", o.H1, o.H2, o.H3, o.H4)
	if o.I1 != "" {
		fmt.Fprintf(&b, "I1 = %s\n", o.I1)
	}
	fmt.Fprintf(&b, "HeaderProtectionKey = %s\nRandomTrailers = on\nDisableCookies = on\n", o.HeaderProtectionKey)
	fmt.Fprintf(&b, "ContentPaddingAddition = %s\nRekeyAfterTime = %s\nRekeyTimeout = %s\n",
		contentPaddingAddition, rekeyAfterTime, rekeyTimeout)
	fmt.Fprintf(&b, "RejectAfterTime = %s\nKeepaliveTimeout = %s\nMaxHandshakeAttempts = %s\n",
		rejectAfterTime, keepaliveTimeout, maxHandshakeAttempts)

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerPublic)
	if c.PSKFromPQ {
		b.WriteString("# PresharedKey = <из постквантового обмена: cmd/pqclient впишет его сам>\n")
	} else {
		fmt.Fprintf(&b, "PresharedKey = %s\n", c.PresharedKey)
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(c.AllowedIPs, ", "))
	if c.Keepalive != "" {
		fmt.Fprintf(&b, "PersistentKeepalive = %s\n", c.Keepalive)
	}
	return b.String()
}
