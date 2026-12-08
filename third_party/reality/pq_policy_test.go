package reality

import (
	"crypto/mlkem"
	"testing"
)

func TestEnforcePQServerHello(t *testing.T) {
	ok := &serverHelloMsg{
		supportedVersion: VersionTLS13,
		cipherSuite:      TLS_AES_256_GCM_SHA384,
		serverShare:      keyShare{group: X25519MLKEM768, data: make([]byte, mlkem.CiphertextSize768+x25519PublicKeySize)},
	}
	if err := enforcePQServerHello(ok); err != nil {
		t.Fatalf("strict ServerHello rejected: %v", err)
	}

	tests := []struct {
		name  string
		hello *serverHelloMsg
	}{
		{"nil", nil},
		{"tls12", &serverHelloMsg{supportedVersion: VersionTLS12, cipherSuite: TLS_AES_256_GCM_SHA384, serverShare: keyShare{group: X25519MLKEM768}}},
		{"aes128", &serverHelloMsg{supportedVersion: VersionTLS13, cipherSuite: TLS_AES_128_GCM_SHA256, serverShare: keyShare{group: X25519MLKEM768, data: make([]byte, mlkem.CiphertextSize768+x25519PublicKeySize)}}},
		{"chacha", &serverHelloMsg{supportedVersion: VersionTLS13, cipherSuite: TLS_CHACHA20_POLY1305_SHA256, serverShare: keyShare{group: X25519MLKEM768, data: make([]byte, mlkem.CiphertextSize768+x25519PublicKeySize)}}},
		{"classical-x25519", &serverHelloMsg{supportedVersion: VersionTLS13, cipherSuite: TLS_AES_256_GCM_SHA384, serverShare: keyShare{group: X25519, data: make([]byte, 32)}}},
		{"p256", &serverHelloMsg{supportedVersion: VersionTLS13, cipherSuite: TLS_AES_256_GCM_SHA384, serverShare: keyShare{group: CurveP256}}},
		{"short-hybrid-share", &serverHelloMsg{supportedVersion: VersionTLS13, cipherSuite: TLS_AES_256_GCM_SHA384, serverShare: keyShare{group: X25519MLKEM768, data: make([]byte, 1215)}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := enforcePQServerHello(tt.hello); err == nil {
				t.Fatalf("ServerHello %#v was accepted, want rejection", tt.hello)
			}
		})
	}
}

func TestEnforcePQClientHello(t *testing.T) {
	ok := &clientHelloMsg{
		cipherSuites:      []uint16{0x0a0a, TLS_AES_256_GCM_SHA384, 0x1a1a},
		supportedVersions: []uint16{0x4a4a, VersionTLS13},
		supportedCurves:   []CurveID{CurveID(0x2a2a), X25519MLKEM768},
		keyShares: []keyShare{
			{group: CurveID(0x3a3a), data: []byte{0}},
			{group: X25519MLKEM768, data: make([]byte, mlkem.EncapsulationKeySize768+x25519PublicKeySize)},
		},
	}
	if err := enforcePQClientHello(ok); err != nil {
		t.Fatalf("strict GREASE-tolerant ClientHello rejected: %v", err)
	}

	tests := []struct {
		name  string
		hello *clientHelloMsg
	}{
		{"nil", nil},
		{"no-suites", &clientHelloMsg{}},
		{"no-versions", &clientHelloMsg{
			cipherSuites:    []uint16{TLS_AES_256_GCM_SHA384},
			supportedCurves: []CurveID{X25519MLKEM768},
			keyShares:       []keyShare{{group: X25519MLKEM768, data: make([]byte, 1216)}},
		}},
		{"tls12-only", &clientHelloMsg{
			cipherSuites:      []uint16{TLS_AES_256_GCM_SHA384},
			supportedVersions: []uint16{VersionTLS12},
			supportedCurves:   []CurveID{X25519MLKEM768},
			keyShares:         []keyShare{{group: X25519MLKEM768, data: make([]byte, 1216)}},
		}},
		{"tls13-and-tls12", &clientHelloMsg{
			cipherSuites:      []uint16{TLS_AES_256_GCM_SHA384},
			supportedVersions: []uint16{VersionTLS13, VersionTLS12},
			supportedCurves:   []CurveID{X25519MLKEM768},
			keyShares:         []keyShare{{group: X25519MLKEM768, data: make([]byte, 1216)}},
		}},
		{"aes128", &clientHelloMsg{cipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, supportedVersions: []uint16{VersionTLS13}, supportedCurves: []CurveID{X25519MLKEM768}, keyShares: []keyShare{{group: X25519MLKEM768, data: make([]byte, 1216)}}}},
		{"extra-classical-group", &clientHelloMsg{
			cipherSuites:      []uint16{TLS_AES_256_GCM_SHA384},
			supportedVersions: []uint16{VersionTLS13},
			supportedCurves:   []CurveID{X25519MLKEM768, X25519},
			keyShares:         []keyShare{{group: X25519MLKEM768, data: make([]byte, 1216)}},
		}},
		{"classical-keyshare", &clientHelloMsg{
			cipherSuites:      []uint16{TLS_AES_256_GCM_SHA384},
			supportedVersions: []uint16{VersionTLS13},
			supportedCurves:   []CurveID{X25519MLKEM768},
			keyShares:         []keyShare{{group: X25519, data: make([]byte, 32)}},
		}},
		{"wrong-key-share-length", &clientHelloMsg{
			cipherSuites:      []uint16{TLS_AES_256_GCM_SHA384},
			supportedVersions: []uint16{VersionTLS13},
			supportedCurves:   []CurveID{X25519MLKEM768},
			keyShares:         []keyShare{{group: X25519MLKEM768, data: make([]byte, 1215)}},
		}},
		{"two-non-grease-keyshares", &clientHelloMsg{
			cipherSuites:      []uint16{TLS_AES_256_GCM_SHA384},
			supportedVersions: []uint16{VersionTLS13},
			supportedCurves:   []CurveID{X25519MLKEM768},
			keyShares: []keyShare{
				{group: X25519MLKEM768, data: make([]byte, 1216)},
				{group: X25519MLKEM768, data: make([]byte, 1216)},
			},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := enforcePQClientHello(tt.hello); err == nil {
				t.Fatalf("ClientHello %#v was accepted, want rejection", tt.hello)
			}
		})
	}
}
