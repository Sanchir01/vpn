package reality

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestPQClientHelloSpec(t *testing.T) {
	spec, err := pqClientHelloSpec()
	if err != nil {
		t.Fatalf("pqClientHelloSpec: %v", err)
	}
	if spec.TLSVersMin != utls.VersionTLS13 || spec.TLSVersMax != utls.VersionTLS13 {
		t.Fatalf("TLS versions = %x..%x, want TLS 1.3 only", spec.TLSVersMin, spec.TLSVersMax)
	}
	if len(spec.CipherSuites) != 1 || spec.CipherSuites[0] != utls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("cipher suites = %x, want exactly 0x1302", spec.CipherSuites)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	uconn := utls.UClient(client, &utls.Config{ServerName: "localhost", SessionTicketsDisabled: true}, utls.HelloCustom)
	if err := preparePQClientHello(uconn); err != nil {
		t.Fatalf("preparePQClientHello: %v", err)
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	hello := uconn.HandshakeState.Hello
	if hello == nil {
		t.Fatal("nil ClientHello")
	}
	if len(hello.CipherSuites) != 1 || hello.CipherSuites[0] != utls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("hello cipher suites = %x, want exactly 0x1302", hello.CipherSuites)
	}
	if len(hello.SupportedCurves) != 1 || utls.CurveID(hello.SupportedCurves[0]) != utls.X25519MLKEM768 {
		t.Fatalf("hello supported groups = %x, want exactly 0x11ec", hello.SupportedCurves)
	}
	if len(hello.KeyShares) != 1 || utls.CurveID(hello.KeyShares[0].Group) != utls.X25519MLKEM768 {
		t.Fatalf("hello key shares = %#v, want exactly one 0x11ec", hello.KeyShares)
	}
	if len(hello.KeyShares[0].Data) != 1216 {
		t.Fatalf("hybrid key share length = %d, want 1216", len(hello.KeyShares[0].Data))
	}
	if uconn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe == nil {
		t.Fatal("MlkemEcdhe is nil; REALITY auth cannot use the hybrid X25519 component")
	}
	if uconn.HandshakeState.State13.KeyShareKeys.Mlkem == nil {
		t.Fatal("Mlkem is nil; hybrid decapsulation cannot work")
	}
	share := hello.KeyShares[0].Data
	mlkemPub := uconn.HandshakeState.State13.KeyShareKeys.Mlkem.EncapsulationKey().Bytes()
	t.Logf("share len=%d mlkem pub len=%d share[:8]=%x mlkem[:8]=%x", len(share), len(mlkemPub), share[:8], mlkemPub[:8])
	if !bytes.Equal(share[:1184], mlkemPub) {
		t.Fatal("ClientHello ML-KEM share does not match Mlkem private key")
	}
	if !bytes.Equal(share[1184:], uconn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe.PublicKey().Bytes()) {
		t.Fatal("ClientHello X25519 share does not match MlkemEcdhe private key")
	}
	if len(hello.Raw) < 39+32 || hello.Raw[38] != 32 {
		t.Fatalf("unexpected ClientHello layout: raw=%d sessionIDLenByte=%d", len(hello.Raw), hello.Raw[38])
	}
}

func TestPQClientHelloHandshake(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	server := tls.Server(serverConn, &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
	})
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Handshake() }()

	uconn := utls.UClient(clientConn, &utls.Config{
		ServerName:             "localhost",
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
	}, utls.HelloCustom)
	if err := preparePQClientHello(uconn); err != nil {
		t.Fatal(err)
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	t.Logf("key share keys: Mlkem=%v MlkemEcdhe=%v", uconn.HandshakeState.State13.KeyShareKeys.Mlkem != nil, uconn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe != nil)
	if err := uconn.Handshake(); err != nil {
		var serverErrText error
		select {
		case serverErrText = <-serverErr:
		case <-time.After(2 * time.Second):
			serverErrText = nil
		}
		t.Fatalf("uTLS pq handshake: %v (server err: %v)", err, serverErrText)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("Go TLS server handshake: %v", err)
	}
	state := uconn.ConnectionState()
	if state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("cipher suite = 0x%04x, want 0x1302", state.CipherSuite)
	}
	if uconn.HandshakeState.ServerHello.ServerShare.Group != utls.X25519MLKEM768 {
		t.Fatalf("server share group = %v, want X25519MLKEM768", uconn.HandshakeState.ServerHello.ServerShare.Group)
	}
}
