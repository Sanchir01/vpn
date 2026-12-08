package reality

import (
	"crypto/mlkem"
	"fmt"
)

// Local PQ policy for the VLESS/REALITY server.
//
// REALITY does not generate the client-facing ServerHello itself: it relays
// the configured target's ServerHello and replaces the target's key share with
// its own. The target therefore chooses the TLS 1.3 cipher suite and key
// exchange group. This fork refuses to accept any ServerHello that does not
// select both:
//
//   - cipher suite TLS_AES_256_GCM_SHA384 (0x1302), whose TLS 1.3 key schedule
//     uses HKDF-SHA-384;
//   - key exchange X25519MLKEM768 (0x11ec), the X25519 + ML-KEM-768 hybrid.
//
// It also checks the authenticated client's ClientHello. Only the strict pq
// profile is accepted: non-GREASE cipher suites must all be 0x1302, non-GREASE
// supported groups must all be 0x11ec, and there must be exactly one non-GREASE
// key share: the hybrid X25519MLKEM768 share, a 1184-byte ML-KEM-768
// encapsulation public key + a 32-byte X25519 key = 1216 bytes. (The mirrored
// ServerHello hybrid share is different: 1088-byte ML-KEM ciphertext + 32-byte
// X25519 = 1120 bytes.)
//
// The checks are fail-closed: a classical group, TLS 1.2, a weaker TLS 1.3
// suite, or a malformed/ambiguous offer causes the connection to be aborted
// with alertHandshakeFailure. There is no fallback to X25519 or AES-128-GCM.
//
// REALITY's own authentication construction (X25519 + HKDF-SHA-256 +
// AES-GCM over the ClientHello session ID) is unchanged; this policy only
// covers the TLS 1.3 record/handshake layer and the authenticated offer.
const (
	pqRequiredCipherSuite uint16  = TLS_AES_256_GCM_SHA384 // 0x1302, HKDF-SHA-384
	pqRequiredGroup       CurveID = X25519MLKEM768         // 0x11ec
	pqHybridKeyShareLen           = mlkem.EncapsulationKeySize768 + x25519PublicKeySize
)

func isGREASEUint16(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func enforcePQClientHello(hello *clientHelloMsg) error {
	if hello == nil {
		return fmt.Errorf("reality-pq: missing ClientHello")
	}

	var suites []uint16
	for _, suite := range hello.cipherSuites {
		if !isGREASEUint16(suite) {
			suites = append(suites, suite)
		}
	}
	if len(suites) == 0 {
		return fmt.Errorf("reality-pq: client offered no non-GREASE TLS cipher suite")
	}
	for _, suite := range suites {
		if suite != pqRequiredCipherSuite {
			return fmt.Errorf("reality-pq: client offered non-GREASE cipher suite 0x%04x; policy requires only TLS_AES_256_GCM_SHA384 (0x1302)", suite)
		}
	}

	var versions []uint16
	for _, version := range hello.supportedVersions {
		if !isGREASEUint16(version) {
			versions = append(versions, version)
		}
	}
	if len(versions) == 0 {
		return fmt.Errorf("reality-pq: client offered no non-GREASE TLS supported version")
	}
	for _, version := range versions {
		if version != VersionTLS13 {
			return fmt.Errorf("reality-pq: client offered non-GREASE TLS version 0x%04x; policy requires only TLS 1.3 (0x0304)", version)
		}
	}

	var groups []CurveID
	for _, group := range hello.supportedCurves {
		if !isGREASEUint16(uint16(group)) {
			groups = append(groups, group)
		}
	}
	if len(groups) == 0 {
		return fmt.Errorf("reality-pq: client offered no non-GREASE supported group")
	}
	for _, group := range groups {
		if group != pqRequiredGroup {
			return fmt.Errorf("reality-pq: client offered non-GREASE group 0x%04x; policy requires only X25519MLKEM768 (0x11ec)", uint16(group))
		}
	}

	var shares []keyShare
	for _, ks := range hello.keyShares {
		if !isGREASEUint16(uint16(ks.group)) {
			shares = append(shares, ks)
		}
	}
	if len(shares) != 1 {
		return fmt.Errorf("reality-pq: client sent %d non-GREASE key shares; policy requires exactly one X25519MLKEM768 share", len(shares))
	}
	if shares[0].group != pqRequiredGroup {
		return fmt.Errorf("reality-pq: client key share group 0x%04x; policy requires X25519MLKEM768 (0x11ec)", uint16(shares[0].group))
	}
	if len(shares[0].data) != pqHybridKeyShareLen {
		return fmt.Errorf("reality-pq: client hybrid key share length %d; policy requires %d bytes", len(shares[0].data), pqHybridKeyShareLen)
	}
	return nil
}

func enforcePQServerHello(hello *serverHelloMsg) error {
	if hello == nil {
		return fmt.Errorf("reality-pq: missing ServerHello")
	}
	if hello.supportedVersion != VersionTLS13 {
		return fmt.Errorf("reality-pq: target selected TLS version 0x%04x; policy requires TLS 1.3 (0x0304)", hello.supportedVersion)
	}
	if hello.cipherSuite != pqRequiredCipherSuite {
		return fmt.Errorf("reality-pq: target selected TLS cipher suite 0x%04x; policy requires TLS_AES_256_GCM_SHA384 (0x1302)", hello.cipherSuite)
	}
	if hello.serverShare.group != pqRequiredGroup {
		return fmt.Errorf("reality-pq: target selected key-exchange group 0x%04x; policy requires X25519MLKEM768 (0x11ec)", uint16(hello.serverShare.group))
	}
	if len(hello.serverShare.data) != mlkem.CiphertextSize768+x25519PublicKeySize {
		return fmt.Errorf("reality-pq: target hybrid server share length %d; policy requires %d bytes", len(hello.serverShare.data), mlkem.CiphertextSize768+x25519PublicKeySize)
	}
	return nil
}
