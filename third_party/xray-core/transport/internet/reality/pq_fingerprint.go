package reality

import (
	"fmt"

	utls "github.com/refraction-networking/utls"
)

// pqFingerprint is the strict REALITY client profile. It is intentionally not
// a browser fingerprint: it offers exactly one TLS 1.3 cipher suite and exactly
// one key-exchange group (the X25519 + ML-KEM-768 hybrid). This makes the
// client profile distinctive and reduces camouflage, but gives the server a
// verifiable, fail-closed offer to check.
const pqFingerprint = "pq"

// pqClientHelloSpec derives a fresh uTLS ClientHelloSpec from the pinned
// HelloChrome_133 parrot and narrows it to:
//
//   - TLS 1.3 only;
//   - TLS_AES_256_GCM_SHA384 (0x1302, HKDF-SHA-384) only;
//   - X25519MLKEM768 (0x11ec) only in supported_groups and key_share.
//
// Real key-share bytes are generated later by UConn.ApplyPreset, which fills
// the hybrid share with a 1184-byte ML-KEM-768 encapsulation public key followed
// by a 32-byte X25519 key (1216 bytes total). Only the fresh spec is mutated; no
// key shares are removed or rewritten after BuildHandshakeState.
func pqClientHelloSpec() (utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return utls.ClientHelloSpec{}, fmt.Errorf("REALITY pq: base ClientHelloSpec: %w", err)
	}
	spec.TLSVersMin = utls.VersionTLS13
	spec.TLSVersMax = utls.VersionTLS13
	spec.CipherSuites = []uint16{utls.TLS_AES_256_GCM_SHA384}

	var haveVersions, haveCurves, haveKeyShare bool
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.SupportedVersionsExtension:
			e.Versions = []uint16{utls.VersionTLS13}
			haveVersions = true
		case *utls.SupportedCurvesExtension:
			e.Curves = []utls.CurveID{utls.X25519MLKEM768}
			haveCurves = true
		case *utls.KeyShareExtension:
			e.KeyShares = []utls.KeyShare{{Group: utls.X25519MLKEM768}}
			haveKeyShare = true
		}
	}
	if !haveVersions || !haveCurves || !haveKeyShare {
		return utls.ClientHelloSpec{}, fmt.Errorf("REALITY pq: HelloChrome_133 spec is missing a required TLS 1.3 extension (versions=%v curves=%v key_share=%v)",
			haveVersions, haveCurves, haveKeyShare)
	}
	return spec, nil
}

// preparePQClientHello applies the fresh pq spec and wires uTLS's key-share
// state. uTLS requires the generic Ecdhe field to be non-nil for its TLS 1.3
// consistency check and computes the classical half of the hybrid secret from
// it before switching to MlkemEcdhe. Both must point at the same X25519 key
// that is embedded in the hybrid share; otherwise the handshake aborts with an
// internal error. This does not alter the (already generated) key-share bytes.
func preparePQClientHello(uconn *utls.UConn) error {
	spec, err := pqClientHelloSpec()
	if err != nil {
		return err
	}
	if err := uconn.ApplyPreset(&spec); err != nil {
		return fmt.Errorf("REALITY pq: apply ClientHelloSpec: %w", err)
	}
	ks := uconn.HandshakeState.State13.KeyShareKeys
	if ks == nil || ks.Mlkem == nil || ks.MlkemEcdhe == nil {
		return fmt.Errorf("REALITY pq: spec did not produce hybrid key-share private keys")
	}
	ks.Ecdhe = ks.MlkemEcdhe
	return nil
}
