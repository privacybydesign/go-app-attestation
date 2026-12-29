package attestation

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/fxamacker/cbor/v2"
)

var oidAppAttestNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// The App Attest environments. Debug builds get a development key, which is
// only accepted with Config.AllowDebugAttestation.
const (
	appAttestAAGUID            = "appattest\x00\x00\x00\x00\x00\x00\x00"
	appAttestDevelopmentAAGUID = "appattestdevelop"
)

// Values of apple_validation_category_01: how the app was distributed.
const (
	categoryTestFlight = 2
	categoryAppStore   = 4
)

// verifyIOS follows Apple's steps for a new key, minus storing it: every
// request attests a fresh key, so there are no later assertions to check.
// https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
func (v *DeviceVerifier) verifyIOS(attestation, clientDataHash []byte) error {
	var obj struct {
		Fmt     string `cbor:"fmt"`
		AttStmt struct {
			X5c [][]byte `cbor:"x5c"`
		} `cbor:"attStmt"`
		AuthData []byte `cbor:"authData"`
	}
	if err := cbor.Unmarshal(attestation, &obj); err != nil {
		return fmt.Errorf("attestation object: %w", err)
	}
	if obj.Fmt != "apple-appattest" {
		return fmt.Errorf("unexpected attestation format %q", obj.Fmt)
	}
	certs, err := parseChain(obj.AttStmt.X5c)
	if err != nil {
		return err
	}
	if err := VerifyAppleChain(certs, v.appleRoots, v.now()); err != nil {
		return err
	}

	var ext struct {
		Nonce []byte `asn1:"explicit,tag:1"`
	}
	if _, err := asn1.Unmarshal(extension(certs[0], oidAppAttestNonce), &ext); err != nil {
		return fmt.Errorf("nonce extension: %w", err)
	}
	nonce := sha256.Sum256(slices.Concat(obj.AuthData, clientDataHash))
	if !bytes.Equal(ext.Nonce, nonce[:]) {
		return errors.New("attested nonce does not match this challenge and subject")
	}

	// authData: rpIdHash 32 | flags 1 | counter 4 | aaguid 16 | credIdLen 2 | credId
	ad := obj.AuthData
	if len(ad) < 87 {
		return errors.New("authenticator data is too short")
	}
	if !slices.Contains(v.iosAppIDHashes, [32]byte(ad[:32])) {
		return errors.New("app id is not ours")
	}
	if binary.BigEndian.Uint32(ad[33:]) != 0 {
		return errors.New("key has been used before")
	}
	if aaguid := string(ad[37:53]); aaguid != appAttestAAGUID && (!v.allowDebug || aaguid != appAttestDevelopmentAAGUID) {
		return errors.New("not a production App Attest key")
	}
	pub, ok := certs[0].PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("credential key is not ECDSA")
	}
	point, err := pub.Bytes()
	if err != nil {
		return err
	}
	keyID := sha256.Sum256(point)
	if binary.BigEndian.Uint16(ad[53:]) != 32 || !bytes.Equal(ad[55:87], keyID[:]) {
		return errors.New("credential id does not match the certificate key")
	}
	if v.allowDebug {
		return nil
	}
	return checkDistribution(ad[87:])
}

// checkDistribution refuses builds that did not come from TestFlight or the App
// Store. A development build can use the production environment, so the aaguid
// does not rule those out. rest is what follows the credential id: the public
// key and, optionally, the extensions. Apple does not set the extension flag.
func checkDistribution(rest []byte) error {
	if len(rest) == 0 {
		return nil
	}
	var key cbor.RawMessage
	rest, err := cbor.UnmarshalFirst(rest, &key)
	if err != nil {
		return fmt.Errorf("credential public key: %w", err)
	}
	if len(rest) == 0 {
		return nil // sent without extensions, presumably by an older iOS
	}
	var ext struct {
		Category []byte `cbor:"apple_validation_category_01"` // little-endian uint32
	}
	if err := cbor.Unmarshal(rest, &ext); err != nil {
		return fmt.Errorf("authenticator extensions: %w", err)
	}
	if ext.Category == nil {
		return nil
	}
	if len(ext.Category) != 4 {
		return errors.New("validation category is not 4 bytes")
	}
	if c := binary.LittleEndian.Uint32(ext.Category); c != categoryTestFlight && c != categoryAppStore {
		return fmt.Errorf("not a TestFlight or App Store build (validation category %d)", c)
	}
	return nil
}

// VerifyAppleChain checks that certs, the x5c of an App Attest object, lead to
// one of roots.
func VerifyAppleChain(certs, roots []*x509.Certificate, now time.Time) error {
	// Apple sends the credential certificate and one intermediate. Each extra
	// one costs a signature check.
	if len(certs) == 0 || len(certs) > 2 {
		return fmt.Errorf("x5c has %d certificates, want 1 or 2", len(certs))
	}
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	for _, root := range roots {
		opts.Roots.AddCert(root)
	}
	// Apple's intermediate is signed by the root. Check that before its key is
	// used: a huge RSA key from the request costs seconds of CPU.
	for _, cert := range certs[1:] {
		if _, err := cert.Verify(opts); err != nil {
			return fmt.Errorf("intermediate certificate: %w", err)
		}
		opts.Intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(opts)
	return err
}
