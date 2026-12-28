package attestation

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Schema: https://source.android.com/docs/security/features/keystore/attestation#schema
var oidKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

const (
	tagOrigin        = 702
	tagRootOfTrust   = 704
	tagApplicationID = 709
)

// KeyDescription is what an Android key attestation says about its key.
type KeyDescription struct {
	// AttestationSecurityLevel and KeyMintSecurityLevel are 0 for software,
	// 1 for the TEE and 2 for StrongBox.
	AttestationSecurityLevel int
	KeyMintSecurityLevel     int
	Challenge                []byte
	// Origin and RootOfTrust come from the hardware-enforced list, which only
	// means something at a security level above software. They are nil when
	// absent. Origin 0 is a key generated in the hardware.
	Origin      *int
	RootOfTrust *RootOfTrust
	// ApplicationID is normally filled in by the OS, not the hardware: it only
	// means something when RootOfTrust says the device is locked and runs a
	// verified OS. Nil when absent.
	ApplicationID *ApplicationID
}

// RootOfTrust says how the device booted.
type RootOfTrust struct {
	VerifiedBootKey   []byte
	DeviceLocked      bool
	VerifiedBootState int // 0 verified, 1 self-signed, 2 unverified, 3 failed
}

// ApplicationID names the app the key belongs to: the packages that share its
// Android user ID, and the SHA-256 of the certificates they are signed with.
type ApplicationID struct {
	Packages         []string
	SignatureDigests [][]byte
}

type keyDescription struct {
	AttestationVersion       int
	AttestationSecurityLevel asn1.Enumerated
	KeyMintVersion           int
	KeyMintSecurityLevel     asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         []asn1.RawValue
	HardwareEnforced         []asn1.RawValue
}

type rootOfTrust struct {
	VerifiedBootKey   []byte
	DeviceLocked      asn1.RawValue // BOOLEAN; some phones encode true as 0x01, which Go refuses to read as a bool
	VerifiedBootState asn1.Enumerated
}

type applicationID struct {
	Packages         []packageInfo `asn1:"set"`
	SignatureDigests [][]byte      `asn1:"set"`
}

type packageInfo struct {
	Name    []byte
	Version int64
}

// ParseKeyDescription reads the key attestation extension of leaf. It says
// nothing about whether leaf can be trusted: see VerifyAndroidChain.
func ParseKeyDescription(leaf *x509.Certificate) (*KeyDescription, error) {
	var raw keyDescription
	if _, err := asn1.Unmarshal(extension(leaf, oidKeyDescription), &raw); err != nil {
		return nil, fmt.Errorf("key description: %w", err)
	}
	kd := &KeyDescription{
		AttestationSecurityLevel: int(raw.AttestationSecurityLevel),
		KeyMintSecurityLevel:     int(raw.KeyMintSecurityLevel),
		Challenge:                raw.AttestationChallenge,
	}

	var origin int
	if found, err := authorization(raw.HardwareEnforced, tagOrigin, &origin); err != nil {
		return nil, fmt.Errorf("origin: %w", err)
	} else if found {
		kd.Origin = &origin
	}

	var rot rootOfTrust
	if found, err := authorization(raw.HardwareEnforced, tagRootOfTrust, &rot); err != nil {
		return nil, fmt.Errorf("root of trust: %w", err)
	} else if found {
		locked := rot.DeviceLocked
		kd.RootOfTrust = &RootOfTrust{
			VerifiedBootKey: rot.VerifiedBootKey,
			DeviceLocked: locked.Class == asn1.ClassUniversal && locked.Tag == asn1.TagBoolean &&
				len(locked.Bytes) == 1 && locked.Bytes[0] != 0,
			VerifiedBootState: int(rot.VerifiedBootState),
		}
	}

	var rawApp []byte
	// The OS fills in the software-enforced list, so that one comes last.
	if found, err := authorization(slices.Concat(raw.HardwareEnforced, raw.SoftwareEnforced), tagApplicationID, &rawApp); err != nil {
		return nil, fmt.Errorf("application id: %w", err)
	} else if found {
		var app applicationID
		if _, err := asn1.Unmarshal(rawApp, &app); err != nil {
			return nil, fmt.Errorf("application id: %w", err)
		}
		kd.ApplicationID = &ApplicationID{SignatureDigests: app.SignatureDigests}
		for _, p := range app.Packages {
			kd.ApplicationID.Packages = append(kd.ApplicationID.Packages, string(p.Name))
		}
	}
	return kd, nil
}

func (v *DeviceVerifier) verifyAndroid(chain [][]byte, challenge []byte) error {
	certs, err := parseChain(chain)
	if err != nil {
		return err
	}
	if err := VerifyAndroidChain(certs, v.androidRoots, v.now()); err != nil {
		return err
	}
	if err := v.revoked.check(certs); err != nil {
		return err
	}
	kd, err := ParseKeyDescription(certs[0])
	if err != nil {
		return err
	}
	if kd.AttestationSecurityLevel < 1 || kd.KeyMintSecurityLevel < 1 {
		return errors.New("key is not hardware-backed")
	}
	if !bytes.Equal(kd.Challenge, challenge) {
		return errors.New("attested challenge does not match this challenge and subject")
	}

	// A locked bootloader only boots an OS signed with the key it reports:
	// the device maker's (verified), or one the owner installed (self-signed),
	// which we accept for the operating systems listed in the config.
	rot := kd.RootOfTrust
	if rot == nil {
		return errors.New("root of trust is missing")
	}
	trustedOS := rot.VerifiedBootState == 0 ||
		rot.VerifiedBootState == 1 && slices.Contains(v.androidBootKeys, string(rot.VerifiedBootKey))
	if !rot.DeviceLocked || !trustedOS {
		return errors.New("bootloader is unlocked or the OS is not verified")
	}

	app := kd.ApplicationID
	if app == nil || len(app.Packages) == 0 {
		return errors.New("application id has no package")
	}
	for _, p := range app.Packages {
		if !slices.Contains(v.androidPackages, p) {
			return fmt.Errorf("package %q is not ours", p)
		}
	}
	if !slices.ContainsFunc(app.SignatureDigests, func(d []byte) bool {
		return slices.Contains(v.androidDigests, string(d))
	}) {
		return errors.New("app is not signed with one of our certificates")
	}
	return nil
}

// VerifyAndroidChain checks that certs, leaf first, lead to one of roots. It
// does not check revocation. It follows Google's reference validator
// (github.com/android/keyattestation) instead of x509.Verify. Older devices
// have attestation certificates that are not marked as CA, and factory
// certificates that have expired and cannot be replaced; RFC 5280 validation
// rejects both. In its place the chain must have exactly the expected shape,
// so the leaf is always signed by a key inside secure hardware and a genuine
// attested key cannot vouch for a forged certificate below it.
func VerifyAndroidChain(certs, roots []*x509.Certificate, now time.Time) error {
	if len(certs) == 0 {
		return errors.New("empty certificate chain")
	}
	// Android sends the root along; only our own roots count.
	if last := certs[len(certs)-1]; bytes.Equal(last.RawIssuer, last.RawSubject) {
		certs = certs[:len(certs)-1]
	}
	if len(certs) == 0 {
		return errors.New("certificate chain is only a root")
	}

	// The certificate signed by the root tells how the device got its
	// attestation key: at the factory (intermediate, attestation key, leaf) or
	// from Google's servers (one more intermediate).
	top := certs[len(certs)-1].Subject
	var factory bool
	want := 4
	switch {
	case top.SerialNumber != "":
		factory, want = true, 3
	case top.CommonName == "Droid CA2" && slices.Equal(top.Organization, []string{"Google LLC"}):
	default:
		return errors.New("unknown kind of attestation certificate chain")
	}
	if len(certs) != want {
		return fmt.Errorf("chain has %d certificates below the root, want %d", len(certs), want)
	}

	// From the root down, so no signature is checked with a key that is not
	// verified yet: a huge RSA key from the request costs seconds of CPU.
	for i, cert := range slices.Backward(certs) {
		if i == len(certs)-1 {
			if !slices.ContainsFunc(roots, func(root *x509.Certificate) bool { return signedBy(cert, root) }) {
				return errors.New("chain does not lead to a Google attestation root")
			}
		} else if !signedBy(cert, certs[i+1]) {
			return fmt.Errorf("certificate %d is not signed by certificate %d", i, i+1)
		}
		if i == 0 {
			continue // the device sets the leaf's validity itself
		}
		if now.Before(cert.NotBefore) || (!factory && now.After(cert.NotAfter)) {
			return fmt.Errorf("certificate %d is not valid now", i)
		}
		if extension(cert, oidKeyDescription) != nil {
			return errors.New("key description on a non-leaf certificate")
		}
	}
	return nil
}

func signedBy(cert, parent *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, parent.RawSubject) &&
		parent.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// authorization unmarshals the EXPLICIT [tag] entry of an AuthorizationList,
// and reports whether there is one.
func authorization(list []asn1.RawValue, tag int, out any) (found bool, err error) {
	for _, e := range list {
		if e.Class == asn1.ClassContextSpecific && e.Tag == tag {
			_, err := asn1.Unmarshal(e.Bytes, out)
			return true, err
		}
	}
	return false, nil
}

const revocationListURL = "https://android.googleapis.com/attestation/status"

// revocations is Google's list of attestation certificates whose keys leaked
// or are flawed. A leaked key lets anyone forge attestations, so Android
// attestations fail closed while the list has never been fetched.
type revocations struct {
	mu      sync.RWMutex
	serials map[string]struct{} // nil until the first successful fetch
}

func (r *revocations) check(certs []*x509.Certificate) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.serials == nil {
		return errors.New("android revocation list is not loaded yet")
	}
	for _, cert := range certs {
		// Google lists serials in lowercase hex; older entries are decimal.
		for _, serial := range []string{cert.SerialNumber.Text(16), cert.SerialNumber.String()} {
			if _, revoked := r.serials[serial]; revoked {
				return fmt.Errorf("certificate %s is revoked", serial)
			}
		}
	}
	return nil
}

func (r *revocations) fetch(url string) error {
	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	// Every entry is revoked or suspended, so only the keys matter.
	var list struct {
		Entries map[string]struct{} `json:"entries"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&list); err != nil {
		return err
	}
	if list.Entries == nil {
		return errors.New("response has no entries")
	}
	r.mu.Lock()
	r.serials = list.Entries
	r.mu.Unlock()
	return nil
}

func (r *revocations) keepFresh() {
	for {
		wait := time.Hour
		if err := r.fetch(revocationListURL); err != nil {
			slog.Error("failed to fetch android attestation revocation list", "error", err)
			wait = time.Minute
		}
		time.Sleep(wait)
	}
}
