// Copyright (c) 2021 - 2026 Fraunhofer AISEC
// Fraunhofer-Gesellschaft zur Foerderung der angewandten Forschung e.V.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package internal

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// ParseCert parses a certificate from PEM or DER encoded data into an X.509 certificate
func ParseCert(data []byte) (*x509.Certificate, error) {
	input := data

	block, _ := pem.Decode(data)
	if block != nil {
		input = block.Bytes
	}

	cert, err := x509.ParseCertificate(input)
	if err != nil {
		return nil, fmt.Errorf("failed to parse x509 Certificate: %v", err)
	}

	return cert, nil
}

// ParseCerts parses all certificates contained in a PEM or DER encoded blob
// into a list of X.509 certificates
func ParseCerts(data []byte) ([]*x509.Certificate, error) {
	if block, _ := pem.Decode(data); block != nil {
		return parseCertBlobPem(data)
	}
	return parseCertsDer(data)
}

// ReadCert reads a PEM or DER encoded certificate from a file
func ReadCert(path string) (*x509.Certificate, error) {

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read: %w", err)
	}

	cert, err := ParseCert(data)
	if err != nil {
		return nil, err
	}

	return cert, nil
}

// ReadCerts reads PEM or DER encoded certificates from a list of files. Each
// file may contain multiple concatenated certificates
func ReadCerts(paths []string) ([]*x509.Certificate, error) {

	if len(paths) == 0 {
		return nil, errors.New("no cert paths provided")
	}

	certs := make([]*x509.Certificate, 0, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("failed to read %v: %w", p, err)
		}
		c, err := ParseCerts(data)
		if err != nil {
			return nil, fmt.Errorf("failed to parse %v: %w", p, err)
		}
		certs = append(certs, c...)
	}
	return certs, nil
}

// ParseCertsDer parses DER encoded certificates
func ParseCertsDer(data any) ([]*x509.Certificate, error) {
	switch d := data.(type) {
	case []byte:
		return parseCertsDer(d)
	case [][]byte:
		return parseCertsListDer(d)
	default:
		return nil, fmt.Errorf("not implemented for type %T", data)
	}
}

func parseCertsDer(data []byte) ([]*x509.Certificate, error) {
	certs, err := x509.ParseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DER certificates: %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("data did not contain any DER certificates")
	}

	return certs, nil
}

func parseCertsListDer(data [][]byte) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0)
	for _, d := range data {
		cert, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, fmt.Errorf("failed to parse x509 Certificate: %v", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("data did not contain any certificates")
	}
	return certs, nil
}

// ParseCertsPem parses certificates in a single PEM encoded blob or a list of
// PEM encoded blobs into a list of X.509 certificates
func ParseCertsPem(data any) ([]*x509.Certificate, error) {
	switch d := data.(type) {
	case []byte:
		return parseCertBlobPem(d)
	case [][]byte:
		return parseCertsListPem(d)
	default:
		return nil, fmt.Errorf("not implemented for type %T", data)
	}
}

func WriteCertPem(cert *x509.Certificate) []byte {
	p := &bytes.Buffer{}
	pem.Encode(p, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return p.Bytes()
}

func WriteCertsPem(certs []*x509.Certificate) [][]byte {
	pems := make([][]byte, 0)
	for _, c := range certs {
		pems = append(pems, WriteCertPem(c))
	}
	return pems
}

func WriteCertsDer(certs []*x509.Certificate) [][]byte {
	raw := make([][]byte, 0)
	for _, c := range certs {
		raw = append(raw, c.Raw)
	}
	return raw
}

func WriteCertsPemBlob(certs []*x509.Certificate) []byte {
	pem := make([]byte, 0)
	for _, cert := range certs {
		c := WriteCertPem(cert)
		pem = append(pem, c...)
	}
	return pem
}

func WritePublicKeyPem(key crypto.PublicKey) ([]byte, error) {
	pk, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal PKIX public key: %w", err)
	}
	data := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pk,
	})
	return data, nil
}

func WritePrivateKeyPem(key crypto.PrivateKey) ([]byte, error) {
	sk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}

	data := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: sk,
	})

	return data, nil
}

func StorePrivateKeyPem(file string, key crypto.PrivateKey) error {

	data, err := WritePrivateKeyPem(key)
	if err != nil {
		return fmt.Errorf("failed to convert key to PEM: %w", err)
	}

	err = os.WriteFile(file, data, 0600)
	if err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}
	return nil
}

// ErrParseFingerprint indicates that a reference CA fingerprint from metadata could not be decoded
var ErrParseFingerprint = errors.New("failed to decode reference CA fingerprint")

// MatchCaFingerprint compares the SHA-256 fingerprint of the given CA certificate against the
// reference fingerprints from the signed metadata and returns the matching reference.
func MatchCaFingerprint(ca *x509.Certificate, refFingerprints []string) (string, error) {
	fingerprint := sha256.Sum256(ca.Raw)

	for _, ref := range refFingerprints {
		refFingerprint, err := hex.DecodeString(strings.TrimSpace(ref))
		if err != nil {
			return "", fmt.Errorf("%w %q: %v", ErrParseFingerprint, ref, err)
		}
		if bytes.Equal(refFingerprint, fingerprint[:]) {
			log.Debugf("Found matching CA fingerprint %v", ref)
			return ref, nil
		}
		log.Tracef("Reference CA fingerprint %v does not match %x, continue..",
			ref, fingerprint[:])
	}

	return "", fmt.Errorf("CA fingerprint %x does not match any of the %v reference fingerprints",
		fingerprint[:], len(refFingerprints))
}

// SelfSignedRoot returns the first self-signed certificate of the given chain, i.e. its root.
// It is used for chains which carry their own root, such as the NVIDIA device identity and RIM
// signing chains.
func SelfSignedRoot(chain []*x509.Certificate) (*x509.Certificate, error) {
	for _, cert := range chain {
		if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
			continue
		}
		if err := cert.CheckSignatureFrom(cert); err != nil {
			return nil, fmt.Errorf("self-issued certificate %q carries an invalid self-signature: %w",
				cert.Subject.CommonName, err)
		}
		return cert, nil
	}

	return nil, errors.New("certificate chain does not contain a self-signed root")
}

func CreateCertPool(roots []*x509.Certificate, allowSystemCerts bool) (*x509.CertPool, error) {
	var err error
	var rootpool *x509.CertPool

	if allowSystemCerts {
		log.Tracef("Adding system cert pool to trusted root CAs")
		rootpool, err = x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("failed to add system cert pool: %w", err)
		}
	} else {
		log.Trace("Not trusting system cert pool, only the configured root CAs are trusted")
		rootpool = x509.NewCertPool()
	}

	for _, cert := range roots {
		log.Tracef("Adding %q to trusted root CAs", cert.Subject.CommonName)
		rootpool.AddCert(cert)
	}

	return rootpool, nil
}

// verifyCertChain tries to verify the certificate chain certs with leaf certificate first up to
// one of the root certificates in cas. ekus specifies the extended key usages to be enforced,
// pass x509.ExtKeyUsageAny to skip the enforcement. currentTime is the time to validate against
func VerifyCertChain(certs []*x509.Certificate, cas []*x509.Certificate, ekus []x509.ExtKeyUsage,
	currentTime time.Time,
) ([][]*x509.Certificate, error) {

	if len(certs) == 0 {
		return nil, errors.New("no certificate chain provided")
	}
	if len(cas) == 0 {
		return nil, errors.New("no CA provided")
	}

	leafCert := certs[0]

	log.Tracef("Verifying cert %v", leafCert.Subject.CommonName)

	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}

	roots := x509.NewCertPool()
	rootCns := make([]string, 0, len(cas))
	for _, ca := range cas {
		rootCns = append(rootCns, ca.Subject.CommonName)
		roots.AddCert(ca)
	}
	log.Tracef("Verifying against root CAS: %v", strings.Join(rootCns, ","))

	opts := x509.VerifyOptions{
		Intermediates: intermediates,
		Roots:         roots,
		KeyUsages:     ekus,
		CurrentTime:   currentTime,
	}

	chains, err := leafCert.Verify(opts)

	return chains, err
}

func CheckCert(cert *x509.Certificate, cn string, signatureAlgo x509.SignatureAlgorithm) error {
	if cert == nil {
		return errors.New("internal error: cert to check is nil")
	}

	if cn != cert.Subject.CommonName {
		return fmt.Errorf("unexpected CN=%v. Expected %v", cert.Subject.CommonName, cn)
	}
	log.Tracef("Certificate CN=%v matches expected CN", cn)

	if signatureAlgo != cert.SignatureAlgorithm {
		return fmt.Errorf("unsupported signature algorithm %v. Only supports %v",
			cert.SignatureAlgorithm.String(), signatureAlgo.String())
	}
	log.Tracef("Certificate signature algorithm %v matches expected algorithm", signatureAlgo.String())

	return nil
}

func CreateLocalCsr(priv crypto.PrivateKey, cn string) (*x509.CertificateRequest, error) {
	return CreateCsr(priv, cn, []string{}, []string{})
}

func CreateCsr(priv crypto.PrivateKey, cn string, dns, ips []string) (*x509.CertificateRequest, error) {

	var ipAddresses []net.IP
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("failed to parse IP %v", s)
		}
		ipAddresses = append(ipAddresses, ip)
	}

	tmpl := x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: cn,
		},
		DNSNames:    dns,
		IPAddresses: ipAddresses,
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &tmpl, priv)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate request: %v", err)
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse created CSR: %v", err)
	}
	err = csr.CheckSignature()
	if err != nil {
		return nil, fmt.Errorf("failed to check signature of created CSR: %v", err)
	}

	return csr, nil
}

// CertFields holds the naming and lifetime fields the CA will set. RawSubject takes precedence
// over Subject if non-nil
type CertFields struct {
	RawSubject  []byte
	Subject     pkix.Name
	DNSNames    []string
	IPAddresses []net.IP
	URIs        []*url.URL
	ValidFor    time.Duration
	ExtKeyUsage []x509.ExtKeyUsage
	// UnknownExtKeyUsage are extended key usages without x509.ExtKeyUsage constant
	UnknownExtKeyUsage []asn1.ObjectIdentifier
	// Policies are the certificate policy OIDs (RFC 5280)
	Policies []x509.OID
}

// TlsExtKeyUsage are the extended key usages of TLS certificates
var TlsExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}

// OidAkCertificate is the extended key usage tcg-kp-AIKCertificate of TPM attestation key
// certificates (TCG EK Credential Profile)
var OidAkCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 3}

// HasUnknownExtKeyUsage reports whether the certificate carries the extended key usage oid
func HasUnknownExtKeyUsage(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(cert.UnknownExtKeyUsage, oid.Equal)
}

// DefaultCertValidity is the lifetime used if CertFields.ValidFor is zero
const DefaultCertValidity = 24 * 180 * time.Hour

// PrepareCert builds an x509.Certificate template from the CSR's public key and the supplied
// fields without signing it
func PrepareCert(csr *x509.CertificateRequest, fields CertFields) (*x509.Certificate, error) {

	// Check that CSR is self-signed
	err := csr.CheckSignature()
	if err != nil {
		return nil, fmt.Errorf("failed to verify CSR signature: %v", err)
	}

	// Parse public key and generate Subject Key Identifier (SKI)
	pubKey, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR public key: %w", err)
	}
	ski := sha1.Sum(pubKey)

	// Create random 128-bit serial number
	serial, err := rand.Int(rand.Reader, big.NewInt(1).Exp(big.NewInt(2), big.NewInt(128), nil))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number for certificate: %w", err)
	}

	validity := fields.ValidFor
	if validity == 0 {
		validity = DefaultCertValidity
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            fields.RawSubject,
		Subject:               fields.Subject,
		SubjectKeyId:          ski[:],
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           fields.ExtKeyUsage,
		UnknownExtKeyUsage:    fields.UnknownExtKeyUsage,
		Policies:              fields.Policies,
		BasicConstraintsValid: true,
		DNSNames:              fields.DNSNames,
		IPAddresses:           fields.IPAddresses,
		URIs:                  fields.URIs,
	}

	return tmpl, nil
}

func PrintTlsConfig(conf *tls.Config, trustedRoots []*x509.Certificate) error {
	log.Debug("Using the following TLS certificate chain")
	for i, certs := range conf.Certificates {
		for j, data := range certs.Certificate {
			c, err := ParseCert(data)
			if err != nil {
				return fmt.Errorf("failed to convert certificate: %w", err)
			}
			log.Debugf("Cert %v:%v: %v, SubjectKeyID %v, AuthorityKeyID %v",
				i, j, c.Subject.CommonName,
				hex.EncodeToString(c.SubjectKeyId),
				hex.EncodeToString(c.AuthorityKeyId))
		}
	}
	log.Debug("Using the following trusted root CAs")
	for i, c := range trustedRoots {
		log.Debugf("CA Cert%v: %v, SubjectKeyID %v",
			i, c.Subject.CommonName, hex.EncodeToString(c.SubjectKeyId))
	}
	return nil
}

func LoadPrivateKey(path string) (crypto.PrivateKey, error) {

	// Read private pem-encoded key and convert it to a private key
	privBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to get file: %w", err)
	}

	return ParsePrivateKey(privBytes)
}

func ParsePrivateKey(data []byte) (crypto.PrivateKey, error) {

	// Check if PEM encoded
	privPem, _ := pem.Decode(data)
	if privPem != nil {
		data = privPem.Bytes
	}

	if priv, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		return priv, nil
	}
	if priv, err := x509.ParseECPrivateKey(data); err == nil {
		return priv, nil
	}
	if priv, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		return priv, nil
	}

	return nil, errors.New("failed to parse private key: unsupported format (PKCS#8, SEC 1 or PKCS#1 expected)")
}

func ParsePublicKey(data []byte) (crypto.PublicKey, error) {

	// Check if PEM encoded
	pubPem, _ := pem.Decode(data)
	if pubPem != nil {
		data = pubPem.Bytes
	}

	pub, err := x509.ParsePKIXPublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	return pub, nil
}

func parseCertsListPem(data [][]byte) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0)
	for _, d := range data {
		cert, err := ParseCert(d)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("did not find certs in provided data")
	}
	return certs, nil
}

func parseCertBlobPem(data []byte) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0)
	input := data

	for block, rest := pem.Decode(input); block != nil; block, rest = pem.Decode(rest) {

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse x509 Certificate: %v", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("did not find certs in provided data")
	}
	return certs, nil
}

func TraceCertShort(prefix string, cert *x509.Certificate) {
	log.Tracef("%v", prefix)
	log.Tracef("\tCommonName    : %v", cert.Subject.CommonName)
	log.Tracef("\tSubjectKeyID  : %v", hex.EncodeToString(cert.SubjectKeyId))
	if len(cert.AuthorityKeyId) > 0 {
		log.Tracef("\tAuthorityKeyID: %v", hex.EncodeToString(cert.AuthorityKeyId))
	}
}

func TraceCertsShort(prefix string, certs []*x509.Certificate) {
	for i, cert := range certs {
		TraceCertShort(fmt.Sprintf("%v %v", prefix, i), cert)
	}
}
