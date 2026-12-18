// Copyright (c) 2024 Fraunhofer AISEC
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

package verifier

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/internal"
	"github.com/google/go-tdx-guest/pcs"
)

const (
	ECDSA_P_256         = 2
	SGX_EXTENSION_INDEX = 5

	QUOTE_HEADER_SIZE          = 48
	SGX_QUOTE_BODY_SIZE        = 384
	SGX_QUOTE_SIGNATURE_OFFSET = 436
	SGX_QUOTE_MIN_SIZE         = 1020 // value from Intel SGX QVL
	TDX_QUOTE_BODY_SIZE        = 584
	TDX_QUOTE_SIGNATURE_OFFSET = 636

	CA_PLATFORM  = "platform"
	CA_PROCESSOR = "processor"

	QE     = "QE"
	QVE_ID = "QVE"
	QE_ID  = "TD_QE"

	CN_ROOT_CERT         = "Intel SGX Root CA"
	CN_PLATFORM_CA_CERT  = "Intel SGX PCK Platform CA"
	CN_PROCESSOR_CA_CERT = "Intel SGX PCK Processor CA"
	CN_PCK_CERT          = "Intel SGX PCK Certificate"
	CN_TCB_SIGNING       = "Intel SGX TCB Signing"

	TCB_INFO_JSON_KEY    = "tcbInfo"
	QE_IDENTITY_JSON_KEY = "enclaveIdentity"

	TCB_INFO_ID        = "TDX"
	TCB_INFO_VERSION   = 3
	QE_IDENTIY_VERSION = 2
)

var (
	now = time.Now
)

// 48 bytes
type QuoteHeader struct {
	Version            uint16
	AttestationKeyType uint16 // 2: ECDSA-256-with-P-256 curve
	TeeType            uint32 // 0x00000000: SGX, 0x00000081: TDX
	QESVN              uint16 // TDX: RESERVED
	PCESVN             uint16 // TDX: RESERVED
	QEVendorID         [16]byte
	UserData           [20]byte
}

// 384 bytes
type EnclaveReportBody struct {
	CPUSVN     [16]byte
	MISCSELECT uint32
	Reserved1  [28]byte
	Attributes [16]byte
	MRENCLAVE  [32]byte
	Reserved2  [32]byte
	MRSIGNER   [32]byte
	Reserved3  [96]byte
	ISVProdID  uint16
	ISVSVN     uint16
	Reserved4  [60]byte
	ReportData [64]byte
}

type ECDSA256QuoteSignatureDataStructure struct {
	ISVEnclaveReportSignature [64]byte
	ECDSAAttestationKey       [64]byte
	QEReport                  EnclaveReportBody
	QEReportSignature         [64]byte

	QEAuthDataSize uint16
	QEAuthData     []byte

	QECertDataType uint16
	QECertDataSize uint32
	QECertData     []byte
}

type SgxCertificates struct {
	RootCACert       *x509.Certificate
	IntermediateCert *x509.Certificate // Processor or Platform
	PCKCert          *x509.Certificate
	TCBSigningCert   *x509.Certificate
}

type IntelCollateral struct {
	TcbInfo                    pcs.TdxTcbInfo
	QeIdentity                 pcs.QeIdentity
	RootCaCrl                  *x509.RevocationList
	PckCrl                     *x509.RevocationList
	PckCrlIntermediateCert     *x509.Certificate
	PckCrlRootCert             *x509.Certificate
	TcbInfoIntermediateCert    *x509.Certificate
	TcbInfoRootCert            *x509.Certificate
	QeIdentityIntermediateCert *x509.Certificate
	QeIdentityRootCert         *x509.Certificate
}

// ------------------------- start SGX Extensions -------------------------
// asn1 encoded data structure from pck certificate
type SGXExtensionsWrapper struct {
	Value SGXExtensionsValue
}

type SGXExtensionsValue struct {
	// required:
	Ppid    PPID
	Tcb     TCB
	PceId   PCEID
	Fmspc   FMSPC
	SgxType SGXTYPE

	// optional:
	PlatformInstanceId PlatformInstanceId
	Configuration      Configuration
}

type PPID struct {
	Id    asn1.ObjectIdentifier
	Value []byte
}

type TCB struct {
	Id    asn1.ObjectIdentifier
	Value struct {
		Comp_01 TCBComp
		Comp_02 TCBComp
		Comp_03 TCBComp
		Comp_04 TCBComp
		Comp_05 TCBComp
		Comp_06 TCBComp
		Comp_07 TCBComp
		Comp_08 TCBComp
		Comp_09 TCBComp
		Comp_10 TCBComp
		Comp_11 TCBComp
		Comp_12 TCBComp
		Comp_13 TCBComp
		Comp_14 TCBComp
		Comp_15 TCBComp
		Comp_16 TCBComp
		PceSvn  TCBComp
		CpuSvn  struct {
			Svn   asn1.ObjectIdentifier
			Value []byte
		}
	}
}

type TCBComp struct {
	Svn   asn1.ObjectIdentifier
	Value int
}

type PCEID struct {
	Id    asn1.ObjectIdentifier
	Value []byte
}

type FMSPC struct {
	Id    asn1.ObjectIdentifier
	Value []byte
}

type SGXTYPE struct {
	Id    asn1.ObjectIdentifier
	Value asn1.Enumerated
}

type PlatformInstanceId struct {
	Id    asn1.ObjectIdentifier
	Value []byte
}

// ConfigurationId determines the type of the ConfigurationValue:
// [0]: dynamicPlatform, [1]: cachedKeys, [2]: sMTenabled
type Configuration struct {
	Id    asn1.ObjectIdentifier
	Value []struct {
		ConfigurationId    asn1.ObjectIdentifier
		ConfigurationValue bool
	}
}

// ------------------------- end SGX Extensions -------------------------

func ParseSGXExtensions(extensions []byte) (SGXExtensionsValue, error) {
	var sgx_extensions SGXExtensionsValue

	rest, err := asn1.Unmarshal(extensions, &sgx_extensions.Ppid)
	if err != nil {
		return SGXExtensionsValue{}, fmt.Errorf("failed to decode SGX Extensions PPID %v", err)
	}
	rest, err = asn1.Unmarshal(rest, &sgx_extensions.Tcb)
	if err != nil || len(rest) == 0 {
		return SGXExtensionsValue{}, fmt.Errorf("failed to decode SGX extensions TCB %v", err)
	}
	rest, err = asn1.Unmarshal(rest, &sgx_extensions.PceId)
	if err != nil || len(rest) == 0 {
		return SGXExtensionsValue{}, fmt.Errorf("failed to decode SGX Extensions PCEID %v", err)
	}
	rest, err = asn1.Unmarshal(rest, &sgx_extensions.Fmspc)
	if err != nil || len(rest) == 0 {
		return SGXExtensionsValue{}, fmt.Errorf("failed to decode SGX Extensions FMSPC %v", err)
	}
	rest, err = asn1.Unmarshal(rest, &sgx_extensions.SgxType)
	if err != nil {
		return SGXExtensionsValue{}, fmt.Errorf("failed to decode SGX Extensions SGXTYPE %v", err)
	} else if len(rest) > 0 {
		// parse optional parameters
		rest, err = asn1.Unmarshal(rest, &sgx_extensions.PlatformInstanceId)
		if err != nil || len(rest) == 0 {
			return SGXExtensionsValue{}, fmt.Errorf("failed to decode SGX extensions PlatfromInstanceId %v", err)
		}
		rest, err = asn1.Unmarshal(rest, &sgx_extensions.Configuration)
		if err != nil || len(rest) != 0 {
			return SGXExtensionsValue{}, fmt.Errorf("failed to decode SGX extensions Configuration %v", err)
		}
	}

	return sgx_extensions, nil
}

func getTCBCompByIndex(tcb TCB, index int) TCBComp {
	switch index {
	case 1:
		return tcb.Value.Comp_01
	case 2:
		return tcb.Value.Comp_02
	case 3:
		return tcb.Value.Comp_03
	case 4:
		return tcb.Value.Comp_04
	case 5:
		return tcb.Value.Comp_05
	case 6:
		return tcb.Value.Comp_06
	case 7:
		return tcb.Value.Comp_07
	case 8:
		return tcb.Value.Comp_08
	case 9:
		return tcb.Value.Comp_09
	case 10:
		return tcb.Value.Comp_10
	case 11:
		return tcb.Value.Comp_11
	case 12:
		return tcb.Value.Comp_12
	case 13:
		return tcb.Value.Comp_13
	case 14:
		return tcb.Value.Comp_14
	case 15:
		return tcb.Value.Comp_15
	case 16:
		return tcb.Value.Comp_16
	default:
		return TCBComp{}
	}
}

func ParseCollateral(c *ar.IntelCollateral) (*IntelCollateral, error) {

	if c == nil {
		return nil, errors.New("cannot parse collateral: collateral is nil")
	}

	var tcbInfo pcs.TdxTcbInfo
	err := json.Unmarshal(c.TcbInfo, &tcbInfo)
	if err != nil {
		return nil, fmt.Errorf("failed to decode TcbInfo %v", err)
	}

	tcbInfoIntermediateCert, err := x509.ParseCertificate(c.TcbInfoIntermediateCert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse TCB Info issuer intermediate cert: %w", err)
	}

	tcbInfoRootCert, err := x509.ParseCertificate(c.TcbInfoRootCert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse TCB Info issuer root cert: %w", err)
	}

	var qeIdentity pcs.QeIdentity
	err = json.Unmarshal(c.QeIdentity, &qeIdentity)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Enclave Identity %v", err)
	}

	qeIdentityIntermediateCert, err := x509.ParseCertificate(c.QeIdentityIntermediateCert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse QE identity issuer intermediate cert: %w", err)
	}

	qeIdentityRootCert, err := x509.ParseCertificate(c.QeIdentityRootCert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse QE identity issuer intermediate cert: %w", err)
	}

	pckCrl, err := x509.ParseRevocationList(c.PckCrl)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PCK CRL: %w", err)
	}

	pckCrlIntermediateCert, err := x509.ParseCertificate(c.PckCrlIntermediateCert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PCK CRL issuer intermediate cert: %w", err)
	}

	pckCrlRootCert, err := x509.ParseCertificate(c.PckCrlRootCert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PCK CRL root cert: %w", err)
	}

	rootCrl, err := x509.ParseRevocationList(c.RootCaCrl)
	if err != nil {
		log.Warnf("failed to parse root CA CRL: %v", err)
	}

	return &IntelCollateral{
		TcbInfo:                    tcbInfo,
		QeIdentity:                 qeIdentity,
		RootCaCrl:                  rootCrl,
		PckCrl:                     pckCrl,
		PckCrlIntermediateCert:     pckCrlIntermediateCert,
		PckCrlRootCert:             pckCrlRootCert,
		TcbInfoIntermediateCert:    tcbInfoIntermediateCert,
		TcbInfoRootCert:            tcbInfoRootCert,
		QeIdentityIntermediateCert: qeIdentityIntermediateCert,
		QeIdentityRootCert:         qeIdentityRootCert,
	}, nil
}

// parse PEM/DER formatted certificates into a SgxCertificates struct
func ParseCertificates(certsRaw any, pem bool) (SgxCertificates, error) {
	var certChain SgxCertificates
	var certs []*x509.Certificate
	var err error

	switch t := certsRaw.(type) {
	case []byte:
		if pem {
			certs, err = internal.ParseCertsPem(t)
		} else {
			certs, err = internal.ParseCertsDer(t)
		}
		if err != nil {
			return SgxCertificates{}, fmt.Errorf("failed to parse certificates %v", err)
		}
	case [][]byte:
		if pem {
			certs, err = internal.ParseCertsPem(t)
		} else {
			certs, err = internal.ParseCertsDer(t)
		}
		if err != nil {
			return SgxCertificates{}, fmt.Errorf("failed to parse certificates %v", err)
		}
	default:
		return SgxCertificates{}, fmt.Errorf("ParseCertificates not implemented for type %T", certsRaw)
	}

	log.Tracef("Parsing %v certificates", len(certs))
	for _, v := range certs {
		switch v.Subject.CommonName {
		case "Intel SGX PCK Certificate":
			certChain.PCKCert = v
		case "Intel SGX PCK Processor CA":
			certChain.IntermediateCert = v
		case "Intel SGX PCK Platform CA":
			certChain.IntermediateCert = v
		case "Intel SGX Root CA":
			certChain.RootCACert = v
		case "Intel SGX TCB Signing":
			certChain.TCBSigningCert = v
		default:
			return SgxCertificates{}, fmt.Errorf("unknown certificate type %v", v.Subject.CommonName)
		}
		log.Tracef("Parsed certificate CN=%v", v.Subject.CommonName)
	}

	return certChain, nil
}

// Verifies the quote signature
// Params: QuoteType = 0x00 (SGX) or 0x81 (TDX)
func VerifyIntelQuoteSignature(reportRaw []byte, quoteSignature any,
	quoteSignatureSize uint32, quoteSignatureType int, certs SgxCertificates,
	quoteType ar.IntelQuoteType, pckCrl, rootCrl *x509.RevocationList) (ar.SignatureResult, bool) {
	result := ar.SignatureResult{}
	var digest [32]byte
	var ak_pub [64]byte // attestation public key (generated by the QE)
	var reportData [64]byte
	var hash_ref [32]byte
	var err error

	// Check signature type and size
	if quoteType != ar.SGX_QUOTE_TYPE && quoteType != ar.TDX_QUOTE_TYPE {
		result.SignCheck.Fail(ar.EvidenceType, fmt.Errorf("quote type %v not supported", quoteType))
		return result, false
	}
	log.Tracef("Quote type is 0x%x", quoteType)

	// For now only ECDSA_P_256 support
	if quoteSignatureType != ECDSA_P_256 {
		result.SignCheck.Fail(ar.UnsupportedAlgorithm,
			fmt.Errorf("signature algorithm %v not supported", quoteSignatureType))
		return result, false
	}
	log.Tracef("Quote signature type is ECDSA P-256")

	// Verify ISV Enclave Report Signature
	r := new(big.Int)
	s := new(big.Int)

	switch quoteSig := quoteSignature.(type) {
	case ECDSA256QuoteSignatureDataStructure: // for SGX
		r.SetBytes(quoteSig.ISVEnclaveReportSignature[:32])
		s.SetBytes(quoteSig.ISVEnclaveReportSignature[32:])
		digest = sha256.Sum256(reportRaw[:QUOTE_HEADER_SIZE+SGX_QUOTE_BODY_SIZE])
		ak_pub = quoteSig.ECDSAAttestationKey

	case ECDSA256QuoteSignatureDataStructureV4: // for TDX
		r.SetBytes(quoteSig.QuoteSignature[:32])
		s.SetBytes(quoteSig.QuoteSignature[32:])
		digest = sha256.Sum256(reportRaw[:QUOTE_HEADER_SIZE+TDX_QUOTE_BODY_SIZE])
		ak_pub = quoteSig.ECDSAAttestationKey
	}

	if len(ak_pub) == 0 {
		result.SignCheck.Fail(ar.ExtractPubKey, errors.New("failed to extract ECDSA attestation key"))
		return result, false
	}

	// Parse the raw X || Y bytes as an uncompressed SEC1 public key (0x04 || X || Y).
	uncompressed := append([]byte{0x04}, ak_pub[:]...)
	ecdsa_ak_pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		result.SignCheck.Fail(ar.ExtractPubKey, fmt.Errorf("failed to parse ECDSA attestation key: %w", err))
		return result, false
	}

	// Verify ECDSA Signature represented by r and s
	ok := ecdsa.Verify(ecdsa_ak_pub, digest[:], r, s)
	if !ok {
		result.SignCheck.Fail(ar.VerifySignature, errors.New("invalid quote signature"))
		return result, false
	}
	log.Debug("Successfully verified quote signature")
	result.SignCheck.Status = ar.StatusSuccess

	// Verify QE Report Signature (Get QE Report from QE Report Signature Data)
	switch quoteSig := quoteSignature.(type) {
	case ECDSA256QuoteSignatureDataStructure: // for SGX
		digest = sha256.Sum256(reportRaw[SGX_QUOTE_SIGNATURE_OFFSET+128 : SGX_QUOTE_SIGNATURE_OFFSET+128+SGX_QUOTE_BODY_SIZE])
		r.SetBytes(quoteSig.QEReportSignature[:32])
		s.SetBytes(quoteSig.QEReportSignature[32:])
		reportData = quoteSig.QEReport.ReportData
		hash_ref = sha256.Sum256(append(ak_pub[:], quoteSig.QEAuthData...))
	case ECDSA256QuoteSignatureDataStructureV4: // for TDX
		digest = sha256.Sum256(reportRaw[TDX_QUOTE_SIGNATURE_OFFSET+128+6 : TDX_QUOTE_SIGNATURE_OFFSET+128+6+SGX_QUOTE_BODY_SIZE])
		r.SetBytes(quoteSig.QECertificationData.QEReportCertificationData.QEReportSignature[:32])
		s.SetBytes(quoteSig.QECertificationData.QEReportCertificationData.QEReportSignature[32:])
		reportData = quoteSig.QECertificationData.QEReportCertificationData.QEReport.ReportData
		hash_ref = sha256.Sum256(append(ak_pub[:], quoteSig.QECertificationData.QEReportCertificationData.QEAuthData...))
	}

	// Extract the PCK public key from the PCK certificate
	pckPub, ok := certs.PCKCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		result.SignCheck.Fail(ar.ExtractPubKey, errors.New("failed to extract PCK public key from certificate"))
		return result, false
	}

	// Verify the ECDSA QEReportSignature
	ok = ecdsa.Verify(pckPub, digest[:], r, s)
	if !ok {
		result.SignCheck.Fail(ar.VerifySignature, errors.New("invalid QE report signature"))
		return result, false
	}

	log.Debug("Successfully verified QE report signature")
	result.SignCheck.Status = ar.StatusSuccess

	// Verify Report Data: SHA256(ECDSA Attestation Key || QE Authentication Data) || 32-0x00’s)
	reportDataRef := append(hash_ref[:], make([]byte, 32)...)

	if !bytes.Equal(reportData[:], reportDataRef[:]) {
		result.CertChainCheck.Fail(ar.VerifyCertChain, fmt.Errorf(
			"invalid SHA256(ECDSA Attestation Key || QE Authentication Data) || 32*0x00) in QEReport.ReportData: expected %x, got %x",
			reportDataRef, reportData))
		return result, false
	}

	// Parse and verify the entire PCK certificate chain
	x509Chains, code := VerifyPckCertChain(certs, pckCrl, rootCrl)
	if code != ar.NotSpecified {
		result.CertChainCheck.Fail(code)
		return result, false
	}
	result.CertChainCheck.Status = ar.StatusSuccess

	// Store details from (all) validated certificate chain(s) in the report
	for _, chain := range x509Chains {
		chainExtracted := []ar.X509CertExtracted{}
		for _, cert := range chain {
			chainExtracted = append(chainExtracted, ar.ExtractX509Infos(cert))
		}
		result.Certs = append(result.Certs, chainExtracted)
	}

	return result, true
}

func verifyCollateralElem(elem []byte, signature string, cn, tbsJsonKey string, cert, ca *x509.Certificate) ar.ErrorCode {

	// Check issuer certificate
	if err := internal.CheckCert(cert, cn, x509.ECDSAWithSHA256); err != nil {
		log.Warnf("Failed to check collateral issuer cert: %v", err)
		return ar.VerifyCertChain
	}

	// Verify issuer certificate chain
	_, err := internal.VerifyCertChain(
		[]*x509.Certificate{cert},
		[]*x509.Certificate{ca},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageAny}, now())
	if err != nil {
		log.Warnf("Failed to collateral issuer certificate chain: %v", err)
		return ar.VerifyCertChain
	}
	log.Tracef("Successfully verified %v issuer certificate chain", tbsJsonKey)

	tbs, err := extractTbsArea(elem, tbsJsonKey)
	if err != nil {
		log.Warnf("Failed to extract signed part of collateral element: %v", err)
		return ar.VerifySignature
	}

	digest := sha256.Sum256(tbs)

	sig, err := hex.DecodeString(signature)
	if err != nil {
		log.Warnf("failed to extract signature: %v", err)
		return ar.Parse
	}

	log.Tracef("Extracting %v public key", cert.PublicKeyAlgorithm.String())
	pubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		log.Warnf("failed to extract public key from certificate")
		return ar.ParseCert
	}

	// Get signature
	r := new(big.Int)
	s := new(big.Int)
	r.SetBytes(sig[:32])
	s.SetBytes(sig[32:])

	// Verify signature
	ok = ecdsa.Verify(pubKey, digest[:], r, s)
	if !ok {
		log.Warnf("Failed to verify %v ECDSA signature", tbsJsonKey)
		return ar.VerifySignature
	}
	log.Debugf("Successfully verified %v signature", tbsJsonKey)

	return ar.NotSpecified
}

func extractTbsArea(elem []byte, key string) ([]byte, error) {

	if len(elem) == 0 {
		return nil, fmt.Errorf("internal error: element %v is nil", key)
	}

	var rawMsg map[string]json.RawMessage
	if err := json.Unmarshal(elem, &rawMsg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal %v: %w", key, err)
	}
	tbs, ok := rawMsg[key]
	if !ok {
		return nil, fmt.Errorf("failed to extract TBS property for key %v from raw element", key)
	}

	return tbs, nil
}

// ValidateTcbInfo verifies the TCB info and appraises the platform TCB level. For TDX, tdxBody
// must be the quote body, which additionally appraises the TDX module. For SGX, tdxBody is nil
func ValidateTcbInfo(tcbInfo *pcs.TdxTcbInfo, tcbInfoBodyRaw []byte,
	signingCert, caCert *x509.Certificate,
	sgxExtensions SGXExtensionsValue, tdxBody *TdxReportBody,
	acceptedTcbStatuses []string,
) ar.TcbInfoResult {

	result := ar.TcbInfoResult{}

	if tcbInfo == nil {
		result.Summary.Fail(ar.Internal, errors.New("internal error: TCB info is nil"))
		return result
	}
	if signingCert == nil {
		result.Summary.Fail(ar.Internal, errors.New("internal error: TCB key certificate is nil"))
		return result
	}

	errCode := verifyCollateralElem(tcbInfoBodyRaw, tcbInfo.Signature, CN_TCB_SIGNING, TCB_INFO_JSON_KEY, signingCert, caCert)
	if errCode != ar.NotSpecified {
		result.Summary.Fail(errCode)
		return result
	}

	// Verify version
	result.Version = ar.Result{
		Status:   ar.StatusFromBool(tcbInfo.TcbInfo.Version == TCB_INFO_VERSION),
		Got:      fmt.Sprintf("%v", tcbInfo.TcbInfo.Version),
		Expected: fmt.Sprintf("%v", TCB_INFO_VERSION),
	}

	// Verify ID
	result.Id = ar.Result{
		Status:   ar.StatusFromBool(tcbInfo.TcbInfo.ID == TCB_INFO_ID),
		Got:      tcbInfo.TcbInfo.ID,
		Expected: TCB_INFO_ID,
	}

	// Verify expiration
	if now().After(tcbInfo.TcbInfo.NextUpdate) {
		result.Summary.Fail(ar.TcbInfoExpired, fmt.Errorf("TCB info has expired since %v",
			tcbInfo.TcbInfo.NextUpdate))
		return result
	}
	log.Tracef("Successfully verified expiration status (next update due: %v)", tcbInfo.TcbInfo.NextUpdate)

	tcbInfoFmspc, err := hex.DecodeString(tcbInfo.TcbInfo.Fmspc)
	if err != nil {
		result.Summary.Fail(ar.Parse, fmt.Errorf("failed to decode TCB info FMSPC: %w", err))
		return result
	}
	if !bytes.Equal(tcbInfoFmspc, sgxExtensions.Fmspc.Value) {
		result.Summary.Fail(ar.SgxFmpcMismatch, fmt.Errorf(
			"FMSPC value from TCB info (%v) and FMSPC value from SGX extensions in PCK cert (%v) do not match",
			tcbInfo.TcbInfo.Fmspc, hex.EncodeToString(sgxExtensions.Fmspc.Value)))
		return result

	}
	log.Tracef("Successfully verified TCB info FMSPC (%v)", tcbInfo.TcbInfo.Fmspc)

	tcbInfoPceId, err := hex.DecodeString(tcbInfo.TcbInfo.PceID)
	if err != nil {
		result.Summary.Fail(ar.Parse, fmt.Errorf("failed to decode TCB info PCE ID: %w", err))
		return result
	}

	if !bytes.Equal(tcbInfoPceId, sgxExtensions.PceId.Value) {
		result.Summary.Fail(ar.SgxPceidMismatch, fmt.Errorf(
			"PCE ID value from TCB info (%v) and PCE ID value from SGX extensions in PCK cert (%x) do not match",
			tcbInfo.TcbInfo.PceID, sgxExtensions.PceId.Value))
		return result
	}
	log.Tracef("Successfully verified TCB info PCE ID (%v)", tcbInfo.TcbInfo.PceID)

	// TDX modules with major version > 0 are appraised via their module identity, their SVNs
	// (TEE TCB SVN index 0 and 1) are then excluded from the platform TCB level comparison
	tdxCompStart := 0
	if tdxBody != nil {
		var errCode ar.ErrorCode
		result.TdxModule, errCode = validateTdxModule(&tcbInfo.TcbInfo, tdxBody, acceptedTcbStatuses)
		if errCode != ar.NotSpecified {
			result.Summary.Fail(errCode)
			return result
		}
		if tdxBody.TeeTcbSvn[1] > 0 {
			tdxCompStart = 2
		}
	}

	// Select the first (highest) TCB level the platform SVNs are higher or equal to:
	// https://api.portal.trustedservices.intel.com/content/documentation.html
	log.Tracef("Checking %v TCB info levels", len(tcbInfo.TcbInfo.TcbLevels))
	var tcbLevel *pcs.TcbLevel
	for i := range tcbInfo.TcbInfo.TcbLevels {
		level := &tcbInfo.TcbInfo.TcbLevels[i]

		log.Tracef("Comparing against TCB level date %v, status %v", level.TcbDate, level.TcbStatus)

		// Compare SGX TCB Comp SVNs from PCK Certificate with TCB Level
		sgxCompResult, sgxOk := compareSgxTcbCompSvns(sgxExtensions, level.Tcb.SgxTcbcomponents)

		// Compare PCESVN value
		pceSvnOk := sgxExtensions.Tcb.Value.PceSvn.Value >= int(level.Tcb.Pcesvn)
		pceSvnResult := ar.Result{
			Status:   ar.StatusFromBool(pceSvnOk),
			Expected: fmt.Sprintf("%v", level.Tcb.Pcesvn),
			Got:      fmt.Sprintf("%v", sgxExtensions.Tcb.Value.PceSvn.Value),
		}

		// Only TDX: Compare TEE TCB SVNs from TDX Report with TCB Level
		var tdxCompResult []ar.Result
		tdxOk := true
		if tdxBody != nil {
			tdxCompResult, tdxOk = compareTeeTcbSvns(tdxBody.TeeTcbSvn, level.Tcb.TdxTcbcomponents,
				tdxCompStart)
		}

		result.TcbLevel = ar.TcbLevelResult{
			Date:          level.TcbDate,
			Status:        string(level.TcbStatus),
			SgxComponents: sgxCompResult,
			PceSvn:        pceSvnResult,
			TdxComponents: tdxCompResult,
		}

		if sgxOk && pceSvnOk && tdxOk {
			tcbLevel = level
			break
		}
		log.Tracef("\tPlatform SVNs lower than TCB level (SGX: %v, PCE: %v, TDX: %v)",
			sgxOk, pceSvnOk, tdxOk)
	}
	if tcbLevel == nil {
		result.Summary.Fail(ar.TcbLevelUnsupported, fmt.Errorf(
			"no matching TCB level among %v TCB levels", len(tcbInfo.TcbInfo.TcbLevels)))
		return result
	}
	log.Debugf("Matched TCB level date %v, status %v", tcbLevel.TcbDate, tcbLevel.TcbStatus)

	if !statusAccepted(tcbLevel.TcbStatus, acceptedTcbStatuses) {
		result.Summary.Fail(ar.TcbStatusNotAccepted, fmt.Errorf(
			"TCB level status %v not accepted (accepted: %v)", tcbLevel.TcbStatus, acceptedTcbStatuses))
		return result
	}

	log.Debugf("Successfully validated TCB info")

	result.Summary.Status = ar.StatusSuccess

	return result
}

// validateTdxModule verifies MRSIGNERSEAM and SEAM attributes of the quote against the TDX module
// identity of the TCB info. For TDX modules with major version > 0, it additionally appraises the
// TCB level of the module identity selected by the major version (TEE TCB SVN index 1) based on
// the module SVN (TEE TCB SVN index 0)
func validateTdxModule(tcbInfo *pcs.TcbInfo, body *TdxReportBody, acceptedTcbStatuses []string,
) (*ar.TdxModuleResult, ar.ErrorCode) {

	result := &ar.TdxModuleResult{}
	moduleSvn := body.TeeTcbSvn[0]
	majorVersion := body.TeeTcbSvn[1]

	mrsigner := tcbInfo.TdxModule.Mrsigner.Bytes
	attributes := tcbInfo.TdxModule.Attributes.Bytes
	attributesMask := tcbInfo.TdxModule.AttributesMask.Bytes

	var identity *pcs.TdxModuleIdentity
	if majorVersion > 0 {
		result.Id = fmt.Sprintf("TDX_%02X", majorVersion)
		for i := range tcbInfo.TdxModuleIdentities {
			if tcbInfo.TdxModuleIdentities[i].ID == result.Id {
				identity = &tcbInfo.TdxModuleIdentities[i]
				break
			}
		}
		if identity == nil {
			result.Summary.Fail(ar.TdxModuleMismatch, fmt.Errorf(
				"TCB info does not contain TDX module identity %v", result.Id))
			return result, ar.TdxModuleMismatch
		}
		mrsigner = identity.Mrsigner.Bytes
		attributes = identity.Attributes.Bytes
		attributesMask = identity.AttributesMask.Bytes
	}

	result.MrSigner = ar.Result{
		Status:   ar.StatusFromBool(bytes.Equal(mrsigner, body.MrSignerSeam[:])),
		Got:      hex.EncodeToString(body.MrSignerSeam[:]),
		Expected: hex.EncodeToString(mrsigner),
	}

	result.Attributes = ar.Result{
		Status:   ar.StatusFail,
		Got:      hex.EncodeToString(body.SeamAttributes[:]),
		Expected: hex.EncodeToString(attributes),
		Details:  fmt.Sprintf("mask %v", hex.EncodeToString(attributesMask)),
	}
	if len(attributes) == len(body.SeamAttributes) && len(attributesMask) == len(body.SeamAttributes) {
		attrOk := true
		for i := range body.SeamAttributes {
			if body.SeamAttributes[i]&attributesMask[i] != attributes[i] {
				attrOk = false
				break
			}
		}
		result.Attributes.Status = ar.StatusFromBool(attrOk)
	}

	if result.MrSigner.Status != ar.StatusSuccess || result.Attributes.Status != ar.StatusSuccess {
		result.Summary.Fail(ar.TdxModuleMismatch, fmt.Errorf(
			"TDX module MRSIGNERSEAM or SEAM attributes do not match TCB info"))
		return result, ar.TdxModuleMismatch
	}

	// TDX 1.0 modules (major version 0) do not have a module identity
	if identity == nil {
		result.Summary.Status = ar.StatusSuccess
		return result, ar.NotSpecified
	}

	// Select the first (highest) module TCB level the module SVN is higher or equal to
	result.IsvSvn = ar.Result{
		Status: ar.StatusFail,
		Got:    fmt.Sprintf("%v", moduleSvn),
	}
	var tcbLevel *pcs.TcbLevel
	for i := range identity.TcbLevels {
		if uint32(moduleSvn) >= identity.TcbLevels[i].Tcb.Isvsvn {
			tcbLevel = &identity.TcbLevels[i]
			break
		}
	}
	if tcbLevel == nil {
		result.Summary.Fail(ar.TcbLevelUnsupported, fmt.Errorf(
			"no matching TCB level for TDX module %v SVN %v", result.Id, moduleSvn))
		return result, ar.TcbLevelUnsupported
	}
	result.IsvSvn.Status = ar.StatusSuccess
	result.IsvSvn.Expected = fmt.Sprintf("%v", tcbLevel.Tcb.Isvsvn)
	result.Status = string(tcbLevel.TcbStatus)
	result.Date = tcbLevel.TcbDate
	log.Debugf("Matched TDX module %v TCB level date %v, status %v", result.Id, tcbLevel.TcbDate,
		tcbLevel.TcbStatus)

	if !statusAccepted(tcbLevel.TcbStatus, acceptedTcbStatuses) {
		result.Summary.Fail(ar.TcbStatusNotAccepted, fmt.Errorf(
			"TDX module %v TCB level status %v not accepted (accepted: %v)", result.Id,
			tcbLevel.TcbStatus, acceptedTcbStatuses))
		return result, ar.TcbStatusNotAccepted
	}

	result.Summary.Status = ar.StatusSuccess

	return result, ar.NotSpecified
}

// verify QE Identity and compare the values to the QE (SGX/TDX)
func ValidateQEIdentity(qeReportBody *EnclaveReportBody, qeIdentity *pcs.QeIdentity,
	qeIdentityBodyRaw []byte, signingCert, caCert *x509.Certificate,
	teeType ar.IntelQuoteType,
) ar.QeReportResult {

	if qeIdentity == nil {
		result := ar.QeReportResult{}
		result.Summary.Fail(ar.Internal, fmt.Errorf("internal error: QE identity is nil"))
		return result
	}
	if signingCert == nil {
		result := ar.QeReportResult{}
		result.Summary.Fail(ar.Internal, fmt.Errorf("internal error: TCB key certificate is nil"))
		return result
	}

	errCode := verifyCollateralElem(qeIdentityBodyRaw, qeIdentity.Signature, CN_TCB_SIGNING, QE_IDENTITY_JSON_KEY,
		signingCert, caCert)
	if errCode != ar.NotSpecified {
		result := ar.QeReportResult{}
		result.Summary.Fail(errCode)
		return result
	}

	return validateQEIdentityProperties(qeReportBody, qeIdentity, teeType)
}

func validateQEIdentityProperties(qeReportBody *EnclaveReportBody, qeIdentity *pcs.QeIdentity, teeType ar.IntelQuoteType) ar.QeReportResult {

	result := ar.QeReportResult{
		Summary: ar.Result{
			Status: ar.StatusSuccess,
		},
	}

	if qeReportBody == nil {
		result.Summary.Fail(ar.Internal, fmt.Errorf("internal error: QE report body is nil"))
		return result
	}
	if qeIdentity == nil {
		result.Summary.Fail(ar.Internal, fmt.Errorf("internal error: QE identity is nil"))
		return result
	}

	switch teeType {

	case ar.TDX_QUOTE_TYPE:
		if qeIdentity.EnclaveIdentity.Version == 2 {
			if qeIdentity.EnclaveIdentity.ID != QE_ID {
				result.Summary.Fail(ar.VerifyQEIdentityErr,
					fmt.Errorf("enclave Identity ID (%v) is not generated for TDX (%v)",
						qeIdentity.EnclaveIdentity.ID, QE_ID))
				return result
			}
		} else {
			result.Summary.Fail(ar.VerifyQEIdentityErr, fmt.Errorf("unsupported quote type %v", teeType))
			return result
		}

	case ar.SGX_QUOTE_TYPE:
		if qeIdentity.EnclaveIdentity.ID != QE {
			result.Summary.Fail(ar.VerifyQEIdentityErr,
				fmt.Errorf("enclave Identity ID (%v) is not generated for SGX (%v)",
					qeIdentity.EnclaveIdentity.ID, QE))
			return result
		}

	default:
		result.Summary.Fail(ar.VerifyQEIdentityErr, fmt.Errorf("unknown quote type %v", teeType))
		return result
	}

	if now().After(qeIdentity.EnclaveIdentity.NextUpdate) {
		result.Summary.Fail(ar.VerifyQEIdentityErr,
			fmt.Errorf("qeIdentity has expired since: %v", qeIdentity.EnclaveIdentity.NextUpdate))
	}

	// Check MRSIGNER
	result.MrSigner = ar.Result{
		Expected: hex.EncodeToString(qeIdentity.EnclaveIdentity.Mrsigner.Bytes),
		Got:      hex.EncodeToString(qeReportBody.MRSIGNER[:]),
	}
	if !bytes.Equal(qeIdentity.EnclaveIdentity.Mrsigner.Bytes, qeReportBody.MRSIGNER[:]) {
		log.Warnf("MRSIGNER mismatch. Expected: %v, Got: %v",
			hex.EncodeToString(qeIdentity.EnclaveIdentity.Mrsigner.Bytes),
			hex.EncodeToString(qeReportBody.MRSIGNER[:]))
		result.Summary.Status = ar.StatusFail
		result.MrSigner.Status = ar.StatusFail

	} else {
		log.Tracef("MRSIGNER matches collateral (%v)", hex.EncodeToString(qeReportBody.MRSIGNER[:]))
		result.MrSigner.Status = ar.StatusSuccess
	}

	// Check ISVPRODID
	result.IsvProdId = ar.Result{
		Expected: strconv.FormatUint(uint64(qeIdentity.EnclaveIdentity.IsvProdID), 10),
		Got:      strconv.FormatUint(uint64(qeReportBody.ISVProdID), 10),
	}
	if qeReportBody.ISVProdID != uint16(qeIdentity.EnclaveIdentity.IsvProdID) {
		log.Warnf("IsvProdId mismatch. Expected: %v, Got: %v", qeIdentity.EnclaveIdentity.IsvProdID, qeReportBody.ISVProdID)
		result.Summary.Status = ar.StatusFail
		result.IsvProdId.Status = ar.StatusFail
	} else {
		result.IsvProdId.Status = ar.StatusSuccess
	}

	// Check MISCSELECT
	miscselectMask := binary.LittleEndian.Uint32(qeIdentity.EnclaveIdentity.MiscselectMask.Bytes)
	refMiscSelect := binary.LittleEndian.Uint32(qeIdentity.EnclaveIdentity.Miscselect.Bytes)
	reportMiscSelect := qeReportBody.MISCSELECT & miscselectMask
	result.MiscSelect = ar.Result{
		Expected: strconv.FormatUint(uint64(refMiscSelect), 10),
		Got:      strconv.FormatUint(uint64(reportMiscSelect), 10),
	}
	if refMiscSelect != reportMiscSelect {
		log.Warnf("miscSelect value from QEIdentity: 0x%x does not match miscSelect value from QE Report: 0x%x",
			refMiscSelect, reportMiscSelect)
		result.Summary.Status = ar.StatusFail
		result.MiscSelect.Status = ar.StatusFail
	} else {
		result.MiscSelect.Status = ar.StatusSuccess
	}

	// Check attributes
	attributes_quote := qeReportBody.Attributes
	attributes_mask := qeIdentity.EnclaveIdentity.AttributesMask
	if len(attributes_mask.Bytes) == len(attributes_quote) {
		for i := range attributes_quote {
			attributes_quote[i] &= attributes_mask.Bytes[i]
		}
	}
	result.Attributes = ar.Result{
		Expected: hex.EncodeToString(qeIdentity.EnclaveIdentity.Attributes.Bytes),
		Got:      hex.EncodeToString(attributes_quote[:]),
	}
	if !bytes.Equal([]byte(qeIdentity.EnclaveIdentity.Attributes.Bytes), attributes_quote[:]) {
		log.Warnf("attributes mismatch. Expected: %v, Got: %v",
			hex.EncodeToString(qeIdentity.EnclaveIdentity.Attributes.Bytes),
			hex.EncodeToString(attributes_quote[:]))
		result.Summary.Status = ar.StatusFail
		result.Attributes.Status = ar.StatusFail
	} else {
		result.Attributes.Status = ar.StatusSuccess
	}

	tcbStatus, tcbDate, err := getTcbStatusAndDateQE(qeIdentity, qeReportBody)
	if err != nil {
		result.Summary.Fail(ar.VerifyQEIdentityErr, err)
		result.TcbLevelStatus = "Unknown"
		result.TcbLevelDate = "Unknown"
	}
	log.Debugf("TcbStatus for Enclave Identity TCB Level (ISVSVN: %v): %q",
		qeReportBody.ISVSVN, tcbStatus)

	switch tcbStatus {
	case pcs.TcbComponentStatusRevoked:
		result.TcbLevelStatus = string(tcbStatus)
		result.TcbLevelDate = tcbDate
		result.Summary.Fail(ar.VerifyQEIdentityErr, fmt.Errorf("TCB status: %q", tcbStatus))
	default:
		result.TcbLevelStatus = string(tcbStatus)
		result.TcbLevelDate = tcbDate
	}

	return result
}

// helper function for verifyTcbInfo
func compareSgxTcbCompSvns(sgxExtensions SGXExtensionsValue, sgxTcbComps []pcs.TcbComponent) ([]ar.Result, bool) {
	if len(sgxTcbComps) != 16 {
		log.Warnf("\tUnexpected SGX TCB components length %v", len(sgxTcbComps))
		return nil, false
	}
	// Compare all of the SGX TCB Comp SVNs retrieved from the SGX PCK Certificate (from 01 to 16)
	// with the corresponding values of SVNs in sgxtcbcomponents array of TCB Level.
	ok := true
	results := make([]ar.Result, 16)
	for i := 0; i < 16; i++ {
		tcbFromCert := getTCBCompByIndex(sgxExtensions.Tcb, i+1)
		results[i] = ar.Result{
			Status:   ar.StatusSuccess,
			Got:      fmt.Sprintf("%v", tcbFromCert.Value),
			Expected: fmt.Sprintf("%v", sgxTcbComps[i].Svn),
		}
		if sgxTcbComps[i].Category != "" {
			results[i].Details = fmt.Sprintf("%v: %v", sgxTcbComps[i].Category, sgxTcbComps[i].Type)
		}
		if byte(tcbFromCert.Value) < sgxTcbComps[i].Svn {
			log.Tracef("\tComp_%02v PCK cert SVN %v lower than TCB info SVN %v (Category: %q, Type: %q)",
				i+1, tcbFromCert.Value, sgxTcbComps[i].Svn,
				sgxTcbComps[i].Category, sgxTcbComps[i].Type)
			ok = false
			results[i].Status = ar.StatusFail
		}
	}
	return results, ok
}

// helper function for verifyTcbInfo
// The first start components are skipped, as they are appraised via the TDX module identity
func compareTeeTcbSvns(teeTcbSvn [16]byte, tdxTcbComps []pcs.TcbComponent, start int) ([]ar.Result, bool) {
	if len(tdxTcbComps) != 16 {
		log.Warnf("\tUnexpected TDX TCB components length %v", len(tdxTcbComps))
		return nil, false
	}
	// Compare the SVNs in TEE TCB SVN array retrieved from TD Report in Quote (from index start to 15)
	// with the corresponding values of SVNs in tdxtcbcomponents array of TCB Level
	ok := true
	results := make([]ar.Result, 16)
	for i := 0; i < 16; i++ {
		results[i] = ar.Result{
			Status:   ar.StatusSuccess,
			Got:      fmt.Sprintf("%v", teeTcbSvn[i]),
			Expected: fmt.Sprintf("%v", tdxTcbComps[i].Svn),
		}
		if tdxTcbComps[i].Category != "" {
			results[i].Details = fmt.Sprintf("%v: %v", tdxTcbComps[i].Category, tdxTcbComps[i].Type)
		}
		if i < start {
			results[i].Expected = ""
			results[i].Details = "appraised via TDX module identity"
			continue
		}
		if teeTcbSvn[i] < tdxTcbComps[i].Svn {
			log.Tracef("\tQuote TEE TCB SVN ID %v (%v) lower than expected TCB info SVN (%v)",
				i, teeTcbSvn[i], tdxTcbComps[i].Svn)
			ok = false
			results[i].Status = ar.StatusFail
		}
	}
	return results, ok
}

func getTcbStatusAndDateQE(qeIdentity *pcs.QeIdentity, body *EnclaveReportBody) (pcs.TcbComponentStatus, string, error) {
	for i := len(qeIdentity.EnclaveIdentity.TcbLevels) - 1; i >= 0; i-- {
		tcbLevel := qeIdentity.EnclaveIdentity.TcbLevels[i]
		if uint16(tcbLevel.Tcb.Isvsvn) <= body.ISVSVN {
			return tcbLevel.TcbStatus, tcbLevel.TcbDate, nil
		}
	}
	return "", "", fmt.Errorf("failed to get TCB status and data QE")
}

// Verifies a given SGX certificate chain, fetches CRLs and checks if the certs are outdated
func VerifyPckCertChain(quoteCerts SgxCertificates, pckCrl, rootCrl *x509.RevocationList) ([][]*x509.Certificate, ar.ErrorCode) {

	// Check PCK certificate
	if err := internal.CheckCert(quoteCerts.PCKCert, CN_PCK_CERT, x509.ECDSAWithSHA256); err != nil {
		log.Warnf("Failed to check PCK cert: %v", err)
		return nil, ar.VerifyPCKChain
	}

	// Check intermediate CA certificate (accept both platform CA and processor CA from PCK Cert issuer)
	if err := internal.CheckCert(quoteCerts.IntermediateCert, quoteCerts.PCKCert.Issuer.CommonName, x509.ECDSAWithSHA256); err != nil {
		log.Warnf("Failed to check intermediate CA cert: %v", err)
		return nil, ar.VerifyPCKChain
	}

	// Check Intel SGX root CA certificate
	if err := internal.CheckCert(quoteCerts.RootCACert, CN_ROOT_CERT, x509.ECDSAWithSHA256); err != nil {
		log.Warnf("Failed to check root CA cert: %v", err)
		return nil, ar.VerifyPCKChain
	}

	// verify PCK certificate chain
	x509CertChains, err := internal.VerifyCertChain(
		[]*x509.Certificate{quoteCerts.PCKCert, quoteCerts.IntermediateCert},
		[]*x509.Certificate{quoteCerts.RootCACert},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageAny}, now())
	if err != nil {
		log.Warnf("Failed to verify pck certificate chain: %v", err)
		return nil, ar.VerifyPCKChain
	}
	log.Debugf("Successfully verified PCK certificate chain")

	// Verify PCK CRL against intermediate certificate and check PCK cert against CRL
	err = checkRevocation(pckCrl, quoteCerts.PCKCert, quoteCerts.IntermediateCert)
	if err != nil {
		log.Warnf("CRL check of PCK Cert failed: %v", err)
		return nil, ar.CRLCheckPCK
	}
	log.Debugf("Successfully checked PCK revocation list")

	// Verify Root CRL against root CA certificate and check intermediate cert against CRL
	err = checkRevocation(rootCrl, quoteCerts.IntermediateCert, quoteCerts.RootCACert)
	if err != nil {
		log.Warnf("CRL check of root CA cert failed: %v", err)
		return nil, ar.CRLCheckRoot
	}
	log.Tracef("Successfully checked root CA revocation list")

	return x509CertChains, ar.NotSpecified
}

func verifyQuoteVersion(quoteVersion, expectedVersion uint16) ar.Result {
	if quoteVersion != expectedVersion {
		log.Warnf("Quote version mismatch: Report = %v, supplied = %v", quoteVersion, expectedVersion)
		return ar.Result{
			Status:   ar.StatusFail,
			Expected: strconv.FormatUint(uint64(expectedVersion), 10),
			Got:      strconv.FormatUint(uint64(quoteVersion), 10),
		}
	}
	log.Tracef("Quote version %v matches expected version", quoteVersion)
	return ar.Result{Status: ar.StatusSuccess}
}

func verifyRootCas(quoteCerts *SgxCertificates, collateral *IntelCollateral, fingerprints []string) ar.ErrorCode {

	if quoteCerts == nil {
		log.Warnf("internal error: quote certs nil")
		return ar.Internal
	}
	if collateral == nil {
		log.Warnf("internal error: collateral is nil")
		return ar.Internal
	}

	// Decode fingerprints
	refFingerprints := make([][]byte, 0, len(fingerprints))
	for _, fingerprint := range fingerprints {
		fp, err := hex.DecodeString(fingerprint)
		if err != nil {
			log.Warnf("Failed to decode CA fingerprint %v: %v", fingerprint, err)
			return ar.ParseCAFingerprint
		}
		refFingerprints = append(refFingerprints, fp)
	}

	log.Tracef("Verify root CAs against %v trusted fingerprints", len(refFingerprints))

	for _, ca := range []struct {
		name string
		cert *x509.Certificate
	}{
		{"PCK CA", quoteCerts.RootCACert},
		{"TCB info CA", collateral.TcbInfoRootCert},
		{"QE identity CA", collateral.QeIdentityRootCert},
		{"PCK CRL CA", collateral.PckCrlRootCert},
	} {
		if !matchFingerprint(ca.name, ca.cert, refFingerprints) {
			return ar.CaFingerprint
		}
	}
	log.Debugf("Successfully verified Intel root CA fingerprints")

	return ar.NotSpecified
}

// matchFingerprint checks whether the SHA256 fingerprint of the certificate matches one of
// the reference fingerprints
func matchFingerprint(name string, cert *x509.Certificate, refFingerprints [][]byte) bool {
	fp := sha256.Sum256(cert.Raw)
	for _, ref := range refFingerprints {
		if bytes.Equal(ref, fp[:]) {
			log.Tracef("Found matching %v fingerprint %x", name, ref)
			return true
		}
		log.Tracef("%v fingerprint %x does not match reference fingerprint %x", name, fp, ref)
	}
	log.Warnf("Failed to find matching fingerprint for %v (%x)", name, fp)
	return false
}

func statusAccepted(status pcs.TcbComponentStatus, list []string) bool {

	var l []string
	if len(list) == 0 {
		// Status UpToDate is always accepted
		l = []string{string(pcs.TcbComponentStatusUpToDate)}
	} else {
		l = list
	}

	for _, s := range l {
		if strings.EqualFold(s, string(status)) {
			log.Tracef("\tAccepted TCB info status %v (accepted statuses: %v)",
				status, strings.Join(l, ","))
			return true
		}
	}
	log.Tracef("\tDeclined TCB info status %v (accepted statuses: %v)",
		status, strings.Join(l, ","))
	return false
}

// checkRevocation first validates the provided certificate revocation list against a CA and then
// checks if the provided certificate was revoked
func checkRevocation(crl *x509.RevocationList, cert *x509.Certificate, ca *x509.Certificate) error {

	if cert == nil || crl == nil {
		return fmt.Errorf("certificate or revocation null pointer exception")
	}

	if crl.Issuer.String() != ca.Subject.String() {
		return fmt.Errorf("CRL issuer name %v does not match CA subject name %v",
			crl.Issuer.String(), ca.Subject.String())
	}
	log.Tracef("CRL issuer name %v matches expected name", crl.Issuer.String())

	// Check CRL signature
	err := crl.CheckSignatureFrom(ca)
	if err != nil {
		return fmt.Errorf("CRL signature is invalid: %v", err)
	}

	// Check if CRL is up to date
	if now().After(crl.NextUpdate) {
		return fmt.Errorf("CRL has expired since: %v", crl.NextUpdate)
	}

	if !bytes.Equal(crl.RawIssuer, cert.RawIssuer) {
		return fmt.Errorf("CRL RawIssuer is invalid. got: %v, expected: %v ", crl.RawIssuer, cert.RawIssuer)
	}

	// Check if certificate has been revoked
	for _, revokedCert := range crl.RevokedCertificateEntries {
		if cert.SerialNumber.Cmp(revokedCert.SerialNumber) == 0 {
			return fmt.Errorf("certificate has been revoked since: %v", revokedCert.RevocationTime)
		}
	}

	return nil
}
