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

package attestationreport

import (
	"crypto"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/Fraunhofer-AISEC/cmc/internal"
	oci "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/sirupsen/logrus"
)

// The attestation report version
const (
	reportVersion = "3.8.0"
)

func GetReportVersion() string {
	return reportVersion
}

var log = logrus.WithField("service", "ar")

// Attestation Report type fields
const (
	// Attestation Report type field
	TYPE_ATTESTATION_REPORT = "Attestation Report"
	TYPE_ATTESTATION_RESULT = "Attestation Result"

	// Encoding type fields
	TYPE_ENCODING_B64  = "b64"
	TYPE_ENCODING_JCS  = "jcs"
	TYPE_ENCODING_CBOR = "cbor"

	// Evidence type fields
	TYPE_EVIDENCE_NVIDIA    = "NVIDIA Evidence"
	TYPE_EVIDENCE_SNP       = "SNP Evidence"
	TYPE_EVIDENCE_SW        = "SW Evidence"
	TYPE_EVIDENCE_SGX       = "SGX Evidence"
	TYPE_EVIDENCE_TDX       = "TDX Evidence"
	TYPE_EVIDENCE_TPM       = "TPM Evidence"
	TYPE_EVIDENCE_IAS       = "IAS Evidence"
	TYPE_EVIDENCE_AZURE_SNP = "azure SNP Evidence"
	TYPE_EVIDENCE_AZURE_TDX = "azure TDX Evidence"
	TYPE_EVIDENCE_AZURE_TPM = "azure vTPM Evidence"
	TYPE_EVIDENCE_SWIMA     = "SWIMA Evidence"

	// Measurement result type fields
	TYPE_RESULT_TPM    = "TPM Result"
	TYPE_RESULT_SNP    = "SNP Result"
	TYPE_RESULT_TDX    = "TDX Result"
	TYPE_RESULT_SGX    = "SGX Result"
	TYPE_RESULT_IAT    = "IAT Result"
	TYPE_RESULT_SW     = "SW Result"
	TYPE_RESULT_IMA    = "IMA Result"
	TYPE_RESULT_NVIDIA = "NVIDIA Result"

	// Artifact type fields
	TYPE_PCR_SUMMARY       = "PCR Summary"
	TYPE_PCR_EVENTLOG      = "PCR Eventlog"
	TYPE_TDX_COLLATERAL    = "TDX Collateral"
	TYPE_SGX_COLLATERAL    = "SGX Collateral"
	TYPE_NVIDIA_COLLATERAL = "NVIDIA Collateral"
	TYPE_SW_EVENTLOG       = "SW Eventlog"
	TYPE_CC_EVENTLOG       = "CC Eventlog"

	// Component name fields
	NAME_PCR_INIT_VALUE = "TPM_PCR_INIT_VALUE"

	// Reference metadata type fields
	TYPE_CONTEXT              = "Context"
	TYPE_MANIFEST             = "Manifest"
	TYPE_IMAGE_DESCRIPTION    = "Image Description"
	TYPE_MANIFEST_DESCRIPTION = "Manifest Description"
	TYPE_COMPANY_DESCRIPTION  = "Company Description"
	TYPE_OMSP_RESPONSE        = "OMSP Response"

	// CycloneDX component type values
	TYPE_FIRMWARE = "firmware"
	TYPE_OS       = "operating-system"
	TYPE_PLATFORM = "platform"
	TYPE_APP      = "application"
	TYPE_DATA     = "data"

	// CMC property names
	PROPERTY_TRUST_ANCHOR = "cmc.ta"
	PROPERTY_INDEX        = "cmc.index"

	// Trust anchor property values
	TRUST_ANCHOR_TPM    = "TPM"
	TRUST_ANCHOR_TDX    = "TDX"
	TRUST_ANCHOR_SNP    = "SNP"
	TRUST_ANCHOR_SGX    = "SGX"
	TRUST_ANCHOR_IAS    = "IAS"
	TRUST_ANCHOR_SW     = "SW"
	TRUST_ANCHOR_SWIMA  = "SWIMA"
	TRUST_ANCHOR_NVIDIA = "NVIDIA"
)

// AttestationReport represents the self-contained attestation report comprising evidences,
// collateral, and signed reference metadata
type AttestationReport struct {
	Version   string     `json:"version" cbor:"0,keyasint"`
	Type      string     `json:"type" cbor:"1,keyasint"`
	Name      string     `json:"name,omitempty" cbor:"2,keyasint,omitempty"`
	Encoding  string     `json:"encoding" cbor:"3,keyasint"`
	Evidences []Evidence `json:"evidences" cbor:"4,keyasint"`
	Context   Context    `json:"-" cbor:"5,keyasint"`

	// Required for integrity
	encodedContext []byte
}

// Evidence contains the hardware trust anchor binary evidence, e.g., the TDX quote or AMD SEV-SNP
// attestation report. Matched to Collateral via the Type property
type Evidence struct {
	Type      string `json:"type" cbor:"0,keyasint"`
	Data      []byte `json:"evidence" cbor:"1,keyasint"`
	AddData   []byte `json:"addData,omitempty" cbor:"2,keyasint,omitempty"`
	Signature []byte `json:"signature,omitempty" cbor:"3,keyasint,omitempty"`
}

// Context contains all data required to interpret the evidence. This comprises evidence
// collateral, e.g., TPM event logs, metadata, e.g. manifests with reference hashes, CA
// certificates, as well as optional prover-asserted claims. The context is hashed into the
// hardware evidence nonce
type Context struct {
	Type       string            `json:"type" cbor:"0,keyasint"`
	Alg        string            `json:"alg" cbor:"1,keyasint"`                          // Hash algorithm for metadata digests and integrity
	Nonce      []byte            `json:"nonce" cbor:"2,keyasint"`                        // User supplied nonce
	Collateral []Collateral      `json:"collateral" cbor:"3,keyasint"`                   // Metadata required for interpreting evidences, must match Evidence.Type
	Digests    []string          `json:"digests" cbor:"4,keyasint"`                      // Manifest Digests with hash alg "hash"
	Metadata   map[string][]byte `json:"metadata,omitempty" cbor:"5,keyasint,omitempty"` // Metadata (not cached)
	Certs      map[string][]byte `json:"certs,omitempty" cbor:"6,keyasint,omitempty"`    // DER encoded certs for verifying metadata (JWS: x5t/kid)
	Claims     map[string][]byte `json:"claims,omitempty" cbor:"7,keyasint,omitempty"`   // Prover-asserted key/value claims
}

// Collateral contains the event logs and hardware trust anchor CA certificates required
// to interpret the evidence. Matched to Evidence via the Type property
type Collateral struct {
	Type      string     `json:"type" cbor:"0,keyasint"`
	Certs     [][]byte   `json:"certs,omitempty" cbor:"1,keyasint,omitempty"`
	Key       []byte     `json:"key,omitempty" cbor:"2,keyasint,omitempty"`
	Artifacts []Artifact `json:"artifacts,omitempty" cbor:"3,keyasint,omitempty"`
}

// Metadata represents attestation report reference descriptions and manifests containing
// the reference hashes. This structure already holds the unpacked and validated item.
// The embedded structs are flattened into a single CBOR map, so their keyasint keys must not
// overlap:
//
//	MetaInfo         :  0 - 9
//	Manifest         : 10 - 39
//	ImageDescription : 40 - 49
//	OmspResponse     : 50 - 59
type Metadata struct {
	MetaInfo
	Manifest
	ImageDescription
	OmspResponse
}

// MetaInfo is a helper struct for generic info
// present in most metadata objects
type MetaInfo struct {
	Type        string    `json:"type" cbor:"0,keyasint"`
	Name        string    `json:"name,omitempty" cbor:"1,keyasint,omitempty"`
	Version     string    `json:"version,omitempty" cbor:"2,keyasint,omitempty"`
	Validity    *Validity `json:"validity,omitempty" cbor:"3,keyasint,omitempty"`
	Description string    `json:"description,omitempty" cbor:"4,keyasint,omitempty"`
}

// Manifest represents a part of the reference software stack (e.g., OS layer, app layer)
// and includes a list of reference hash values comprising the layer
type Manifest struct {
	Sbom           *Sbom                  `json:"sbom,omitempty" cbor:"10,keyasint,omitempty"`
	DevCommonName  string                 `json:"developerCommonName,omitempty"  cbor:"11,keyasint,omitempty"`
	BaseLayers     []string               `json:"baseLayers,omitempty" cbor:"12,keyasint,omitempty"`
	CaFingerprints []string               `json:"caFingerprints,omitempty" cbor:"14,keyasint,omitempty"`
	SnpPolicy      *SnpPolicy             `json:"snpPolicy,omitempty" cbor:"15,keyasint,omitempty"`
	TdxPolicy      *TdxPolicy             `json:"tdxPolicy,omitempty" cbor:"16,keyasint,omitempty"`
	SgxPolicy      *SgxPolicy             `json:"sgxPolicy,omitempty" cbor:"17,keyasint,omitempty"`
	Details        map[string]interface{} `json:"details,omitempty" cbor:"18,keyasint,omitempty"`
	OmspServer     string                 `json:"omspServer,omitempty" cbor:"19,keyasint,omitempty"`
	NvidiaPolicy   *NvidiaPolicy          `json:"nvidiaPolicy,omitempty" cbor:"20,keyasint,omitempty"`
}

// ImageDescription ties together all manifests
type ImageDescription struct {
	Location     string                `json:"location,omitempty" cbor:"40,keyasint,omitempty"`
	Descriptions []ManifestDescription `json:"descriptions,omitempty" cbor:"41,keyasint,omitempty"`
	AllowedPeers []string              `json:"peers,omitempty" cbor:"42,keyasint,omitempty"`
}

// ManifestDescription links the manifests into the ImageDescription
type ManifestDescription struct {
	Type        string                 `json:"type" cbor:"0,keyasint"`
	Name        string                 `json:"name" cbor:"1,keyasint"`
	Description string                 `json:"description,omitempty" cbor:"2,keyasint,omitempty"`
	Manifest    string                 `json:"manifest,omitempty" cbor:"3,keyasint,omitempty"`
	OciRules    map[string]interface{} `json:"ociRules,omitempty" cbor:"4,keyasint,omitempty"`
}

// OmspResponse and SingleOmspResponse are used to provide information about the revocation status of SW manifests.
// Structure and content were developed based on the definition of OCSP responses for certificate status requests (RFC 6960).
// Certificates, Signature Algorithms and Signatures are provided by transferring the OmspResponse as JWS or signed CBOR.
type OmspResponse struct {
	Server     string               `json:"server,omitempty" cbor:"50,keyasint,omitempty"`
	ProducedAt string               `json:"producedAt,omitempty" cbor:"51,keyasint,omitempty"`
	Responses  []SingleOmspResponse `json:"responses,omitempty" cbor:"52,keyasint,omitempty"`
}

type SingleOmspResponse struct {
	ManifestHash     string           `json:"manifestHash" cbor:"0,keyasint"`
	Status           RevocationStatus `json:"status" cbor:"1,keyasint"`
	ThisUpdate       string           `json:"thisUpdate" cbor:"2,keyasint"`
	NextUpdate       string           `json:"nextUpdate,omitempty" cbor:"3,keyasint,omitempty"` //Note: used string instead of time.Time to avoid issues with UnMarshaling in case of empty values
	RevocationTime   string           `json:"revocationTime,omitempty" cbor:"4,keyasint,omitempty"`
	RevocationReason string           `json:"revocationReason,omitempty" cbor:"5,keyasint,omitempty"`
}

type RevocationStatus string

const (
	OmspStatusGood     RevocationStatus = "good"
	OmspStatusOutdated RevocationStatus = "outdated"
	OmspStatusRevoked  RevocationStatus = "revoked"
	OmspStatusUnknown  RevocationStatus = "unknown"
)

// Sbom is a partial CycloneDX SBOM implementation
type Sbom struct {
	BomFormat   string      `json:"bomFormat" cbor:"0,keyasint"`
	SpecVersion string      `json:"specVersion" cbor:"1,keyasint"`
	Version     int         `json:"version,omitempty" cbor:"2,keyasint,omitempty"`
	Components  []Component `json:"components,omitempty" cbor:"3,keyasint,omitempty"`
}

// Component represents a software component with its hashes.
// The index is encoded in the property: This is the number of the PCR in
// case of TPM reference values, the CC measurement register (MR) index according to
// UEFI Spec 2.10 Section 38.4.1 in case of TDX reference values:
// TPM PCR Index | CC MR Index | TDX register
// 0             | 0           |   MRTD
// 1, 7          | 1           |   RTMR0
// 2~6           | 2           |   RTMR1
// 8~15          | 3           |   RTMR2
// -             | 4           |   RTMR3
// -             | 5           |   MRSEAM (not in UEFI spec)
type Component struct {
	Type            string           `json:"type" cbor:"0,keyasint"`
	Name            string           `json:"name" cbor:"1,keyasint"`
	Hashes          []ReferenceHash  `json:"hashes,omitempty" cbor:"2,keyasint,omitempty"`
	Version         string           `json:"version,omitempty" cbor:"3,keyasint,omitempty"`
	Optional        bool             `json:"optional,omitempty" cbor:"4,keyasint,omitempty"`
	Description     string           `json:"description,omitempty" cbor:"5,keyasint,omitempty"`
	Properties      []Property       `json:"properties,omitempty" cbor:"6,keyasint,omitempty"`
	EventData       *EventData       `json:"eventdata,omitempty" cbor:"7,keyasint,omitempty"`
	CtrData         *CtrData         `json:"ctrData,omitempty" cbor:"8,keyasint,omitempty"`
	IntelCollateral *IntelCollateral `json:"intelCollateral,omitempty" cbor:"9,keyasint,omitempty"` // TODO move
	PackageUrl      string           `json:"purl,omitempty" cbor:"10,keyasint,omitempty"`
	// Reference values that share a non-empty AlternativeGroup and measurement index describe
	// mutually exclusive states of that measurement: exactly one of them must match. Only
	// supported for measurement registers which directly hold a digest (AMD SEV-SNP
	// measurement, Intel TDX MRTD and MRSEAM), not for registers built by extending
	// individual measurements
	AlternativeGroup string                 `json:"alternativeGroup,omitempty" cbor:"11,keyasint,omitempty"`
	NvidiaCollateral *NvidiaCollateral      `json:"nvidiaCollateral,omitempty" cbor:"12,keyasint,omitempty"` // TODO move
	OciRules         map[string]interface{} `json:"-" cbor:"-"`
}

// Property represents a CycloneDX component property (name-value pair)
type Property struct {
	Name  string `json:"name" cbor:"0,keyasint"`
	Value string `json:"value" cbor:"1,keyasint"`
}

// ReferenceHash is the digest of a component under a single hash algorithm. A component carries
// at most one hash per algorithm: multiple hashes are the same input under different algorithms.
// Use Component.AlternativeGroup to express alternatives.
type ReferenceHash struct {
	Alg     string  `json:"alg" cbor:"0,keyasint"`
	Content HexByte `json:"content" cbor:"1,keyasint"`
}

// Validity is a helper struct for the validity period of provided information
type Validity struct {
	NotBefore string `json:"notBefore" cbor:"0,keyasint"`
	NotAfter  string `json:"notAfter" cbor:"1,keyasint"`
}

// SwEvidence represents the CMC's own format for software-based container measurement
// evidences
type SwEvidence struct {
	Nonce  []byte `json:"nonce" cbor:"0,keyasint"`
	Sha256 []byte `json:"sha256,omitempty" cbor:"1,keyasint,omitempty"`
}

// Artifact represents the measurements of a single measurement register with index `Index`
// Type 'PCR Summary' contains the final PCR values in `Summary`.
// Type 'PCR Eventlog', contains a list of the extended `Events` that lead to the final PCR value.
// Type 'SW Eventlog' contains a list of `Events` that have been recorded as SW measurements.
// Type 'TDX Collateral' contains the TDX collateral as `Events`, which includes the TDX TCB info,
// the quoting enclave identity and the certicate revocation lists.
// Type 'CC Eventlog', a list of the extended `Events` that lead to the final TDX RTMR value
// Artifact represents the measurements of a single measurement register.
type Artifact struct {
	Type    string      `json:"type" cbor:"0,keyasint"`
	Index   int         `json:"index" cbor:"1,keyasint"`
	Summary HexByte     `json:"summary" cbor:"2,keyasint"`
	Events  []Component `json:"events,omitempty" cbor:"3,keyasint,omitempty"`
}

type IntelQuoteType uint32

const (
	SGX_QUOTE_TYPE IntelQuoteType = 0x0
	TDX_QUOTE_TYPE IntelQuoteType = 0x81
)

// IntelCollateral is a helper struct for Intel SGX/TDX collateral
type IntelCollateral struct {
	TcbInfo                    []byte `json:"tcbInfo" cbor:"0,keyasint"`
	QeIdentity                 []byte `json:"qeIdentity" cbor:"1,keyasint"`
	RootCaCrl                  []byte `json:"rootCaCrl" cbor:"2,keyasint"`
	PckCrl                     []byte `json:"pckCrl" cbor:"3,keyasint"`
	PckCrlIntermediateCert     []byte `json:"pckCrlIntermediateCert" cbor:"4,keyasint"`
	PckCrlRootCert             []byte `json:"pckCrlRootCert" cbor:"5,keyasint"`
	TcbInfoIntermediateCert    []byte `json:"tcbInfoIntermediateCert" cbor:"6,keyasint"`
	TcbInfoRootCert            []byte `json:"tcbInfoRootCert" cbor:"7,keyasint"`
	QeIdentityIntermediateCert []byte `json:"qeIdentityIntermediateCert" cbor:"8,keyasint"`
	QeIdentityRootCert         []byte `json:"qeIdentityRootCert" cbor:"9,keyasint"`
}

// NvidiaCollateral is a helper struct for NVIDIA GPU collateral. It carries the
// reference integrity manifests (RIMs) for the GPU driver and VBIOS as well as the
// OCSP responses required to establish that the device and RIM signing certificate
// chains have not been revoked. Keys are the driver/VBIOS version or the device UUID.
type NvidiaCollateral struct {
	OcspResponsesDeviceCerts map[string][]string `json:"ocspResponsesDeviceCerts,omitempty" cbor:"0,keyasint,omitempty"`
	DriverRIMs               map[string]string   `json:"driverRims,omitempty" cbor:"1,keyasint,omitempty"`
	VbiosRIMs                map[string]string   `json:"vbiosRims,omitempty" cbor:"2,keyasint,omitempty"`
	OcspResponsesRIMCerts    map[string][]string `json:"ocspResponsesRimCerts,omitempty" cbor:"3,keyasint,omitempty"`
}

// CrtData represents the measurement of an OCI container, comprising the OCI
// runtime config hash, the rootfs hash, and the OCI spec itself for policy enforcement
type CtrData struct {
	ConfigSha256 HexByte   `json:"configSha256" cbor:"0,keyasint"`
	RootfsSha256 HexByte   `json:"rootfsSha256" cbor:"1,keyasint"`
	OciSpec      *oci.Spec `json:"ociSpec,omitempty" cbor:"ociSpec,omitempty"`
}

type SnpGuestPolicy struct {
	Type         string `json:"type" cbor:"0,keyasint"`
	SingleSocket bool   `json:"singleSocket" cbor:"1,keyasint"`
	Debug        bool   `json:"debug" cbor:"2,keyasint"`
	Migration    bool   `json:"migration" cbor:"3,keyasint"`
	Smt          bool   `json:"smt" cbor:"4,keyasint"`
	AbiMajor     uint8  `json:"abiMajor" cbor:"5,keyasint"`
	AbiMinor     uint8  `json:"abiMinor" cbor:"6,keyasint"`
}

type SnpFw struct {
	Build uint8 `json:"build" cbor:"0,keyasint"`
	Major uint8 `json:"major" cbor:"1,keyasint"`
	Minor uint8 `json:"minor" cbor:"2,keyasint"`
}

type SnpTcb struct {
	Fmc   uint8 `json:"fmc" cbor:"0,keyasint"`
	Bl    uint8 `json:"bl" cbor:"1,keyasint"`
	Tee   uint8 `json:"tee" cbor:"2,keyasint"`
	Snp   uint8 `json:"snp" cbor:"3,keyasint"`
	Ucode uint8 `json:"ucode" cbor:"4,keyasint"`
}

type SnpVersion struct {
	Name string `json:"name" cbor:"0,keyasint"`
	Fw   SnpFw  `json:"fw" cbor:"1,keyasint"`
	Tcb  SnpTcb `json:"tcb" cbor:"2,keyasint"`
}

type SnpPolicy struct {
	ReportMinVersion uint32         `json:"reportMinVersion" cbor:"0,keyasint"`
	ReportMaxVersion uint32         `json:"reportMaxVersion" cbor:"1,keyasint"`
	GuestPolicy      SnpGuestPolicy `json:"policy" cbor:"2,keyasint"`
	VersionPolicy    []SnpVersion   `json:"versions" cbor:"3,keyasint"`
	HostData         HexByte        `json:"hostData,omitempty" cbor:"4,keyasint,omitempty"`
}

// RtMrHashChainElem represents the attestation report
// element of type 'HashChain' embedded in 'TDXDetails'
type RtMrHashChainElem struct {
	Type    string    `json:"type" cbor:"0,keyasint"`
	Name    string    `json:"name" cbor:"1,keyasint"`
	Hashes  []HexByte `json:"Hashes" cbor:"2,keyasint"`
	Summary bool      `json:"summary" cbor:"3,keyasint"` // Indicates if element represents final RMTR value or single artifact
}

type TdxPolicy struct {
	QuoteVersion        uint16       `json:"quoteVersion" cbor:"0,keyasint"`
	TdId                TDId         `json:"tdId" cbor:"1,keyasint"`
	Xfam                []HexByte    `json:"xfam" cbor:"2,keyasint"`
	TdAttributes        TDAttributes `json:"tdAttributes" cbor:"3,keyasint"`
	AcceptedTcbStatuses []string     `json:"acceptedTcbStatuses,omitempty" cbor:"4,keyasint,omitempty"`
	// XfamIgnoreMask marks XFAM bits that are not checked (1 = ignore). Empty means all bits are checked
	XfamIgnoreMask HexByte `json:"xfamIgnoreMask,omitempty" cbor:"5,keyasint,omitempty"`
}

type SgxPolicy struct {
	QuoteVersion        uint16        `json:"quoteVersion" cbor:"0,keyasint"`
	MrSigner            HexByte       `json:"mrSigner" cbor:"2,keyasint"`
	IsvSvn              uint16        `json:"isvSvn" cbor:"3,keyasint"`
	Attributes          SGXAttributes `json:"attributes" cbor:"4,keyasint"`
	AcceptedTcbStatuses []string      `json:"acceptedTcbStatuses,omitempty" cbor:"5,keyasint,omitempty"`
}

// NvidiaPolicy defines the attestation policy enforced during NVIDIA GPU verification.
// All fields are optional (zero value = not enforced) unless noted.
type NvidiaPolicy struct {
	// VbiosMinVersion is the minimum acceptable VBIOS version (inclusive, numeric dotted comparison)
	VbiosMinVersion string `json:"vbiosMinVersion,omitempty" cbor:"0,keyasint,omitempty"`
	// DriverMinVersion is the minimum acceptable driver version (inclusive, numeric dotted comparison)
	DriverMinVersion string `json:"driverMinVersion,omitempty" cbor:"1,keyasint,omitempty"`
	// AllowedArchitectures is an allowlist of GPU architecture names (e.g. ["HOPPER", "BLACKWELL"]).
	// Empty means all known architectures are permitted
	AllowedArchitectures []string `json:"allowedArchitectures,omitempty" cbor:"2,keyasint,omitempty"`
	// EnforceNonce requires the GPU attestation report to echo the supplied nonce
	EnforceNonce bool `json:"enforceNonce,omitempty" cbor:"3,keyasint,omitempty"`
	// RequireOCSPForRIMs rejects RIMs whose signing chain has no valid OCSP response
	RequireOCSPForRIMs bool `json:"requireOcspForRims,omitempty" cbor:"4,keyasint,omitempty"`
	// DeviceCaFingerprints contains the SHA-256 fingerprints of the accepted NVIDIA device
	// identity root CAs.
	DeviceCaFingerprints []string `json:"deviceCaFingerprints,omitempty" cbor:"6,keyasint,omitempty"`
	// RimCaFingerprints contains the SHA-256 fingerprints of the accepted NVIDIA RIM signing
	// root CAs.
	RimCaFingerprints []string `json:"rimCaFingerprints,omitempty" cbor:"7,keyasint,omitempty"`
	// ExtraSecurityPolicy holds the optional checks which rely on evidence outside the
	// signed attestation report. It is nested here rather than being a Manifest field of
	// its own because it only applies in combination with the checks above, and because
	// it is only evaluated if the driver was run with extended checks enabled
	ExtraSecurityPolicy *NvidiaExtraSecurityPolicy `json:"extraSecurityPolicy,omitempty" cbor:"5,keyasint,omitempty"`
}

// NvidiaExtraSecurityPolicy defines additional, optional NVIDIA GPU checks which rely
// on measurements that are not covered by the signed GPU attestation report and
// therefore require the driver to be run with extended checks enabled
type NvidiaExtraSecurityPolicy struct {
	// RequireSupplementalEvidence rejects reports which do not carry the unsigned
	// supplemental measurements this policy inspects
	RequireSupplementalEvidence bool `json:"requireSupplementalEvidence,omitempty" cbor:"0,keyasint,omitempty"`
	// AllowedUUIDs, if non-empty, restricts attestation to this exact set of GPU UUIDs
	AllowedUUIDs []string `json:"allowedUuids,omitempty" cbor:"1,keyasint,omitempty"`
	// DeniedUUIDs is a denylist; any GPU whose UUID appears here is rejected even if it
	// would otherwise pass all checks (e.g. known-compromised devices)
	DeniedUUIDs []string `json:"deniedUuids,omitempty" cbor:"2,keyasint,omitempty"`

	InforomOemMinVersion   string `json:"inforomOemMinVersion,omitempty" cbor:"3,keyasint,omitempty"`
	InforomEccMinVersion   string `json:"inforomEccMinVersion,omitempty" cbor:"4,keyasint,omitempty"`
	InforomPowerMinVersion string `json:"inforomPowerMinVersion,omitempty" cbor:"5,keyasint,omitempty"`
	InforomImageMinVersion string `json:"inforomImageMinVersion,omitempty" cbor:"6,keyasint,omitempty"`

	GspFirmwareMinVersion string `json:"gspFirmwareMinVersion,omitempty" cbor:"7,keyasint,omitempty"`
	RequireGspEnabled     *bool  `json:"requireGspEnabled,omitempty" cbor:"8,keyasint,omitempty"`
	RequireGspDefault     *bool  `json:"requireGspDefault,omitempty" cbor:"9,keyasint,omitempty"`
	RequireInforomValid   *bool  `json:"requireInforomValid,omitempty" cbor:"10,keyasint,omitempty"`

	MigCurrentModeExpected *uint32 `json:"migCurrentModeExpected,omitempty" cbor:"11,keyasint,omitempty"`
	MigPendingModeExpected *uint32 `json:"migPendingModeExpected,omitempty" cbor:"12,keyasint,omitempty"`
	// InforomConfigChecksums is an allowlist of 32-bit checksums formatted as lowercase hex
	// with 0x prefix and eight digits, e.g. 0x1a2b3c4d
	InforomConfigChecksums []string `json:"inforomConfigChecksums,omitempty" cbor:"13,keyasint,omitempty"`
}

// SGX attributes according to
// https://download.01.org/intel-sgx/latest/linux-latest/docs/Intel_SGX_Developer_Reference_Linux_2.22_Open_Source.pdf (page 414)
type SGXAttributes struct {
	Initted      bool `json:"initted" cbor:"0,keyasint"`
	Debug        bool `json:"debug" cbor:"1,keyasint"`
	Mode64Bit    bool `json:"mode64Bit" cbor:"2,keyasint"`
	ProvisionKey bool `json:"provisionKey" cbor:"3,keyasint"`
	EInitToken   bool `json:"eInitToken" cbor:"4,keyasint"`
	Kss          bool `json:"kss" cbor:"5,keyasint"`
	Legacy       bool `json:"legacy" cbor:"6,keyasint"`
	Avx          bool `json:"avx" cbor:"7,keyasint"`
}

// Structure of the security relevant attributes for a TD
// (Bits 0 - 31 of attributes array in quote)
// according to https://download.01.org/intel-sgx/latest/dcap-latest/linux/docs/Intel_TDX_DCAP_Quoting_Library_API.pdf (page 40)
type TDAttributes struct {
	Debug         bool `json:"debug" cbor:"0,keyasint"`
	SeptVEDisable bool `json:"septVEDisable" cbor:"1,keyasint"`
	Pks           bool `json:"pks" cbor:"2,keyasint"`
	Kl            bool `json:"kl" cbor:"3,keyasint"`
}

type TDId struct {
	MrOwner       HexByte `json:"mrOwner" cbor:"0,keyasint"`
	MrOwnerConfig HexByte `json:"mrOwnerConfig" cbor:"1,keyasint"`
	MrConfigId    HexByte `json:"mrConfigId" cbor:"2,keyasint"`
}

func (r *AttestationReport) PrepareContext(s Serializer, alg crypto.Hash) ([]byte, error) {
	raw, err := s.Marshal(r.Context)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal report context: %w", err)
	}

	switch r.Encoding {
	case TYPE_ENCODING_B64:
		r.encodedContext = make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
		base64.RawURLEncoding.Encode(r.encodedContext, raw)
	case TYPE_ENCODING_CBOR:
		r.encodedContext = raw
	default:
		return nil, fmt.Errorf("unknown encoding %q", r.Encoding)
	}

	h, err := internal.Hash(alg, r.encodedContext)
	if err != nil {
		return nil, fmt.Errorf("failed to construct metadata hash: %w", err)
	}
	log.Tracef("Calculated %v context hash %x for encoded context with user nonce %x and length %v",
		alg.String(), h, r.Context.Nonce, len(r.encodedContext))

	return h, nil
}

func (r *AttestationReport) CheckVersion() error {
	if r == nil {
		return fmt.Errorf("internal error: AttestationReport is nil")
	}
	if !strings.EqualFold(reportVersion, r.Version) {
		return fmt.Errorf("API version mismatch. Expected AttestationReport version %v, got %v",
			reportVersion, r.Version)
	}
	return nil
}

func (ar *AttestationReport) GetEncodedContext() []byte {
	return ar.encodedContext
}

// GetSnpTcb parses the raw uint64 TCB into the respective fields
func GetSnpTcb(codeName string, tcb uint64) SnpTcb {
	if strings.EqualFold(codeName, "Milan") || strings.EqualFold(codeName, "Genoa") {
		return SnpTcb{
			Fmc:   0,
			Bl:    uint8(tcb & 0xFF),
			Tee:   uint8((tcb >> 8) & 0xFF),
			Snp:   uint8((tcb >> 48) & 0xFF),
			Ucode: uint8((tcb >> 56) & 0xFF),
		}

	} else { // Turin
		return SnpTcb{
			Fmc:   uint8(tcb & 0xFF),
			Bl:    uint8((tcb >> 8) & 0xFF),
			Tee:   uint8((tcb >> 16) & 0xFF),
			Snp:   uint8((tcb >> 24) & 0xFF),
			Ucode: uint8((tcb >> 56) & 0xFF),
		}
	}
}

// PackSnpTcb packs the TCB components into the raw uint64 attestation report TCB representation
func PackSnpTcb(codeName string, tcb SnpTcb) uint64 {
	if strings.EqualFold(codeName, "Milan") || strings.EqualFold(codeName, "Genoa") {
		return uint64(tcb.Bl) |
			uint64(tcb.Tee)<<8 |
			uint64(tcb.Snp)<<48 |
			uint64(tcb.Ucode)<<56
	}
	// Turin
	return uint64(tcb.Fmc) |
		uint64(tcb.Bl)<<8 |
		uint64(tcb.Tee)<<16 |
		uint64(tcb.Snp)<<24 |
		uint64(tcb.Ucode)<<56
}

func (r *Component) GetHash(h crypto.Hash) []byte {

	hstr := h.String()

	for _, h := range r.Hashes {
		if strings.EqualFold(hstr, h.Alg) {
			return h.Content
		}
	}

	// Hash not found
	log.Tracef("component does not contain requested %q digest", hstr)
	return nil
}

func (c *Component) GetProperty(name string) (string, error) {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value, nil
		}
	}
	return "", fmt.Errorf("failed to get property %v", name)
}

func (c *Component) SetProperty(name, value string) {
	for i, p := range c.Properties {
		if p.Name == name {
			c.Properties[i].Value = value
			return
		}
	}
	c.Properties = append(c.Properties, Property{Name: name, Value: value})
}

func (c *Component) GetIndex() (int, error) {
	val, err := c.GetProperty(PROPERTY_INDEX)
	if err != nil {
		return 0, fmt.Errorf("failed to get property: %w", err)
	}
	idx, err := strconv.Atoi(val)
	if err != nil {
		return 0, fmt.Errorf("failed to convert: %w", err)
	}
	return idx, nil
}

func (c *Component) SetIndex(index int) {
	c.SetProperty(PROPERTY_INDEX, strconv.Itoa(index))
}

func (c *Component) GetTrustAnchor() (string, error) {
	val, err := c.GetProperty(PROPERTY_TRUST_ANCHOR)
	if err != nil {
		return "", fmt.Errorf("failed to get property: %w", err)
	}
	return val, nil
}

func (c *Component) SetTrustAnchor(ta string) {
	c.SetProperty(PROPERTY_TRUST_ANCHOR, ta)
}

func CycloneDxType(ta string, index int) string {
	switch ta {
	case TRUST_ANCHOR_TPM:
		switch {
		case index >= 0 && index <= 3:
			return TYPE_FIRMWARE
		case index == 4 || index == 5 || index == 8 || index == 9:
			return TYPE_OS
		case index == 6 || index == 7:
			return TYPE_PLATFORM
		default:
			return TYPE_APP
		}
	case TRUST_ANCHOR_TDX:
		switch index {
		case 0, 1, 5:
			return TYPE_FIRMWARE
		case 2, 3:
			return TYPE_OS
		case 4:
			return TYPE_APP
		default:
			return TYPE_APP
		}
	case TRUST_ANCHOR_SNP:
		return TYPE_FIRMWARE
	case TRUST_ANCHOR_SW:
		return TYPE_APP
	case TRUST_ANCHOR_SWIMA:
		return TYPE_APP
	default:
		return TYPE_DATA
	}
}
