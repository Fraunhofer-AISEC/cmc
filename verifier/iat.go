// Copyright (c) 2021 Fraunhofer AISEC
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
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/internal"
	"github.com/veraison/go-cose"
)

type SwComponent struct {
	MeasurementType        string `cbor:"1,keyasint"`
	MeasurementValue       []byte `cbor:"2,keyasint"`
	Version                string `cbor:"4,keyasint"`
	SignerId               []byte `cbor:"5,keyasint"`
	MeasurementDescription string `cbor:"6,keyasint"`
}

type Iat struct {
	ProfileDefinition string        `cbor:"-75000,keyasint"`
	ClientId          int           `cbor:"-75001,keyasint"`
	LifeCycle         uint16        `cbor:"-75002,keyasint"`
	ImplementationId  [32]byte      `cbor:"-75003,keyasint"`
	BootSeed          [32]byte      `cbor:"-75004,keyasint"`
	HwVersion         string        `cbor:"-75005,keyasint"`
	SwComponents      []SwComponent `cbor:"-75006,keyasint"`
	NoSwMeasurements  int           `cbor:"-75007,keyasint"`
	AuthChallenge     []byte        `cbor:"-75008,keyasint"`
	InstanceId        [33]byte      `cbor:"-75009,keyasint"`
	Vsi               string        `cbor:"-75010,keyasint,omitempty"`
}

func VerifyIas(
	evidence ar.Evidence,
	collateral ar.Collateral,
	nonce []byte,
	caFingerprints []string,
	refComponents []ar.Component,
) *ar.MeasurementResult {

	result := &ar.MeasurementResult{
		Type: ar.TYPE_RESULT_IAT,
	}
	ok := true

	log.Debugf("Parsing %v certificates", len(collateral.Certs))
	certs, err := internal.ParseCertsDer(collateral.Certs)
	if err != nil || len(certs) == 0 {
		result.Summary.Fail(ar.ParseCert, fmt.Errorf("failed to parse IAS certificates: %w", err))
		return result
	}

	if len(refComponents) == 0 {
		result.Summary.Fail(ar.RefValNotPresent, errors.New("no IAS reference values present"))
		return result
	}

	// Alternative reference values are not supported for IAS measurements
	if err := checkNoAlternatives(refComponents); err != nil {
		result.Summary.Fail(ar.RefValAltUnsupported, err)
		return result
	}

	s, err := ar.NewCborSerializer()
	if err != nil {
		result.Summary.Fail(ar.Internal, err)
		return result
	}

	log.Debug("Verifying CBOR IAT")

	sigResult, payload := verifyIat(evidence.Data, certs[0])
	result.Signature.SignCheck = sigResult
	if sigResult.Status != ar.StatusSuccess {
		result.Summary.Fail(ar.VerifySignature)
		return result
	}

	log.Debug("Unmarshalling CBOR IAT")

	iat := &Iat{}
	err = s.Unmarshal(payload, iat)
	if err != nil {
		result.Summary.Fail(ar.ParseEvidence, fmt.Errorf("failed to unmarshal IAT: %w", err))
		return result
	}

	log.Debug("Verifying nonce")

	// Verify nonce
	result.Freshness = verifyNonce(iat.AuthChallenge, nonce)
	if result.Freshness.Status != ar.StatusSuccess {
		ok = false
	}

	log.Debug("Verifying certificate chain")

	ca := certs[len(certs)-1]

	// Verify certificate chain
	x509Chains, err := internal.VerifyCertChain(certs, []*x509.Certificate{ca}, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, now())
	if err != nil {
		result.Summary.Fail(ar.VerifyCertChain, err)
		ok = false
	}

	// Verify that the certificate fingerprint matches one of the manifest fingerprints
	result.Signature.CertChainCheck = verifyCaFingerprint(ca, caFingerprints)
	if result.Signature.CertChainCheck.Status != ar.StatusSuccess {
		result.Summary.Fail(ar.CaFingerprint)
		ok = false
	}

	//Store details from (all) validated certificate chain(s) in the report
	result.Signature.Certs = append(result.Signature.Certs, extractX509Chains(x509Chains)...)

	log.Debug("Verifying measurements")

	// Verify that every reference value has a corresponding measurement
	for _, ref := range refComponents {
		log.Tracef("Found reference value %v: %x", ref.Name, ref.GetHash(crypto.SHA256))
		ta, err := ref.GetTrustAnchor()
		if err != nil || ta != ar.TRUST_ANCHOR_IAS {
			result.Summary.Fail(ar.RefValType, fmt.Errorf(
				"IAS reference value %v invalid trust anchor %v (err: %v)", ref.Name, ta, err))
			return result
		}
		found := false
		for _, swc := range iat.SwComponents {
			if bytes.Equal(ref.GetHash(crypto.SHA256), swc.MeasurementValue) {
				result.Artifacts = append(result.Artifacts,
					ar.DigestResult{
						Name:       ref.Name,
						Digest:     ref.GetHash(crypto.SHA256),
						Success:    true,
						Launched:   true,
						PackageUrl: ref.PackageUrl,
						HashAlg:    crypto.SHA256.String(),
					})
				found = true
			}
		}
		if !found {
			log.Warnf("Failed to find measurement for IAS reference value %v: %x", ref.Name,
				ref.GetHash(crypto.SHA256))
			ok = false
			result.Artifacts = append(result.Artifacts,
				ar.DigestResult{
					Name:       ref.Name,
					Digest:     ref.GetHash(crypto.SHA256),
					Success:    false,
					Launched:   false,
					Type:       ar.TYPE_DIGEST_REFERENCE_VALUE,
					PackageUrl: ref.PackageUrl,
					HashAlg:    crypto.SHA256.String(),
				})
		}
	}

	// Verify that every measurement has a corresponding reference value
	for _, swc := range iat.SwComponents {
		log.Tracef("Found measurement %v: %v", swc.MeasurementDescription,
			hex.EncodeToString(swc.MeasurementValue))
		found := false
		for _, ver := range refComponents {
			if bytes.Equal(ver.GetHash(crypto.SHA256), swc.MeasurementValue) {
				result.Artifacts = append(result.Artifacts, ar.DigestResult{
					Name:       ver.Name,
					Digest:     swc.MeasurementValue,
					Success:    true,
					Launched:   true,
					PackageUrl: ver.PackageUrl,
					HashAlg:    crypto.SHA256.String(),
				})
				found = true
			}
		}
		if !found {
			log.Warnf("Failed to find IAS reference value for measurement %v: %x",
				swc.MeasurementDescription, swc.MeasurementValue)
			ok = false
			result.Artifacts = append(result.Artifacts, ar.DigestResult{
				Name:     swc.MeasurementDescription,
				Digest:   swc.MeasurementValue,
				Success:  false,
				Launched: true,
				Type:     ar.TYPE_DIGEST_MEASUREMENT,
				HashAlg:  crypto.SHA256.String(),
			})
		}
	}

	result.Summary.Status = result.Summary.Status.Worse(ar.StatusFromBool(ok))

	return result
}

func verifyIat(data []byte, cert *x509.Certificate) (ar.Result, []byte) {

	if cert == nil {
		result := ar.Result{}
		result.Fail(ar.ExtractPubKey, fmt.Errorf("certificate is nil"))
		return result, nil
	}

	// create a Sign1Message from a raw COSE_Sign payload
	var msgToVerify cose.Sign1Message
	err := msgToVerify.UnmarshalCBOR(data)
	if err != nil {
		result := ar.Result{}
		result.Fail(ar.ParseEvidence, err)
		return result, nil
	}

	publicKey, okKey := cert.PublicKey.(*ecdsa.PublicKey)
	if !okKey {
		result := ar.Result{}
		result.Fail(ar.ExtractPubKey, fmt.Errorf("failed to extract public key from certificate: %v", err))
		return result, nil
	}

	// create a verifier from a trusted private key
	verifier, err := cose.NewVerifier(cose.AlgorithmES256, publicKey)
	if err != nil {
		result := ar.Result{}
		result.Fail(ar.Internal, err)
		return result, nil
	}

	err = msgToVerify.Verify(nil, verifier)
	if err != nil {
		result := ar.Result{}
		result.Fail(ar.VerifySignature, err)
		return result, nil
	}

	return ar.Result{Status: ar.StatusSuccess}, msgToVerify.Payload
}
