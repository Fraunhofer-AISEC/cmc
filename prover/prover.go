// Copyright (c) 2021 - 2024 Fraunhofer AISEC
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

package prover

import (
	"crypto"
	"errors"
	"fmt"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/drivers"
	"github.com/Fraunhofer-AISEC/cmc/internal"
	"github.com/sirupsen/logrus"
)

var log = logrus.WithField("service", "ar")

// Generate generates an attestation report with the provided nonce and metadata. The metadata must
// either be in the form of JWS tokens infull serialization format or CBOR COSE tokens. The function
// takes a list of drivers for collecting the measurements from a hardware or software interface.
// The optional claims are prover-asserted key/value pairs placed into the report context and
// therefore covered by the hardware evidence
func Generate(nonce []byte, claims map[string][]byte, cached []string, metadata map[string][]byte,
	drivers []drivers.Driver, s ar.Serializer, alg crypto.Hash,
) ([]byte, error) {

	log.Debugf("Generating attestation report with nonce %x", nonce)

	if s == nil {
		return nil, errors.New("serializer not specified")
	}
	if len(drivers) == 0 {
		return nil, errors.New("no drivers configured, CMC runs as verifier only")
	}

	encoding := ar.GetEncoding(s)

	// Use FQDN as attestation report name if possible,
	// otherwise omitempty
	hostname, _ := internal.Fqdn()

	// Create attestation report object which will be filled with the attestation
	// data or sent back incomplete in case errors occur
	report := &ar.AttestationReport{
		Version:  ar.GetReportVersion(),
		Type:     ar.TYPE_ATTESTATION_REPORT,
		Name:     hostname,
		Encoding: encoding,
		Context: ar.Context{
			Type:     ar.TYPE_CONTEXT,
			Alg:      alg.String(),
			Nonce:    nonce,
			Metadata: map[string][]byte{},
			Claims:   claims,
		},
	}

	if len(claims) > 0 {
		names := make([]string, 0, len(claims))
		for name := range claims {
			names = append(names, name)
		}
		log.Debugf("Asserting %v claim(s) in report context: %v", len(claims), names)
	}

	log.Debug("Adding metadata to Attestation Report..")

	// Retrieve metadata
	num := 0

	log.Tracef("Parsing %v meta-data objects..", len(metadata))
	for hash, m := range metadata {

		log.Tracef("Adding metadata digest: %v", hash)
		report.Context.Digests = append(report.Context.Digests, hash)

		// Check if verifier has metadata item cached so it does not need to be sent
		log.Tracef("Check against %v cached items", len(cached))
		if internal.Contains(hash, cached) {
			log.Tracef("Metadata %v cached by verifier, do not add", hash)
		} else {
			log.Tracef("Metadata %v NOT cached by verifier, add", hash)
			report.Context.Metadata[hash] = m
		}

		num++
	}

	if num == 0 {
		log.Warn("Did not find any metadata items for the attestation report")
	} else {
		log.Debugf("Added %v metadata ids to attestation report", num)
	}

	// Retrieve collaterals for interpreting evidences
	log.Debugf("Retrieving collaterals from %v measurers", len(drivers))
	for _, driver := range drivers {
		log.Debugf("Getting collateral from %v", driver.Name())
		collateral, err := driver.GetCollateral()
		if err != nil {
			return nil, fmt.Errorf("failed to get collateral from %v: %w", driver.Name(), err)
		}
		report.Context.Collateral = append(report.Context.Collateral, collateral...)
	}

	// Prepare Attestation Report for collecting evidences with the context hash being
	// bound to the hardware evidence for context integrity
	evidenceNonce, err := report.PrepareContext(s, alg)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare report context: %w", err)
	}

	// Retrieve hardware evidences
	for _, driver := range drivers {

		log.Debugf("Getting evidence from %v with evidence nonce %x", driver.Name(), evidenceNonce)
		evidence, err := driver.GetEvidence(evidenceNonce)
		if err != nil {
			return nil, fmt.Errorf("failed to get evidence from %v: %w", driver.Name(), err)
		}
		report.Evidences = append(report.Evidences, evidence...)
	}

	log.Debugf("Generated report with %v metadata digests and %v embedded items",
		len(report.Context.Digests), len(report.Context.Metadata))

	// Marshal data to bytes
	data, err := s.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal the Attestation Report: %v", err)
	}

	return data, nil
}
