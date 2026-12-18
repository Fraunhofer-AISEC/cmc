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

package attestedtls

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/sirupsen/logrus"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/internal"
)

const (
	atlsProtocolVersion = "1.3.0"

	// Per-role TLS exporter labels used in the RFC 5705 exporter secret nonce generation. The
	// is symmetric across the two TLS endpoints, which is why we need client an server labels
	// to prevent reflection attacks, where an illegitimate peer simply reflects back the
	// attestation report it received during the handshake.
	exporterLabelClient = "EXPORTER-CMC-Attestation-Client"
	exporterLabelServer = "EXPORTER-CMC-Attestation-Server"
)

type AtlsHandshakeRequest struct {
	Version        string       `json:"version" cbor:"0,keyasint"`
	Attest         AttestSelect `json:"attest" cbor:"1,keyasint" jsonschema:"enum=0,enum=1,enum=2,enum=3,description=Type of attestation: 0 (Mutual) 1 (Client) 2 (Server) 3 (None)"`
	Cached         []string     `json:"cached,omitempty" cbor:"2,keyasint,omitempty"`
	ExtendedReport bool         `json:"extendedReport,omitempty" cbor:"3,keyasint,omitempty"`
}

type AtlsHandshakeResponse struct {
	Version string `json:"version" cbor:"0,keyasint"`
	Error   string `json:"error,omitempty" cbor:"1,keyasint,omitempty"`
	Report  []byte `json:"report,omitempty" cbor:"2,keyasint,omitempty"`
}

type AtlsHandshakeComplete struct {
	Version string `json:"version" cbor:"0,keyasint"`
	Success bool   `json:"success" cbor:"1,keyasint"`
	Error   string `json:"error,omitempty" cbor:"2,keyasint,omitempty"`
}

var log = logrus.WithField("service", "atls")

func GetAtlsProtocolVersion() string {
	return atlsProtocolVersion
}

func atlsHandshakeStart(conn *tls.Conn, fingerprint string, cc *CmcConfig, endpoint Endpoint) error {

	if cc == nil {
		return fmt.Errorf("internal error: atls handshake start: cmc config object is nil")
	}

	// Make a local copy to avoid mutating shared config (e.g., listener's CmcConfig)
	localCc := *cc
	cc = &localCc

	var err error
	var cache []string

	ownAddr := conn.LocalAddr().String()
	peerAddr := conn.RemoteAddr().String()

	// Derive role-specific TLS channel bindings (RFC 5705, RFC 9266)
	ownBinding, peerBinding, err := createRoleBindings(conn, endpoint)
	if err != nil {
		return fmt.Errorf("failed to derive attestation channel bindings: %w", err)
	}

	// Wrap ResultCb to inject verifier identity before the application callback runs
	originalCb := cc.ResultCb
	cc.ResultCb = func(result *ar.AttestationResult) {
		hostname, err := internal.Fqdn()
		if err != nil {
			log.Warnf("Failed to get FQDN for verifier identity: %v", err)
		}
		result.Verifier = ar.Endpoint{
			Hostname: hostname,
			Ip:       ownAddr,
		}
		if originalCb != nil {
			originalCb(result)
		}
	}

	log.Debugf("Performing atls handshake with attestation mode %v with peer %v", cc.Attest.String(), peerAddr)

	if cc.Serializer == nil {
		return fmt.Errorf("internal error: API serializer is nil")
	}

	attestSelf, attestPeer := convertAttestMode(cc.Attest, endpoint)

	if attestPeer {
		// Check if we have cached items for the peer identified by its certificate fingerprint.
		// If the client does not authenticate (mtls=false) then this will simply return an empty
		// list and we send the entire attestation report.
		cache, err = cc.CmcApi.fetchPeerCache(cc, fingerprint)
		if err != nil {
			return fmt.Errorf("failed to fetch peer cache: %w", err)
		}
	}

	// Send attestation request
	log.Tracef("Verifier %v: sending atls handshake request mode %v to %v",
		ownAddr, cc.Attest.String(), peerAddr)
	err = sendAtlsRequest(conn, cc.Serializer, cc.Attest, cache)
	if err != nil {
		return fmt.Errorf("verifer %v: failed to send atls handshake request to %v: %w",
			ownAddr, peerAddr, err)
	}

	// Wait for attestation request to be received
	log.Tracef("Prover %v: waiting for atls handshake request mode %v from %v",
		ownAddr, cc.Attest.String(), peerAddr)
	req, err := receiveAtlsRequest(conn)
	if err != nil {
		return fmt.Errorf("prover %v: failed to receive attestation request from %v: %w",
			ownAddr, peerAddr, err)
	}
	log.Tracef("Prover %v: received atls handshake request mode %v from %v",
		ownAddr, req.Attest.String(), peerAddr)

	// Check that configured attestation mode matches peers attestation mode
	err = checkAttestationMode(cc.Attest, req.Attest)
	if err != nil {
		return fmt.Errorf("failed to check attestation mode: %w", err)
	}

	ownResp := AtlsHandshakeResponse{
		Version: atlsProtocolVersion,
	}

	// Generate attestation report of own endpoint if configured
	if attestSelf {
		log.Tracef("Prover %v: attesting own endpoint", ownAddr)
		// Obtain attestation report from local cmcd
		ownResp.Report, err = cc.CmcApi.obtainAR(cc, ownBinding, req.Cached)
		if err != nil {
			ownResp.Error = fmt.Errorf("internal error: prover %v: could not obtain own AR: %w", ownAddr, err).Error()
			log.Error(ownResp.Error)
		} else {
			log.Tracef("Prover %v: Created report length %v", ownAddr, len(ownResp.Report))
		}
	} else {
		log.Debugf("Prover %v: Skipping own attestation", ownAddr)
	}

	// Send created atls handshake response to listener asynchronously to avoid TCP deadlock
	log.Tracef("Prover %v: sending atls handshake response with report length %v to %v",
		ownAddr, len(ownResp.Report), peerAddr)
	errChan := make(chan error)
	go func() {
		err := sendAtlsResponse(conn, cc.Serializer, ownResp)
		errChan <- err
		close(errChan)
	}()

	// Wait for atls response with report from peer
	log.Tracef("Verifier %v: waiting for atls handshake response from %v", ownAddr, peerAddr)
	peerResp, err := receiveAtlsResponse(conn)
	if err != nil {
		return fmt.Errorf("verifier: failed to receive atls handshake response from %v: %w",
			peerAddr, err)
	}
	// Check error message from peer
	if peerResp.Error != "" {
		return fmt.Errorf("atls response returned error: %v", peerResp.Error)
	}
	log.Tracef("Verifier %v: received atls handshake response from %v",
		ownAddr, peerAddr)

	// Wait until sending of own handshake response is finished
	log.Tracef("Prover %v: Waiting for atls handshake response sending to be completed", ownAddr)
	err = <-errChan
	if err != nil {
		return fmt.Errorf("prover %v: failed to send atls handshake response: %w", ownAddr, err)
	}
	log.Tracef("Prover %v: finished sending atls handshake response to %v",
		ownAddr, peerAddr)

	// Verify attestation report from peer if configured
	if attestPeer {

		// Verify AR from peer against the peer's role-tagged exporter output.
		log.Tracef("Verifier %v: verifying attestation report from %v", ownAddr, peerAddr)
		err = cc.CmcApi.verifyAR(cc,
			peerResp.Report, peerBinding, cc.Policies,
			fingerprint, peerAddr)
		if err != nil {
			return fmt.Errorf("verifier %v: failed to attest %v: %w", ownAddr, peerAddr, err)
		}
		log.Tracef("Verifier %v: attestation report verification from %v successful", ownAddr, peerAddr)
	} else {
		log.Debugf("Verifier %v: Skipping peer verification", ownAddr)
	}

	return nil
}

// checkResult returns an error if the attestation result does not indicate success
func checkResult(result *ar.AttestationResult) error {
	switch result.Summary.Status {
	case ar.StatusSuccess:
		log.Debugf("Attestation report verification successful")
	case ar.StatusWarn:
		log.Warnf("Attestation report verification passed with warnings: %v",
			result.Summary.ErrorCodes)
	default:
		return fmt.Errorf("attestation report verification failed: %v", result.Summary.ErrorCodes)
	}
	return nil
}

func aTlsHandshakeComplete(conn *tls.Conn, s ar.Serializer, handshakeError error) error {

	if s == nil {
		return fmt.Errorf("internal error: API serializer is nil")
	}

	// A TLS alert from the peer, e.g., because it rejected the client certificate after the TLS
	// 1.3 handshake, closes the connection, so the handshake complete cannot be exchanged
	var opErr *net.OpError
	if errors.As(handshakeError, &opErr) && opErr.Op == "remote error" {
		return fmt.Errorf("peer %v rejected the TLS connection: %w", conn.RemoteAddr().String(), opErr)
	}

	// Finally send and receive handshake complete
	complete := AtlsHandshakeComplete{
		Version: atlsProtocolVersion,
		Success: handshakeError == nil,
	}
	if handshakeError != nil {
		complete.Error = handshakeError.Error()
	}

	log.Tracef("Prover %v: sending atls handshake complete to %v",
		conn.LocalAddr().String(), conn.RemoteAddr().String())
	err := sendAtlsComplete(conn, s, complete)
	if err != nil {
		return completeError(conn, handshakeError,
			fmt.Errorf("failed to send handshake complete to %v: %w", conn.RemoteAddr().String(), err))
	}

	log.Tracef("Verifier %v: waiting for atls handshake complete from %v",
		conn.LocalAddr().String(), conn.RemoteAddr().String())
	resp, err := receiveAtlsComplete(conn)
	if err != nil {
		return completeError(conn, handshakeError,
			fmt.Errorf("failed to receive handshake complete from %v: %w", conn.RemoteAddr().String(), err))
	}

	if handshakeError == nil && resp.Success {
		log.Debugf("%v: atls handshake with peer %v successful", conn.LocalAddr().String(),
			conn.RemoteAddr().String())
	} else {
		if handshakeError != nil {
			return fmt.Errorf("%v: attestation with peer %v failed: %v", conn.LocalAddr().String(),
				conn.RemoteAddr().String(), handshakeError.Error())
		}
		if !resp.Success {
			return fmt.Errorf("%v: peer %v reports failed attestation: %v", conn.LocalAddr().String(),
				conn.RemoteAddr().String(), resp.Error)
		}
	}

	return nil
}

// completeError returns the failure of the handshake complete exchange, preferring the original
// handshake error as the root cause.
func completeError(conn *tls.Conn, handshakeError, err error) error {
	if handshakeError != nil {
		return fmt.Errorf("%v: attestation with peer %v failed: %w (%v)", conn.LocalAddr().String(),
			conn.RemoteAddr().String(), handshakeError, err)
	}
	return fmt.Errorf("%v: %w", conn.LocalAddr().String(), err)
}

func receiveAtlsResponse(conn *tls.Conn) (*AtlsHandshakeResponse, error) {

	// Receive data
	data, err := Read(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	s, err := ar.DetectSerialization(data)
	if err != nil {
		return nil, fmt.Errorf("failed to detect atls response serializationt: %v", err)
	}

	// Unmarshal handshake response
	resp := new(AtlsHandshakeResponse)
	err = s.Unmarshal(data, resp)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal ATLS handshake response: %w", err)
	}

	// Check version
	if err := resp.CheckVersion(); err != nil {
		return nil, err
	}

	return resp, nil
}

func receiveAtlsRequest(conn *tls.Conn) (*AtlsHandshakeRequest, error) {

	// Receive data
	data, err := Read(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	s, err := ar.DetectSerialization(data)
	if err != nil {
		return nil, fmt.Errorf("failed to detect atls complete serializationt: %v", err)
	}

	// Unmarshal handshake request
	req := new(AtlsHandshakeRequest)
	err = s.Unmarshal(data, req)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal ATLS handshake response: %w", err)
	}

	// Check version
	if err := req.CheckVersion(); err != nil {
		return nil, err
	}

	return req, nil
}

func receiveAtlsComplete(conn *tls.Conn) (*AtlsHandshakeComplete, error) {

	// Receive data
	data, err := Read(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to read handshake complete: %w", err)
	}

	s, err := ar.DetectSerialization(data)
	if err != nil {
		return nil, fmt.Errorf("failed to detect atls complete serializationt: %v", err)
	}

	// Unmarshal handshake request
	complete := new(AtlsHandshakeComplete)
	err = s.Unmarshal(data, complete)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal atls handshake complete: %w", err)
	}

	// Check version
	if err := complete.CheckVersion(); err != nil {
		return nil, err
	}

	return complete, nil
}

func sendAtlsRequest(conn *tls.Conn, s ar.Serializer, attest AttestSelect, cache []string) error {

	// Create request
	// TODO Extended report and cached metadata configuration
	req := &AtlsHandshakeRequest{
		Version:        atlsProtocolVersion,
		Attest:         attest,
		ExtendedReport: false,
		Cached:         cache,
	}

	// Marshal payload
	payload, err := s.Marshal(&req)
	if err != nil {
		return fmt.Errorf("failed to marshal atls handshake request: %w", err)
	}

	// Send payload to peer
	err = Write(payload, conn)
	if err != nil {
		return fmt.Errorf("failed to send: %w", err)
	}

	return nil
}

func sendAtlsResponse(conn *tls.Conn, s ar.Serializer, resp AtlsHandshakeResponse) error {

	// Marshal payload
	payload, err := s.Marshal(&resp)
	if err != nil {
		return fmt.Errorf("internal error: failed to marshal atls handshake request: %w", err)
	}

	log.Tracef("Sending atls handshake response length %v", len(payload))

	// Send payload to peer
	err = Write(payload, conn)
	if err != nil {
		return fmt.Errorf("failed to send: %w", err)
	}

	return nil
}

func sendAtlsComplete(conn *tls.Conn, s ar.Serializer, complete AtlsHandshakeComplete) error {

	// Marshal payload
	payload, err := s.Marshal(&complete)
	if err != nil {
		return fmt.Errorf("internal error: failed to marshal atls handshake request: %w", err)
	}

	// Send payload to peer
	err = Write(payload, conn)
	if err != nil {
		return fmt.Errorf("failed to send: %w", err)
	}

	return nil
}

// createRoleBindings derives the role-tagged RFC 5705 exporter values for this connection
func createRoleBindings(conn *tls.Conn, endpoint Endpoint) (own, peer []byte, err error) {
	cs := conn.ConnectionState()
	clientBinding, err := cs.ExportKeyingMaterial(exporterLabelClient, nil, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to export %q: %w", exporterLabelClient, err)
	}
	serverBinding, err := cs.ExportKeyingMaterial(exporterLabelServer, nil, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to export %q: %w", exporterLabelServer, err)
	}
	if endpoint == Endpoint_Client {
		return clientBinding, serverBinding, nil
	}
	return serverBinding, clientBinding, nil
}

func convertAttestMode(attest AttestSelect, endpoint Endpoint) (bool, bool) {
	attestSelf := true
	attestPeer := true
	if attest == Attest_None {
		attestSelf = false
		attestPeer = false
	}
	if endpoint == Endpoint_Server {
		if attest == Attest_Server {
			attestPeer = false
		}
		if attest == Attest_Client {
			attestSelf = false
		}
	}
	if endpoint == Endpoint_Client {
		if attest == Attest_Server {
			attestSelf = false
		}
		if attest == Attest_Client {
			attestPeer = false
		}
	}
	return attestSelf, attestPeer
}

func checkAttestationMode(own, peer AttestSelect) error {
	if own == peer {
		log.Tracef("Matching attestation mode: [%v]", own.String())
	} else {
		return fmt.Errorf("mismatching attestation mode, local set to: [%v], while remote is set to: [%v]",
			own.String(), peer.String())
	}
	return nil
}

func (req *AtlsHandshakeRequest) CheckVersion() error {
	if req == nil {
		return fmt.Errorf("internal error: AtlsHandshakeRequest is nil")
	}
	if !strings.EqualFold(atlsProtocolVersion, req.Version) {
		return fmt.Errorf("API version mismatch. Expected AtlsHandshakeRequest version %v, got %v", atlsProtocolVersion, req.Version)
	}
	return nil
}

func (resp *AtlsHandshakeResponse) CheckVersion() error {
	if resp == nil {
		return fmt.Errorf("internal error: AtlsHandshakeResponse is nil")
	}
	if !strings.EqualFold(atlsProtocolVersion, resp.Version) {
		return fmt.Errorf("API version mismatch. Expected AtlsHandshakeResponse version %v, got %v", atlsProtocolVersion, resp.Version)
	}
	return nil
}

func (complete *AtlsHandshakeComplete) CheckVersion() error {
	if complete == nil {
		return fmt.Errorf("internal error: AtlsHandshakeComplete is nil")
	}
	if !strings.EqualFold(atlsProtocolVersion, complete.Version) {
		return fmt.Errorf("API version mismatch. Expected AtlsHandshakeComplete version %v, got %v", atlsProtocolVersion, complete.Version)
	}
	return nil
}
