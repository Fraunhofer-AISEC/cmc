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

//go:build !nodefaults || grpc

package main

import (
	"context"
	"errors"
	"fmt"

	"encoding/json"

	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"

	// local modules

	"github.com/Fraunhofer-AISEC/cmc/api"
	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/cmc"
	"github.com/Fraunhofer-AISEC/cmc/grpcapi"
	"github.com/Fraunhofer-AISEC/cmc/internal"
	"github.com/Fraunhofer-AISEC/cmc/keymgr"
	m "github.com/Fraunhofer-AISEC/cmc/measure"
	"github.com/Fraunhofer-AISEC/cmc/prover"
	"github.com/Fraunhofer-AISEC/cmc/verifier"
	oci "github.com/opencontainers/runtime-spec/specs-go"
)

type GrpcServerWrapper struct{}

// GrpcServer is the gRPC server structure
type GrpcServer struct {
	grpcapi.UnimplementedCMCServiceServer
	cmc        *cmc.Cmc
	serializer ar.Serializer
}

func init() {
	servers["grpc"] = GrpcServerWrapper{}
}

func (wrapper GrpcServerWrapper) Serve(addr string, cmc *cmc.Cmc) error {

	// Currently, we do not yet support protobuf-serialized attestation reports
	// Therefore, simply user CBOR, as it is binary as well
	serializer, err := ar.NewCborSerializer()
	if err != nil {
		return fmt.Errorf("failed to init cbor serializer: %w", err)
	}

	server := &GrpcServer{
		cmc:        cmc,
		serializer: serializer,
	}

	listener, err := listen(addr)
	if err != nil {
		return err
	}
	defer listener.Close()

	// Start gRPC server
	s := grpc.NewServer(grpc.UnaryInterceptor(logInterceptor))
	grpcapi.RegisterCMCServiceServer(s, server)

	err = s.Serve(listener)
	if err != nil {
		return fmt.Errorf("failed to serve: %v", err)
	}

	return nil
}

// logInterceptor logs each gRPC request and its outcome
func logInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	addr := "unknown"
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		addr = p.Addr.String()
	}
	log.Infof("Received grpc request %v from %v", info.FullMethod, addr)

	resp, err := handler(ctx, req)
	if err != nil {
		log.Warnf("Failed grpc request %v: %v", info.FullMethod, err)
		return nil, err
	}

	log.Infof("Sent grpc response %v", info.FullMethod)
	return resp, nil
}

func (s *GrpcServer) Attest(ctx context.Context, req *grpcapi.AttestationRequest) (*grpcapi.AttestationResponse, error) {

	if len(s.cmc.Drivers) == 0 {
		return nil, errors.New("attest: no drivers configured")
	}

	if err := grpcapi.CheckVersion(req.Version); err != nil {
		return nil, fmt.Errorf("version check failed: %w", err)
	}

	log.Debugf("Peer sent request with %v cached items", len(req.Cached))

	// Request updated OMSP responses if stored ones are too old
	s.cmc.UpdateOmsps()

	report, err := prover.Generate(req.Nonce, req.Claims, req.Cached, s.cmc.GetMetadata(), s.cmc.Drivers,
		s.serializer, s.cmc.HashAlg)
	if err != nil {
		return nil, fmt.Errorf("failed to generate attestation report: %w", err)
	}

	resp := &grpcapi.AttestationResponse{
		Version: grpcapi.GetVersion(),
		Report:  report,
	}

	return resp, nil
}

func (s *GrpcServer) Verify(ctx context.Context, req *grpcapi.VerificationRequest) (*grpcapi.VerificationResponse, error) {

	if err := grpcapi.CheckVersion(req.Version); err != nil {
		return nil, fmt.Errorf("version check failed: %w", err)
	}

	log.Debugf("Verifying attestation report from peer %q", req.Peer)

	result := verifier.Verify(req.Report, req.Nonce, verifier.VerifyOptions{
		Policies:        req.Policies,
		PolicyEngine:    s.cmc.PolicyEngineSelect,
		PolicyOverwrite: s.cmc.PolicyOverwrite,
		MetadataCas:     s.cmc.RootCas,
		PeerCache:       s.cmc.PeerCache,
		Peer:            req.Peer,
		PeerAddr:        req.PeerAddr,
		CheckOmsp:       s.cmc.Metadata.Omsp.Enabled,
		LocalRole:       s.cmc.LocalRole,
	})

	// grpc only: marshal attestation result in JSON as we do not have protobuf
	// definitions
	data, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal the attestation result")
	}

	response := &grpcapi.VerificationResponse{
		Version: grpcapi.GetVersion(),
		Result:  data,
	}

	return response, nil
}

func (s *GrpcServer) Measure(ctx context.Context, req *grpcapi.MeasureRequest) (*grpcapi.MeasureResponse, error) {

	var success bool

	if err := grpcapi.CheckVersion(req.Version); err != nil {
		return nil, fmt.Errorf("version check failed: %w", err)
	}

	// oci spec in protobuf is marshaled as bytes
	spec := new(oci.Spec)
	ser, err := ar.DetectSerialization(req.MeasureEvent.CtrData.OciSpec)
	if err != nil {
		log.Warnf("failed to detect oci spec serialization: %v", err)
	} else {
		err = ser.Unmarshal(req.MeasureEvent.CtrData.OciSpec, spec)
		if err != nil {
			log.Warnf("failed to unmarshal grpc oci spec: %v", err)
		}
	}

	err = m.Measure(toComponent(req.MeasureEvent, spec), s.serializer,
		s.cmc.Attestation.Containers.Log, s.cmc.Attestation.Containers.TrustAnchor)
	if err != nil {
		log.Errorf("Failed to record measurement: %v", err)
		success = false
	} else {
		success = true
	}

	response := &grpcapi.MeasureResponse{
		Version: grpcapi.GetVersion(),
		Success: success,
	}

	return response, nil
}

func (s *GrpcServer) TLSCreate(ctx context.Context, req *grpcapi.TLSCreateRequest) (*grpcapi.TLSCreateResponse, error) {

	log.Tracef("Enrolling new key type %v, alg %v", req.KeyConfig.Type, req.KeyConfig.Alg)

	keyId, err := s.cmc.KeyMgr.EnrollKey(&keymgr.KeyEnrollmentParams{
		KeyConfig: api.TLSKeyConfig{
			Type:        req.KeyConfig.Type,
			Alg:         req.KeyConfig.Alg,
			Cn:          req.KeyConfig.Cn,
			DNSNames:    req.KeyConfig.DnsNames,
			IPAddresses: req.KeyConfig.IpAddresses,
		},
		Attest:     s.cmc.EnrollmentAttest,
		Metadata:   s.cmc.GetMetadata(),
		Drivers:    s.cmc.Drivers,
		Serializer: s.serializer,
		ArHashAlg:  s.cmc.HashAlg,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create key: %v", err)
	}

	sr := &grpcapi.TLSCreateResponse{
		Version: grpcapi.GetVersion(),
		KeyId:   keyId,
	}

	return sr, nil
}

// Signs TLS handshake data via hardware-based keys
func (s *GrpcServer) TLSSign(ctx context.Context, req *grpcapi.TLSSignRequest) (*grpcapi.TLSSignResponse, error) {

	if err := grpcapi.CheckVersion(req.Version); err != nil {
		return nil, fmt.Errorf("version check failed: %w", err)
	}

	signature, err := Sign(s.cmc.KeyMgr, req.KeyId, req.HashAlg, req.Content)
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}

	// Create response
	sr := &grpcapi.TLSSignResponse{
		Version:       grpcapi.GetVersion(),
		SignedContent: signature,
	}

	return sr, nil
}

// Loads public key for tls certificate
func (s *GrpcServer) TLSCert(ctx context.Context, req *grpcapi.TLSCertRequest) (*grpcapi.TLSCertResponse, error) {

	if err := grpcapi.CheckVersion(req.Version); err != nil {
		return nil, fmt.Errorf("version check failed: %w", err)
	}

	// provide TLS certificate chain
	certChain, err := s.cmc.KeyMgr.GetCertChain(req.KeyId)
	if err != nil {
		return nil, fmt.Errorf("failed to get cert chain: %w", err)
	}

	certs := internal.WriteCertsPem(certChain)
	log.Debugf("Obtained TLS cert chain of length %v for key %v", len(certs), req.KeyId)

	resp := &grpcapi.TLSCertResponse{
		Version:     grpcapi.GetVersion(),
		Certificate: certs,
	}
	resp.Certificate = internal.WriteCertsPem(certChain)

	return resp, nil
}

// Fetches the peer cache for a specified peer
func (s *GrpcServer) PeerCache(ctx context.Context, req *grpcapi.PeerCacheRequest) (*grpcapi.PeerCacheResponse, error) {

	if err := grpcapi.CheckVersion(req.Version); err != nil {
		return nil, fmt.Errorf("version check failed: %w", err)
	}

	resp := &grpcapi.PeerCacheResponse{
		Version: grpcapi.GetVersion(),
		Cache:   s.cmc.PeerCache.GetKeys(req.Peer),
	}
	log.Debugf("Collected %v peer cache items for peer %q", len(resp.Cache), req.Peer)

	return resp, nil
}

func toComponent(c *grpcapi.Component, spec *oci.Spec) *ar.Component {
	component := &ar.Component{
		Type:        c.Type,
		Name:        c.Name,
		Hashes:      toGRPCHashes(c.Hashes),
		Version:     c.Version,
		Optional:    c.Optional,
		Description: c.Description,
		CtrData: &ar.CtrData{
			ConfigSha256: c.CtrData.ConfigSha256,
			RootfsSha256: c.CtrData.RootfsSha256,
			OciSpec:      spec,
		},
	}
	component.SetIndex(int(c.Index))
	return component
}

func toGRPCHashes(hashes []*grpcapi.Hash) []ar.ReferenceHash {
	out := make([]ar.ReferenceHash, 0, len(hashes))
	for _, h := range hashes {
		out = append(out, ar.ReferenceHash{
			Alg:     h.Alg,
			Content: h.Content,
		})
	}
	return out
}
