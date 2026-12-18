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

package main

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	stdlog "log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/certpolicy"
	"github.com/Fraunhofer-AISEC/cmc/internal"
	"github.com/Fraunhofer-AISEC/cmc/provision"
	"github.com/Fraunhofer-AISEC/cmc/provision/endorser"
	"github.com/Fraunhofer-AISEC/cmc/provision/est"
	"github.com/Fraunhofer-AISEC/cmc/verifier"
	log "github.com/sirupsen/logrus"

	_ "github.com/mattn/go-sqlite3"
)

type Server struct {
	server            *http.Server
	estCaKey          crypto.PrivateKey
	estCaChain        []*x509.Certificate
	rootCas           []*x509.Certificate
	certPolicies      *certpolicy.Tree
	snpEndorser       *endorser.SnpEndorser
	tdxEndorser       *endorser.TdxEndorser
	tpmConf           provision.TpmConfig
	auth              map[string]internal.AuthMethod
	tokenPath         string
	publishResults    string
	publishOcsf       string
	publishNetwork    string
	publishFile       string
	publishToken      []byte
	allowSystemCerts  bool
	publishClientCert *tls.Certificate
	namingPolicy      NamingPolicy
	certValidity      time.Duration
	policies          []byte
	policyEngine      verifier.PolicyEngineSelect
	policyOverwrite   bool
	acceptWarn        bool

	//Configuration of OMSP server for fetching manifest revocation information
	omspFolder   string
	omspKey      crypto.PrivateKey
	omspCaChain  []*x509.Certificate
	omspUrl      string
	omspValidity time.Duration
}

func NewServer(c *Config) (*Server, error) {

	tlsCfg := newTlsConfig(c)

	var publishToken []byte
	if c.Publish.Token != "" {
		var err error
		publishToken, err = os.ReadFile(c.Publish.Token)
		if err != nil {
			return nil, fmt.Errorf("failed to read publish token: %w", err)
		}
		publishToken = bytes.TrimSpace(publishToken)
	}

	var publishClientCert *tls.Certificate
	if c.Publish.Cert != "" && c.Publish.Key != "" {
		cert, err := tls.LoadX509KeyPair(c.Publish.Cert, c.Publish.Key)
		if err != nil {
			return nil, fmt.Errorf("failed to load publish client cert: %w", err)
		}
		publishClientCert = &cert
	}

	// Use the system CA root store regardless of the CMC trust
	// pool as the AMD KDS is a production service under a global ca
	snpEndorser, err := endorser.NewSnpEndorser(endorser.AmdKdsUrl, c.Storage.VendorCache, nil, true)
	if err != nil {
		return nil, fmt.Errorf("failed to create snp endorser: %w", err)
	}

	// Collateral proxy for Intel TDX/SGX is optional, as it requires an upstream
	// Intel PCS or PCCS
	var tdxEndorser *endorser.TdxEndorser
	if c.IntelPcs.Url != "" {
		// Additionally use the system CA root store regardless of the CMC trust pool:
		// the Intel PCS is a production service under a global CA, and the root CA CRL
		// is always fetched from the Intel distribution point. Custom PCCS instances
		// with their own certificate are configured via intelPcsRootCas
		tdxEndorser, err = endorser.NewTdxEndorser(c.IntelPcs.Url, c.Storage.VendorCache,
			c.intelPcsRootCas, true)
		if err != nil {
			return nil, fmt.Errorf("failed to create tdx endorser: %w", err)
		}
	}

	s := &http.Server{
		Addr:              c.Est.Address,
		Handler:           nil,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Route internal server errors such as failed TLS handshakes through logrus
		ErrorLog: stdlog.New(log.StandardLogger().WriterLevel(log.WarnLevel), "", 0),
	}

	server := &Server{
		server:       s,
		estCaKey:     c.estCaKey,
		estCaChain:   c.estCaChain,
		rootCas:      c.rootCas,
		certPolicies: c.certPolicies,
		tpmConf: provision.TpmConfig{
			VerifyEkCert: c.Tpm.VerifyEkCert,
			DbPath:       c.Tpm.EkCertDb,
		},
		snpEndorser:       snpEndorser,
		tdxEndorser:       tdxEndorser,
		auth:              c.auth,
		tokenPath:         c.Est.TokenPath,
		publishResults:    c.Publish.Results,
		publishOcsf:       c.Publish.Ocsf,
		publishNetwork:    c.Publish.Network,
		publishFile:       c.Publish.File,
		publishToken:      publishToken,
		allowSystemCerts:  c.Trust.AllowSystemCerts,
		publishClientCert: publishClientCert,
		namingPolicy:      CsrPassthrough{},
		certValidity:      c.certValidity,
		policies:          c.policies,
		policyEngine:      c.policyEngine,
		policyOverwrite:   c.Attestation.PolicyOverwrite,
		acceptWarn:        c.Attestation.AcceptWarn,
		omspFolder:        c.Omsp.Folder,
		omspKey:           c.omspKey,
		omspCaChain:       c.omspCaChain,
		omspUrl:           c.Omsp.Url,
		omspValidity:      c.omspValidity,
	}

	// EST endpoints
	http.HandleFunc(est.EndpointPrefix+est.CacertsEndpoint, server.handleCacerts)

	// Enrollment endpoints, including custom ones, are only served if authentication is configured
	if _, ok := c.auth[est.EnrollEndpoint]; ok {
		http.HandleFunc(est.EndpointPrefix+est.EnrollEndpoint, server.handleSimpleenroll)
		http.HandleFunc(est.EndpointPrefix+est.CsrattrsEndpoint, server.handleCsrattrs)
	}
	if _, ok := c.auth[est.ReenrollEndpoint]; ok {
		http.HandleFunc(est.EndpointPrefix+est.ReenrollEndpoint, server.handleSimplereenroll)
	}
	if _, ok := c.auth[est.TpmActivateEnrollEndpoint]; ok {
		http.HandleFunc(est.EndpointPrefix+est.TpmActivateEnrollEndpoint,
			server.handleTpmActivateEnroll)
	}

	// Hardware vendor collateral endpoints
	server.registerCollateralEndpoints(http.DefaultServeMux)

	// Metadata file serving
	httpHandleMetadata(c.Http.Folder)

	// OMSP Server for fetching manifest revocation information (optional)
	if c.Omsp.Url != "" {
		u, err := url.Parse(c.Omsp.Url)
		if err != nil {
			return nil, fmt.Errorf("failed to parse omsp Endpoint from provided OmspURL: %w", err)
		}
		http.HandleFunc(u.Path, server.handleRevocationRequest)
	}

	// Log and return 404 for unmatched routes
	http.HandleFunc("/", server.handleNotFound)

	return server, nil
}

// newTlsConfig creates the TLS configuration of the EST server. Client certificates are optional
// on the TLS layer and enforced per endpoint by authorize, so that the remaining endpoints stay
// reachable without
func newTlsConfig(c *Config) *tls.Config {

	var tlsCaChain [][]byte
	for _, c := range c.tlsCaChain {
		tlsCaChain = append(tlsCaChain, c.Raw)
	}

	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP521, tls.CurveP384, tls.CurveP256},
		// Client certificates are requested only if an endpoint is configured for them
		ClientAuth: tls.NoClientCert,
		ClientCAs:  nil,
		Certificates: []tls.Certificate{
			{
				Certificate: tlsCaChain,
				PrivateKey:  c.tlsKey,
				Leaf:        c.tlsCaChain[0],
			},
		},
	}

	if c.certAuth() {
		// Only the dedicated client CAs are trusted, never the metadata CAs or the system store
		log.Debugf("Requesting client certificates")
		clientCas := x509.NewCertPool()
		for _, ca := range c.clientCas {
			clientCas.AddCert(ca)
		}
		tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		tlsCfg.ClientCAs = clientCas
	}

	return tlsCfg
}

// registerCollateralEndpoints registers the hardware vendor collateral endpoints,
// which proxy and cache the rate-limited AMD KDS and the Intel PCS or a PCCS. The
// endpoints mirror the vendor APIs, so that CVMs can fetch all collateral from a
// single address without requiring internet access. The Intel endpoints are only
// served if an upstream Intel PCS or PCCS is configured
func (s *Server) registerCollateralEndpoints(mux *http.ServeMux) {

	mux.HandleFunc("GET /vcek/v1/{codeName}/cert_chain", s.handleVcekCertChain)
	mux.HandleFunc("GET /vlek/v1/{codeName}/cert_chain", s.handleVlekCertChain)
	mux.HandleFunc("GET /vcek/v1/{codeName}/{chipId}", s.handleVcek)

	if s.tdxEndorser == nil {
		return
	}

	mux.HandleFunc("GET /sgx/certification/v4/pckcrl", s.handlePckCrl)
	mux.HandleFunc("GET /sgx/certification/v4/tcb", s.handleSgxTcbInfo)
	mux.HandleFunc("GET /tdx/certification/v4/tcb", s.handleTdxTcbInfo)
	mux.HandleFunc("GET /sgx/certification/v4/qe/identity", s.handleSgxQeIdentity)
	mux.HandleFunc("GET /tdx/certification/v4/qe/identity", s.handleTdxQeIdentity)
	mux.HandleFunc("GET "+endorser.IntelRootCaCrlPath, s.handleRootCaCrl)
}

func (s *Server) Serve() error {
	log.Infof("Waiting for EST requests on %v (https)", s.server.Addr)
	err := s.server.ListenAndServeTLS("", "")
	if err != nil {
		return fmt.Errorf("EST server failed: %w", err)
	}
	return nil
}

func httpHandleMetadata(path string) {

	log.Debugf("Serving Directory: %v", path)

	d := filepath.Base(path)

	fs := http.FileServer(http.Dir(path))
	http.Handle("/"+d+"/", logRequest(http.StripPrefix("/"+d, fs)))
}

func logRequest(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Debugf("Received request: %s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		h.ServeHTTP(w, r)
	})
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	log.Debugf("Received request: %s %s from %s - not found", r.Method, r.URL.Path, r.RemoteAddr)
	http.NotFound(w, r)
}

// sendResponse writes a successful response. Write errors are only logged, as the status
// has already been sent
func sendResponse(w http.ResponseWriter, contentType, transferEncoding string, payload []byte) {

	if contentType != "" {
		w.Header().Set(internal.HttpContentTypeHeader, contentType)
	}
	if transferEncoding != "" {
		w.Header().Set(internal.HttpTransferEncodingHeader, transferEncoding)
	}
	w.WriteHeader(http.StatusOK)

	log.Tracef("Sending HTTP response")
	if _, err := w.Write(payload); err != nil {
		log.Warnf("Failed to send HTTP response: %v", err)
	}
}

// writeHttpError logs and sends an error response with the given status code. Server errors
// are logged as errors, rejected client requests as warnings
func writeHttpError(w http.ResponseWriter, req *http.Request, status int, format string,
	args ...interface{},
) {
	msg := fmt.Sprintf(format, args...)
	if status >= http.StatusInternalServerError {
		log.Errorf("%v %v from %v failed with status %v: %v", req.Method, req.URL.Path,
			req.RemoteAddr, status, msg)
	} else {
		log.Warnf("%v %v from %v rejected with status %v: %v", req.Method, req.URL.Path,
			req.RemoteAddr, status, msg)
	}
	http.Error(w, msg, status)
}

// allowMethod rejects requests with a method other than the one the endpoint implements
func allowMethod(w http.ResponseWriter, req *http.Request, method string) bool {
	if req.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeHttpError(w, req, http.StatusMethodNotAllowed, "Method %v not allowed for %v", req.Method,
		req.URL.Path)
	return false
}

// writeAuthError rejects a request whose client could not be authenticated. 401 requires a
// challenge for an HTTP authentication scheme, which only exists for token authentication.
// Endpoints authenticating via TLS client certificates or attestation respond with 403
func (s *Server) writeAuthError(w http.ResponseWriter, req *http.Request, endpoint string,
	err error,
) {
	status := http.StatusForbidden
	if s.auth[endpoint].Has(internal.AuthToken) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="est"`)
		status = http.StatusUnauthorized
	}
	writeHttpError(w, req, status, "Failed to authenticate client: %v", err)
}
