// Copyright (c) 2026 Fraunhofer AISEC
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
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"

	ar "github.com/Fraunhofer-AISEC/cmc/attestationreport"
	"github.com/Fraunhofer-AISEC/cmc/internal"
	"github.com/Fraunhofer-AISEC/cmc/provision"

	log "github.com/sirupsen/logrus"

	_ "github.com/mattn/go-sqlite3"
)

func (s *Server) handleRevocationRequest(w http.ResponseWriter, req *http.Request) {
	log.Debugf("Received /omsp request from %v", req.RemoteAddr)

	if !allowMethod(w, req, http.MethodPost) {
		return
	}

	var ser ar.Serializer
	var err error

	ct, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
	switch ct {
	case "application/json":
		ser, err = ar.NewJsonSerializer()
		if err != nil {
			writeHttpError(w, req, http.StatusInternalServerError, "failed to generate JSON serializer: %v", err)
			return
		}
	case "application/cbor":
		ser, err = ar.NewCborSerializer()
		if err != nil {
			writeHttpError(w, req, http.StatusInternalServerError, "failed to generate CBOR serializer: %v", err)
			return
		}
	default:
		writeHttpError(w, req, http.StatusUnsupportedMediaType, "Content-Type %v not supported for /omsp request", req.Header["Content-Type"])
		return
	}

	payload, err := io.ReadAll(req.Body)
	if err != nil {
		writeHttpError(w, req, http.StatusBadRequest, "Failed to read HTTP request body: %v", err)
		return
	}

	var omspReq provision.OmspRequest
	err = ser.Unmarshal(payload, &omspReq)
	if err != nil {
		writeHttpError(w, req, http.StatusBadRequest, "failed to unmarshal OMSP request: %v", err)
		return
	}

	if omspReq.ArVersion != ar.GetReportVersion() {
		writeHttpError(w, req, http.StatusBadRequest, "version mismatch for AR version: %s vs. %s", omspReq.ArVersion, ar.GetReportVersion())
		return
	}

	now := time.Now().UTC()
	thisUpdate := now.Format(time.RFC3339)
	nextUpdate := now.Add(s.omspValidity).Format(time.RFC3339)

	var omspResp ar.Metadata
	omspResp.Type = ar.TYPE_OMSP_RESPONSE
	omspResp.Server = s.omspUrl
	omspResp.ProducedAt = thisUpdate

	// Retrieve the revocation status based on manifest hash from the configured folder
	for _, hash := range omspReq.ManifestHashes {
		log.Tracef("Retrieving OMSP response for manifest with hash %v", hash)

		// A valid hex string cannot contain path separators, which prevents path traversal
		if _, err := hex.DecodeString(hash); err != nil || hash == "" {
			writeHttpError(w, req, http.StatusBadRequest, "Invalid manifest hash %q", hash)
			return
		}
		file := filepath.Join(s.omspFolder, hash+".json")

		fileInfo, err := os.Stat(file)
		if errors.Is(err, os.ErrNotExist) {
			log.Tracef("File %v does not exist, i.e., manifest for this software is unknown", file)
			omspResp.Responses = append(omspResp.Responses, ar.SingleOmspResponse{
				ManifestHash: hash,
				Status:       ar.OmspStatusUnknown,
				ThisUpdate:   thisUpdate,
				NextUpdate:   nextUpdate,
			})
			continue
		} else if err != nil {
			writeHttpError(w, req, http.StatusInternalServerError, "Failed to retrieve OMSP response for %v: %v", hash, err)
			return
		}
		if !fileInfo.Mode().IsRegular() {
			writeHttpError(w, req, http.StatusInternalServerError, "OMSP response for %v is not a regular file", hash)
			return
		}

		data, err := os.ReadFile(file)
		if err != nil {
			writeHttpError(w, req, http.StatusInternalServerError, "Failed to read OMSP response for %v: %v", hash, err)
			return
		}
		var singleResp ar.SingleOmspResponse
		if err := json.Unmarshal(data, &singleResp); err != nil {
			writeHttpError(w, req, http.StatusInternalServerError, "Failed to unmarshal OMSP response for %v: %v", hash, err)
			return
		}
		// The files only hold the status, the validity period starts with each response
		singleResp.ManifestHash = hash
		singleResp.ThisUpdate = thisUpdate
		singleResp.NextUpdate = nextUpdate
		omspResp.Responses = append(omspResp.Responses, singleResp)
	}

	unknown := 0
	for _, r := range omspResp.Responses {
		if r.Status == ar.OmspStatusUnknown {
			unknown++
		}
	}
	log.Debugf("Serving OMSP status for %v manifests (%v unknown) to %v",
		len(omspResp.Responses), unknown, req.RemoteAddr)

	data, err := ser.Marshal(omspResp)
	if err != nil {
		writeHttpError(w, req, http.StatusInternalServerError, "Failed to marshal OMSP request: %v", err)
		return
	}

	// Load OMSP key and sign JWS with the generated payload with it
	log.Tracef("Signing OMSP Response with omspKey")
	respBody, err := internal.Sign(data, s.omspKey, ser.String(), s.omspCaChain)
	if err != nil {
		writeHttpError(w, req, http.StatusInternalServerError, "Failed to sign OMSP response: %v", err)
		return
	}

	sendResponse(w, ct, "", []byte(respBody))
}
