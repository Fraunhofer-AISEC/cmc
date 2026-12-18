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

package api

const Version = "0.1.0"

type NameEntry struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Signer string `json:"signer,omitempty"`
}

type MetadataEntry struct {
	Data    []byte `json:"data"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Version string `json:"version"`
	Signer  string `json:"signer"`
}

type QueryRequest struct {
	Version string      `json:"version"`
	Ids     []string    `json:"ids,omitempty"`
	Names   []NameEntry `json:"names,omitempty"`
	Resolve bool        `json:"resolve,omitempty"`
}

type QueryResponse struct {
	Version      string                   `json:"version"`
	Metadata     map[string]MetadataEntry `json:"metadata"`
	UnknownIds   []string                 `json:"unknownIds,omitempty"`
	UnknownNames []NameEntry              `json:"unknownNames,omitempty"`
}

type MetadataInfo struct {
	Id      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Signer  string `json:"signer"`
	Created string `json:"created"`
	Origin  string `json:"origin"`
	Format  string `json:"format"`
}

type ResolveMeasurement struct {
	Algorithm string `json:"algorithm"`
	Hash      string `json:"hash"`
}

type ResolveRequest struct {
	Version      string               `json:"version"`
	Measurements []ResolveMeasurement `json:"measurements"`
	Resolve      bool                 `json:"resolve,omitempty"`
}

type ResolveMapping struct {
	ResolveMeasurement
	Manifest string `json:"manifest"`
}

type ResolveResponse struct {
	Version             string                   `json:"version"`
	Metadata            map[string]MetadataEntry `json:"metadata"`
	ImageDescriptions   []string                 `json:"imageDescriptions,omitempty"`
	Mapping             []ResolveMapping         `json:"mapping,omitempty"`
	UnknownMeasurements []ResolveMeasurement     `json:"unknownMeasurements,omitempty"`
	UnknownNames        []NameEntry              `json:"unknownNames,omitempty"`
}
