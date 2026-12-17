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

package server

import (
	"cmp"
	"slices"

	"github.com/Fraunhofer-AISEC/cmc/rvps/store"
)

type ManifestCandidate struct {
	Entry        store.EntryInfo
	Measurements []int
}

type ManifestSelection struct {
	Selected []ManifestCandidate
	Unknown  []int
}

// Select the smallest set of manifests, which can explain all measurements (at most one version is selected per
// manifest; output is deterministic in the order of the measurements; all refernce hashes must be normalized)
func SelectManifests(measurements []store.ReferenceHash, matches []store.HashMatch) ManifestSelection {
	type UniqueEntry struct {
		source  []int
		hits    int
		covered bool
	}
	type Candidate struct {
		entry  store.EntryInfo
		hashes []*UniqueEntry
	}
	type Pair struct {
		entry *UniqueEntry
		id    string
	}

	// create the map of unique measurements and update its sources
	unique := make(map[store.ReferenceHash]*UniqueEntry, len(measurements))
	for i, measurement := range measurements {
		if entry := unique[measurement]; entry == nil {
			unique[measurement] = &UniqueEntry{}
		}
		unique[measurement].source = append(unique[measurement].source, i)
	}

	// collect the candidates with the distinct hashes they explain (each pair of candidate and hash only once)
	candidates, seen := make(map[string]*Candidate), make(map[Pair]bool, len(matches))
	for _, match := range matches {
		entry := unique[match.ReferenceHash]
		if entry == nil {
			continue
		}
		c, ok := candidates[match.Entry.Id]
		if !ok {
			c = &Candidate{entry: match.Entry}
			candidates[match.Entry.Id] = c
		}
		if pair := (Pair{entry, match.Entry.Id}); !seen[pair] {
			seen[pair] = true
			c.hashes = append(c.hashes, entry)
			unique[match.ReferenceHash].hits++
		}
	}

	// create a deterministic order over the candidates linked to the ordering provided by the caller
	// (by name and newest version first, as the first of multiple equally good candidates is selected)
	ordered := make([]*Candidate, 0, len(candidates))
	for _, c := range candidates {
		slices.SortFunc(c.hashes, func(a, b *UniqueEntry) int {
			return slices.Compare(a.source, b.source)
		})
		ordered = append(ordered, c)
	}
	slices.SortFunc(ordered, func(a, b *Candidate) int {
		return cmp.Or(cmp.Compare(a.entry.Name, b.entry.Name), cmp.Compare(b.entry.VersionTime, a.entry.VersionTime), cmp.Compare(a.entry.Id, b.entry.Id))
	})

	// greedily select the candidates, which explain the most uncovered hashes and sort the selection for deterministic
	// results (weighted comparison to ensure frequent measurements, such as separators, dont outweigh single measurements)
	selection, selectedNames := ManifestSelection{}, make(map[string]bool)
	for {
		var best *Candidate
		bestScore, bestCount := 0.0, 0

		// iterate over the ordered candidates and look for the best entry, for which the
		// name has not yet been selected, and it covers the most frequent measurements
		for _, c := range ordered {
			if selectedNames[c.entry.Name] {
				continue
			}
			score, count := 0.0, 0
			for _, entry := range c.hashes {
				if !entry.covered {
					score += (1 / float64(entry.hits))
					count++
				}
			}
			if count > 0 && (best == nil || score > bestScore || (score == bestScore && count > bestCount)) {
				best, bestScore, bestCount = c, score, count
			}
		}
		if best == nil {
			break
		}
		selectedNames[best.entry.Name] = true

		// setup the selected candidate to explain all measurements it can (including already covered measurements)
		selected := ManifestCandidate{Entry: best.entry}
		for _, entry := range best.hashes {
			selected.Measurements = append(selected.Measurements, entry.source...)
			entry.covered = true
		}
		slices.Sort(selected.Measurements)
		selection.Selected = append(selection.Selected, selected)
	}

	// collect any remaining measurements, which could not be explained
	for i, measurement := range measurements {
		if unique[measurement].hits == 0 {
			selection.Unknown = append(selection.Unknown, i)
		}
	}
	return selection
}
