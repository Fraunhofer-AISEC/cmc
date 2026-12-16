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

package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Fraunhofer-AISEC/cmc/rvps/store"
	_ "github.com/mattn/go-sqlite3"
	log "github.com/sirupsen/logrus"
)

// SQLite implementation of store.Index interface based on sqlite3 database
type SQLite struct {
	db *sql.DB
}

// test interface compatibility
var _ store.Index = (*SQLite)(nil)

const (
	tableQuery = "id, type, name, version, version_time, signer, format, origin, created"

	// wait for concurrent writers instead of failing immediately, and do not let writers block readers
	openOptions = "?_busy_timeout=5000&_journal_mode=WAL"
)

func NewSQLiteIndex(path string) (*SQLite, error) {
	log.Infof("Loading sqlite3 index %v", path)

	db, err := sql.Open("sqlite3", path+openOptions)
	if err != nil {
		return nil, fmt.Errorf("failed to load sqlite3 database: %w", err)
	}

	// serialize all access to database to prevent errors (sqlite3 only supports a single writer)
	db.SetMaxOpenConns(1)

	// check if the metadata table already exists or create it
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS metadata (
	sequence INTEGER PRIMARY KEY AUTOINCREMENT,
	id TEXT NOT NULL UNIQUE,
	type TEXT NOT NULL,
	name TEXT NOT NULL,
	version TEXT NOT NULL,
	version_time INTEGER NOT NULL,
	signer TEXT NOT NULL,
	format TEXT NOT NULL,
	origin TEXT NOT NULL,
	created TEXT NOT NULL
	)`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to create sqlite3 database table metadata: %w", err)
	}

	// check if the lookup index for the metadata table already exists or create it (to speed up common lookup patterns)
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS index_metadata_type_name_version ON metadata (type, name, version_time)"); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to create sqlite3 database index index_metadata_type_name_version: %w", err)
	}

	// check if the reference hash table already exists or create it (reverse lookup from a reference value to the manifests containing it)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS reference_hash (
	algorithm TEXT NOT NULL,
	hash TEXT NOT NULL,
	manifest_id TEXT NOT NULL,
	PRIMARY KEY(algorithm, hash, manifest_id)
	) WITHOUT ROWID`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to create sqlite3 database table reference_hash: %w", err)
	}

	// check if the image manifest table already exists or create it (lookup from a manifest name to the image descriptions referencing it)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS image_manifest (
	manifest_name TEXT NOT NULL,
	image_id TEXT NOT NULL,
	PRIMARY KEY(manifest_name, image_id)
	) WITHOUT ROWID`); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to create sqlite3 database table image_manifest: %w", err)
	}
	return &SQLite{db: db}, nil
}

func (s *SQLite) Close() {
	s.db.Close()
}

func (s *SQLite) Insert(ctx context.Context, e store.EntryInfo, refs store.References) (bool, error) {
	// use a transaction, given that the insert consists of multiple table manipulations
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("failed to begin sqlite3 transaction: %w", err)
	}
	defer tx.Rollback()

	// try to insert the entry into the table
	exec := fmt.Sprintf(`INSERT OR IGNORE INTO metadata (%v) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, tableQuery)
	res, err := tx.ExecContext(ctx, exec, e.Id, e.Type, e.Name, e.Version, e.VersionTime, e.Signer, e.Format, e.Origin, e.Created)
	if err != nil {
		return false, fmt.Errorf("failed to insert into sqlite3 database: %w", err)
	}

	// check if an actual insertion occurred, as the entry otherwise already existed, and no more updates are necessary
	count, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to check affected rows: %w", err)
	}
	if count == 0 {
		return false, nil
	}

	// insert all of the reference hashes mapping back to the entry
	if len(refs.Hashes) > 0 {
		stmt, err := tx.PrepareContext(ctx, "INSERT OR IGNORE INTO reference_hash (algorithm, hash, manifest_id) VALUES (?, ?, ?)")
		if err != nil {
			return false, fmt.Errorf("failed to prepare reference hash insertion: %w", err)
		}
		defer stmt.Close()
		for _, hash := range refs.Hashes {
			if _, err := stmt.ExecContext(ctx, hash.Algorithm, hash.Hash, e.Id); err != nil {
				return false, fmt.Errorf("failed to insert reference hash into sqlite3 database: %w", err)
			}
		}
	}

	// insert all of the linked manifest names mapping back to the entry
	if len(refs.Manifests) > 0 {
		stmt, err := tx.PrepareContext(ctx, "INSERT OR IGNORE INTO image_manifest (manifest_name, image_id) VALUES (?, ?)")
		if err != nil {
			return false, fmt.Errorf("failed to prepare image manifest insertion: %w", err)
		}
		defer stmt.Close()
		for _, name := range refs.Manifests {
			if _, err := stmt.ExecContext(ctx, name, e.Id); err != nil {
				return false, fmt.Errorf("failed to insert image manifest into sqlite3 database: %w", err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to commit sqlite3 transaction: %w", err)
	}
	return true, nil
}

func (s *SQLite) ByID(ctx context.Context, id string) (*store.EntryInfo, error) {
	return s.fetch(ctx, fmt.Sprintf("SELECT %v FROM metadata WHERE id = ? LIMIT 1", tableQuery), id)
}

func (s *SQLite) Latest(ctx context.Context, kind, name string, signer *string) (*store.EntryInfo, error) {
	filter, args := "", []any{kind, name}

	if signer != nil {
		filter = " AND signer = ?"
		args = append(args, signer)
	}

	return s.fetch(ctx, fmt.Sprintf("SELECT %v FROM metadata WHERE type = ? AND name = ?%v ORDER BY version_time DESC, sequence DESC LIMIT 1", tableQuery, filter), args...)
}

func (s *SQLite) List(ctx context.Context, f store.Filter, offset uint) ([]store.EntryInfo, error) {
	// construct the filter statement for the query depending on the provided parameter
	filter, args := "", make([]any, 0, 5)
	for _, c := range []struct{ column, value string }{{"type", f.Kind}, {"name", f.Name}, {"signer", f.Signer}} {
		if c.value != "" {
			if filter == "" {
				filter = "WHERE "
			} else {
				filter += " AND "
			}
			filter += c.column + " = ?"
			args = append(args, c.value)
		}
	}
	args = append(args, store.ListPageSize, int64(offset))

	// perform the actual query for the given information (sequence as final criteria to ensure a stable order across pages)
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf("SELECT %v FROM metadata %v ORDER BY type, name, version_time DESC, sequence DESC LIMIT ? OFFSET ?",
		tableQuery, filter), args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list sqlite3 database: %w", err)
	}
	defer rows.Close()

	// unpack all of the queried rows
	return rowsToEntries(rows)
}

func (s *SQLite) ResolveHashes(ctx context.Context, hashes []store.ReferenceHash) ([]store.HashMatch, error) {
	if len(hashes) == 0 {
		return nil, nil
	}

	// resolve all hashes within a single read transaction, to ensure one consistent state
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin sqlite3 transaction: %w", err)
	}
	defer tx.Rollback()

	// create the query for the manifests containing a hash (via the primary key of the reference hash table)
	stmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`SELECT %v FROM
	reference_hash AS h INNER JOIN metadata ON metadata.id = h.manifest_id
	WHERE h.algorithm = ? AND h.hash = ? ORDER BY metadata.sequence`, tableQuery))
	if err != nil {
		return nil, fmt.Errorf("failed to prepare sqlite3 reference hash resolution: %w", err)
	}
	defer stmt.Close()

	// look up each distinct hash and collect the matches (in the order of the hashes)
	var matches []store.HashMatch
	seen := make(map[store.ReferenceHash]bool, len(hashes))
	for _, hash := range hashes {
		if seen[hash] {
			continue
		}
		seen[hash] = true

		entries, err := queryEntries(ctx, stmt, hash.Algorithm, hash.Hash)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve reference hash from sqlite3 database: %w", err)
		}
		for _, e := range entries {
			matches = append(matches, store.HashMatch{ReferenceHash: hash, Entry: e})
		}
	}
	return matches, nil
}

func (s *SQLite) ResolveImages(ctx context.Context, manifests []string) ([]store.EntryInfo, error) {
	if len(manifests) == 0 {
		return nil, nil
	}

	// resolve all names within a single read transaction, to ensure one consistent state
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to begin sqlite3 transaction: %w", err)
	}
	defer tx.Rollback()

	// create the query for the image descriptions referencing a manifest name
	stmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`SELECT %v FROM
	image_manifest AS i INNER JOIN metadata ON metadata.id = i.image_id
	WHERE i.manifest_name = ? ORDER BY metadata.sequence`, tableQuery))
	if err != nil {
		return nil, fmt.Errorf("failed to prepare sqlite3 image resolution: %w", err)
	}
	defer stmt.Close()

	// look up each distinct name and collect the images, which have not been found by a previous name
	var images []store.EntryInfo
	seenNames, seenImages := make(map[string]bool, len(manifests)), make(map[string]bool)
	for _, name := range manifests {
		if seenNames[name] {
			continue
		}
		seenNames[name] = true

		entries, err := queryEntries(ctx, stmt, name)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve image descriptions from sqlite3 database: %w", err)
		}
		for _, e := range entries {
			if !seenImages[e.Id] {
				seenImages[e.Id] = true
				images = append(images, e)
			}
		}
	}
	return images, nil
}

func (s *SQLite) fetch(ctx context.Context, query string, args ...any) (*store.EntryInfo, error) {
	// perform the actual query for the given information
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch from sqlite3 database: %w", err)
	}
	defer rows.Close()

	// unpack the found row (can at most be one)
	entries, err := rowsToEntries(rows)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	return &entries[0], nil
}

func queryEntries(ctx context.Context, stmt *sql.Stmt, args ...any) ([]store.EntryInfo, error) {
	rows, err := stmt.QueryContext(ctx, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return rowsToEntries(rows)
}
func rowsToEntries(rows *sql.Rows) ([]store.EntryInfo, error) {
	var entries []store.EntryInfo

	// iterate over all entries in the sql selection and unpack them
	for rows.Next() {
		var e store.EntryInfo
		if err := rows.Scan(&e.Id, &e.Type, &e.Name, &e.Version, &e.VersionTime, &e.Signer, &e.Format, &e.Origin, &e.Created); err != nil {
			return nil, fmt.Errorf("failed to unpack row: %w", err)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate rows: %w", err)
	}
	return entries, nil
}
