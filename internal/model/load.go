package model

import (
	"encoding/json"
	"fmt"
	"os"
)

// Load reads a snapshot from a JSON file.
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Decode(b)
}

// Decode parses a snapshot and checks its schema version.
func Decode(b []byte) (*Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	if s.Schema != SnapshotSchema {
		return nil, fmt.Errorf("snapshot: unsupported schema %d (expected %d)", s.Schema, SnapshotSchema)
	}
	if s.Tool != "trousseau" {
		return nil, fmt.Errorf("snapshot: not a Trousseau inventory")
	}
	return &s, nil
}
