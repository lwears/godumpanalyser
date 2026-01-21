package main

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestParseHash(t *testing.T) {
	admins := map[string]string{
		"administrator": "",
		"svc_admin":     "",
	}

	tests := []struct {
		name    string
		line    string
		admins  map[string]string
		want    Hash
		wantErr bool
	}{
		{
			name:   "valid standard user",
			line:   "DOMAIN\\user:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::enabled",
			admins: admins,
			want: Hash{
				Domain:     "domain",
				User:       "user",
				LM:         "aad3b435b51404eeaad3b435b51404ee",
				NTLM:       "31d6cfe0d16ae931b73c59d7e0c089c0",
				Enabled:    true,
				isComputer: false,
				isAdmin:    false,
			},
			wantErr: false,
		},
		{
			name:   "valid admin user",
			line:   "DOMAIN\\administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::enabled",
			admins: admins,
			want: Hash{
				Domain:     "domain",
				User:       "administrator",
				LM:         "aad3b435b51404eeaad3b435b51404ee",
				NTLM:       "31d6cfe0d16ae931b73c59d7e0c089c0",
				Enabled:    true,
				isComputer: false,
				isAdmin:    true,
			},
			wantErr: false,
		},
		{
			name:   "computer account",
			line:   "DOMAIN\\DESKTOP-123$:1000:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::enabled",
			admins: admins,
			want: Hash{
				Domain:     "domain",
				User:       "desktop-123$",
				LM:         "aad3b435b51404eeaad3b435b51404ee",
				NTLM:       "31d6cfe0d16ae931b73c59d7e0c089c0",
				Enabled:    true,
				isComputer: true,
				isAdmin:    false,
			},
			wantErr: false,
		},
		{
			name:   "disabled account",
			line:   "DOMAIN\\user:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::disabled",
			admins: admins,
			want: Hash{
				Domain:     "domain",
				User:       "user",
				LM:         "aad3b435b51404eeaad3b435b51404ee",
				NTLM:       "31d6cfe0d16ae931b73c59d7e0c089c0",
				Enabled:    false,
				isComputer: false,
				isAdmin:    false,
			},
			wantErr: false,
		},
		{
			name:    "blank line",
			line:    "",
			admins:  admins,
			want:    Hash{},
			wantErr: true,
		},
		{
			name:    "malformed line - missing fields",
			line:    "user:500:hash",
			admins:  admins,
			want:    Hash{},
			wantErr: true,
		},
		{
			name:    "malformed line - short NTLM hash",
			line:    "user:500:aad3b435b51404eeaad3b435b51404ee:short:::enabled",
			admins:  admins,
			want:    Hash{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseHash(tt.line, tt.admins)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseHash() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseHash() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func BenchmarkParseHash(b *testing.B) {
	line := "DOMAIN\\user:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::enabled"
	admins := map[string]string{"administrator": ""}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ParseHash(line, admins)
	}
}

func TestAddToStats(t *testing.T) {
	tests := []struct {
		name     string
		hash     Hash
		all      bool
		expected func(*Stats) bool
	}{
		{
			name: "enabled user, basic stats",
			hash: Hash{
				User:    "user1",
				NTLM:    "31d6cfe0d16ae931b73c59d7e0c089c0",
				LM:      "aad3b435b51404eeaad3b435b51404ee",
				Enabled: true,
				Domain:  "CORP",
			},
			all: false,
			expected: func(s *Stats) bool {
				return s.hashes == 1 && s.enabledAccounts == 1 && len(s.domains) == 1 && s.domains[0] == "corp"
			},
		},
		{
			name: "disabled user, all=false (should skip extra stats)",
			hash: Hash{
				User:    "user2",
				NTLM:    "31d6cfe0d16ae931b73c59d7e0c089c0",
				LM:      "aad3b435b51404eeaad3b435b51404ee",
				Enabled: false,
			},
			all: false,
			expected: func(s *Stats) bool {
				return s.hashes == 1 && s.disabledAccounts == 1 && s.blankPasswords == 0
			},
		},
		{
			name: "disabled user, all=true (should include extra stats)",
			hash: Hash{
				User:    "user2",
				NTLM:    "31d6cfe0d16ae931b73c59d7e0c089c0", // Blank password NTLM
				LM:      "aad3b435b51404eeaad3b435b51404ee",
				Enabled: false,
			},
			all: true,
			expected: func(s *Stats) bool {
				return s.hashes == 1 && s.disabledAccounts == 1 && s.blankPasswords == 1
			},
		},
		{
			name: "computer account",
			hash: Hash{
				User:       "comp$",
				isComputer: true,
				Enabled:    true,
			},
			all: false,
			expected: func(s *Stats) bool {
				return s.computerAccounts == 1
			},
		},
		{
			name: "admin user tracking",
			hash: Hash{
				User:    "admin1",
				NTLM:    "hash1",
				isAdmin: true,
				Enabled: true,
			},
			all: false,
			expected: func(s *Stats) bool {
				return s.admins["admin1"] == "hash1"
			},
		},
		{
			name: "LM hash present",
			hash: Hash{
				User:    "user3",
				LM:      "not-blank-lm",
				Enabled: true,
			},
			all: false,
			expected: func(s *Stats) bool {
				return len(s.lmHashes) == 1 && s.lmHashes[0][0] == "user3"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Stats{
				admins: make(map[string]string),
			}
			s.AddToStats(tt.hash, tt.all)
			if !tt.expected(s) {
				t.Errorf("AddToStats() failed requirements for %v. Stats: %+v", tt.name, s)
			}
		})
	}
}

func TestBuildDuplicateHashStats(t *testing.T) {
	tests := []struct {
		name      string
		idxHashes IndexedHashes
		threshold int
		want      func(BuiltStats) bool
	}{
		{
			name: "single occurrence hash (no duplicates)",
			idxHashes: IndexedHashes{
				"hash1": {"user1"},
				"hash2": {"user2"},
			},
			threshold: 2,
			want: func(bs BuiltStats) bool {
				return len(bs.duplicatedHashes) == 0 && len(bs.ntlmCsvRecords) == 0 && len(bs.latexLines) == 0
			},
		},
		{
			name: "duplicated hashes found with default threshold 2",
			idxHashes: IndexedHashes{
				"hash1": {"user1", "user2"},
				"hash2": {"user3"},
				"hash3": {"user4", "user5", "user6"},
			},
			threshold: 2,
			want: func(bs BuiltStats) bool {
				// Should have 2 duplicated hashes (hash1 and hash3)
				if len(bs.duplicatedHashes) != 2 {
					return false
				}
				// Verify CSV records count
				if len(bs.ntlmCsvRecords) != 2 {
					return false
				}
				// Verify sorting (most frequent first)
				if bs.ntlmCsvRecords[0][0] != "3" || bs.ntlmCsvRecords[0][1] != "hash3" {
					return false
				}
				return len(bs.latexLines) == 2
			},
		},
		{
			name: "duplicated hashes found with threshold 3",
			idxHashes: IndexedHashes{
				"hash1": {"user1", "user2"},
				"hash2": {"user3"},
				"hash3": {"user4", "user5", "user6"},
			},
			threshold: 3,
			want: func(bs BuiltStats) bool {
				// Should only have 1 duplicated hash (hash3)
				if len(bs.duplicatedHashes) != 1 {
					return false
				}
				if _, ok := bs.duplicatedHashes["hash3"]; !ok {
					return false
				}
				return true
			},
		},
		{
			name: "masked hash logic",
			idxHashes: IndexedHashes{
				"12345678901234567890123456789012": {"user1", "user2"},
			},
			threshold: 2,
			want: func(bs BuiltStats) bool {
				expectedMasked := "1234**************9012"
				found := false
				for _, line := range bs.latexLines {
					if strings.Contains(line, expectedMasked) {
						found = true
						break
					}
				}
				return found
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BuildDuplicateHashStats(tt.idxHashes, tt.threshold)
			if !tt.want(got) {
				t.Errorf("BuildDuplicateHashStats() for %v got unexpected results: %+v", tt.name, got)
			}
		})
	}
}

func TestFindDuplicateAdmins(t *testing.T) {
	tests := []struct {
		name      string
		dupHashes DuplicatedHashes
		admins    map[string]string
		want      []string
	}{
		{
			name: "admins with duplicated hashes",
			dupHashes: DuplicatedHashes{
				"hash1": {count: 2, hash: "hash1", users: []string{"user1", "admin1"}},
				"hash2": {count: 3, hash: "hash2", users: []string{"user2", "admin2", "admin3"}},
			},
			admins: map[string]string{
				"admin1": "hash1",
				"admin2": "hash2",
				"admin3": "hash2",
				"admin4": "hash4", // Not duplicated
			},
			want: []string{"admin1", "admin2", "admin3"},
		},
		{
			name:      "no admins with duplicated hashes",
			dupHashes: DuplicatedHashes{"hash1": {count: 2}},
			admins: map[string]string{
				"admin1": "hash2",
			},
			want: []string{},
		},
		{
			name: "case sensitivity check",
			dupHashes: DuplicatedHashes{
				"HASH1": {count: 2},
			},
			admins: map[string]string{
				"ADMIN1": "HASH1",
			},
			want: []string{"admin1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FindDuplicateAdmins(tt.dupHashes, tt.admins)
			slices.Sort(got)
			slices.Sort(tt.want)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("FindDuplicateAdmins() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIntegration(t *testing.T) {
	// Create temporary secrets file
	// Using valid 32-char NTLM hashes to pass ParseHash validation
	hash1 := "31d6cfe0d16ae931b73c59d7e0c089c0"
	hash2 := "55555555555555555555555555555555"

	secretsContent := "CORP\\admin1:500:aad3b435b51404eeaad3b435b51404ee:" + hash1 + ":::enabled\n" +
		"CORP\\user1:1100:aad3b435b51404eeaad3b435b51404ee:" + hash1 + ":::enabled\n" +
		"CORP\\user2:1101:aad3b435b51404eeaad3b435b51404ee:" + hash2 + ":::enabled\n" +
		"CORP\\comp1$:1102:aad3b435b51404eeaad3b435b51404ee:" + hash2 + ":::enabled\n" +
		"CORP\\disabled1:1103:aad3b435b51404eeaad3b435b51404ee:" + hash1 + ":::disabled\n"

	secretsFile, err := os.CreateTemp("", "secrets*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(secretsFile.Name())
	if _, err := secretsFile.WriteString(secretsContent); err != nil {
		t.Fatal(err)
	}
	secretsFile.Close()

	// Create temporary admins file
	adminsContent := "admin1\n"
	adminsFile, err := os.CreateTemp("", "admins*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(adminsFile.Name())
	if _, err := adminsFile.WriteString(adminsContent); err != nil {
		t.Fatal(err)
	}
	adminsFile.Close()

	// Run processing logic
	stats := Stats{
		admins: make(map[string]string),
	}
	indexedHashes := make(IndexedHashes)

	// Test 1: Without disabled accounts
	if err := LoadAdmins(adminsFile.Name(), &stats); err != nil {
		t.Errorf("LoadAdmins failed: %v", err)
	}

	if err := LoadFileAndProcess(secretsFile.Name(), false, &stats, indexedHashes); err != nil {
		t.Errorf("LoadFileAndProcess failed: %v", err)
	}

	builtStats := BuildDuplicateHashStats(indexedHashes, 2)
	duplicatedAdmins := FindDuplicateAdmins(builtStats.duplicatedHashes, stats.admins)

	// Verify stats
	if stats.hashes != 5 {
		t.Errorf("Expected 5 hashes, got %d", stats.hashes)
	}
	if stats.enabledAccounts != 4 {
		t.Errorf("Expected 4 enabled accounts, got %d", stats.enabledAccounts)
	}
	if stats.disabledAccounts != 1 {
		t.Errorf("Expected 1 disabled account, got %d", stats.disabledAccounts)
	}
	if stats.computerAccounts != 1 {
		t.Errorf("Expected 1 computer account, got %d", stats.computerAccounts)
	}

	// Verify duplicated hashes (hash1 should have 2 enabled occurrences, hash2 should have 2 enabled occurrences)
	if len(builtStats.duplicatedHashes) != 2 {
		t.Errorf("Expected 2 duplicated hashes, got %d", len(builtStats.duplicatedHashes))
	}

	// Verify admin detection
	if len(duplicatedAdmins) != 1 || duplicatedAdmins[0] != "admin1" {
		t.Errorf("Expected admin1 to be duplicated admin, got %v", duplicatedAdmins)
	}

	// Clean up generated files from WriteToCSV/WriteLaTeX if they exist
	defer os.Remove("duplicate_hashes.csv")
	defer os.Remove("lm_hashes.csv")
	defer os.Remove("latex_table.txt")
}
