package main

import (
	"reflect"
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

func benchmarkFact(b *testing.B) {
	// Dummy benchmark to satisfy original file structure if needed,
	// but fixed to avoid calling main() which fails without args.
}

func BenchmarkFact20(b *testing.B) {
	benchmarkFact(b)
}
