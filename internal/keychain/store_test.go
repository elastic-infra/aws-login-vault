package keychain

import (
	"strings"
	"testing"

	"github.com/99designs/keyring"
)

func TestAssumedKey(t *testing.T) {
	// Pre-computed sha256("arn:aws:iam::123456789012:role/Foo")
	// verified via: echo -n "..." | shasum -a 256
	const roleArnSha256 = "ac8836fdff42e91cd4f3d22a0efc38b2d091f2cf63ca6a862becd96f4fa7e1a5"

	tests := []struct {
		name     string
		profile  string
		role     string
		identity string
		want     string
	}{
		{
			name:    "no source identity",
			profile: "dev",
			role:    "arn:aws:iam::123456789012:role/Foo",
			want:    "assumed/dev/" + roleArnSha256,
		},
		{
			name:     "with source identity",
			profile:  "dev",
			role:     "arn:aws:iam::123456789012:role/Foo",
			identity: "alice",
			want:     "assumed/dev/" + roleArnSha256 + "/alice",
		},
		{
			name:     "different profile",
			profile:  "prod",
			role:     "arn:aws:iam::123456789012:role/Foo",
			identity: "alice",
			want:     "assumed/prod/" + roleArnSha256 + "/alice",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := AssumedKey(tt.profile, tt.role, tt.identity, nil)
			if got != tt.want {
				t.Errorf("AssumedKey = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseBackend(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    keyring.BackendType
		wantErr bool
	}{
		{name: "empty falls back to auto", in: "", want: ""},
		{name: "keychain", in: "keychain", want: keyring.KeychainBackend},
		{name: "secret-service", in: "secret-service", want: keyring.SecretServiceBackend},
		{name: "pass", in: "pass", want: keyring.PassBackend},
		{name: "keyctl", in: "keyctl", want: keyring.KeyCtlBackend},
		{name: "unsupported wincred", in: "wincred", wantErr: true},
		{name: "trailing whitespace not normalized", in: "keychain ", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseBackend(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseBackend(%q): want error, got nil", tt.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseBackend(%q): unexpected error %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("ParseBackend(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestAssumedKey_DifferentRolesProduceDifferentHashes(t *testing.T) {
	a := AssumedKey("dev", "arn:aws:iam::1:role/A", "", nil)
	b := AssumedKey("dev", "arn:aws:iam::1:role/B", "", nil)
	if a == b {
		t.Errorf("expected different keys, got identical: %s", a)
	}
	if !strings.HasPrefix(a, "assumed/dev/") || !strings.HasPrefix(b, "assumed/dev/") {
		t.Errorf("missing assumed/dev/ prefix: %s, %s", a, b)
	}
}

func TestAssumedKey_PolicyARNs(t *testing.T) {
	const role = "arn:aws:iam::1:role/A"
	const p1 = "arn:aws:iam::1:policy/P1"
	const p2 = "arn:aws:iam::1:policy/P2"

	tests := []struct {
		name     string
		a, b     []string
		wantSame bool
	}{
		{name: "empty slice equals nil", a: nil, b: []string{}, wantSame: true},
		{name: "order independent", a: []string{p1, p2}, b: []string{p2, p1}, wantSame: true},
		{name: "different sets differ", a: []string{p1}, b: []string{p1, p2}, wantSame: false},
		{name: "policies differ from none", a: nil, b: []string{p1}, wantSame: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ka := AssumedKey("dev", role, "alice", tt.a)
			kb := AssumedKey("dev", role, "alice", tt.b)
			if (ka == kb) != tt.wantSame {
				t.Errorf("AssumedKey(%v) = %q, AssumedKey(%v) = %q, wantSame=%v", tt.a, ka, tt.b, kb, tt.wantSame)
			}
			if !strings.HasPrefix(ka, "assumed/dev/") || !strings.HasSuffix(ka, "/alice") {
				t.Errorf("unexpected key shape: %s", ka)
			}
		})
	}

	in := []string{p2, p1}
	_ = AssumedKey("dev", role, "alice", in)
	if in[0] != p2 {
		t.Errorf("AssumedKey mutated its policyARNs argument: %v", in)
	}
}
