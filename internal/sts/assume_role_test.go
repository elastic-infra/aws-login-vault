package sts

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const assumeRoleResponseXML = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>` +
	`<Credentials><AccessKeyId>AKID</AccessKeyId><SecretAccessKey>SECRET</SecretAccessKey>` +
	`<SessionToken>TOKEN</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials>` +
	`</AssumeRoleResult></AssumeRoleResponse>`

func TestAssumeRole_PolicyARNs(t *testing.T) {
	tests := []struct {
		name       string
		policyARNs []string
	}{
		{name: "none", policyARNs: nil},
		{name: "two", policyARNs: []string{"arn:aws:iam::1:policy/A", "arn:aws:iam::1:policy/B"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var form url.Values
			hc := smithyhttp.ClientDoFunc(func(req *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				if form, err = url.ParseQuery(string(body)); err != nil {
					return nil, err
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/xml"}},
					Body:       io.NopCloser(strings.NewReader(assumeRoleResponseXML)),
					Request:    req,
				}, nil
			})
			_, err := AssumeRole(t.Context(), AssumeRoleInput{
				Config:          aws.Config{Region: "us-east-1", HTTPClient: hc},
				Base:            BaseSession{Credentials: aws.Credentials{AccessKeyID: "a", SecretAccessKey: "s"}},
				RoleARN:         "arn:aws:iam::1:role/R",
				RoleSessionName: "alice",
				PolicyARNs:      tt.policyARNs,
			})
			if err != nil {
				t.Fatalf("AssumeRole: %v", err)
			}
			for i, want := range tt.policyARNs {
				key := fmt.Sprintf("PolicyArns.member.%d.arn", i+1)
				if got := form.Get(key); got != want {
					t.Errorf("%s = %q, want %q", key, got, want)
				}
			}
			if key := fmt.Sprintf("PolicyArns.member.%d.arn", len(tt.policyARNs)+1); form.Has(key) {
				t.Errorf("unexpected %s in request", key)
			}
		})
	}
}

func TestDeriveRoleSessionName(t *testing.T) {
	tests := []struct {
		name string
		sub  string
		want string
	}{
		{"iam user", "arn:aws:iam::123456789012:user/alice", "alice"},
		{"iam user with dot", "arn:aws:iam::123456789012:user/hirotake.kobayashi", "hirotake.kobayashi"},
		{"iam user with email", "arn:aws:iam::123456789012:user/alice@example.com", "alice@example.com"},
		{"assumed role", "arn:aws:sts::123456789012:assumed-role/MyRole/SessionID", "SessionID"},
		{"federated user", "arn:aws:sts::123456789012:federated-user/charlie", "charlie"},
		{"unsupported iam role arn", "arn:aws:iam::123456789012:role/SomeRole", ""},
		{"empty", "", ""},
		{"no colon", "not-an-arn", ""},
		{"colon at end", "arn:aws:iam::123:", ""},
		{"very long user name gets truncated to 64", "arn:aws:iam::123:user/" + strings.Repeat("x", 80), strings.Repeat("x", 64)},
		{"illegal chars replaced with underscore", "arn:aws:iam::123:user/a*b!c~d", "a_b_c_d"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DeriveRoleSessionName(tt.sub)
			if got != tt.want {
				t.Errorf("DeriveRoleSessionName(%q) = %q, want %q", tt.sub, got, tt.want)
			}
		})
	}
}

func TestSanitizeSessionName_Length(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantLen int
	}{
		{"short", "abc", 3},
		{"exactly 64", strings.Repeat("a", 64), 64},
		{"65 chars truncated", strings.Repeat("a", 65), 64},
		{"128 chars truncated", strings.Repeat("a", 128), 64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sanitizeSessionName(tt.in)
			if len(got) != tt.wantLen {
				t.Errorf("len(sanitizeSessionName(%d-char input)) = %d, want %d", len(tt.in), len(got), tt.wantLen)
			}
		})
	}
}
