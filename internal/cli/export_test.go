package cli

import (
	"fmt"
	"testing"
)

func TestValidateRoleOptions(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/Ops"
	arns := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("arn:aws:iam::123456789012:policy/P%d", i)
		}
		return out
	}

	tests := []struct {
		name    string
		opts    exportOptions
		wantErr bool
	}{
		{name: "no role no policies", opts: exportOptions{}},
		{name: "role without policies", opts: exportOptions{roleARN: role}},
		{name: "role with one policy", opts: exportOptions{roleARN: role, policyARNs: arns(1)}},
		{name: "role with max policies", opts: exportOptions{roleARN: role, policyARNs: arns(maxPolicyARNs)}},
		{name: "too many policies", opts: exportOptions{roleARN: role, policyARNs: arns(maxPolicyARNs + 1)}, wantErr: true},
		{name: "policies without role", opts: exportOptions{policyARNs: arns(1)}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRoleOptions(tt.opts)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateRoleOptions() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
