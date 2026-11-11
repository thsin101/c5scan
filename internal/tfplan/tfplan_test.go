package tfplan

import "testing"

func TestLoad(t *testing.T) {
	p, err := Load("testdata/plan_minimal.json")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := len(p.ResourceChanges); got != 3 {
		t.Fatalf("want 3 resource changes, got %d", got)
	}

	tests := []struct {
		address  string
		deletion bool
	}{
		{"aws_db_instance.customers", false},
		{"aws_ebs_volume.data", false},
		{"aws_s3_bucket.old", true},
	}

	for i, tt := range tests {
		rc := p.ResourceChanges[i]
		if rc.Address != tt.address {
			t.Errorf("[%d] address: got %q, want %q", i, rc.Address, tt.address)
		}
		if got := rc.IsDeletion(); got != tt.deletion {
			t.Errorf("%s: IsDeletion() got %v, want %v", rc.Address, got, tt.deletion)
		}
	}

	if p.ResourceChanges[2].Change.After != nil {
		t.Errorf("deleted resource should have nil After")
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load("testdata/does_not_exist.json"); err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}
