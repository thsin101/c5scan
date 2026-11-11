package tfplan

import "testing"

func TestRedactedAfter(t *testing.T) {
	c := Change{
		After: map[string]any{
			"username": "admin",
			"password": "change-me-123",
			"tags":     map[string]any{"env": "dev", "token": "abc"},
			"rules":    []any{map[string]any{"secret": "x", "port": 5432.0}},
		},
		AfterSensitive: map[string]any{
			"password": true,
			"tags":     map[string]any{"token": true},
			"rules":    []any{map[string]any{"secret": true}},
		},
	}

	got := c.RedactedAfter()

	if got["username"] != "admin" {
		t.Errorf("username should be unchanged, got %v", got["username"])
	}
	if got["password"] != Redacted {
		t.Errorf("password not redacted, got %v", got["password"])
	}
	tags := got["tags"].(map[string]any)
	if tags["token"] != Redacted || tags["env"] != "dev" {
		t.Errorf("nested map redacted wrong: %v", tags)
	}
	rule := got["rules"].([]any)[0].(map[string]any)
	if rule["secret"] != Redacted || rule["port"] != 5432.0 {
		t.Errorf("list redacted wrong: %v", rule)
	}

	// The original must stay untouched
	if c.After["password"] != "change-me-123" {
		t.Errorf("original After was modified")
	}
}

func TestRedactedAfterEdgeCases(t *testing.T) {
	if (Change{}).RedactedAfter() != nil {
		t.Errorf("nil After should stay nil")
	}
	c := Change{After: map[string]any{"a": "b"}, AfterSensitive: false}
	if c.RedactedAfter()["a"] != "b" {
		t.Errorf("AfterSensitive=false should redact nothing")
	}
}
