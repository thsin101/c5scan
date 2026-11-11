package tfplan

const Redacted = "(sensitive)"

// RedactedAfter returns a copy of After with all sensitive values replaced.
func (c Change) RedactedAfter() map[string]any {
	if c.After == nil {
		return nil
	}
	out, ok := redact(c.After, c.AfterSensitive).(map[string]any)
	if !ok {
		return map[string]any{} // whole object marked sensitive
	}
	return out
}

func redact(v any, sensitive any) any {

	if b, ok := sensitive.(bool); ok && b {
		return Redacted
	}

	switch val := v.(type) {
	case map[string]any:
		sm, _ := sensitive.(map[string]any)
		out := make(map[string]any, len(val))
		for k, x := range val {
			out[k] = redact(x, sm[k])
		}
		return out
	case []any:
		sl, _ := sensitive.([]any)
		out := make([]any, len(val))
		for i, x := range val {
			var si any
			if i < len(sl) {
				si = sl[i]
			}
			out[i] = redact(x, si)
		}
		return out

	default:

		return v
	}
}
