package finding

type Status string

const (
	StatusPass    Status = "pass"
	StatusFail    Status = "fail"
	StatusUnknown Status = "unknown"
	StatusWarn    Status = "warn"
)

type Finding struct {
	RuleID    string `json:"rule_id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Criterion string `json:"criterion"`
	Basis     string `json:"basis"`
	Address   string `json:"address"`
	Status    Status `json:"status"`
	Message   string `json:"message"`
}

func (s Status) Failing(strict bool) bool {
	switch s {
	case StatusPass, StatusWarn:
		return false
	case StatusFail:
		return true
	case StatusUnknown:
		return strict
	default:
		return true
	}
}
