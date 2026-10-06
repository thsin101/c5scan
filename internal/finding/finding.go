package finding


type Status string

const (
	StatusPass Status = "pass"
	StatusFail Status = "fail"
	StatusUnknown Status = "unknown"
)

type Finding struct {
	RuleID string `json:"rule_id"`
	Address string `json:"address"`
	Status Status `json:"status"`
	Message string `json:"message"`
}

func (s Status) Failing(strict bool) bool {
	switch s {
	case StatusPass:
		return false
	case StatusFail:
		return true
	case StatusUnknown:
		return strict
	default:
		return true 
	}
}