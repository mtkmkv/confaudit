package domain

import (
	"fmt"
	"strings"
)

type Severity string

const (
	SeverityLow    Severity = "LOW"
	SeverityMedium Severity = "MEDIUM"
	SeverityHigh   Severity = "HIGH"
)

func (s Severity) Rank() int {
	switch s {
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

type Finding struct {
	RuleID         string   `json:"rule_id"`
	Severity       Severity `json:"severity"`
	Path           string   `json:"path,omitempty"`
	Message        string   `json:"message"`
	Recommendation string   `json:"recommendation"`
	File           string   `json:"file,omitempty"`
}

func (f Finding) String() string {
	msg := strings.TrimSuffix(strings.TrimSpace(f.Message), ".")
	rec := strings.TrimSuffix(strings.TrimSpace(f.Recommendation), ".")

	var b strings.Builder
	if f.File != "" {
		b.WriteString("[")
		b.WriteString(f.File)
		b.WriteString("] ")
	}

	fmt.Fprintf(&b, "%s: %s", f.Severity, msg)
	if f.Path != "" {
		fmt.Fprintf(&b, " (%s)", f.Path)
	}
	b.WriteString(".")

	if rec != "" {
		fmt.Fprintf(&b, " %s.", rec)
	}

	return b.String()
}
