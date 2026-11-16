package auditor

import (
	"sort"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
	"github.com/mtkmkv/confaudit/internal/rules"
)

type Summary struct {
	Total  int
	High   int
	Medium int
	Low    int
}

type Report struct {
	Target   string
	Findings []domain.Finding
	Summary  Summary
}

func (r Report) HasFindingsAtOrAbove(minSeverity domain.Severity) bool {
	minRank := severityRank(minSeverity)
	for _, f := range r.Findings {
		if severityRank(f.Severity) >= minRank {
			return true
		}
	}
	return false
}

type Auditor struct {
	rules []rules.Rule
}

func New(r ...rules.Rule) *Auditor {
	if len(r) == 0 {
		r = rules.DefaultRules()
	}

	copied := make([]rules.Rule, 0, len(r))
	for _, rule := range r {
		if rule != nil {
			copied = append(copied, rule)
		}
	}

	return &Auditor{rules: copied}
}

func (a *Auditor) Audit(target string, entries []parser.Entry) Report {
	var findings []domain.Finding

	for _, rule := range a.rules {
		ruleFindings := rule.Check(entries)
		findings = append(findings, ruleFindings...)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	var summary Summary
	summary.Total = len(findings)
	for _, f := range findings {
		switch f.Severity {
		case domain.SeverityHigh:
			summary.High++
		case domain.SeverityMedium:
			summary.Medium++
		case domain.SeverityLow:
			summary.Low++
		}
	}

	return Report{
		Target:   target,
		Findings: findings,
		Summary:  summary,
	}
}

func severityRank(s domain.Severity) int {
	switch s {
	case domain.SeverityHigh:
		return 3
	case domain.SeverityMedium:
		return 2
	case domain.SeverityLow:
		return 1
	default:
		return 0
	}
}