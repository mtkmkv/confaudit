package auditor

import (
	"sort"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
	"github.com/mtkmkv/confaudit/internal/rules"
)

// Сводная статистика находок по уровням критичности
type Summary struct {
	Total  int
	High   int
	Medium int
	Low    int
}

// Итоговый отчёт аудита конфигурации со списком находок и статистикой
type Report struct {
	Target   string
	Findings []domain.Finding
	Summary  Summary
}

// Проверка наличия находок с уровнем критичности не ниже заданного порога
func (r Report) HasFindingsAtOrAbove(minSeverity domain.Severity) bool {
	minRank := severityRank(minSeverity)
	for _, f := range r.Findings {
		if severityRank(f.Severity) >= minRank {
			return true
		}
	}
	return false
}

// Оркестратор проверки параметров конфигурации по набору правил безопасности
type Auditor struct {
	rules []rules.Rule
}

// Конструктор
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

// Запуск проверки развёрнутых параметров конфигурации всеми активными правилами
func (a *Auditor) Audit(target string, entries []parser.Entry) Report {
	var findings []domain.Finding

	for _, rule := range a.rules {
		ruleFindings := rule.Check(entries)
		findings = append(findings, ruleFindings...)
	}

	return buildReport(target, findings)
}

// Сортировка находок и формирование итогового отчёта со сводкой
func buildReport(target string, findings []domain.Finding) Report {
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

// Преобразование уровня критичности в числовой ранг для сортировки и сравнения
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
