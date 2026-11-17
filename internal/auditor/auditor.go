package auditor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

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

// Рекурсивный обход директории и аудит всех поддерживаемых файлов конфигурации
func (a *Auditor) AuditDir(root string, p *parser.Parser) (Report, error) {
	if p == nil {
		p = parser.New()
	}

	var (
		allFindings []domain.Finding
		errs        []error
	)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, walkErr))
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			name := d.Name()
			if path != root && strings.HasPrefix(name, ".") && name != "." && name != ".." {
				return filepath.SkipDir
			}
			return nil
		}

		if !p.Supports(d.Name()) {
			return nil
		}

		relPath, err := filepath.Rel(root, path)
		if err != nil {
			relPath = path
		}
		displayPath := filepath.ToSlash(relPath)

		data, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: ошибка чтения файла: %w", displayPath, err))
			return nil
		}

		entries, err := p.Parse(data, path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: ошибка разбора конфигурации: %w", displayPath, err))
			return nil
		}

		fileReport := a.AuditFile(path, entries)
		for _, f := range fileReport.Findings {
			f.File = displayPath
			if f.RuleID == filePermissionsRuleID {
				f.Path = displayPath
			}
			allFindings = append(allFindings, f)
		}

		return nil
	})
	if err != nil {
		errs = append(errs, err)
	}

	return buildReport(root, allFindings), errors.Join(errs...)
}

// Сортировка находок и формирование итогового отчёта со сводкой
func buildReport(target string, findings []domain.Finding) Report {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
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
