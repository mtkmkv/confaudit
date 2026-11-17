package auditor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
	"github.com/mtkmkv/confaudit/internal/rules"
)

// Заглушка правила аудита для модульного тестирования сортировки и агрегации отчёта
type stubRule struct {
	id       string
	findings []domain.Finding
}

// Возврат идентификатора правила-заглушки
func (s stubRule) ID() string {
	return s.id
}

// Возврат заранее заданного списка находок
func (s stubRule) Check(_ []parser.Entry) []domain.Finding {
	return s.findings
}

// Проверка сортировки находок по критичности, файлу, пути и правилу, а также подсчёта сводки отчёта
func TestAuditor_Audit_SortingAndSummary(t *testing.T) {
	r1 := stubRule{
		id: "rule-b",
		findings: []domain.Finding{
			{RuleID: "rule-b", Severity: domain.SeverityLow, Path: "app.debug", Message: "low msg"},
			{RuleID: "rule-b", Severity: domain.SeverityHigh, Path: "z.password", Message: "high z msg"},
			{RuleID: "rule-b", Severity: domain.SeverityMedium, Path: "server.host", Message: "med msg"},
		},
	}
	r2 := stubRule{
		id: "rule-a",
		findings: []domain.Finding{
			{RuleID: "rule-a", Severity: domain.SeverityHigh, Path: "a.secret", Message: "high a msg"},
			{RuleID: "rule-a", Severity: domain.SeverityHigh, Path: "a.secret", Message: "high a same path"},
		},
	}

	a := New(r1, nil, r2)
	report := a.Audit("config.yaml", []parser.Entry{{Path: "dummy", Key: "k", Value: "v"}})

	if report.Target != "config.yaml" {
		t.Fatalf("got Target %q, want %q", report.Target, "config.yaml")
	}

	if report.Summary.Total != 5 || report.Summary.High != 3 || report.Summary.Medium != 1 || report.Summary.Low != 1 {
		t.Fatalf("unexpected summary: %+v", report.Summary)
	}

	wantOrder := []struct {
		severity domain.Severity
		path     string
		ruleID   string
	}{
		{domain.SeverityHigh, "a.secret", "rule-a"},
		{domain.SeverityHigh, "a.secret", "rule-a"},
		{domain.SeverityHigh, "z.password", "rule-b"},
		{domain.SeverityMedium, "server.host", "rule-b"},
		{domain.SeverityLow, "app.debug", "rule-b"},
	}

	if len(report.Findings) != len(wantOrder) {
		t.Fatalf("got %d findings, want %d", len(report.Findings), len(wantOrder))
	}

	for i, want := range wantOrder {
		got := report.Findings[i]
		if got.Severity != want.severity || got.Path != want.path || got.RuleID != want.ruleID {
			t.Errorf("[%d] got (%s, %s, %s), want (%s, %s, %s)",
				i, got.Severity, got.Path, got.RuleID, want.severity, want.path, want.ruleID)
		}
	}
}

// Интеграционная проверка инициализации аудитора со стандартным набором правил по умолчанию
func TestAuditor_Audit_DefaultRulesIntegration(t *testing.T) {
	a := New()

	entries := []parser.Entry{
		{Path: "app.debug", Key: "debug", Value: true},
		{Path: "db.password", Key: "password", Value: "secret123"},
		{Path: "server.host", Key: "host", Value: "0.0.0.0"},
		{Path: "server.tls", Key: "tls", Value: false},
		{Path: "auth.hash", Key: "hash", Value: "md5"},
		{Path: "container.privileged", Key: "privileged", Value: true},
	}

	report := a.Audit("prod.yml", entries)

	if report.Summary.Total != 6 {
		t.Fatalf("got %d findings, want 6: %+v", report.Summary.Total, report.Findings)
	}
	if report.Summary.High != 3 || report.Summary.Medium != 2 || report.Summary.Low != 1 {
		t.Fatalf("unexpected summary: %+v", report.Summary)
	}
}

// Проверка формирования пустого отчёта при аудите безопасной конфигурации
func TestAuditor_Audit_CleanConfig(t *testing.T) {
	a := New(rules.DefaultRules()...)

	entries := []parser.Entry{
		{Path: "app.debug", Key: "debug", Value: false},
		{Path: "db.password", Key: "password", Value: "${DB_PASSWORD}"},
		{Path: "server.host", Key: "host", Value: "127.0.0.1"},
	}

	report := a.Audit("clean.json", entries)

	if report.Summary.Total != 0 || len(report.Findings) != 0 {
		t.Fatalf("expected clean report, got: %+v", report)
	}
}

// Проверка рекурсивного аудита директории с фильтрацией файлов, заполнением File и сбором ошибок
func TestAuditor_AuditDir(t *testing.T) {
	root := t.TempDir()

	prodDir := filepath.Join(root, "prod")
	stagingDir := filepath.Join(root, "staging")
	hiddenDir := filepath.Join(root, ".git")
	for _, d := range []string{prodDir, stagingDir, hiddenDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	writeFile := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	// Два файла с одинаковой критичностью HIGH для проверки сортировки по File (b.yaml vs a.yaml)
	writeFile(filepath.Join(prodDir, "b.yaml"), "db:\n  password: secret123\n")
	writeFile(filepath.Join(prodDir, "a.yaml"), "api_key: hardcode123\n")
	writeFile(filepath.Join(stagingDir, "app.json"), `{"debug": true}`)
	// Неподдерживаемый файл и скрытая директория должны игнорироваться
	writeFile(filepath.Join(root, "README.md"), "password: secret123")
	writeFile(filepath.Join(hiddenDir, "secret.yaml"), "password: secret123")

	a := New()
	report, err := a.AuditDir(root, nil)
	if err != nil {
		t.Fatalf("unexpected error for valid configs: %v", err)
	}

	if report.Target != root {
		t.Errorf("got Target %q, want %q", report.Target, root)
	}
	if report.Summary.Total != 3 || report.Summary.High != 2 || report.Summary.Low != 1 {
		t.Fatalf("unexpected summary: %+v", report.Summary)
	}
	if report.Findings[0].File != "prod/a.yaml" ||
		report.Findings[1].File != "prod/b.yaml" ||
		report.Findings[2].File != "staging/app.json" {
		t.Errorf("unexpected finding files order: %+v", report.Findings)
	}

	// Проверка продолжения аудита при наличии битого файла конфигурации
	writeFile(filepath.Join(root, "broken.yaml"), "debug: [unclosed")
	report, err = a.AuditDir(root, parser.New())
	if err == nil {
		t.Fatal("expected parse error for broken.yaml, got nil")
	}
	if !strings.Contains(err.Error(), "broken.yaml") {
		t.Errorf("error %q does not mention broken.yaml", err.Error())
	}
	if report.Summary.Total != 3 {
		t.Errorf("expected valid files to still be audited, got total %d", report.Summary.Total)
	}

	// Проверка ошибки при передаче несуществующей директории
	if _, err := a.AuditDir(filepath.Join(root, "non-existent"), nil); err == nil {
		t.Fatal("expected error for non-existent directory, got nil")
	}
}

// Проверка определения наличия находок на заданном или более высоком уровне критичности
func TestReport_HasFindingsAtOrAbove(t *testing.T) {
	tests := []struct {
		name     string
		findings []domain.Finding
		min      domain.Severity
		want     bool
	}{
		// Отсутствие находок в отчёте
		{
			name:     "empty findings returns false",
			findings: nil,
			min:      domain.SeverityLow,
			want:     false,
		},
		// Соответствие находки уровня LOW порогу LOW
		{
			name:     "low finding satisfies low threshold",
			findings: []domain.Finding{{Severity: domain.SeverityLow}},
			min:      domain.SeverityLow,
			want:     true,
		},
		// Несоответствие находки уровня LOW порогу MEDIUM
		{
			name:     "low finding does not satisfy medium threshold",
			findings: []domain.Finding{{Severity: domain.SeverityLow}},
			min:      domain.SeverityMedium,
			want:     false,
		},
		// Соответствие находки уровня MEDIUM порогу MEDIUM
		{
			name:     "medium finding satisfies medium threshold",
			findings: []domain.Finding{{Severity: domain.SeverityMedium}},
			min:      domain.SeverityMedium,
			want:     true,
		},
		// Соответствие находки уровня HIGH максимальному порогу
		{
			name:     "high finding satisfies any threshold",
			findings: []domain.Finding{{Severity: domain.SeverityHigh}},
			min:      domain.SeverityHigh,
			want:     true,
		},
		// Совпадение любой находки при передаче неизвестного порога с нулевым рангом
		{
			name:     "unknown threshold rank 0 matches any finding",
			findings: []domain.Finding{{Severity: domain.SeverityLow}},
			min:      domain.Severity("UNKNOWN"),
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Report{Findings: tt.findings}
			if got := r.HasFindingsAtOrAbove(tt.min); got != tt.want {
				t.Errorf("HasFindingsAtOrAbove(%q) = %v, want %v", tt.min, got, tt.want)
			}
		})
	}
}