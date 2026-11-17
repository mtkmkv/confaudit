package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Мок парсера для изолированного тестирования сервисного слоя
type mockParser struct {
	gotData []byte
	gotHint string
	entries []parser.Entry
	err     error
	onParse func()
}

// Имитация разбора конфигурации с фиксацией переданных аргументов
func (m *mockParser) Parse(data []byte, formatHint string) ([]parser.Entry, error) {
	m.gotData = data
	m.gotHint = formatHint
	if m.onParse != nil {
		m.onParse()
	}
	if m.err != nil {
		return nil, m.err
	}
	return m.entries, nil
}

// Мок аудитора для изолированного тестирования сервисного слоя
type mockAuditor struct {
	gotTarget  string
	gotEntries []parser.Entry
	report     auditor.Report
}

// Имитация запуска аудита с фиксацией переданных параметров
func (m *mockAuditor) Audit(target string, entries []parser.Entry) auditor.Report {
	m.gotTarget = target
	m.gotEntries = entries
	return m.report
}

// Проверка выполнения аудита, нормализации подсказки формата и обработки ошибок в сервисе
func TestService_AuditContent(t *testing.T) {
	tests := []struct {
		name           string
		content        []byte
		formatHint     string
		nilCtx         bool
		cancelBefore   bool
		cancelMidway   bool
		parserEntries  []parser.Entry
		parserErr      error
		auditorReport  auditor.Report
		wantHint       string
		wantTarget     string
		wantErrIs      error
		wantErrSub     string
		wantFindings   int
		wantNonNilList bool
	}{
		// Успешный аудит с короткой подсказкой формата без точки
		{
			name:       "valid yaml with short format hint",
			content:    []byte("debug: true"),
			formatHint: "yaml",
			parserEntries: []parser.Entry{
				{Path: "debug", Key: "debug", Value: true},
			},
			auditorReport: auditor.Report{
				Findings: []domain.Finding{
					{RuleID: "debug-enabled", Severity: domain.SeverityLow, Path: "debug"},
				},
				Summary: auditor.Summary{Total: 1, Low: 1},
			},
			wantHint:       ".yaml",
			wantTarget:     "yaml",
			wantFindings:   1,
			wantNonNilList: true,
		},
		// Успешный аудит с полным именем файла и пустым списком находок (инициализация не-nil среза)
		{
			name:       "clean config returns non-nil empty findings slice",
			content:    []byte(`{"debug": false}`),
			formatHint: "app.json",
			parserEntries: []parser.Entry{
				{Path: "debug", Key: "debug", Value: false},
			},
			auditorReport: auditor.Report{
				Findings: nil,
				Summary:  auditor.Summary{},
			},
			wantHint:       "app.json",
			wantTarget:     "app.json",
			wantFindings:   0,
			wantNonNilList: true,
		},
		// Успешный аудит без подсказки формата (автоопределение и target = inline)
		{
			name:       "empty format hint defaults target to inline",
			content:    []byte("server:\n  tls: false\n"),
			formatHint: "",
			parserEntries: []parser.Entry{
				{Path: "server.tls", Key: "tls", Value: false},
			},
			auditorReport: auditor.Report{
				Findings: []domain.Finding{{RuleID: "tls-disabled", Severity: domain.SeverityHigh}},
				Summary:  auditor.Summary{Total: 1, High: 1},
			},
			wantHint:       "",
			wantTarget:     "inline",
			wantFindings:   1,
			wantNonNilList: true,
		},
		// Безопасная обработка передачи nil вместо context.Context
		{
			name:       "nil context falls back to background context",
			content:    []byte("debug: false"),
			formatHint: ".yml",
			nilCtx:     true,
			parserEntries: []parser.Entry{
				{Path: "debug", Key: "debug", Value: false},
			},
			wantHint:       ".yml",
			wantTarget:     ".yml",
			wantFindings:   0,
			wantNonNilList: true,
		},
		// Отклонение пустого или состоящего только из пробелов содержимого
		{
			name:       "empty content returns ErrInvalidConfig",
			content:    []byte("   \n\t  "),
			formatHint: "yaml",
			wantErrIs:  ErrInvalidConfig,
			wantErrSub: "пустое содержимое конфигурации",
		},
		// Оборачивание ошибки парсера в ErrInvalidConfig
		{
			name:       "parser error wrapped in ErrInvalidConfig",
			content:    []byte("invalid: [yaml"),
			formatHint: "yaml",
			parserErr:  errors.New("ошибка разбора YAML"),
			wantErrIs:  ErrInvalidConfig,
			wantErrSub: "ошибка разбора YAML",
		},
		// Немедленный возврат ошибки при заранее отменённом контексте
		{
			name:         "canceled context before parse aborts execution",
			content:      []byte("debug: true"),
			cancelBefore: true,
			wantErrIs:    context.Canceled,
		},
		// Прерывание выполнения при отмене контекста во время разбора конфигурации
		{
			name:         "canceled context after parse aborts before audit",
			content:      []byte("debug: true"),
			cancelMidway: true,
			wantErrIs:    context.Canceled,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			var cancel context.CancelFunc
			if tt.cancelBefore || tt.cancelMidway {
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
			}
			if tt.cancelBefore {
				cancel()
			}
			if tt.nilCtx {
				ctx = nil
			}

			mp := &mockParser{
				entries: tt.parserEntries,
				err:     tt.parserErr,
			}
			if tt.cancelMidway {
				mp.onParse = cancel
			}

			ma := &mockAuditor{
				report: tt.auditorReport,
			}

			svc := New(mp, ma)
			report, err := svc.AuditContent(ctx, tt.content, tt.formatHint)

			if tt.wantErrIs != nil {
				if !errors.Is(err, tt.wantErrIs) {
					t.Fatalf("got error %v, want errors.Is(_, %v)", err, tt.wantErrIs)
				}
				if tt.wantErrSub != "" && !strings.Contains(err.Error(), tt.wantErrSub) {
					t.Fatalf("error %q does not contain %q", err.Error(), tt.wantErrSub)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if mp.gotHint != tt.wantHint {
				t.Errorf("parser got hint %q, want %q", mp.gotHint, tt.wantHint)
			}
			if ma.gotTarget != tt.wantTarget {
				t.Errorf("auditor got target %q, want %q", ma.gotTarget, tt.wantTarget)
			}
			if len(report.Findings) != tt.wantFindings {
				t.Errorf("got %d findings, want %d", len(report.Findings), tt.wantFindings)
			}
			if tt.wantNonNilList && report.Findings == nil {
				t.Error("expected non-nil Findings slice, got nil")
			}
		})
	}
}

// Интеграционная проверка инициализации сервиса со стандартными зависимостями по умолчанию
func TestService_NewDefaultDependencies(t *testing.T) {
	svc := New(nil, nil)

	report, err := svc.AuditContent(context.Background(), []byte("db:\n  password: secret123\n"), "yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Summary.Total != 1 || report.Summary.High != 1 {
		t.Fatalf("unexpected report summary: %+v", report.Summary)
	}
}