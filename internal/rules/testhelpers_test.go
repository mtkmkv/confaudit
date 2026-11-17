package rules

import (
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

type ruleTestCase struct {
	name           string
	entries        []parser.Entry
	wantPaths      []string
	wantSeverities []domain.Severity
}

// Формирование тестового элемента конфигурации
func entry(path, key string, val any) parser.Entry {
	return parser.Entry{Path: path, Key: key, Value: val}
}

// Запуск набора табличных тестов для переданного правила
func runRuleTests(t *testing.T, rule Rule, wantSeverity domain.Severity, tests []ruleTestCase) {
	t.Helper()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Helper()

			got := rule.Check(tt.entries)
			if len(got) != len(tt.wantPaths) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tt.wantPaths), got)
			}

			for i, wantPath := range tt.wantPaths {
				expectedSeverity := wantSeverity
				if len(tt.wantSeverities) > i {
					expectedSeverity = tt.wantSeverities[i]
				}

				if got[i].RuleID != rule.ID() {
					t.Errorf("[%d] got RuleID %q, want %q", i, got[i].RuleID, rule.ID())
				}
				if got[i].Severity != expectedSeverity {
					t.Errorf("[%d] got Severity %q, want %q", i, got[i].Severity, expectedSeverity)
				}
				if got[i].Path != wantPath {
					t.Errorf("[%d] got Path %q, want %q", i, got[i].Path, wantPath)
				}
				if got[i].Message == "" || got[i].Recommendation == "" {
					t.Errorf("[%d] empty Message or Recommendation: %+v", i, got[i])
				}
			}
		})
	}
}
