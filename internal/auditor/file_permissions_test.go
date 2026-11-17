package auditor

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Проверка оценки битов прав доступа файла на избыточную открытость для чтения и записи
func TestEvaluateFileMode(t *testing.T) {
	tests := []struct {
		name         string
		perm         os.FileMode
		wantFound    bool
		wantSeverity domain.Severity
		wantMsgSub   string
	}{
		// Доступ на запись для всех пользователей (0666)
		{
			name:         "world-writable 0666 returns HIGH",
			perm:         0o666,
			wantFound:    true,
			wantSeverity: domain.SeverityHigh,
			wantMsgSub:   "записи всем пользователям (права 0666)",
		},
		// Полный доступ для всех пользователей (0777)
		{
			name:         "world-writable 0777 returns HIGH",
			perm:         0o777,
			wantFound:    true,
			wantSeverity: domain.SeverityHigh,
			wantMsgSub:   "записи всем пользователям (права 0777)",
		},
		// Доступ на чтение для всех пользователей (0644)
		{
			name:         "world-readable 0644 returns MEDIUM",
			perm:         0o644,
			wantFound:    true,
			wantSeverity: domain.SeverityMedium,
			wantMsgSub:   "чтения всем пользователям (права 0644)",
		},
		// Доступ на выполнение для всех пользователей (0751)
		{
			name:         "world-executable 0751 returns MEDIUM",
			perm:         0o751,
			wantFound:    true,
			wantSeverity: domain.SeverityMedium,
			wantMsgSub:   "чтения всем пользователям (права 0751)",
		},
		// Ограниченные права доступа только для владельца (0600)
		{
			name:      "restricted 0600 is safe",
			perm:      0o600,
			wantFound: false,
		},
		// Ограниченные права доступа для владельца и группы (0640)
		{
			name:      "restricted 0640 is safe",
			perm:      0o640,
			wantFound: false,
		},
		// Права только на чтение для владельца (0400)
		{
			name:      "read-only 0400 is safe",
			perm:      0o400,
			wantFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := evaluateFileMode("/etc/app/config.yaml", tt.perm)
			if ok != tt.wantFound {
				t.Fatalf("evaluateFileMode(%04o) ok = %v, want %v", tt.perm, ok, tt.wantFound)
			}
			if !tt.wantFound {
				return
			}
			if got.RuleID != filePermissionsRuleID {
				t.Errorf("got RuleID %q, want %q", got.RuleID, filePermissionsRuleID)
			}
			if got.Severity != tt.wantSeverity {
				t.Errorf("got Severity %q, want %q", got.Severity, tt.wantSeverity)
			}
			if !strings.Contains(got.Message, tt.wantMsgSub) {
				t.Errorf("got Message %q, want substring %q", got.Message, tt.wantMsgSub)
			}
		})
	}
}

// Интеграционная проверка аудита файла конфигурации с учётом его прав доступа в файловой системе
func TestAuditor_AuditFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("debug: false\n"), 0o600); err != nil {
		t.Fatalf("failed to write file: %v", err)
	}

	a := New()
	entries := []parser.Entry{{Path: "debug", Key: "debug", Value: false}}

	// Аудит безопасного файла с правами 0600
	report := a.AuditFile(cfgPath, entries)
	if report.Summary.Total != 0 {
		t.Fatalf("expected 0 findings for 0600 file, got %+v", report.Findings)
	}

	// Обработка несуществующего файла и директории
	if _, ok := checkFilePermissions(filepath.Join(dir, "missing.yaml")); ok {
		t.Error("expected false for missing file")
	}
	if _, ok := checkFilePermissions(dir); ok {
		t.Error("expected false for directory")
	}

	// Аудит файла с избыточными правами чтения (0644) на Unix-системах
	if runtime.GOOS != "windows" {
		if err := os.Chmod(cfgPath, 0o644); err != nil {
			t.Fatalf("chmod failed: %v", err)
		}
		report = a.AuditFile(cfgPath, entries)
		if report.Summary.Total != 1 || report.Summary.Medium != 1 {
			t.Fatalf("expected 1 MEDIUM finding for 0644 file, got %+v", report)
		}
	}
}
