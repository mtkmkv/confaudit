package auditor

import (
	"fmt"
	"os"
	"runtime"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

const filePermissionsRuleID = "insecure-file-permissions"

// Аудит параметров конфигурации и прав доступа к файлу
func (a *Auditor) AuditFile(filePath string, entries []parser.Entry) Report {
	report := a.Audit(filePath, entries)

	if finding, ok := checkFilePermissions(filePath); ok {
		combined := make([]domain.Finding, 0, len(report.Findings)+1)
		combined = append(combined, report.Findings...)
		combined = append(combined, finding)
		return buildReport(filePath, combined)
	}

	return report
}

// Получение прав доступа файла через os.Stat и передача их на оценку
func checkFilePermissions(filePath string) (domain.Finding, bool) {
	if runtime.GOOS == "windows" || filePath == "" {
		return domain.Finding{}, false
	}

	info, err := os.Stat(filePath)
	if err != nil || info.IsDir() {
		return domain.Finding{}, false
	}

	return evaluateFileMode(filePath, info.Mode().Perm())
}

// Оценка битов прав доступа other на избыточную открытость для чтения или записи
func evaluateFileMode(filePath string, perm os.FileMode) (domain.Finding, bool) {
	otherBits := perm & 0o007
	if otherBits&0o002 != 0 {
		return domain.Finding{
			RuleID:         filePermissionsRuleID,
			Severity:       domain.SeverityHigh,
			Path:           filePath,
			Message:        fmt.Sprintf("файл конфигурации доступен для записи всем пользователям (права %04o)", perm),
			Recommendation: "Ограничьте права доступа к файлу конфигурации с помощью chmod 600 или chmod 640.",
		}, true
	}

	if otherBits != 0 {
		return domain.Finding{
			RuleID:         filePermissionsRuleID,
			Severity:       domain.SeverityMedium,
			Path:           filePath,
			Message:        fmt.Sprintf("файл конфигурации доступен для чтения всем пользователям (права %04o)", perm),
			Recommendation: "Ограничьте права доступа к файлу конфигурации с помощью chmod 600 или chmod 640.",
		}, true
	}

	return domain.Finding{}, false
}
