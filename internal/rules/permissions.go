package rules

import (
	"strconv"
	"strings"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Правило обнаружения избыточных привилегий, запуска от root и небезопасных прав доступа
type PermissionsRule struct{}

// Конструктор
func NewPermissionsRule() PermissionsRule {
	return PermissionsRule{}
}

// Возврат уникального идентификатора правила
func (PermissionsRule) ID() string {
	return "excessive-permissions"
}

// Проверка параметров конфигурации на наличие избыточных прав доступа и привилегий
func (r PermissionsRule) Check(entries []parser.Entry) []domain.Finding {
	var findings []domain.Finding

	for _, entry := range entries {
		key := normalizeKey(entry.Key)

		if isPrivilegedFlagKey(key) {
			if enabled, ok := asBool(entry.Value); ok && enabled {
				findings = append(findings, domain.Finding{
					RuleID:         r.ID(),
					Severity:       domain.SeverityHigh,
					Path:           entry.Path,
					Message:        "включён привилегированный режим или запуск от имени root",
					Recommendation: "Отключите привилегированный режим и запускайте сервис от имени отдельного непривилегированного пользователя.",
				})
				continue
			}
		}

		val, ok := asString(entry.Value)
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}

		if isUserIdentityKey(key) && isRootUser(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityHigh,
				Path:           entry.Path,
				Message:        "сервис настроен на запуск от имени суперпользователя (root/Administrator)",
				Recommendation: "Укажите непривилегированного системного пользователя (например, app или nobody) с минимально необходимыми правами.",
			})
			continue
		}

		if key == "umask" && isZeroUmask(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityHigh,
				Path:           entry.Path,
				Message:        "установлена нулевая маска umask, разрешающая запись всем пользователям",
				Recommendation: "Установите безопасное значение umask (например, 0027 или 0077).",
			})
			continue
		}

		if isFileModeKey(key) {
			if severity, insecure := checkOctalPermissions(entry.Path, val); insecure {
				findings = append(findings, domain.Finding{
					RuleID:         r.ID(),
					Severity:       severity,
					Path:           entry.Path,
					Message:        "установлены избыточные права доступа к файлам или директориям",
					Recommendation: "Ограничьте права доступа до минимально необходимых (например, 0600 для секретов и конфигов, 0750 для директорий).",
				})
				continue
			}
		}

		if isAccessScopeKey(key) && isWildcardAccess(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityHigh,
				Path:           entry.Path,
				Message:        "назначены неограниченные права доступа (* или ALL PRIVILEGES)",
				Recommendation: "Замените wildcard-права на явный перечень минимально необходимых разрешений (принцип наименьших привилегий).",
			})
			continue
		}

		if isCORSOriginKey(key) && strings.TrimSpace(val) == "*" {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityMedium,
				Path:           entry.Path,
				Message:        "политика CORS разрешает запросы с любого источника (*)",
				Recommendation: "Укажите конкретный список доверенных доменов вместо символа *.",
			})
		}
	}

	return findings
}

// Проверка принадлежности ключа к флагам привилегированного режима
func isPrivilegedFlagKey(key string) bool {
	switch key {
	case "privileged", "allow_root", "run_as_root", "root", "is_admin", "super_admin":
		return true
	default:
		return false
	}
}

// Проверка принадлежности ключа к идентификаторам пользователя запуска сервиса
func isUserIdentityKey(key string) bool {
	switch key {
	case "user", "run_as", "run_as_user", "process_user", "service_user", "owner", "uid":
		return true
	default:
		return false
	}
}

// Проверка значения на соответствие учётной записи суперпользователя
func isRootUser(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "root", "0", "administrator", "system", "nt authority\\system":
		return true
	default:
		return false
	}
}

// Проверка значения маски прав доступа umask на равенство нулю
func isZeroUmask(val string) bool {
	cleaned := strings.TrimSpace(val)
	if cleaned == "" {
		return false
	}
	parsed, err := strconv.ParseInt(cleaned, 8, 32)
	return err == nil && parsed == 0
}

// Проверка принадлежности ключа к параметрам файловых прав доступа
func isFileModeKey(key string) bool {
	switch key {
	case "permissions", "perm", "perms", "mode", "file_mode", "dir_mode", "chmod", "access_mode":
		return true
	default:
		return false
	}
}

// Анализ восьмеричных прав доступа на избыточную открытость для других пользователей
func checkOctalPermissions(path, val string) (domain.Severity, bool) {
	cleaned := strings.TrimSpace(val)
	if len(cleaned) < 3 || len(cleaned) > 4 {
		return "", false
	}

	mode, err := strconv.ParseInt(cleaned, 8, 32)
	if err != nil || mode < 0 || mode > 07777 {
		return "", false
	}

	otherBits := mode & 07
	if otherBits&02 != 0 {
		return domain.SeverityHigh, true
	}

	lowerPath := strings.ToLower(path)
	isSensitive := strings.Contains(lowerPath, "secret") ||
		strings.Contains(lowerPath, "key") ||
		strings.Contains(lowerPath, "cert") ||
		strings.Contains(lowerPath, "ssl") ||
		strings.Contains(lowerPath, "tls") ||
		strings.Contains(lowerPath, "token") ||
		strings.Contains(lowerPath, "password")

	if isSensitive && otherBits != 0 {
		return domain.SeverityMedium, true
	}

	return "", false
}

// Проверка принадлежности ключа к областям доступа, ролям или привилегиям
func isAccessScopeKey(key string) bool {
	switch key {
	case "permissions", "perm", "perms", "role", "roles", "scope", "scopes", "grants", "privileges", "access":
		return true
	default:
		return false
	}
}

// Проверка значения на предоставление неограниченных wildcard-привилегий
func isWildcardAccess(val string) bool {
	cleaned := strings.ToLower(strings.TrimSpace(val))
	switch cleaned {
	case "*", "all", "all privileges", "all_privileges", "admin:*", "*:*":
		return true
	default:
		return false
	}
}

// Проверка принадлежности ключа к настройкам разрешённых источников CORS
func isCORSOriginKey(key string) bool {
	switch key {
	case "allowed_origins", "allow_origins", "cors_origin", "cors_origins", "access_control_allow_origin", "origin":
		return true
	default:
		return false
	}
}
