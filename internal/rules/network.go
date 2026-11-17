package rules

import (
	"net"
	"strings"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Правило обнаружения привязки сервиса ко всем сетевым интерфейсам без сетевых ограничений
type BindAllRule struct{}

// Конструктор
func NewBindAllRule() BindAllRule {
	return BindAllRule{}
}

// Возврат уникального идентификатора правила
func (BindAllRule) ID() string {
	return "bind-all-interfaces"
}

// Проверка сетевых адресов прослушивания на использование wildcard-интерфейсов
func (r BindAllRule) Check(entries []parser.Entry) []domain.Finding {
	var findings []domain.Finding
	restrictedPrefixes := collectRestrictedPrefixes(entries)

	for _, entry := range entries {
		val, ok := asString(entry.Value)
		if !ok || val == "" {
			continue
		}

		key := normalizeKey(entry.Key)
		if !isBindKey(key) {
			continue
		}

		if isWildcardBindAddress(val) && !hasNetworkRestriction(entry.Path, restrictedPrefixes) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityMedium,
				Path:           entry.Path,
				Message:        "сервис настроен на прослушивание всех сетевых интерфейсов (0.0.0.0) без ограничений",
				Recommendation: "Привяжите сервис к конкретному внутреннему IP-адресу (например, 127.0.0.1) или настройте список разрешённых IP (allowed_ips).",
			})
		}
	}

	return findings
}

// Проверка принадлежности ключа к параметрам сетевого адреса или интерфейса прослушивания
func isBindKey(key string) bool {
	switch key {
	case "host", "bind", "bind_address", "bind_addr",
		"listen", "listen_address", "listen_addr",
		"address", "addr", "ip", "interface":
		return true
	}

	suffixes := []string{"_host", "_bind", "_listen", "_addr", "_address"}
	for _, suffix := range suffixes {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}

	return false
}

// Проверка адреса на привязку ко всем интерфейсам (0.0.0.0, ::, *)
func isWildcardBindAddress(val string) bool {
	cleaned := strings.TrimSpace(val)
	if cleaned == "" {
		return false
	}

	if cleaned == "0.0.0.0" || cleaned == "::" || cleaned == "[::]" || cleaned == "*" {
		return true
	}

	host, _, err := net.SplitHostPort(cleaned)
	if err != nil {
		return false
	}

	return host == "" || host == "0.0.0.0" || host == "::" || host == "*"
}

// Сбор родительских путей блоков конфигурации с заданными ограничениями доступа по IP
func collectRestrictedPrefixes(entries []parser.Entry) map[string]bool {
	prefixes := make(map[string]bool)

	for _, entry := range entries {
		key := normalizeKey(entry.Key)
		if !isRestrictionKey(key) {
			continue
		}

		if val, ok := asString(entry.Value); ok && strings.TrimSpace(val) != "" {
			prefixes[parentPath(entry.Path)] = true
		}
	}

	return prefixes
}

// Проверка принадлежности ключа к списку разрешённых IP-адресов или подсетей
func isRestrictionKey(key string) bool {
	switch key {
	case "allowed_ips", "allow_ips", "ip_whitelist", "whitelist", "allow_list", "allowlist", "cidr", "allowed_cidrs":
		return true
	default:
		return false
	}
}

// Извлечение родительского пути из полного пути параметра конфигурации
func parentPath(path string) string {
	idx := strings.LastIndex(path, ".")
	if idx == -1 {
		return ""
	}
	return path[:idx]
}

// Проверка наличия сетевых ограничений в том же блоке конфигурации
func hasNetworkRestriction(path string, restrictedPrefixes map[string]bool) bool {
	return restrictedPrefixes[parentPath(path)]
}
