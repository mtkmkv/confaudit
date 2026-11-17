package rules

import (
	"net/url"
	"strings"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Правило обнаружения отключённого TLS/SSL, пропуска проверки сертификатов и незашифрованного HTTP
type TLSRule struct{}

// Конструктор
func NewTLSRule() TLSRule {
	return TLSRule{}
}

// Возврат уникального идентификатора правила
func (TLSRule) ID() string {
	return "insecure-tls"
}

// Проверка параметров конфигурации на наличие небезопасных настроек TLS/SSL и незашифрованных ссылок
func (r TLSRule) Check(entries []parser.Entry) []domain.Finding {
	var findings []domain.Finding

	for _, entry := range entries {
		key := normalizeKey(entry.Key)

		if isTLSFlagKey(key) {
			if enabled, ok := asBool(entry.Value); ok && !enabled {
				findings = append(findings, domain.Finding{
					RuleID:         r.ID(),
					Severity:       domain.SeverityHigh,
					Path:           entry.Path,
					Message:        "шифрование TLS/SSL явно отключено",
					Recommendation: "Включите TLS/SSL для защиты передаваемых данных от перехвата и подмены.",
				})
				continue
			}
		}

		if isSkipVerifyKey(key) {
			if skip, ok := asBool(entry.Value); ok && skip {
				findings = append(findings, domain.Finding{
					RuleID:         r.ID(),
					Severity:       domain.SeverityHigh,
					Path:           entry.Path,
					Message:        "отключена проверка подлинности TLS-сертификата",
					Recommendation: "Включите проверку сертификатов (insecure_skip_verify: false) для защиты от MITM-атак.",
				})
				continue
			}
		}

		if isVerifyCertKey(key) {
			if verify, ok := asBool(entry.Value); ok && !verify {
				findings = append(findings, domain.Finding{
					RuleID:         r.ID(),
					Severity:       domain.SeverityHigh,
					Path:           entry.Path,
					Message:        "отключена проверка подлинности TLS-сертификата",
					Recommendation: "Установите значение true для проверки сертификатов сервера.",
				})
				continue
			}
		}

		val, ok := asString(entry.Value)
		if !ok || val == "" {
			continue
		}

		if isTLSVersionKey(entry.Path, key) && isDeprecatedTLSVersion(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityMedium,
				Path:           entry.Path,
				Message:        "используется устаревшая и уязвимая версия протокола SSL/TLS",
				Recommendation: "Установите минимальную версию протокола не ниже TLS 1.2 (рекомендуется TLS 1.3).",
			})
			continue
		}

		if isPlainHTTPExternalURL(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityMedium,
				Path:           entry.Path,
				Message:        "используется незашифрованный протокол HTTP для внешнего ресурса",
				Recommendation: "Замените http:// на https:// для шифрования трафика.",
			})
		}
	}

	return findings
}

// Проверка принадлежности ключа к флагам включения TLS/SSL
func isTLSFlagKey(key string) bool {
	switch key {
	case "tls", "ssl", "enable_tls", "enable_ssl",
		"tls_enabled", "ssl_enabled", "use_tls", "use_ssl", "https":
		return true
	default:
		return false
	}
}

// Проверка принадлежности ключа к флагам отключения валидации TLS-сертификата
func isSkipVerifyKey(key string) bool {
	switch key {
	case "insecure_skip_verify", "skip_tls_verify", "skip_ssl_verify", "insecure", "disable_ssl_verify":
		return true
	default:
		return false
	}
}

// Проверка принадлежности ключа к флагам обязательной проверки TLS-сертификата
func isVerifyCertKey(key string) bool {
	switch key {
	case "verify_ssl", "verify_tls", "ssl_verify", "tls_verify":
		return true
	default:
		return false
	}
}

// Проверка принадлежности ключа к параметрам версии протокола SSL/TLS
func isTLSVersionKey(path, key string) bool {
	switch key {
	case "tls_version", "min_tls_version", "max_tls_version",
		"ssl_version", "tls_min_version", "ssl_min_version", "protocol_version":
		return true
	case "min_version", "max_version", "version":
		lowerPath := strings.ToLower(path)
		return strings.Contains(lowerPath, "tls") || strings.Contains(lowerPath, "ssl")
	default:
		return false
	}
}

// Проверка версии протокола SSL/TLS на принадлежность к устаревшим и уязвимым (SSLv2/3, TLS 1.0/1.1)
func isDeprecatedTLSVersion(val string) bool {
	cleaned := strings.ToLower(strings.TrimSpace(val))
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "_", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")

	switch cleaned {
	case "ssl2", "sslv2", "ssl3", "sslv3",
		"tls1", "tls10", "tls1.0", "tlsv1", "tlsv10", "tlsv1.0", "1.0",
		"tls11", "tls1.1", "tlsv11", "tlsv1.1", "1.1":
		return true
	default:
		return false
	}
}

// Проверка URL на использование незашифрованного HTTP для внешнего (не локального) домена
func isPlainHTTPExternalURL(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	if !strings.HasPrefix(lower, "http://") {
		return false
	}

	parsed, err := url.Parse(lower)
	if err != nil || parsed.Hostname() == "" {
		return false
	}

	host := parsed.Hostname()
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" {
		return false
	}

	return strings.Contains(host, ".")
}
