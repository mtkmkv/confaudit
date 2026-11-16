package rules

import (
	"net/url"
	"strings"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

type SecretRule struct{}

func NewSecretRule() SecretRule {
	return SecretRule{}
}

func (SecretRule) ID() string {
	return "plain-text-secret"
}

func (r SecretRule) Check(entries []parser.Entry) []domain.Finding {
	var findings []domain.Finding

	for _, entry := range entries {
		val, ok := asString(entry.Value)
		if !ok || val == "" || isSafePlaceholder(val) {
			continue
		}

		key := normalizeKey(entry.Key)

		if isSecretKey(key) && !isBoolLiteral(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityHigh,
				Path:           entry.Path,
				Message:        "пароль, токен или секретный ключ указан в открытом виде",
				Recommendation: "Удалите секрет из файла конфигурации и передавайте его через переменные окружения или менеджер секретов (Vault).",
			})
			continue
		}

		if hasEmbeddedURLPassword(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityHigh,
				Path:           entry.Path,
				Message:        "пароль указан в открытом виде внутри строки подключения (URL/DSN)",
				Recommendation: "Уберите учётные данные из строки подключения в конфиге и подставляйте их через переменные окружения.",
			})
		}
	}

	return findings
}

func isSecretKey(key string) bool {
	switch key {
	case "password", "passwd", "pwd",
		"secret", "secret_key", "secretkey",
		"api_key", "apikey", "access_key", "accesskey",
		"private_key", "privatekey",
		"token", "access_token", "accesstoken", "auth_token", "authtoken",
		"jwt_secret", "client_secret", "clientsecret":
		return true
	}

	suffixes := []string{"_password", "_passwd", "_secret", "_token", "_api_key", "_access_key", "_private_key"}
	for _, suffix := range suffixes {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}

	return false
}

func isSafePlaceholder(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))

	if strings.HasPrefix(lower, "${") && strings.HasSuffix(lower, "}") {
		return true
	}
	if strings.HasPrefix(lower, "$") && !strings.ContainsAny(lower, " \t") && len(lower) > 1 {
		return true
	}
	if strings.HasPrefix(lower, "{{") && strings.HasSuffix(lower, "}}") {
		return true
	}
	if strings.HasPrefix(lower, "env:") || strings.HasPrefix(lower, "vault:") {
		return true
	}

	return false
}

func isBoolLiteral(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "false":
		return true
	default:
		return false
	}
}

func hasEmbeddedURLPassword(val string) bool {
	if !strings.Contains(val, "://") || !strings.Contains(val, "@") {
		return false
	}

	parsed, err := url.Parse(val)
	if err != nil || parsed.User == nil {
		return false
	}

	pass, hasPass := parsed.User.Password()
	if !hasPass || pass == "" {
		return false
	}

	return !isSafePlaceholder(pass)
}