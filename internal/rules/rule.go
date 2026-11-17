package rules

import (
	"fmt"
	"strings"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Интерфейс проверки конфигурации на наличие уязвимостей
type Rule interface {
	ID() string
	Check(entries []parser.Entry) []domain.Finding
}

// Стандартный набор правил
func DefaultRules() []Rule {
	return []Rule{
		NewDebugRule(),
		NewSecretRule(),
		NewBindAllRule(),
		NewTLSRule(),
		NewWeakCryptoRule(),
		NewPermissionsRule(),
	}
}

// Преобразование произвольного значения параметра в обрезанную строку
func asString(v any) (string, bool) {
	if v == nil {
		return "", false
	}
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val), true
	case fmt.Stringer:
		return strings.TrimSpace(val.String()), true
	default:
		return fmt.Sprintf("%v", val), true
	}
}

// Преобразование произвольного значения параметра в логический тип
func asBool(v any) (bool, bool) {
	switch val := v.(type) {
	case bool:
		return val, true
	case int:
		return val == 1, val == 0 || val == 1
	case float64:
		return val == 1, val == 0 || val == 1
	case string:
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "true", "yes", "on", "1":
			return true, true
		case "false", "no", "off", "0":
			return false, true
		}
	}
	return false, false
}

// Нормализация ключа к нижнему регистру с заменой дефисов на подчёркивания
func normalizeKey(key string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	return strings.ReplaceAll(k, "-", "_")
}
