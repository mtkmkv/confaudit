package rules

import (
	"strings"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Правило проверки включённого режима отладки и избыточного уровня логирования
type DebugRule struct{}

// Конструктор
func NewDebugRule() DebugRule {
	return DebugRule{}
}

// Возврат уникального идентификатора правила
func (DebugRule) ID() string {
	return "debug-mode"
}

// Проверка параметров конфигурации на наличие признаков режима отладки
func (r DebugRule) Check(entries []parser.Entry) []domain.Finding {
	var findings []domain.Finding

	for _, entry := range entries {
		key := normalizeKey(entry.Key)
		pathLower := strings.ToLower(entry.Path)

		switch {
		case isLogLevelKey(key, pathLower):
			if val, ok := asString(entry.Value); ok {
				lowerVal := strings.ToLower(val)
				if lowerVal == "debug" || lowerVal == "trace" {
					findings = append(findings, domain.Finding{
						RuleID:         r.ID(),
						Severity:       domain.SeverityLow,
						Path:           entry.Path,
						Message:        "логирование в debug-режиме",
						Recommendation: "Поменяйте режим на более избирательный (info+).",
					})
				}
			}

		case key == "debug" || key == "debug_mode" || key == "enable_debug" || key == "debugmode":
			if enabled, ok := asBool(entry.Value); ok && enabled {
				findings = append(findings, domain.Finding{
					RuleID:         r.ID(),
					Severity:       domain.SeverityLow,
					Path:           entry.Path,
					Message:        "включён режим отладки (debug mode)",
					Recommendation: "Отключите режим отладки (debug: false) перед развёртыванием в эксплуатацию.",
				})
			}

		case key == "env" || key == "environment" || key == "mode" || key == "app_env":
			if val, ok := asString(entry.Value); ok {
				switch strings.ToLower(val) {
				case "debug", "dev", "development":
					findings = append(findings, domain.Finding{
						RuleID:         r.ID(),
						Severity:       domain.SeverityLow,
						Path:           entry.Path,
						Message:        "приложение запущено в режиме разработки/отладки",
						Recommendation: "Переключите режим работы на production.",
					})
				}
			}
		}
	}

	return findings
}

// Проверка принадлежности ключа к настройкам уровня логирования
func isLogLevelKey(key, pathLower string) bool {
	if key == "log_level" || key == "loglevel" || key == "logging_level" {
		return true
	}
	return key == "level" && strings.Contains(pathLower, "log")
}
