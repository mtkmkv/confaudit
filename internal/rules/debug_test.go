package rules

import (
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Проверка обнаружения включённого режима отладки, окружения разработки и избыточного уровня логирования
func TestDebugRule_Check(t *testing.T) {
	tests := []ruleTestCase{
		// Уровень логирования debug в блоке log
		{
			name: "log.level debug",
			entries: []parser.Entry{
				entry("log.output", "output", "stdout"),
				entry("log.level", "level", "debug"),
			},
			wantPaths: []string{"log.level"},
		},
		// Уровень логирования trace во вложенном блоке logger
		{
			name: "logger.level trace",
			entries: []parser.Entry{
				entry("app.logger.level", "level", "trace"),
			},
			wantPaths: []string{"app.logger.level"},
		},
		// Явные варианты ключей уровня логирования
		{
			name: "explicit log_level variants",
			entries: []parser.Entry{
				entry("a.log_level", "log_level", "debug"),
				entry("b.loglevel", "loglevel", "TRACE"),
				entry("c.logging_level", "logging_level", "  Debug  "),
				entry("d.logging-level", "logging-level", "trace"),
			},
			wantPaths: []string{"a.log_level", "b.loglevel", "c.logging_level", "d.logging-level"},
		},
		// Флаги отладки с различными истинными типами значений
		{
			name: "debug keys with all truthy types",
			entries: []parser.Entry{
				entry("server.debug", "debug", true),
				entry("server.debug_mode", "debug_mode", 1),
				entry("server.debug-mode", "debug-mode", float64(1)),
				entry("server.enable_debug", "enable_debug", "yes"),
				entry("server.enable-debug", "enable-debug", "ON"),
				entry("server.debugmode", "debugmode", "1"),
				entry("server.DEBUG", "DEBUG", "True"),
			},
			wantPaths: []string{
				"server.debug",
				"server.debug_mode",
				"server.debug-mode",
				"server.enable_debug",
				"server.enable-debug",
				"server.debugmode",
				"server.DEBUG",
			},
		},
		// Режим разработки или отладки в параметрах окружения
		{
			name: "environment and mode keys",
			entries: []parser.Entry{
				entry("env", "env", "dev"),
				entry("app.environment", "environment", "development"),
				entry("service.mode", "mode", "debug"),
				entry("app.app_env", "app_env", "  DEV  "),
				entry("app.app-env", "app-env", "Development"),
			},
			wantPaths: []string{
				"env",
				"app.environment",
				"service.mode",
				"app.app_env",
				"app.app-env",
			},
		},
		// Несколько срабатываний режима отладки в одном конфиге
		{
			name: "multiple debug findings in one config",
			entries: []parser.Entry{
				entry("app.env", "env", "dev"),
				entry("server.debug", "debug", true),
				entry("log.level", "level", "debug"),
			},
			wantPaths: []string{"app.env", "server.debug", "log.level"},
		},
		// Безопасные значения и нерелевантные ключи
		{
			name: "safe and non-matching values",
			entries: []parser.Entry{
				entry("log.level", "level", "info"),
				entry("log.level_warn", "level", "warn"),
				entry("game.level", "level", "debug"),
				entry("server.debug", "debug", false),
				entry("server.debug_zero", "debug", 0),
				entry("server.debug_float_zero", "debug", float64(0)),
				entry("server.debug_two", "debug", 2),
				entry("server.debug_str_false", "debug_mode", "false"),
				entry("server.debug_str_no", "enable_debug", "no"),
				entry("server.debug_str_off", "debugmode", "off"),
				entry("server.debug_str_zero", "debug", "0"),
				entry("server.debug_invalid", "debug", "sometimes"),
				entry("server.debug_nil", "debug", nil),
				entry("app.env", "env", "production"),
				entry("app.environment", "environment", "staging"),
				entry("service.mode", "mode", "prod"),
				entry("app.app_env", "app_env", ""),
			},
			wantPaths: nil,
		},
	}

	runRuleTests(t, NewDebugRule(), domain.SeverityLow, tests)
}
