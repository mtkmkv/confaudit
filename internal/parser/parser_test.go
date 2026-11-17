package parser

import (
	"reflect"
	"strings"
	"testing"
)

// Проверка определения поддерживаемых форматов конфигурационных файлов по их имени и расширению
func TestParser_Supports(t *testing.T) {
	p := New()
	p.Register(".env", func(data []byte) (any, error) { return nil, nil })

	tests := []struct {
		filename string
		want     bool
	}{
		// Стандартные поддерживаемые расширения в разном регистре
		{filename: "config.yaml", want: true},
		{filename: "/etc/app/CONFIG.YML", want: true},
		{filename: "settings.json", want: true},
		// Пользовательский зарегистрированный формат
		{filename: "prod.env", want: true},
		// Неподдерживаемые форматы и файлы без расширения
		{filename: "README.md", want: false},
		{filename: "Makefile", want: false},
		{filename: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.filename, func(t *testing.T) {
			if got := p.Supports(tt.filename); got != tt.want {
				t.Errorf("Supports(%q) = %v, want %v", tt.filename, got, tt.want)
			}
		})
	}
}

// Проверка декодирования YAML/JSON, автоопределения формата из stdin и разворачивания вложенных структур
func TestParser_Parse_FormatsAndFlattening(t *testing.T) {
	p := New()

	tests := []struct {
		name       string
		data       string
		formatHint string
		want       []Entry
	}{
		// Разбор YAML с вложенными объектами, массивами и скалярными типами
		{
			name: "YAML with nested objects, arrays and scalar types",
			data: `
debug: true
server:
  host: 0.0.0.0
  port: 8080
  tls:
    enabled: false
    optional: null
hosts:
  - 127.0.0.1
  - example.com
services:
  - name: auth
    port: 9000
`,
			formatHint: "config.yaml",
			want: []Entry{
				{Path: "debug", Key: "debug", Value: true},
				{Path: "hosts[0]", Key: "hosts", Value: "127.0.0.1"},
				{Path: "hosts[1]", Key: "hosts", Value: "example.com"},
				{Path: "server.host", Key: "host", Value: "0.0.0.0"},
				{Path: "server.port", Key: "port", Value: 8080},
				{Path: "server.tls.enabled", Key: "enabled", Value: false},
				{Path: "server.tls.optional", Key: "optional", Value: nil},
				{Path: "services[0].name", Key: "name", Value: "auth"},
				{Path: "services[0].port", Key: "port", Value: 9000},
			},
		},
		// Обработка расширения YML в верхнем регистре
		{
			name:       "YML extension uppercase",
			data:       "app:\n  mode: dev\n",
			formatHint: "/etc/app/CONFIG.YML",
			want: []Entry{
				{Path: "app.mode", Key: "mode", Value: "dev"},
			},
		},
		// Разбор JSON-объекта с вложенностью и массивами
		{
			name:       "JSON object",
			data:       `{"db": {"password": "secret", "retries": 3}, "tags": ["prod", "eu"]}`,
			formatHint: "settings.json",
			want: []Entry{
				{Path: "db.password", Key: "password", Value: "secret"},
				{Path: "db.retries", Key: "retries", Value: float64(3)},
				{Path: "tags[0]", Key: "tags", Value: "prod"},
				{Path: "tags[1]", Key: "tags", Value: "eu"},
			},
		},
		// Автоопределение JSON-объекта при чтении из stdin
		{
			name:       "stdin auto-detection for JSON object",
			data:       `  {"debug": false}  `,
			formatHint: "stdin",
			want: []Entry{
				{Path: "debug", Key: "debug", Value: false},
			},
		},
		// Автоопределение JSON-массива при пустой подсказке формата
		{
			name:       "stdin auto-detection for JSON array",
			data:       `[{"host": "0.0.0.0"}]`,
			formatHint: "",
			want: []Entry{
				{Path: "[0].host", Key: "host", Value: "0.0.0.0"},
			},
		},
		// Автоопределение YAML при чтении из stdin
		{
			name:       "stdin auto-detection for YAML",
			data:       "server:\n  tls: false\n",
			formatHint: "stdin",
			want: []Entry{
				{Path: "server.tls", Key: "tls", Value: false},
			},
		},
		// Разбор YAML с нестроковыми ключами словаря
		{
			name:       "YAML with non-string map keys",
			data:       "ports:\n  8080: http\n  8443: https\n",
			formatHint: "ports.yaml",
			want: []Entry{
				{Path: "ports.8080", Key: "8080", Value: "http"},
				{Path: "ports.8443", Key: "8443", Value: "https"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p.Parse([]byte(tt.data), tt.formatHint)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got entries:\n%+v\nwant:\n%+v", got, tt.want)
			}
		})
	}
}

// Проверка регистрации пользовательского декодера для нестандартного расширения файла
func TestParser_RegisterCustomFormat(t *testing.T) {
	p := New()
	p.Register(".env", func(data []byte) (any, error) {
		res := make(map[string]any)
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "=", 2)
			if len(parts) == 2 {
				res[parts[0]] = parts[1]
			}
		}
		return res, nil
	})

	got, err := p.Parse([]byte("DB_PASSWORD=12345\nDEBUG=true\n"), "app.env")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []Entry{
		{Path: "DB_PASSWORD", Key: "DB_PASSWORD", Value: "12345"},
		{Path: "DEBUG", Key: "DEBUG", Value: "true"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// Проверка обработки ошибок при пустых данных, неподдерживаемых форматах и синтаксических сбоях
func TestParser_Parse_Errors(t *testing.T) {
	p := New()

	tests := []struct {
		name       string
		data       string
		formatHint string
		wantErrSub string
	}{
		// Передача пустого или состоящего из пробелов содержимого
		{
			name:       "empty input",
			data:       "   \n\t  ",
			formatHint: "config.yaml",
			wantErrSub: "пустой файл конфигурации",
		},
		// YAML-документ, содержащий только комментарии
		{
			name:       "comments only YAML yields nil root",
			data:       "# just a comment\n# nothing else\n",
			formatHint: "config.yaml",
			wantErrSub: "конфигурация не содержит данных",
		},
		// Корневой узел JSON со значением null
		{
			name:       "null JSON root",
			data:       "null",
			formatHint: "config.json",
			wantErrSub: "конфигурация не содержит данных",
		},
		// Передача файла с незарегистрированным расширением
		{
			name:       "unsupported extension",
			data:       "key = 'value'",
			formatHint: "config.toml",
			wantErrSub: "неподдерживаемый формат конфигурации",
		},
		// Синтаксическая ошибка при разборе JSON
		{
			name:       "malformed JSON",
			data:       `{"debug": }`,
			formatHint: "config.json",
			wantErrSub: "ошибка разбора JSON",
		},
		// Синтаксическая ошибка при разборе YAML
		{
			name:       "malformed YAML",
			data:       "server:\n  port: [unclosed",
			formatHint: "config.yaml",
			wantErrSub: "ошибка разбора YAML",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := p.Parse([]byte(tt.data), tt.formatHint)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErrSub)
			}
			if !strings.Contains(err.Error(), tt.wantErrSub) {
				t.Fatalf("got error %q, want substring %q", err.Error(), tt.wantErrSub)
			}
		})
	}
}
