package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Имитация потока ввода, возвращающего ошибку при чтении
type errReader struct{}

// Возврат ошибки чтения из стандартного потока ввода
func (errReader) Read(_ []byte) (int, error) {
	return 0, errors.New("broken stdin")
}

// Создание временного файла конфигурации в тестовой директории
func writeTempConfig(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}
	return path
}

// Создание временной директории с набором файлов конфигураций по относительным путям
func writeTempConfigDir(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for relPath, content := range files {
		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o750); err != nil {
			t.Fatalf("failed to create dir for %s: %v", relPath, err)
		}
		if err := os.WriteFile(fullPath, []byte(content), 0o600); err != nil {
			t.Fatalf("failed to write %s: %v", relPath, err)
		}
	}
	return root
}

// Проверка обработки флагов командной строки, чтения из файла, директории и stdin, а также кодов возврата приложения
func TestRun_FlagsAndExitCodes(t *testing.T) {
	insecureYAML := "debug: true\ndb:\n  password: secret123\n"
	cleanYAML := "debug: false\nserver:\n  host: 127.0.0.1\n"
	invalidYAML := "debug: [unclosed"

	insecureFile := writeTempConfig(t, "insecure.yaml", insecureYAML)
	cleanFile := writeTempConfig(t, "clean.yaml", cleanYAML)
	invalidFile := writeTempConfig(t, "invalid.yaml", invalidYAML)

	insecureDir := writeTempConfigDir(t, map[string]string{
		"prod/db.yaml":     "db:\n  password: secret123\n",
		"staging/app.json": `{"debug": true}`,
		"README.md":        "password: secret123",
	})
	brokenDir := writeTempConfigDir(t, map[string]string{
		"valid.yaml":  cleanYAML,
		"broken.yaml": invalidYAML,
	})

	tests := []struct {
		name           string
		args           []string
		stdin          string
		useErrStdin    bool
		wantCode       int
		wantStdoutSubs []string
		wantEmptyOut   bool
		wantStderrSub  string
	}{
		// Возврат кода 0 при проверке безопасного файла конфигурации
		{
			name:         "clean file returns exit code 0",
			args:         []string{cleanFile},
			wantCode:     0,
			wantEmptyOut: true,
		},
		// Возврат кода 1 при обнаружении проблем без флага тихого режима
		{
			name:     "insecure file without silent flag returns exit code 1",
			args:     []string{insecureFile},
			wantCode: 1,
			wantStdoutSubs: []string{
				"HIGH: [db.password]",
				"LOW: [debug]",
			},
		},
		// Возврат кода 0 с выводом находок при указании флага -s перед путём к файлу
		{
			name:     "short -s flag before file returns exit code 0 with findings",
			args:     []string{"-s", insecureFile},
			wantCode: 0,
			wantStdoutSubs: []string{
				"HIGH: [db.password]",
				"LOW: [debug]",
			},
		},
		// Возврат кода 0 с выводом находок при указании флага -s после пути к файлу
		{
			name:     "short -s flag after file returns exit code 0 (reordered)",
			args:     []string{insecureFile, "-s"},
			wantCode: 0,
			wantStdoutSubs: []string{
				"HIGH: [db.password]",
				"LOW: [debug]",
			},
		},
		// Возврат кода 0 с выводом находок при указании длинного флага --silent после пути к файлу
		{
			name:     "long --silent flag after file returns exit code 0",
			args:     []string{insecureFile, "--silent"},
			wantCode: 0,
			wantStdoutSubs: []string{
				"HIGH: [db.password]",
			},
		},
		// Возврат кода 1 с указанием относительных путей файлов при аудите директории
		{
			name:     "directory with insecure configs returns exit code 1 and file prefixes",
			args:     []string{insecureDir},
			wantCode: 1,
			wantStdoutSubs: []string{
				"[prod/db.yaml] HIGH: [db.password]",
				"[staging/app.json] LOW: [debug]",
			},
		},
		// Возврат кода 0 при аудите директории с флагом тихого режима -s
		{
			name:     "directory with insecure configs and -s returns exit code 0",
			args:     []string{insecureDir, "-s"},
			wantCode: 0,
			wantStdoutSubs: []string{
				"[prod/db.yaml] HIGH: [db.password]",
			},
		},
		// Возврат кода 2 при наличии некорректного файла конфигурации в директории
		{
			name:          "directory with invalid config file returns exit code 2",
			args:          []string{brokenDir},
			wantCode:      2,
			wantStderrSub: "Ошибки при анализе директории",
		},
		// Возврат кода 1 при чтении уязвимой конфигурации из stdin
		{
			name:     "stdin flag with insecure config returns exit code 1",
			args:     []string{"--stdin"},
			stdin:    `{"server": {"host": "0.0.0.0"}}`,
			wantCode: 1,
			wantStdoutSubs: []string{
				"MEDIUM: [server.host]",
			},
		},
		// Возврат кода 0 при совместном использовании --stdin и -s
		{
			name:     "stdin and -s flags together return exit code 0",
			args:     []string{"--stdin", "-s"},
			stdin:    `{"server": {"tls": false}}`,
			wantCode: 0,
			wantStdoutSubs: []string{
				"HIGH: [server.tls]",
			},
		},
		// Возврат кода 0 при чтении безопасной конфигурации из stdin
		{
			name:         "stdin flag with clean config returns exit code 0",
			args:         []string{"--stdin"},
			stdin:        `{"debug": false}`,
			wantCode:     0,
			wantEmptyOut: true,
		},
		// Возврат кода 2 при запуске без аргументов
		{
			name:          "no arguments returns exit code 2",
			args:          nil,
			wantCode:      2,
			wantStderrSub: "укажите путь к файлу конфигурации",
		},
		// Возврат кода 2 при передаче неизвестного флага
		{
			name:          "unknown flag returns exit code 2",
			args:          []string{"--unknown-flag", cleanFile},
			wantCode:      2,
			wantStderrSub: "flag provided but not defined",
		},
		// Возврат кода 2 при указании несуществующего пути
		{
			name:          "non-existent path returns exit code 2",
			args:          []string{filepath.Join(t.TempDir(), "missing.yaml")},
			wantCode:      2,
			wantStderrSub: "Ошибка доступа к пути",
		},
		// Возврат кода 2 при сбое чтения стандартного потока ввода
		{
			name:          "stdin read error returns exit code 2",
			args:          []string{"--stdin"},
			useErrStdin:   true,
			wantCode:      2,
			wantStderrSub: "Ошибка чтения stdin",
		},
		// Возврат кода 2 при синтаксической ошибке в файле конфигурации
		{
			name:          "invalid config file returns exit code 2",
			args:          []string{invalidFile},
			wantCode:      2,
			wantStderrSub: "Ошибка разбора конфигурации",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			stdinReader := strings.NewReader(tt.stdin)

			var code int
			if tt.useErrStdin {
				code = run(tt.args, errReader{}, &stdout, &stderr)
			} else {
				code = run(tt.args, stdinReader, &stdout, &stderr)
			}

			if code != tt.wantCode {
				t.Fatalf("got exit code %d, want %d; stdout=%q stderr=%q",
					code, tt.wantCode, stdout.String(), stderr.String())
			}

			if tt.wantEmptyOut && stdout.Len() != 0 {
				t.Errorf("expected empty stdout, got %q", stdout.String())
			}

			for _, sub := range tt.wantStdoutSubs {
				if !strings.Contains(stdout.String(), sub) {
					t.Errorf("stdout %q does not contain %q", stdout.String(), sub)
				}
			}

			if tt.wantStderrSub != "" && !strings.Contains(stderr.String(), tt.wantStderrSub) {
				t.Errorf("stderr %q does not contain %q", stderr.String(), tt.wantStderrSub)
			}
		})
	}
}

// Проверка перестановки флагов в начало списка аргументов командной строки
func TestReorderArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		// Сохранение среза из одного аргумента без изменений
		{
			name: "short slice unchanged",
			args: []string{"config.yaml"},
			want: []string{"config.yaml"},
		},
		// Перенос флагов перед позиционным аргументом
		{
			name: "flags moved before positional argument",
			args: []string{"config.yaml", "-s", "--stdin"},
			want: []string{"-s", "--stdin", "config.yaml"},
		},
		// Прекращение перестановки флагов после разделителя --
		{
			name: "double dash stops flag reordering",
			args: []string{"config.yaml", "--", "-not-a-flag"},
			want: []string{"config.yaml", "--", "-not-a-flag"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := reorderArgs(tt.args)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("reorderArgs(%v) = %v, want %v", tt.args, got, tt.want)
			}
		})
	}
}