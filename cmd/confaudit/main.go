package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Точка входа в приложение
func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// Разбор аргументов командной строки, запуск аудита конфигурации и вывод отчёта
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("confaudit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var silent bool
	var useStdin bool
	fs.BoolVar(&silent, "s", false, "не выходить с ошибкой при наличии проблем")
	fs.BoolVar(&silent, "silent", false, "не выходить с ошибкой при наличии проблем")
	fs.BoolVar(&useStdin, "stdin", false, "прочитать конфигурацию из стандартного потока ввода вместо файла")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Использование: confaudit [флаги] <путь-к-файлу>")
		fmt.Fprintln(stderr, "Флаги:")
		fs.PrintDefaults()
	}

	if err := fs.Parse(reorderArgs(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	var (
		data       []byte
		sourceName string
		err        error
	)

	if useStdin {
		sourceName = "stdin"
		data, err = io.ReadAll(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "Ошибка чтения stdin: %v\n", err)
			return 2
		}
	} else {
		if fs.NArg() < 1 {
			fmt.Fprintln(stderr, "Ошибка: укажите путь к файлу конфигурации или используйте --stdin")
			fs.Usage()
			return 2
		}
		sourceName = fs.Arg(0)
		data, err = os.ReadFile(sourceName)
		if err != nil {
			fmt.Fprintf(stderr, "Ошибка чтения файла: %v\n", err)
			return 2
		}
	}

	p := parser.New()
	entries, err := p.Parse(data, sourceName)
	if err != nil {
		fmt.Fprintf(stderr, "Ошибка разбора конфигурации: %v\n", err)
		return 2
	}

	a := auditor.New()
	var report auditor.Report
	if useStdin {
		report = a.Audit(sourceName, entries)
	} else {
		report = a.AuditFile(sourceName, entries)
	}

	for _, f := range report.Findings {
		fmt.Fprintf(stdout, "%s: [%s] %s\n  Рекомендация: %s\n", f.Severity, f.Path, f.Message, f.Recommendation)
	}

	if !silent && report.HasFindingsAtOrAbove(domain.SeverityLow) {
		return 1
	}

	return 0
}

// Перенос флагов в начало списка аргументов для поддержки их указания после позиционных параметров
func reorderArgs(args []string) []string {
	if len(args) <= 1 {
		return args
	}

	var flags []string
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
		} else {
			positional = append(positional, arg)
		}
	}

	return append(flags, positional...)
}