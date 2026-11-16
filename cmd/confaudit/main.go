package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/parser"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		silent   bool
		useStdin bool
	)

	fs := flag.NewFlagSet("confaudit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.BoolVar(&silent, "s", false, "не выходить с ошибкой при наличии проблем")
	fs.BoolVar(&silent, "silent", false, "не выходить с ошибкой при наличии проблем")
	fs.BoolVar(&useStdin, "stdin", false, "прочитать конфигурацию из стандартного потока ввода")

	reordered := reorderArgs(append([]string{"confaudit"}, args...))[1:]
	if err := fs.Parse(reordered); err != nil {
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
	} else {
		if fs.NArg() < 1 {
			fmt.Fprintln(stderr, "Ошибка: укажите путь к файлу конфигурации или используйте --stdin")
			fs.Usage()
			return 2
		}
		sourceName = fs.Arg(0)
		data, err = os.ReadFile(sourceName)
	}

	if err != nil {
		fmt.Fprintf(stderr, "Ошибка чтения %s: %v\n", sourceName, err)
		return 2
	}

	p := parser.New()
	entries, err := p.Parse(data, sourceName)
	if err != nil {
		fmt.Fprintf(stderr, "Ошибка разбора конфигурации: %v\n", err)
		return 2
	}

	report := auditor.New().Audit(sourceName, entries)

	for _, f := range report.Findings {
		fmt.Fprintf(stdout, "%s: [%s] %s %s\n", f.Severity, f.Path, f.Message, f.Recommendation)
	}

	if report.Summary.Total > 0 && !silent {
		return 1
	}

	return 0
}

func reorderArgs(args []string) []string {
	if len(args) <= 2 {
		return args
	}
	flags := make([]string, 0, len(args)-1)
	positional := make([]string, 0, len(args)-1)

	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") {
			flags = append(flags, arg)
		} else {
			positional = append(positional, arg)
		}
	}

	result := make([]string, 0, len(args))
	result = append(result, args[0])
	result = append(result, flags...)
	result = append(result, positional...)
	return result
}