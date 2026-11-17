package parser

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Отдельный параметр конфигурации в развёрнутом виде
type Entry struct {
	Path  string
	Key   string
	Value any
}

// Функция декодирования сырых байтов конфигурации в древовидную структуру значений
type DecodeFunc func(data []byte) (any, error)

// Разбор файлов конфигураций поддерживаемых форматов в плоский список Entry
type Parser struct {
	decoders map[string]DecodeFunc
}

// Конструктор
func New() *Parser {
	p := &Parser{
		decoders: make(map[string]DecodeFunc, 3),
	}
	p.Register("json", decodeJSON)
	p.Register("yaml", decodeYAML)
	p.Register("yml", decodeYAML)
	return p
}

// Регистрация декодера для указанного расширения файла конфигурации
func (p *Parser) Register(format string, fn DecodeFunc) {
	p.decoders[normalizeExt(format)] = fn
}

// Проверка поддержки формата файла по его расширению
func (p *Parser) Supports(filename string) bool {
	ext := normalizeExt(filepath.Ext(filename))
	if ext == "" {
		return false
	}
	_, ok := p.decoders[ext]
	return ok
}

// Декодирование конфигурации и разворачивание вложенной структуры в плоский срез Entry
func (p *Parser) Parse(data []byte, formatHint string) ([]Entry, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("пустой файл конфигурации")
	}

	decoder, err := p.resolveDecoder(trimmed, formatHint)
	if err != nil {
		return nil, err
	}

	root, err := decoder(trimmed)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, errors.New("конфигурация не содержит данных")
	}

	entries := make([]Entry, 0, 16)
	flatten("", "", root, &entries)
	return entries, nil
}

// Выбор декодера по расширению из formatHint или по содержимому данных
func (p *Parser) resolveDecoder(trimmed []byte, formatHint string) (DecodeFunc, error) {
	ext := normalizeExt(filepath.Ext(formatHint))
	if ext != "" {
		fn, ok := p.decoders[ext]
		if !ok {
			return nil, fmt.Errorf("неподдерживаемый формат конфигурации: %q", ext)
		}
		return fn, nil
	}

	if trimmed[0] == '{' || trimmed[0] == '[' {
		return p.decoders["json"], nil
	}
	return p.decoders["yaml"], nil
}

// Приведение имени формата или расширения к нижнему регистру без ведущей точки
func normalizeExt(format string) string {
	return strings.ToLower(strings.TrimPrefix(format, "."))
}

// Декодирование конфигурации в формате JSON
func decodeJSON(data []byte) (any, error) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("ошибка разбора JSON: %w", err)
	}
	return root, nil
}

// Декодирование конфигурации в формате YAML
func decodeYAML(data []byte) (any, error) {
	var root any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("ошибка разбора YAML: %w", err)
	}
	return root, nil
}

// Рекурсивный обход узлов конфигурации и формирование плоского списка Entry с путями через точку
func flatten(prefix, key string, node any, out *[]Entry) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			nextPath := k
			if prefix != "" {
				nextPath = prefix + "." + k
			}
			flatten(nextPath, k, v[k], out)
		}
	case map[any]any:
		strMap := make(map[string]any, len(v))
		for k, child := range v {
			strMap[fmt.Sprintf("%v", k)] = child
		}
		flatten(prefix, key, strMap, out)
	case []any:
		for i, child := range v {
			nextPath := prefix + "[" + strconv.Itoa(i) + "]"
			flatten(nextPath, key, child, out)
		}
	default:
		*out = append(*out, Entry{
			Path:  prefix,
			Key:   key,
			Value: v,
		})
	}
}