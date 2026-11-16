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

type Entry struct {
	Path  string
	Key   string
	Value any
}

type DecodeFunc func(data []byte) (any, error)

type Parser struct {
	decoders map[string]DecodeFunc
}

func New() *Parser {
	p := &Parser{
		decoders: make(map[string]DecodeFunc, 3),
	}
	p.Register("json", decodeJSON)
	p.Register("yaml", decodeYAML)
	p.Register("yml", decodeYAML)
	return p
}

func (p *Parser) Register(format string, fn DecodeFunc) {
	p.decoders[strings.ToLower(strings.TrimPrefix(format, "."))] = fn
}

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

func (p *Parser) resolveDecoder(trimmed []byte, formatHint string) (DecodeFunc, error) {
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(formatHint), "."))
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

func decodeJSON(data []byte) (any, error) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("ошибка разбора JSON: %w", err)
	}
	return root, nil
}

func decodeYAML(data []byte) (any, error) {
	var root any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("ошибка разбора YAML: %w", err)
	}
	return root, nil
}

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