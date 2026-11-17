package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

var ErrInvalidConfig = errors.New("некорректная конфигурация")

// Интерфейс разбора сырых байтов конфигурации в плоский список параметров
type ConfigParser interface {
	Parse(data []byte, formatHint string) ([]parser.Entry, error)
}

// Интерфейс проверки развёрнутых параметров конфигурации правилами безопасности
type ConfigAuditor interface {
	Audit(target string, entries []parser.Entry) auditor.Report
}

// Интерфейс прикладного сервиса аудита конфигураций для транспортных слоёв
type AuditService interface {
	AuditContent(ctx context.Context, content []byte, formatHint string) (auditor.Report, error)
}

// Проверка соответствия реализации интерфейсу сервиса на этапе компиляции
var _ AuditService = (*Service)(nil)

// Реализация прикладного сервиса аудита конфигураций
type Service struct {
	parser  ConfigParser
	auditor ConfigAuditor
}

// Конструктор сервиса аудита с внедрением зависимостей через интерфейсы
func New(p ConfigParser, a ConfigAuditor) *Service {
	if p == nil {
		p = parser.New()
	}
	if a == nil {
		a = auditor.New()
	}

	return &Service{
		parser:  p,
		auditor: a,
	}
}

// Разбор переданного содержимого конфигурации и выполнение аудита безопасности
func (s *Service) AuditContent(ctx context.Context, content []byte, formatHint string) (auditor.Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return auditor.Report{}, err
	}

	if len(bytes.TrimSpace(content)) == 0 {
		return auditor.Report{}, fmt.Errorf("%w: пустое содержимое конфигурации", ErrInvalidConfig)
	}

	normalizedHint := normalizeFormatHint(formatHint)
	target := strings.TrimSpace(formatHint)
	if target == "" {
		target = "inline"
	}

	entries, err := s.parser.Parse(content, normalizedHint)
	if err != nil {
		return auditor.Report{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	if err := ctx.Err(); err != nil {
		return auditor.Report{}, err
	}

	report := s.auditor.Audit(target, entries)
	if report.Findings == nil {
		report.Findings = []domain.Finding{}
	}

	return report, nil
}

// Приведение подсказки формата ("yaml", ".yaml", "config.yaml") к виду, распознаваемому парсером
func normalizeFormatHint(hint string) string {
	trimmed := strings.TrimSpace(hint)
	if trimmed == "" {
		return ""
	}
	if filepath.Ext(trimmed) != "" {
		return trimmed
	}
	return "." + strings.TrimPrefix(trimmed, ".")
}