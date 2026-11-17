package dto

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/domain"
)

// Запрос на аудит содержимого конфигурации
type AuditRequest struct {
	Content string `json:"content"`
	Format  string `json:"format,omitempty"`
}

// Первичная проверка транспортного контракта запроса
func (r AuditRequest) Validate() error {
	if strings.TrimSpace(r.Content) == "" {
		return errors.New("поле content обязательно и не может быть пустым")
	}
	return nil
}

// Сводная статистика найденных проблем
type SummaryResponse struct {
	Total  int `json:"total"`
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
}

// Успешный ответ с результатами аудита
type AuditResponse struct {
	Findings []domain.Finding `json:"findings"`
	Summary  SummaryResponse  `json:"summary"`
}

// Унифицированный ответ с описанием ошибки
type ErrorResponse struct {
	Error string `json:"error"`
}

// Преобразование внутреннего отчёта аудитора в DTO HTTP-ответа
func ToAuditResponse(report auditor.Report) AuditResponse {
	findings := report.Findings
	if findings == nil {
		findings = []domain.Finding{}
	}

	return AuditResponse{
		Findings: findings,
		Summary: SummaryResponse{
			Total:  report.Summary.Total,
			High:   report.Summary.High,
			Medium: report.Summary.Medium,
			Low:    report.Summary.Low,
		},
	}
}

// Сериализация ответа в формат JSON с установкой HTTP-статуса
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
