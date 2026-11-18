package handlers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/service"
	"github.com/mtkmkv/confaudit/internal/transport/http/dto"
	"github.com/mtkmkv/confaudit/internal/transport/http/handlers"
)

// Структура мока сервиса аудита для тестирования HTTP-хендлера
type mockAuditService struct {
	auditContentFunc func(ctx context.Context, content []byte, format string) (auditor.Report, error)
}

// Реализация метода интерфейса AuditService для мока
func (m *mockAuditService) AuditContent(ctx context.Context, content []byte, format string) (auditor.Report, error) {
	if m.auditContentFunc != nil {
		return m.auditContentFunc(ctx, content, format)
	}
	return auditor.Report{}, nil
}

// Тест основного HTTP-хендлера аудита конфигураций
func TestAuditHandler_Audit(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		mockSetup      func() *mockAuditService
		wantStatus     int
		wantErrContain string
		checkSuccess   func(t *testing.T, resp dto.AuditResponse)
	}{
		{
			name: "успешный аудит с найденными нарушениями",
			body: `{"content":"debug: true\npassword: 123","format":"yaml"}`,
			mockSetup: func() *mockAuditService {
				return &mockAuditService{
					auditContentFunc: func(ctx context.Context, content []byte, format string) (auditor.Report, error) {
						if format != "yaml" {
							t.Errorf("ожидался format=yaml, получено %q", format)
						}
						return auditor.Report{
							Findings: []domain.Finding{
								{
									RuleID:         "plain-text-secret",
									Severity:       domain.SeverityHigh,
									Path:           "password",
									Message:        "секрет в открытом виде",
									Recommendation: "используйте Vault",
								},
							},
							Summary: auditor.Summary{
								Total: 1,
								High:  1,
							},
						}, nil
					},
				}
			},
			wantStatus: http.StatusOK,
			checkSuccess: func(t *testing.T, resp dto.AuditResponse) {
				if resp.Summary.Total != 1 || resp.Summary.High != 1 {
					t.Errorf("неожиданная сводка: %+v", resp.Summary)
				}
				if len(resp.Findings) != 1 {
					t.Fatalf("ожидалась 1 находка, получено %d", len(resp.Findings))
				}
				got := resp.Findings[0]
				if got.RuleID != "plain-text-secret" || got.Severity != "HIGH" || got.Path != "password" {
					t.Errorf("неожиданная находка в DTO: %+v", got)
				}
			},
		},
		{
			name: "успешный аудит без нарушений (пустой массив findings в JSON)",
			body: `{"content":"port: 8080","format":"yaml"}`,
			mockSetup: func() *mockAuditService {
				return &mockAuditService{
					auditContentFunc: func(ctx context.Context, content []byte, format string) (auditor.Report, error) {
						return auditor.Report{
							Findings: nil,
							Summary:  auditor.Summary{},
						}, nil
					},
				}
			},
			wantStatus: http.StatusOK,
			checkSuccess: func(t *testing.T, resp dto.AuditResponse) {
				if resp.Findings == nil {
					t.Error("ожидался пустой срез [] вместо nil при сериализации в JSON")
				}
				if len(resp.Findings) != 0 || resp.Summary.Total != 0 {
					t.Errorf("ожидалось 0 находок, получено: %+v", resp)
				}
			},
		},
		{
			name:           "битый синтаксис JSON в теле запроса",
			body:           `{"content": "debug: true"`,
			mockSetup:      func() *mockAuditService { return &mockAuditService{} },
			wantStatus:     http.StatusBadRequest,
			wantErrContain: "некорректный запрос",
		},
		{
			name:           "неизвестное поле в JSON",
			body:           `{"content":"debug: false","extra_field":123}`,
			mockSetup:      func() *mockAuditService { return &mockAuditService{} },
			wantStatus:     http.StatusBadRequest,
			wantErrContain: "некорректный запрос",
		},
		{
			name:           "пустой content (ошибка валидации DTO)",
			body:           `{"content":"   ","format":"yaml"}`,
			mockSetup:      func() *mockAuditService { return &mockAuditService{} },
			wantStatus:     http.StatusBadRequest,
			wantErrContain: "content",
		},
		{
			name: "ошибка парсинга или формата от сервиса (ErrInvalidConfig)",
			body: `{"content":"invalid","format":"unknown"}`,
			mockSetup: func() *mockAuditService {
				return &mockAuditService{
					auditContentFunc: func(ctx context.Context, content []byte, format string) (auditor.Report, error) {
						return auditor.Report{}, fmt.Errorf("%w: неподдерживаемый формат", service.ErrInvalidConfig)
					},
				}
			},
			wantStatus:     http.StatusBadRequest,
			wantErrContain: "некорректная конфигурация",
		},
		{
			name: "внутренняя ошибка сервиса -> 500 Internal Server Error",
			body: `{"content":"port: 8080","format":"yaml"}`,
			mockSetup: func() *mockAuditService {
				return &mockAuditService{
					auditContentFunc: func(ctx context.Context, content []byte, format string) (auditor.Report, error) {
						return auditor.Report{}, errors.New("unexpected internal failure")
					},
				}
			},
			wantStatus:     http.StatusInternalServerError,
			wantErrContain: "внутренняя ошибка сервера",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := tt.mockSetup()
			handler := handlers.NewAuditHandler(svc)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/audit", bytes.NewBufferString(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			handler.Audit(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("ожидался статус %d, получено %d (тело: %s)", tt.wantStatus, rec.Code, rec.Body.String())
			}

			if tt.wantErrContain != "" {
				var errResp dto.ErrorResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
					t.Fatalf("не удалось распарсить JSON ошибки: %v", err)
				}
				if !strings.Contains(strings.ToLower(errResp.Error), strings.ToLower(tt.wantErrContain)) {
					t.Errorf("ожидалось сообщение об ошибке с %q, получено %q", tt.wantErrContain, errResp.Error)
				}
				return
			}

			if tt.checkSuccess != nil {
				var resp dto.AuditResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatalf("не удалось распарсить успешный ответ: %v", err)
				}
				tt.checkSuccess(t, resp)
			}
		})
	}
}
