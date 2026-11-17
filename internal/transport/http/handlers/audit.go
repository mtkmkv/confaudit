package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/mtkmkv/confaudit/internal/service"
	"github.com/mtkmkv/confaudit/internal/transport/http/dto"
)

// Максимально допустимый размер тела запроса (1 МБ)
const maxRequestBodyBytes = 1 << 20

var (
	errBodyTooLarge   = errors.New("размер тела запроса превышает допустимый лимит 1 МБ")
	errInvalidRequest = errors.New("некорректный запрос")
)

// Обработчик HTTP-запросов
type AuditHandler struct {
	svc service.AuditService
}

// Конструктор
func NewAuditHandler(svc service.AuditService) *AuditHandler {
	return &AuditHandler{svc: svc}
}

// Сам хендлер
func (h *AuditHandler) Audit(w http.ResponseWriter, r *http.Request) {
	req, err := decodeAndValidateRequest(w, r)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			dto.WriteJSON(w, http.StatusRequestEntityTooLarge, dto.ErrorResponse{Error: err.Error()})
			return
		}
		dto.WriteJSON(w, http.StatusBadRequest, dto.ErrorResponse{Error: err.Error()})
		return
	}

	report, err := h.svc.AuditContent(r.Context(), []byte(req.Content), req.Format)
	if err != nil {
		if errors.Is(err, service.ErrInvalidConfig) {
			dto.WriteJSON(w, http.StatusBadRequest, dto.ErrorResponse{Error: err.Error()})
			return
		}
		dto.WriteJSON(w, http.StatusInternalServerError, dto.ErrorResponse{
			Error: "внутренняя ошибка сервера при аудите конфигурации",
		})
		return
	}

	dto.WriteJSON(w, http.StatusOK, dto.ToAuditResponse(report))
}

// Декодирование и первичная валидация JSON-запроса
func decodeAndValidateRequest(w http.ResponseWriter, r *http.Request) (dto.AuditRequest, error) {
	if r.Body == nil {
		return dto.AuditRequest{}, fmt.Errorf("%w: отсутствует тело запроса", errInvalidRequest)
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	defer r.Body.Close()

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	var req dto.AuditRequest
	if err := dec.Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return dto.AuditRequest{}, errBodyTooLarge
		}
		if errors.Is(err, io.EOF) {
			return dto.AuditRequest{}, fmt.Errorf("%w: пустое тело запроса", errInvalidRequest)
		}
		return dto.AuditRequest{}, fmt.Errorf("%w: ошибка разбора JSON: %v", errInvalidRequest, err)
	}

	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return dto.AuditRequest{}, fmt.Errorf("%w: тело запроса должно содержать ровно один JSON-объект", errInvalidRequest)
	}

	if err := req.Validate(); err != nil {
		return dto.AuditRequest{}, fmt.Errorf("%w: %v", errInvalidRequest, err)
	}

	return req, nil
}
