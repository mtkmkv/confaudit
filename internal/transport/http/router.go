package httpserver

import (
	"log/slog"
	"net/http"

	"github.com/mtkmkv/confaudit/internal/service"
	"github.com/mtkmkv/confaudit/internal/transport/http/handlers"
)

// Роутер
func NewRouter(log *slog.Logger, svc service.AuditService) http.Handler {
	mux := http.NewServeMux()

	auditHandler := handlers.NewAuditHandler(svc)
	mux.HandleFunc("POST /api/v1/audit", auditHandler.Audit)

	return mux
}