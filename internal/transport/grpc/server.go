package grpc

import (
	"context"

	auditv1 "github.com/mtkmkv/confaudit/gen/go/audit/v1"
	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/domain"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Интерфейс бизнес-логики аудита конфигураций
type Auditor interface {
	Audit(ctx context.Context, content, format string) ([]domain.Finding, auditor.Summary, error)
}

// Структура gRPC-сервера сервиса AuditService
type Server struct {
	auditv1.UnimplementedAuditServiceServer
	auditor Auditor
}

// Конструктор нового экземпляра gRPC-сервера
func NewServer(auditor Auditor) *Server {
	return &Server{auditor: auditor}
}

// Обработчик входящего gRPC-запроса аудита
func (s *Server) Audit(ctx context.Context, req *auditv1.AuditRequest) (*auditv1.AuditResponse, error) {
	if req.GetContent() == "" {
		return nil, status.Error(codes.InvalidArgument, "content is required")
	}

	findings, summary, err := s.auditor.Audit(ctx, req.GetContent(), req.GetFormat())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to audit configuration: %v", err)
	}

	protoFindings := make([]*auditv1.Finding, len(findings))
	for i, f := range findings {
		protoFindings[i] = &auditv1.Finding{
			RuleId:         f.RuleID,
			Severity:       string(f.Severity),
			Path:           f.Path,
			Message:        f.Message,
			Recommendation: f.Recommendation,
			File:           f.File,
		}
	}

	return &auditv1.AuditResponse{
		Findings: protoFindings,
		Summary: &auditv1.Summary{
			Total:  int32(summary.Total),
			High:   int32(summary.High),
			Medium: int32(summary.Medium),
			Low:    int32(summary.Low),
		},
	}, nil
}
