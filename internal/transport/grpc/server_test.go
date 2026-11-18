package grpc_test

import (
	"context"
	"errors"
	"net"
	"testing"

	auditv1 "github.com/mtkmkv/confaudit/gen/go/audit/v1"
	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/domain"
	internalgrpc "github.com/mtkmkv/confaudit/internal/transport/grpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// Мок-структура интерфейса аудитора для тестирования
type mockAuditor struct {
	auditFn func(ctx context.Context, content, format string) ([]domain.Finding, auditor.Summary, error)
}

// Реализация интерфейса Auditor для мока
func (m *mockAuditor) Audit(ctx context.Context, content, format string) ([]domain.Finding, auditor.Summary, error) {
	return m.auditFn(ctx, content, format)
}

// Функция инициализации тестового gRPC-сервера в памяти
func setupTestServer(t *testing.T, auditor internalgrpc.Auditor) auditv1.AuditServiceClient {
	lis := bufconn.Listen(1024 * 1024)
	s := grpc.NewServer()

	server := internalgrpc.NewServer(auditor)
	auditv1.RegisterAuditServiceServer(s, server)

	go func() {
		_ = s.Serve(lis)
	}()

	t.Cleanup(func() {
		s.Stop()
		_ = lis.Close()
	})

	ctx := context.Background()
	conn, err := grpc.DialContext(ctx, "bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return lis.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("ошибка подключения к тестовому серверу: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	return auditv1.NewAuditServiceClient(conn)
}

// Тест успешного проведения аудита конфигурации
func TestServer_Audit_Success(t *testing.T) {
	expectedFindings := []domain.Finding{
		{
			RuleID:         "RULE-001",
			Severity:       "HIGH",
			Path:           "server.port",
			Message:        "небезопасный порт",
			Recommendation: "изменить порт на стандартный",
			File:           "config.yaml",
		},
	}
	expectedSummary := auditor.Summary{
		Total:  1,
		High:   1,
		Medium: 0,
		Low:    0,
	}

	auditor := &mockAuditor{
		auditFn: func(ctx context.Context, content, format string) ([]domain.Finding, auditor.Summary, error) {
			if content != "test-content" {
				t.Errorf("ожидался контент 'test-content', получен '%s'", content)
			}
			return expectedFindings, expectedSummary, nil
		},
	}

	client := setupTestServer(t, auditor)

	res, err := client.Audit(context.Background(), &auditv1.AuditRequest{
		Content: "test-content",
		Format:  "yaml",
	})

	if err != nil {
		t.Fatalf("неожиданная ошибка gRPC: %v", err)
	}

	if len(res.GetFindings()) != 1 {
		t.Fatalf("ожидалось 1 нахождение, получено %d", len(res.GetFindings()))
	}

	finding := res.GetFindings()[0]
	if finding.GetRuleId() != "RULE-001" || finding.GetSeverity() != "HIGH" {
		t.Errorf("данные находки не совпадают с ожидаемыми: %v", finding)
	}

	summary := res.GetSummary()
	if summary.GetTotal() != 1 || summary.GetHigh() != 1 {
		t.Errorf("сводка summary не совпадает с ожидаемой: %v", summary)
	}
}

// Тест валидации пустого содержимого запроса
func TestServer_Audit_InvalidEmptyContent(t *testing.T) {
	auditor := &mockAuditor{
		auditFn: func(ctx context.Context, content, format string) ([]domain.Finding, auditor.Summary, error) {
			return nil, auditor.Summary{}, nil
		},
	}

	client := setupTestServer(t, auditor)

	_, err := client.Audit(context.Background(), &auditv1.AuditRequest{
		Content: "",
		Format:  "yaml",
	})

	if err == nil {
		t.Fatal("ожидалась ошибка валидации, но запрос прошел успешно")
	}

	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("не удалось получить gRPC статус из ошибки: %v", err)
	}

	if st.Code() != codes.InvalidArgument {
		t.Errorf("ожидался код ошибки InvalidArgument, получен %v", st.Code())
	}
}

// Тест обработки внутренней ошибки доменного слоя
func TestServer_Audit_InternalError(t *testing.T) {
	auditor := &mockAuditor{
		auditFn: func(ctx context.Context, content, format string) ([]domain.Finding, auditor.Summary, error) {
			return nil, auditor.Summary{}, errors.New("ошибка базы данных")
		},
	}

	client := setupTestServer(t, auditor)

	_, err := client.Audit(context.Background(), &auditv1.AuditRequest{
		Content: "some-config",
		Format:  "json",
	})

	if err == nil {
		t.Fatal("ожидалась ошибка сервера, но запрос прошел успешно")
	}

	st, ok := status.FromError(err)
	if !ok {
		t.Fatalf("не удалось получить gRPC статус из ошибки: %v", err)
	}

	if st.Code() != codes.Internal {
		t.Errorf("ожидался код ошибки Internal, получен %v", st.Code())
	}
}
