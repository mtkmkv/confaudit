package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	auditv1 "github.com/mtkmkv/confaudit/gen/go/audit/v1"
	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/config"
	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
	"github.com/mtkmkv/confaudit/internal/service"
	internalgrpc "github.com/mtkmkv/confaudit/internal/transport/grpc"
	httpserver "github.com/mtkmkv/confaudit/internal/transport/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

const (
	envLocal = "local"
	envDev   = "dev"
	envProd  = "prod"
)

// Адаптер сервиса под интерфейс gRPC-сервера (согласование типов []byte и string)
type auditServiceAdapter struct {
	svc service.AuditService
}

func (a *auditServiceAdapter) Audit(ctx context.Context, content, format string) ([]domain.Finding, auditor.Summary, error) {
	report, err := a.svc.AuditContent(ctx, []byte(content), format)
	if err != nil {
		return nil, auditor.Summary{}, err
	}
	return report.Findings, auditor.Summary{
		Total:  report.Summary.Total,
		High:   report.Summary.High,
		Medium: report.Summary.Medium,
		Low:    report.Summary.Low,
	}, nil
}

func main() {
	// Разбор флагов командной строки и загрузка конфигурации сервера
	configPath := flag.String("config", "", "путь к файлу конфигурации сервера")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("ошибка загрузки конфигурации", slog.Any("error", err))
		os.Exit(1)
	}

	// Инициализация структурированного логгера
	log := setupLogger(cfg.Env)

	log.Info(
		"запуск сервера confaudit",
		logAttrs(cfg.Env)...,
	)
	log.Debug("отладочные сообщения включены")

	// Инициализация бизнес-слоя
	cfgParser := parser.New()
	cfgAuditor := auditor.New()
	auditService := service.New(cfgParser, cfgAuditor)

	// Инициализация HTTP-транспорта
	httpRouter := httpserver.NewRouter(log, auditService)

	// Инициализация gRPC-транспорта через адаптер
	grpcAuditor := &auditServiceAdapter{svc: auditService}
	grpcServerInst := internalgrpc.NewServer(grpcAuditor)

	grpcListener, err := net.Listen("tcp", cfg.GRPCServer.Address) // Предполагаем наличие cfg.GRPCServer.Address
	if err != nil {
		log.Error("ошибка создания gRPC лисенера", slog.Any("error", err))
		os.Exit(1)
	}

	gServer := grpc.NewServer()
	auditv1.RegisterAuditServiceServer(gServer, grpcServerInst)
	reflection.Register(gServer)

	// Настройка параметров и таймаутов HTTP-сервера
	srv := &http.Server{
		Addr:         cfg.HTTPServer.Address,
		Handler:      httpRouter,
		ReadTimeout:  cfg.HTTPServer.Timeout,
		WriteTimeout: cfg.HTTPServer.Timeout,
		IdleTimeout:  cfg.HTTPServer.IdleTimeout,
	}

	// Подписка на сигналы ОС
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)

	// Запуск HTTP-сервера в фоне
	go func() {
		log.Info("HTTP-сервер запущен", slog.String("address", cfg.HTTPServer.Address))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("ошибка работы HTTP-сервера", slog.Any("error", err))
		}
	}()

	// Запуск gRPC-сервера в фоне
	go func() {
		log.Info("gRPC-сервер запущен", slog.String("address", cfg.GRPCServer.Address))
		if err := gServer.Serve(grpcListener); err != nil {
			log.Error("ошибка работы gRPC-сервера", slog.Any("error", err))
		}
	}()

	// Ожидание сигнала завершения
	<-done
	log.Info("остановка сервера")

	// Graceful shutdown с таймаутом
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Остановка gRPC
	gServer.GracefulStop()

	// Остановка HTTP
	if err := srv.Shutdown(ctx); err != nil {
		log.Error("ошибка при остановке HTTP-сервера", slog.Any("error", err))
		os.Exit(1)
	}

	log.Info("сервер успешно остановлен")
}

// Настройка структурированного логгера
func setupLogger(env string) *slog.Logger {
	var handler slog.Handler

	switch env {
	case envLocal:
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})
	case envDev:
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})
	case envProd:
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	default:
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	}

	return slog.New(handler)
}

func logAttrs(env string) []any {
	return []any{slog.String("env", env)}
}
