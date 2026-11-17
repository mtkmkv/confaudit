package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mtkmkv/confaudit/internal/auditor"
	"github.com/mtkmkv/confaudit/internal/config"
	"github.com/mtkmkv/confaudit/internal/parser"
	"github.com/mtkmkv/confaudit/internal/service"
	httpserver "github.com/mtkmkv/confaudit/internal/transport/http"
)

const (
	envLocal = "local"
	envDev   = "dev"
	envProd  = "prod"
)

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
		slog.String("env", cfg.Env),
	)
	log.Debug("отладочные сообщения включены")

	// Инициализация бизнес-слоя (парсер конфигураций, аудитор правил и прикладной сервис)
	cfgParser := parser.New()
	cfgAuditor := auditor.New()
	auditService := service.New(cfgParser, cfgAuditor)

	// Инициализация HTTP-транспорта 
	httpRouter := httpserver.NewRouter(log, auditService)

	// TODO: инициализация и запуск gRPC-сервера поверх auditService

	// Настройка параметров и таймаутов HTTP-сервера
	srv := &http.Server{
		Addr:         cfg.HTTPServer.Address,
		Handler:      httpRouter,
		ReadTimeout:  cfg.HTTPServer.Timeout,
		WriteTimeout: cfg.HTTPServer.Timeout,
		IdleTimeout:  cfg.HTTPServer.IdleTimeout,
	}

	// Подписка на сигналы ОС и запуск прослушивания HTTP-порта в фоне
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Info("HTTP-сервер запущен", slog.String("address", cfg.HTTPServer.Address))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("ошибка работы HTTP-сервера", slog.Any("error", err))
		}
	}()

	// Ожидание сигнала завершения и graceful shutdown HTTP-сервера
	<-done
	log.Info("остановка сервера")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Error("ошибка при остановке HTTP-сервера", slog.Any("error", err))
		os.Exit(1)
	}

	log.Info("сервер успешно остановлен")
}

// Настройка структурированного логгера slog в зависимости от окружения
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