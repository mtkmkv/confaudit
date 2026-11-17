package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Коконфигурация серверного приложения
type Config struct {
	Env        string     `yaml:"env"`
	HTTPServer HTTPServer `yaml:"http_server"`
	GRPCServer GRPCServer `yaml:"grpc_server"`
}

// Параметры сетевого HTTP-сервера
type HTTPServer struct {
	Address     string        `yaml:"address"`
	Timeout     time.Duration `yaml:"timeout"`
	IdleTimeout time.Duration `yaml:"idle_timeout"`
}

// Параметры сетевого gRPC-сервера
type GRPCServer struct {
	Address string `yaml:"address"`
}

// Значения конфигурации по умолчанию
func Default() Config {
	return Config{
		Env: "local",
		HTTPServer: HTTPServer{
			Address:     "localhost:8080",
			Timeout:     4 * time.Second,
			IdleTimeout: 60 * time.Second,
		},
		GRPCServer: GRPCServer{
			Address: "localhost:9090",
		},
	}
}

// Загрузка конфигурации из YAML-файла с применением значений по умолчанию и валидацией
func Load(path string) (Config, error) {
	cfg := Default()

	if path == "" {
		path = strings.TrimSpace(os.Getenv("CONFIG_PATH"))
	}

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("ошибка чтения файла конфигурации %q: %w", path, err)
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("ошибка разбора конфигурации %q: %w", path, err)
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Проверка корректности параметров конфигурации
func (c Config) Validate() error {
	switch c.Env {
	case "local", "dev", "prod":
	default:
		return fmt.Errorf("некорректное окружение %q: допустимы local, dev или prod", c.Env)
	}

	if strings.TrimSpace(c.HTTPServer.Address) == "" && strings.TrimSpace(c.GRPCServer.Address) == "" {
		return errors.New("должен быть задан адрес хотя бы одного сервера (http_server.address или grpc_server.address)")
	}

	if c.HTTPServer.Address != "" {
		if c.HTTPServer.Timeout <= 0 {
			return errors.New("http_server.timeout должен быть больше 0")
		}
		if c.HTTPServer.IdleTimeout <= 0 {
			return errors.New("http_server.idle_timeout должен быть больше 0")
		}
	}

	return nil
}