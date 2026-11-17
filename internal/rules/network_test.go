package rules

import (
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Проверка обнаружения привязки сервиса ко всем сетевым интерфейсам и учёта сетевых ограничений
func TestBindAllRule_Check(t *testing.T) {
	tests := []ruleTestCase{
		// Прямые ключи сетевого интерфейса с wildcard-адресами
		{
			name: "exact bind keys with wildcard addresses",
			entries: []parser.Entry{
				entry("server.host", "host", "0.0.0.0"),
				entry("server.bind", "bind", "::"),
				entry("server.bind_address", "bind_address", "[::]"),
				entry("server.bind_addr", "bind_addr", "*"),
				entry("server.listen", "listen", "0.0.0.0:8080"),
				entry("server.listen_address", "listen_address", ":8080"),
				entry("server.listen_addr", "listen_addr", "[::]:9090"),
				entry("server.address", "address", "*:3000"),
				entry("server.addr", "addr", "  0.0.0.0  "),
				entry("server.ip", "ip", "0.0.0.0"),
				entry("server.interface", "interface", "0.0.0.0"),
			},
			wantPaths: []string{
				"server.host",
				"server.bind",
				"server.bind_address",
				"server.bind_addr",
				"server.listen",
				"server.listen_address",
				"server.listen_addr",
				"server.address",
				"server.addr",
				"server.ip",
				"server.interface",
			},
		},
		// Ключи с сетевыми суффиксами и в формате kebab-case
		{
			name: "bind key suffixes and kebab-case",
			entries: []parser.Entry{
				entry("http_host", "http_host", "0.0.0.0"),
				entry("grpc-bind", "grpc-bind", ":50051"),
				entry("metrics_listen", "metrics_listen", "0.0.0.0:2112"),
				entry("admin_addr", "admin_addr", "[::]:8081"),
				entry("public_address", "public_address", "0.0.0.0"),
			},
			wantPaths: []string{
				"http_host",
				"grpc-bind",
				"metrics_listen",
				"admin_addr",
				"public_address",
			},
		},
		// Использование 0.0.0.0 при наличии сетевого ограничения в том же блоке
		{
			name: "0.0.0.0 with network restriction in same block is allowed",
			entries: []parser.Entry{
				entry("server.host", "host", "0.0.0.0"),
				entry("server.allowed_ips", "allowed_ips", "10.0.0.0/8"),
				entry("admin.listen", "listen", ":8081"),
				entry("admin.whitelist", "whitelist", "192.168.1.10"),
				entry("root_host", "host", "0.0.0.0"),
				entry("cidr", "cidr", "172.16.0.0/12"),
			},
			wantPaths: nil,
		},
		// Отсутствие влияния сетевых ограничений из соседнего блока конфигурации
		{
			name: "restriction in sibling block does not exempt unrestricted service",
			entries: []parser.Entry{
				entry("admin.host", "host", "0.0.0.0"),
				entry("admin.allowed_ips", "allowed_ips", "10.0.0.0/8"),
				entry("public.host", "host", "0.0.0.0"),
			},
			wantPaths: []string{"public.host"},
		},
		// Локальные или конкретные IP-адреса, нерелевантные ключи и некорректные значения
		{
			name: "safe local/specific IPs, non-bind keys and empty values",
			entries: []parser.Entry{
				entry("server.host", "host", "127.0.0.1"),
				entry("server.bind", "bind", "localhost:8080"),
				entry("server.listen", "listen", "10.0.1.5:8080"),
				entry("server.ipv6_local", "addr", "[::1]:8080"),
				entry("router.route", "route", "*"),
				entry("cors.origin", "origin", "*"),
				entry("server.empty_host", "host", ""),
				entry("server.nil_host", "host", nil),
				entry("server.bad_hostport", "host", "0.0.0.0:80:80"),
				entry("server.restricted_empty", "bind", "0.0.0.0"),
				entry("server.allow_list", "allow_list", "   "),
			},
			wantPaths: []string{"server.restricted_empty"},
		},
	}

	runRuleTests(t, NewBindAllRule(), domain.SeverityMedium, tests)
}
