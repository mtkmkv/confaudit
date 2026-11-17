package rules

import (
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Проверка обнаружения отключённого TLS/SSL, пропуска валидации сертификатов, устаревших протоколов и незашифрованного HTTP
func TestTLSRule_Check(t *testing.T) {
	tests := []ruleTestCase{
		// Явное отключение шифрования TLS/SSL
		{
			name: "explicitly disabled TLS/SSL flags",
			entries: []parser.Entry{
				entry("server.tls", "tls", false),
				entry("db.ssl", "ssl", "false"),
				entry("grpc.enable_tls", "enable_tls", 0),
				entry("redis.enable_ssl", "enable_ssl", "no"),
				entry("kafka.tls_enabled", "tls_enabled", "off"),
				entry("smtp.ssl_enabled", "ssl_enabled", "0"),
				entry("ldap.use_tls", "use_tls", false),
				entry("imap.use_ssl", "use_ssl", false),
				entry("web.https", "https", false),
			},
			wantPaths: []string{
				"server.tls",
				"db.ssl",
				"grpc.enable_tls",
				"redis.enable_ssl",
				"kafka.tls_enabled",
				"smtp.ssl_enabled",
				"ldap.use_tls",
				"imap.use_ssl",
				"web.https",
			},
		},
		// Отключение проверки подлинности сертификата
		{
			name: "disabled certificate verification",
			entries: []parser.Entry{
				entry("client.insecure_skip_verify", "insecure_skip_verify", true),
				entry("client.skip_tls_verify", "skip_tls_verify", "true"),
				entry("client.skip_ssl_verify", "skip_ssl_verify", 1),
				entry("client.insecure", "insecure", "yes"),
				entry("client.disable_ssl_verify", "disable_ssl_verify", "on"),
				entry("client.verify_ssl", "verify_ssl", false),
				entry("client.verify_tls", "verify_tls", "false"),
				entry("client.ssl_verify", "ssl_verify", 0),
				entry("client.tls_verify", "tls_verify", "off"),
			},
			wantPaths: []string{
				"client.insecure_skip_verify",
				"client.skip_tls_verify",
				"client.skip_ssl_verify",
				"client.insecure",
				"client.disable_ssl_verify",
				"client.verify_ssl",
				"client.verify_tls",
				"client.ssl_verify",
				"client.tls_verify",
			},
		},
		// Использование устаревших версий протоколов SSL/TLS
		{
			name: "deprecated SSL/TLS protocol versions",
			entries: []parser.Entry{
				entry("a.tls_version", "tls_version", "TLSv1.0"),
				entry("b.min_tls_version", "min_tls_version", "1.1"),
				entry("c.max_tls_version", "max_tls_version", "TLS 1.1"),
				entry("d.ssl_version", "ssl_version", "SSLv3"),
				entry("e.tls_min_version", "tls_min_version", "1.0"),
				entry("f.ssl_min_version", "ssl_min_version", "SSL2"),
				entry("g.protocol_version", "protocol_version", "tls1"),
				entry("tls.min_version", "min_version", "1.0"),
				entry("ssl.max_version", "max_version", "sslv2"),
				entry("server.tls.version", "version", "tlsv1_1"),
			},
			wantPaths: []string{
				"a.tls_version",
				"b.min_tls_version",
				"c.max_tls_version",
				"d.ssl_version",
				"e.tls_min_version",
				"f.ssl_min_version",
				"g.protocol_version",
				"tls.min_version",
				"ssl.max_version",
				"server.tls.version",
			},
			wantSeverities: []domain.Severity{
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
			},
		},
		// Использование незашифрованного HTTP для внешних ресурсов
		{
			name: "plain HTTP for external URLs",
			entries: []parser.Entry{
				entry("auth.endpoint", "endpoint", "http://auth.example.com/oauth"),
				entry("webhook.url", "url", "  HTTP://api.partner.org/hooks  "),
				entry("upstream.addr", "addr", "http://10.20.30.40:8080/api"),
			},
			wantPaths: []string{
				"auth.endpoint",
				"webhook.url",
				"upstream.addr",
			},
			wantSeverities: []domain.Severity{
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
			},
		},
		// Комбинация уязвимостей уровней HIGH и MEDIUM в одном конфиге
		{
			name: "mixed HIGH and MEDIUM findings in one config",
			entries: []parser.Entry{
				entry("server.tls", "tls", false),
				entry("upstream.min_tls_version", "min_tls_version", "1.1"),
			},
			wantPaths:      []string{"server.tls", "upstream.min_tls_version"},
			wantSeverities: []domain.Severity{domain.SeverityHigh, domain.SeverityMedium},
		},
		// Безопасные настройки TLS, актуальные версии протоколов, локальный HTTP и нерелевантные ключи
		{
			name: "safe TLS settings, modern versions, local HTTP and non-TLS versions",
			entries: []parser.Entry{
				entry("server.tls", "tls", true),
				entry("db.ssl", "ssl", "true"),
				entry("client.insecure_skip_verify", "insecure_skip_verify", false),
				entry("client.verify_ssl", "verify_ssl", true),
				entry("server.min_tls_version", "min_tls_version", "1.2"),
				entry("server.max_tls_version", "max_tls_version", "TLSv1.3"),
				entry("tls.version", "version", "TLS 1.3"),
				entry("app.version", "version", "1.0"),
				entry("api.min_version", "min_version", "1.1"),
				entry("local.url", "url", "http://localhost:8080/health"),
				entry("loopback.url", "url", "http://127.0.0.1:9090/metrics"),
				entry("ipv6.url", "url", "http://[::1]:8080"),
				entry("wildcard.url", "url", "http://0.0.0.0:8080"),
				entry("internal_service.url", "url", "http://auth-service:8080/verify"),
				entry("secure.url", "url", "https://api.example.com/v1"),
				entry("bad.url", "url", "http://"),
				entry("empty.val", "tls_version", ""),
				entry("nil.val", "tls", nil),
			},
			wantPaths: nil,
		},
	}

	runRuleTests(t, NewTLSRule(), domain.SeverityHigh, tests)
}
