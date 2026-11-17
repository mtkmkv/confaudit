package rules

import (
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Проверка обнаружения паролей, токенов, секретных ключей в открытом виде и встроенных паролей в URL/DSN
func TestSecretRule_Check(t *testing.T) {
	tests := []ruleTestCase{
		// Прямые ключи паролей и секретов
		{
			name: "all exact password and secret keys",
			entries: []parser.Entry{
				entry("a.password", "password", "pass123"),
				entry("b.passwd", "passwd", "pass123"),
				entry("c.pwd", "pwd", "pass123"),
				entry("d.secret", "secret", "sec123"),
				entry("e.secret_key", "secret_key", "sec123"),
				entry("f.secretkey", "secretkey", "sec123"),
				entry("g.jwt_secret", "jwt_secret", "jwt123"),
				entry("h.client_secret", "client_secret", "cli123"),
				entry("i.clientsecret", "clientsecret", "cli123"),
			},
			wantPaths: []string{
				"a.password",
				"b.passwd",
				"c.pwd",
				"d.secret",
				"e.secret_key",
				"f.secretkey",
				"g.jwt_secret",
				"h.client_secret",
				"i.clientsecret",
			},
		},
		// Прямые ключи API-ключей и токенов в различных регистрах и форматах написания
		{
			name: "all exact api and token keys including kebab and uppercase",
			entries: []parser.Entry{
				entry("a.api_key", "api_key", "key123"),
				entry("b.apikey", "apikey", "key123"),
				entry("c.api-key", "api-key", "key123"),
				entry("d.access_key", "access_key", "key123"),
				entry("e.accesskey", "accesskey", "key123"),
				entry("f.private_key", "private_key", "-----BEGIN PRIVATE KEY-----"),
				entry("g.privatekey", "privatekey", "priv123"),
				entry("h.token", "token", "tok123"),
				entry("i.access_token", "access_token", "tok123"),
				entry("j.accesstoken", "accesstoken", "tok123"),
				entry("k.auth_token", "auth_token", "tok123"),
				entry("l.authtoken", "authtoken", "tok123"),
				entry("m.TOKEN", "TOKEN", "tok123"),
			},
			wantPaths: []string{
				"a.api_key",
				"b.apikey",
				"c.api-key",
				"d.access_key",
				"e.accesskey",
				"f.private_key",
				"g.privatekey",
				"h.token",
				"i.access_token",
				"j.accesstoken",
				"k.auth_token",
				"l.authtoken",
				"m.TOKEN",
			},
		},
		// Составные ключи с суффиксами секретных параметров
		{
			name: "all secret suffixes",
			entries: []parser.Entry{
				entry("db_password", "db_password", "12345"),
				entry("admin_passwd", "admin_passwd", "12345"),
				entry("webhook_secret", "webhook_secret", "12345"),
				entry("github_token", "github_token", "ghp_12345"),
				entry("stripe_api_key", "stripe_api_key", "sk_12345"),
				entry("aws_access_key", "aws_access_key", "AKIA12345"),
				entry("rsa_private_key", "rsa_private_key", "priv12345"),
				entry("service-password", "service-password", "12345"),
			},
			wantPaths: []string{
				"db_password",
				"admin_passwd",
				"webhook_secret",
				"github_token",
				"stripe_api_key",
				"aws_access_key",
				"rsa_private_key",
				"service-password",
			},
		},
		// Встроенные в строки подключения URL и DSN незамаскированные пароли
		{
			name: "embedded passwords in URL and DSN strings",
			entries: []parser.Entry{
				entry("db.url", "url", "postgres://admin:supersecret@localhost:5432/app?sslmode=disable"),
				entry("redis.dsn", "dsn", "redis://:redispass@127.0.0.1:6379/0"),
				entry("broker.uri", "uri", "amqp://guest:guest@rabbitmq:5672/"),
			},
			wantPaths: []string{
				"db.url",
				"redis.dsn",
				"broker.uri",
			},
		},
		// Числовые значения секретов и строки со знаком доллара, не являющиеся переменными
		{
			name: "numeric secret value and non-placeholder dollar string",
			entries: []parser.Entry{
				entry("pin.password", "password", 123456),
				entry("r.dollar_with_space", "password", "$not a var"),
			},
			wantPaths: []string{"pin.password", "r.dollar_with_space"},
		},
		// Безопасные подстановки переменных, пустые значения, логические флаги и URL без открытых паролей
		{
			name: "safe placeholders, empty values, boolean flags and safe URLs",
			entries: []parser.Entry{
				entry("a.password", "password", "${DB_PASSWORD}"),
				entry("b.token", "token", "$AUTH_TOKEN"),
				entry("c.secret", "secret", "{{ .SecretKey }}"),
				entry("d.api_key", "api_key", "env:API_KEY"),
				entry("e.jwt_secret", "jwt_secret", "vault:secret/data/jwt"),
				entry("f.empty_pass", "password", ""),
				entry("g.spaces_pass", "password", "   "),
				entry("h.nil_pass", "password", nil),
				entry("i.require_password", "require_password", true),
				entry("j.use_token", "use_token", false),
				entry("k.str_bool_true", "password", "true"),
				entry("l.str_bool_false", "token", "FALSE"),
				entry("m.url_env_pass", "url", "postgres://admin:${DB_PASS}@localhost:5432/app"),
				entry("n.url_no_pass", "url", "postgres://admin@localhost:5432/app"),
				entry("o.url_empty_pass", "url", "postgres://admin:@localhost:5432/app"),
				entry("p.url_no_user", "url", "https://example.com/api/v1"),
				entry("q.invalid_url", "url", "://bad-url@host"),
			},
			wantPaths: nil,
		},
	}

	runRuleTests(t, NewSecretRule(), domain.SeverityHigh, tests)
}
