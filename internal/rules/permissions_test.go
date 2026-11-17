package rules

import (
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Проверка обнаружения привилегированного режима, запуска от root, небезопасных прав доступа, масок umask и политик CORS
func TestPermissionsRule_Check(t *testing.T) {
	tests := []ruleTestCase{
		// Флаги привилегированного режима и запуск от имени суперпользователя
		{
			name: "privileged flags and root user execution",
			entries: []parser.Entry{
				entry("container.privileged", "privileged", true),
				entry("service.allow_root", "allow_root", "true"),
				entry("app.run_as_root", "run_as_root", 1),
				entry("service.user", "user", "root"),
				entry("worker.run_as", "run_as", "Administrator"),
				entry("daemon.run_as_user", "run_as_user", "SYSTEM"),
				entry("process.uid", "uid", 0),
				entry("file.owner", "owner", "ROOT"),
			},
			wantPaths: []string{
				"container.privileged",
				"service.allow_root",
				"app.run_as_root",
				"service.user",
				"worker.run_as",
				"daemon.run_as_user",
				"process.uid",
				"file.owner",
			},
		},
		// Права доступа с возможностью записи для всех пользователей и нулевая маска umask
		{
			name: "world-writable file modes and zero umask",
			entries: []parser.Entry{
				entry("storage.permissions", "permissions", "0777"),
				entry("logs.file_mode", "file_mode", "666"),
				entry("uploads.dir_mode", "dir_mode", "0776"),
				entry("tmp.chmod", "chmod", "0752"),
				entry("process.umask", "umask", "0000"),
				entry("worker.umask", "umask", "000"),
			},
			wantPaths: []string{
				"storage.permissions",
				"logs.file_mode",
				"uploads.dir_mode",
				"tmp.chmod",
				"process.umask",
				"worker.umask",
			},
		},
		// Права доступа с возможностью чтения для всех пользователей на чувствительных путях
		{
			name: "world-readable permissions on sensitive paths",
			entries: []parser.Entry{
				entry("tls.key.mode", "mode", "0644"),
				entry("ssl.cert.permissions", "permissions", "0640"),
				entry("secrets.file_mode", "file_mode", "0755"),
				entry("token.access_mode", "access_mode", "0444"),
			},
			wantPaths: []string{
				"tls.key.mode",
				"secrets.file_mode",
				"token.access_mode",
			},
			wantSeverities: []domain.Severity{
				domain.SeverityMedium,
				domain.SeverityMedium,
				domain.SeverityMedium,
			},
		},
		// Неограниченные wildcard-привилегии доступа и открытые источники CORS
		{
			name: "wildcard access scopes, grants and CORS",
			entries: []parser.Entry{
				entry("auth.permissions", "permissions", "*"),
				entry("user.role", "role", "*"),
				entry("oauth.scopes", "scopes", "all"),
				entry("db.grants", "grants", "ALL PRIVILEGES"),
				entry("iam.privileges", "privileges", "*:*"),
				entry("cors.allowed_origins", "allowed_origins", "*"),
				entry("api.access_control_allow_origin", "access_control_allow_origin", " * "),
			},
			wantPaths: []string{
				"auth.permissions",
				"user.role",
				"oauth.scopes",
				"db.grants",
				"iam.privileges",
				"cors.allowed_origins",
				"api.access_control_allow_origin",
			},
			wantSeverities: []domain.Severity{
				domain.SeverityHigh,
				domain.SeverityHigh,
				domain.SeverityHigh,
				domain.SeverityHigh,
				domain.SeverityHigh,
				domain.SeverityMedium,
				domain.SeverityMedium,
			},
		},
		// Безопасные права доступа, непривилегированные пользователи, ограниченный CORS и невосьмеричные режимы
		{
			name: "safe permissions, non-root users, restricted CORS and non-octal modes",
			entries: []parser.Entry{
				entry("container.privileged", "privileged", false),
				entry("service.user", "user", "app"),
				entry("daemon.uid", "uid", 1000),
				entry("tls.key.mode", "mode", "0600"),
				entry("tls.cert.mode", "mode", "0400"),
				entry("app.dir_mode", "dir_mode", "0750"),
				entry("app.file_mode", "file_mode", "0640"),
				entry("process.umask", "umask", "0027"),
				entry("invalid.umask", "umask", "not-octal"),
				entry("server.mode", "mode", "prod"),
				entry("encryption.mode", "mode", "GCM"),
				entry("invalid.mode", "mode", "9999"),
				entry("auth.scope", "scope", "read:users"),
				entry("cors.allowed_origins", "allowed_origins", "https://app.example.com"),
				entry("empty.perm", "permissions", ""),
				entry("nil.user", "user", nil),
			},
			wantPaths: nil,
		},
	}

	runRuleTests(t, NewPermissionsRule(), domain.SeverityHigh, tests)
}
