package rules

import (
	"testing"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Проверка обнаружения слабых алгоритмов хеширования, устаревших симметричных шифров, режима ECB и нестойкой подписи JWT
func TestWeakCryptoRule_Check(t *testing.T) {
	tests := []ruleTestCase{
		// Использование слабых алгоритмов хеширования
		{
			name: "weak hash algorithms",
			entries: []parser.Entry{
				entry("auth.password_hash", "password_hash", "md5"),
				entry("auth.hash_algorithm", "hash_algorithm", "SHA-1"),
				entry("auth.hash_algo", "hash_algo", "sha1"),
				entry("auth.hashing", "hashing", "MD4"),
				entry("files.checksum_hash", "checksum_hash", "crc32"),
				entry("user.password.algorithm", "algorithm", "md2"),
				entry("data.hash", "hash", "adler32"),
			},
			wantPaths: []string{
				"auth.password_hash",
				"auth.hash_algorithm",
				"auth.hash_algo",
				"auth.hashing",
				"files.checksum_hash",
				"user.password.algorithm",
				"data.hash",
			},
		},
		// Использование устаревших симметричных шифров и режима ECB
		{
			name: "weak symmetric ciphers and ECB mode",
			entries: []parser.Entry{
				entry("storage.cipher", "cipher", "DES"),
				entry("storage.encryption", "encryption", "3DES"),
				entry("storage.encryption_algorithm", "encryption_algorithm", "triple-des"),
				entry("vpn.crypto", "crypto", "RC4"),
				entry("legacy.crypto_algorithm", "crypto_algorithm", "rc2"),
				entry("legacy.data_cipher", "data_cipher", "Blowfish"),
				entry("encryption.mode", "mode", "ECB"),
				entry("crypto.cipher_suite", "cipher_suite", "AES-256-ECB"),
			},
			wantPaths: []string{
				"storage.cipher",
				"storage.encryption",
				"storage.encryption_algorithm",
				"vpn.crypto",
				"legacy.crypto_algorithm",
				"legacy.data_cipher",
				"encryption.mode",
				"crypto.cipher_suite",
			},
		},
		// Использование небезопасных алгоритмов подписи JWT и контекстных ключей
		{
			name: "insecure JWT signing algorithms and contextual keys",
			entries: []parser.Entry{
				entry("jwt.alg", "alg", "none"),
				entry("jwt.signing_algorithm", "signing_algorithm", "NONE"),
				entry("jwt.signing_method", "signing_method", "plain"),
				entry("jwt.jwt_algorithm", "jwt_algorithm", "HS256-SHA1"),
				entry("password.method", "method", "md5"),
				entry("hash.type", "type", "sha-1"),
			},
			wantPaths: []string{
				"jwt.alg",
				"jwt.signing_algorithm",
				"jwt.signing_method",
				"jwt.jwt_algorithm",
				"password.method",
				"hash.type",
			},
		},
		// Стойкие криптографические алгоритмы, некриптографические ключи и пустые значения
		{
			name: "strong algorithms, non-crypto keys and empty values",
			entries: []parser.Entry{
				entry("auth.password_hash", "password_hash", "argon2id"),
				entry("auth.hash_algorithm", "hash_algorithm", "bcrypt"),
				entry("data.hash", "hash", "SHA-256"),
				entry("data.hash_512", "hash", "sha512"),
				entry("storage.cipher", "cipher", "AES-256-GCM"),
				entry("storage.encryption", "encryption", "ChaCha20-Poly1305"),
				entry("jwt.alg", "alg", "RS256"),
				entry("jwt.signing_algorithm", "signing_algorithm", "ES256"),
				entry("server.mode", "mode", "none"),
				entry("app.type", "type", "plain"),
				entry("user.name", "name", "md5"),
				entry("empty.alg", "algorithm", ""),
				entry("nil.cipher", "cipher", nil),
			},
			wantPaths: nil,
		},
	}

	runRuleTests(t, NewWeakCryptoRule(), domain.SeverityMedium, tests)
}
