package rules

import (
	"strings"

	"github.com/mtkmkv/confaudit/internal/domain"
	"github.com/mtkmkv/confaudit/internal/parser"
)

// Правило обнаружения криптографически слабых или устаревших алгоритмов шифрования и хеширования
type WeakCryptoRule struct{}

// Конструктор
func NewWeakCryptoRule() WeakCryptoRule {
	return WeakCryptoRule{}
}

// Возврат уникального идентификатора правила
func (WeakCryptoRule) ID() string {
	return "weak-crypto"
}

// Проверка криптографических параметров конфигурации на использование нестойких алгоритмов
func (r WeakCryptoRule) Check(entries []parser.Entry) []domain.Finding {
	var findings []domain.Finding

	for _, entry := range entries {
		val, ok := asString(entry.Value)
		if !ok || val == "" {
			continue
		}

		key := normalizeKey(entry.Key)
		if !isCryptoKey(entry.Path, key) {
			continue
		}

		if isWeakCryptoValue(val) {
			findings = append(findings, domain.Finding{
				RuleID:         r.ID(),
				Severity:       domain.SeverityMedium,
				Path:           entry.Path,
				Message:        "используется криптографически слабый или устаревший алгоритм шифрования/хеширования",
				Recommendation: "Используйте современные стойкие алгоритмы: Argon2id или bcrypt для паролей, SHA-256/SHA-512 для хеширования, AES-256-GCM или ChaCha20-Poly1305 для шифрования.",
			})
		}
	}

	return findings
}

// Проверка принадлежности ключа к настройкам шифрования, хеширования или подписи
func isCryptoKey(path, key string) bool {
	switch key {
	case "algorithm", "alg", "hash", "hash_algorithm", "hash_algo", "hashing",
		"cipher", "cipher_suite", "encryption", "encryption_algorithm",
		"crypto", "crypto_algorithm", "password_hash", "password_hashing",
		"signing_algorithm", "signing_method", "jwt_algorithm", "mac_algorithm":
		return true
	}

	suffixes := []string{"_algorithm", "_algo", "_hash", "_cipher", "_encryption"}
	for _, suffix := range suffixes {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}

	if key == "method" || key == "type" || key == "mode" {
		lowerPath := strings.ToLower(path)
		return strings.Contains(lowerPath, "crypto") ||
			strings.Contains(lowerPath, "hash") ||
			strings.Contains(lowerPath, "cipher") ||
			strings.Contains(lowerPath, "encrypt") ||
			strings.Contains(lowerPath, "password") ||
			strings.Contains(lowerPath, "jwt")
	}

	return false
}

// Проверка принадлежности значения алгоритма к списку слабых или устаревших криптографических схем
func isWeakCryptoValue(val string) bool {
	cleaned := strings.ToLower(strings.TrimSpace(val))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, "_", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")

	switch cleaned {
	case "md2", "md4", "md5",
		"sha1", "sha0", "crc32", "adler32",
		"des", "3des", "tripledes", "desede",
		"rc2", "rc4", "arcfour", "blowfish",
		"ecb", "aesecb", "aes128ecb", "aes256ecb",
		"none", "plain", "plaintext":
		return true
	}

	return strings.Contains(cleaned, "ecb") ||
		strings.Contains(cleaned, "md5") ||
		strings.Contains(cleaned, "sha1") ||
		strings.Contains(cleaned, "rc4") ||
		strings.Contains(cleaned, "3des")
}
