<?php
class Crypto
{
    public static function verifyFlag(string $flag, string $nonce, int $timestamp, string $secret, int $tolerance): bool
    {
        $now = time();
        if (abs($now - $timestamp) > $tolerance) {
            return false;
        }
        $expected = self::computeFlag($nonce, $timestamp, $secret);
        return hash_equals($expected, $flag);
    }

    public static function computeFlag(string $nonce, int $timestamp, string $secret): string
    {
        $salt = hash('sha256', $secret . $timestamp, true);
        $raw = hash_hmac('sha256', $nonce . ':' . $timestamp, $salt, true);
        return base64_encode($raw);
    }

    public static function generateNonce(int $length = 16): string
    {
        return base64_encode(random_bytes($length));
    }

    public static function generateRsaKeyPair(int $bits): array
    {
        $resource = openssl_pkey_new([
            'private_key_bits' => $bits,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($resource === false) {
            throw new RuntimeException('Unable to allocate RSA key');
        }
        openssl_pkey_export($resource, $privateKey);
        $details = openssl_pkey_get_details($resource);
        if ($details === false || empty($details['key'])) {
            throw new RuntimeException('Unable to extract RSA public key');
        }
        $publicKey = $details['key'];
        return [$publicKey, $privateKey];
    }

    public static function encryptWithSharedSecret(string $payload, string $secret, string $nonce): array
    {
        $keyMaterial = hash('sha256', $secret . $nonce, true);
        $iv = random_bytes(12);
        $cipher = openssl_encrypt($payload, 'aes-256-gcm', $keyMaterial, OPENSSL_RAW_DATA, $iv, $tag);
        if ($cipher === false) {
            throw new RuntimeException('Shared secret encryption failed');
        }
        return [
            'cipher' => base64_encode($cipher),
            'iv' => base64_encode($iv),
            'tag' => base64_encode($tag),
        ];
    }

    public static function decryptWithSharedSecret(string $cipher, string $iv, string $tag, string $secret, string $nonce): string
    {
        $keyMaterial = hash('sha256', $secret . $nonce, true);
        $plaintext = openssl_decrypt(
            base64_decode($cipher, true),
            'aes-256-gcm',
            $keyMaterial,
            OPENSSL_RAW_DATA,
            base64_decode($iv, true),
            base64_decode($tag, true)
        );
        if ($plaintext === false) {
            throw new RuntimeException('Shared secret decryption failed');
        }
        return $plaintext;
    }

    public static function rsaDecrypt(string $payload, string $privateKey): string
    {
        $decoded = base64_decode($payload, true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64 payload');
        }
        $ok = openssl_private_decrypt($decoded, $plaintext, $privateKey, OPENSSL_PKCS1_OAEP_PADDING);
        if (!$ok) {
            throw new RuntimeException('RSA decrypt failed');
        }
        return $plaintext;
    }

    public static function rsaEncrypt(string $payload, string $publicKey): string
    {
        $ok = openssl_public_encrypt($payload, $cipher, $publicKey, OPENSSL_PKCS1_OAEP_PADDING);
        if (!$ok) {
            throw new RuntimeException('RSA encrypt failed');
        }
        return base64_encode($cipher);
    }

    public static function rsaEncryptForClient(string $payload, string $privateKey): string
    {
        $ok = openssl_private_encrypt($payload, $cipher, $privateKey, OPENSSL_PKCS1_PADDING);
        if (!$ok) {
            throw new RuntimeException('RSA private encrypt failed');
        }
        return base64_encode($cipher);
    }
}
