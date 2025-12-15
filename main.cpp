#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cctype>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <filesystem>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

namespace {

constexpr size_t AES_KEY_LEN = 32;
constexpr size_t AES_GCM_IV_LEN = 12;
constexpr size_t AES_GCM_TAG_LEN = 16;
constexpr size_t X25519_KEY_LEN = 32;
constexpr size_t NOTE_ID_LEN = 12;
constexpr int PBKDF_ITERATIONS = 200000;
constexpr size_t PBKDF_SALT_LEN = 16;
constexpr size_t MAX_HTTP_BODY = 8 * 1024 * 1024;

// Trim helper removes surrounding whitespace/newlines from user-provided strings.
std::string trim(const std::string &value) {
    size_t start = value.find_first_not_of(" \r\n\t");
    if (start == std::string::npos) {
        return "";
    }
    size_t end = value.find_last_not_of(" \r\n\t");
    return value.substr(start, end - start + 1);
}

// Fill a buffer with cryptographically secure random bytes from OpenSSL.
std::vector<uint8_t> randomBytes(size_t len) {
    std::vector<uint8_t> buf(len);
    if (RAND_bytes(buf.data(), static_cast<int>(len)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    return buf;
}

// Convert binary data to lowercase hex string for state storage.
std::string bytesToHex(const std::vector<uint8_t> &data) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (auto byte : data) {
        oss << std::setw(2) << static_cast<int>(byte);
    }
    return oss.str();
}

// Parse lowercase hex strings into a raw byte vector.
std::vector<uint8_t> hexToBytes(const std::string &hex) {
    std::vector<uint8_t> out;
    if (hex.size() % 2 != 0) {
        return out;
    }
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        std::string byteStr = hex.substr(i, 2);
        auto value = static_cast<uint8_t>(std::strtoul(byteStr.c_str(), nullptr, 16));
        out.push_back(value);
    }
    return out;
}

// Encode bytes into standard Base64 without padding/newlines for HTTP payloads.
std::string base64Encode(const std::vector<uint8_t> &data) {
    BIO *bmem = BIO_new(BIO_s_mem());
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64, bmem);
    BIO_write(b64, data.data(), static_cast<int>(data.size()));
    BIO_flush(b64);
    BUF_MEM *bptr = nullptr;
    BIO_get_mem_ptr(b64, &bptr);
    std::string result(bptr->data, bptr->length);
    BIO_free_all(b64);
    return result;
}

// Decode standard Base64 strings. Caller ensures sanitized input.
std::vector<uint8_t> base64Decode(const std::string &input) {
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO *bmem = BIO_new_mem_buf(input.data(), static_cast<int>(input.size()));
    BIO_push(b64, bmem);
    std::vector<uint8_t> buffer(input.size());
    int decodedLen = BIO_read(b64, buffer.data(), static_cast<int>(buffer.size()));
    if (decodedLen < 0) {
        decodedLen = 0;
    }
    buffer.resize(decodedLen);
    BIO_free_all(b64);
    return buffer;
}

// URL-safe Base64 variant for JWT/token encoding.
std::string base64UrlEncode(const std::vector<uint8_t> &data) {
    auto encoded = base64Encode(data);
    for (char &c : encoded) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!encoded.empty() && encoded.back() == '=') {
        encoded.pop_back();
    }
    return encoded;
}

// Reverse operation of base64UrlEncode.
std::vector<uint8_t> base64UrlDecode(const std::string &input) {
    std::string tmp = input;
    for (char &c : tmp) {
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
    }
    while (tmp.size() % 4 != 0) {
        tmp.push_back('=');
    }
    return base64Decode(tmp);
}

// Derive a 256-bit password hash using PBKDF2-HMAC-SHA256.
std::vector<uint8_t> pbkdf2(const std::string &password, const std::vector<uint8_t> &salt) {
    std::vector<uint8_t> key(32);
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()), salt.data(), static_cast<int>(salt.size()), PBKDF_ITERATIONS, EVP_sha256(), static_cast<int>(key.size()), key.data()) != 1) {
        throw std::runtime_error("PBKDF2 failed");
    }
    return key;
}

// Small struct for returning AES-GCM ciphertext + tag in one blob.
struct AesGcmCiphertext {
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> tag;
};

/*
 * Encrypt plaintext with AES-256-GCM.
 * Parameters:
 *   - key: 256-bit symmetric key that stays entirely on the client.
 *   - iv:  96-bit nonce; must be unique per note, so we randomize it for each upload.
 *   - plaintext: cleartext bytes that will never touch the server.
 *   - out: caller-owned struct that will receive ciphertext+tag on success.
 *   - aad: optional associated data for future use (empty for now).
 * Returns true once both ciphertext and tag have been generated.
 */
bool aesGcmEncrypt(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, const std::vector<uint8_t> &plaintext, AesGcmCiphertext &out, const std::vector<uint8_t> &aad = {}) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return false;
    }
    int len = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    if (!aad.empty()) {
        if (EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
    }
    std::vector<uint8_t> ciphertext(plaintext.size());
    if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), static_cast<int>(plaintext.size())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    int ciphertextLen = len;
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    ciphertextLen += len;
    ciphertext.resize(ciphertextLen);
    std::vector<uint8_t> tag(AES_GCM_TAG_LEN);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, AES_GCM_TAG_LEN, tag.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    EVP_CIPHER_CTX_free(ctx);
    out.ciphertext = std::move(ciphertext);
    out.tag = std::move(tag);
    return true;
}

/*
 * Decrypt previously-encrypted AES-256-GCM payload and verify authenticity.
 * Parameters mirror aesGcmEncrypt with plaintext/ciphertext swapped; aad must
 * match the value used at encryption time. Returns false when the tag check or
 * any OpenSSL API call fails so callers can surface decryption errors to users.
 */
bool aesGcmDecrypt(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, const std::vector<uint8_t> &ciphertext, const std::vector<uint8_t> &tag, std::vector<uint8_t> &plaintext, const std::vector<uint8_t> &aad = {}) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return false;
    }
    int len = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    if (!aad.empty()) {
        if (EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
    }
    std::vector<uint8_t> buffer(ciphertext.size());
    if (EVP_DecryptUpdate(ctx, buffer.data(), &len, ciphertext.data(), static_cast<int>(ciphertext.size())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    int plaintextLen = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), (void *)tag.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    int ret = EVP_DecryptFinal_ex(ctx, buffer.data() + len, &len);
    EVP_CIPHER_CTX_free(ctx);
    if (ret <= 0) {
        return false;
    }
    plaintextLen += len;
    buffer.resize(plaintextLen);
    plaintext = std::move(buffer);
    return true;
}

// Compute HMAC-SHA256 for token/JWT signing.
std::vector<uint8_t> hmacSha256(const std::vector<uint8_t> &key, const std::string &data) {
    unsigned int len = 0;
    std::vector<uint8_t> result(EVP_MAX_MD_SIZE);
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(data.data()), data.size(), result.data(), &len);
    result.resize(len);
    return result;
}

/*
 * HKDF-SHA256 expands Diffie-Hellman shared secrets into deterministic wrap keys.
 * Parameters:
 *   - secret: raw X25519 shared secret (32 bytes).
 *   - salt: per-share random salt so tokens can't be replayed across notes.
 *   - info: context binding (e.g., note_id) to avoid cross-note confusion.
 *   - length: desired output key size.
 */
std::vector<uint8_t> hkdfSha256(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt, const std::vector<uint8_t> &info, size_t length) {
    std::vector<uint8_t> out(length);
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) {
        throw std::runtime_error("EVP_PKEY_CTX_new_id failed");
    }
    if (EVP_PKEY_derive_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt.data(), static_cast<int>(salt.size())) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(pctx, secret.data(), static_cast<int>(secret.size())) <= 0 ||
        (!info.empty() && EVP_PKEY_CTX_add1_hkdf_info(pctx, info.data(), static_cast<int>(info.size())) <= 0) ||
        EVP_PKEY_derive(pctx, out.data(), &length) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw std::runtime_error("HKDF failed");
    }
    EVP_PKEY_CTX_free(pctx);
    return out;
}

// X25519 keypair wrapper for easier serialization.
struct X25519KeyPair {
    std::vector<uint8_t> priv;
    std::vector<uint8_t> pub;
};

/*
 * Generate an X25519 keypair for either the server or client.
 * Returns raw little-endian keys ready to be serialized into Base64 for storage.
 */
X25519KeyPair generateX25519() {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!pctx) {
        throw std::runtime_error("EVP_PKEY_CTX_new_id failed");
    }
    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw std::runtime_error("EVP_PKEY_keygen_init failed");
    }
    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw std::runtime_error("EVP_PKEY_keygen failed");
    }
    std::vector<uint8_t> priv(X25519_KEY_LEN);
    std::vector<uint8_t> pub(X25519_KEY_LEN);
    size_t privLen = priv.size();
    size_t pubLen = pub.size();
    EVP_PKEY_get_raw_private_key(pkey, priv.data(), &privLen);
    EVP_PKEY_get_raw_public_key(pkey, pub.data(), &pubLen);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(pctx);
    return {priv, pub};
}

/*
 * Perform X25519 Diffie-Hellman so two parties derive the same shared secret.
 * Parameters:
 *   - priv: caller's raw 32-byte private key (must remain secret).
 *   - peer: raw 32-byte public key pulled from the server or share payload.
 * Throws on OpenSSL failures to prevent silent E2EE downgrade.
 */
std::vector<uint8_t> deriveSharedSecret(const std::vector<uint8_t> &priv, const std::vector<uint8_t> &peer) {
    EVP_PKEY *privKey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size());
    EVP_PKEY *peerKey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer.data(), peer.size());
    if (!privKey || !peerKey) {
        if (privKey) EVP_PKEY_free(privKey);
        if (peerKey) EVP_PKEY_free(peerKey);
        throw std::runtime_error("Failed to create X25519 keys");
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(privKey, nullptr);
    if (!ctx) {
        EVP_PKEY_free(privKey);
        EVP_PKEY_free(peerKey);
        throw std::runtime_error("EVP_PKEY_CTX_new failed");
    }
    if (EVP_PKEY_derive_init(ctx) <= 0 || EVP_PKEY_derive_set_peer(ctx, peerKey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(privKey);
        EVP_PKEY_free(peerKey);
        throw std::runtime_error("EVP_PKEY_derive_init failed");
    }
    size_t secretLen = 0;
    EVP_PKEY_derive(ctx, nullptr, &secretLen);
    std::vector<uint8_t> secret(secretLen);
    if (EVP_PKEY_derive(ctx, secret.data(), &secretLen) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(privKey);
        EVP_PKEY_free(peerKey);
        throw std::runtime_error("EVP_PKEY_derive failed");
    }
    secret.resize(secretLen);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(privKey);
    EVP_PKEY_free(peerKey);
    return secret;
}

// Helper returning current UNIX epoch seconds.
uint64_t unixTime() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

// RFC3339/Zulu timestamp for note metadata.
std::string isoTimestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm = *std::gmtime(&t);
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

// Generate short Base64URL-safe identifiers for note IDs.
std::string randomId() {
    auto bytes = randomBytes(NOTE_ID_LEN);
    return base64UrlEncode(bytes);
}

// Parsed JWT claims used for auth (subject + expiry).
struct JwtPayload {
    std::string sub;
    uint64_t exp{0};
};

// Wrapper for string -> Base64URL to keep code concise.
std::string base64UrlEncodeString(const std::string &input) {
    std::vector<uint8_t> data(input.begin(), input.end());
    return base64UrlEncode(data);
}

std::string base64UrlEncodeBytes(const std::vector<uint8_t> &data) {
    return base64UrlEncode(data);
}

std::string base64UrlDecodeToString(const std::string &input) {
    auto bytes = base64UrlDecode(input);
    return std::string(bytes.begin(), bytes.end());
}

/*
 * Construct a compact HS256 JWT that the server will later validate.
 * username becomes the subject (sub) claim, ttlSeconds bounds the session,
 * and secret is the server's HMAC key material.
 */
std::string buildJwt(const std::string &username, uint64_t ttlSeconds, const std::vector<uint8_t> &secret) {
    std::string header = R"({"alg":"HS256","typ":"JWT"})";
    uint64_t exp = unixTime() + ttlSeconds;
    std::ostringstream payload;
    payload << "{\"sub\":\"" << username << "\",\"exp\":" << exp << "}";
    std::string headerB64 = base64UrlEncodeString(header);
    std::string payloadB64 = base64UrlEncodeString(payload.str());
    std::string signingInput = headerB64 + "." + payloadB64;
    auto sigBytes = hmacSha256(secret, signingInput);
    std::string signatureB64 = base64UrlEncodeBytes(sigBytes);
    return signingInput + "." + signatureB64;
}

// Naive JSON parser for the very small JWT payload.
bool parseJwtClaims(const std::string &payloadJson, JwtPayload &payload) {
    auto subPos = payloadJson.find("\"sub\":\"");
    if (subPos == std::string::npos) return false;
    subPos += 7;
    auto end = payloadJson.find("\"", subPos);
    if (end == std::string::npos) return false;
    payload.sub = payloadJson.substr(subPos, end - subPos);
    auto expPos = payloadJson.find("\"exp\":");
    if (expPos == std::string::npos) return false;
    expPos += 6;
    payload.exp = std::strtoull(payloadJson.c_str() + expPos, nullptr, 10);
    return true;
}

/*
 * Validate Authorization: Bearer tokens by checking their HMAC signature and
 * ensuring the exp claim is still in the future. The parsed payload is returned
 * via the payload out-param so handlers can obtain the username.
 */
bool validateJwt(const std::string &token, const std::vector<uint8_t> &secret, JwtPayload &payload) {
    auto firstDot = token.find('.');
    auto secondDot = token.find('.', firstDot + 1);
    if (firstDot == std::string::npos || secondDot == std::string::npos) {
        return false;
    }
    std::string headerB64 = token.substr(0, firstDot);
    std::string payloadB64 = token.substr(firstDot + 1, secondDot - firstDot - 1);
    std::string sigB64 = token.substr(secondDot + 1);
    std::string signingInput = headerB64 + "." + payloadB64;
    auto expectedSig = hmacSha256(secret, signingInput);
    auto providedSig = base64UrlDecode(sigB64);
    if (expectedSig.size() != providedSig.size() || !std::equal(expectedSig.begin(), expectedSig.end(), providedSig.begin())) {
        return false;
    }
    auto payloadJson = base64UrlDecodeToString(payloadB64);
    if (!parseJwtClaims(payloadJson, payload)) {
        return false;
    }
    if (payload.exp < unixTime()) {
        return false;
    }
    return true;
}

// Minimal HTTP request representation (only features needed by toy server).
struct HttpRequest {
    std::string method;
    std::string path;
    std::unordered_map<std::string, std::string> headers;
    std::string body;
};

// Outgoing HTTP response with string body and header map.
struct HttpResponse {
    int status{200};
    std::string statusText{"OK"};
    std::map<std::string, std::string> headers;
    std::string body;
};

// Lowercase convenience for case-insensitive HTTP header handling.
std::string toLower(const std::string &input) {
    std::string out = input;
    for (char &c : out) {
        c = static_cast<char>(::tolower(c));
    }
    return out;
}

/*
 * Blocking HTTP/1.1 request reader used by the tiny server.
 * Reads until CRLFCRLF, honors Content-Length, and caps payload size via
 * MAX_HTTP_BODY to keep memory usage predictable.
 */
bool readHttpRequest(int fd, HttpRequest &req) {
    std::string buffer;
    buffer.reserve(4096);
    char temp[4096];
    ssize_t received = 0;
    size_t headerEnd = std::string::npos;
    while ((headerEnd = buffer.find("\r\n\r\n")) == std::string::npos) {
        received = recv(fd, temp, sizeof(temp), 0);
        if (received <= 0) {
            return false;
        }
        buffer.append(temp, received);
        if (buffer.size() > MAX_HTTP_BODY) {
            return false;
        }
    }
    size_t headersSize = headerEnd + 4;
    std::string headerBlock = buffer.substr(0, headerEnd);
    size_t bodyStart = headersSize;
    size_t contentLength = 0;
    std::istringstream headerStream(headerBlock);
    std::string requestLine;
    std::getline(headerStream, requestLine);
    requestLine = trim(requestLine);
    std::istringstream lineParser(requestLine);
    lineParser >> req.method >> req.path;
    std::string version;
    lineParser >> version;
    std::string headerLine;
    std::unordered_map<std::string, std::string> headers;
    while (std::getline(headerStream, headerLine)) {
        auto pos = headerLine.find(':');
        if (pos == std::string::npos) continue;
        std::string key = toLower(trim(headerLine.substr(0, pos)));
        std::string value = trim(headerLine.substr(pos + 1));
        headers[key] = value;
        if (key == "content-length") {
            contentLength = static_cast<size_t>(std::stoul(value));
        }
    }
    req.headers = std::move(headers);
    while (buffer.size() - bodyStart < contentLength) {
        received = recv(fd, temp, sizeof(temp), 0);
        if (received <= 0) {
            return false;
        }
        buffer.append(temp, received);
        if (buffer.size() > MAX_HTTP_BODY) {
            return false;
        }
    }
    req.body = buffer.substr(bodyStart, contentLength);
    return true;
}

// Robust send helper to flush entire buffer to peer.
bool sendAll(int fd, const std::string &data) {
    size_t sent = 0;
    while (sent < data.size()) {
        ssize_t res = send(fd, data.data() + sent, data.size() - sent, 0);
        if (res <= 0) {
            return false;
        }
        sent += static_cast<size_t>(res);
    }
    return true;
}

/*
 * Serialize HttpResponse structs back onto the wire.
 * Automatically adds sane defaults (content-type, content-length, connection)
 * so individual handlers only worry about the payload contents.
 */
void sendHttpResponse(int fd, HttpResponse &res) {
    if (res.headers.find("Content-Type") == res.headers.end() && res.headers.find("content-type") == res.headers.end()) {
        res.headers["Content-Type"] = "text/plain";
    }
    res.headers["Content-Length"] = std::to_string(res.body.size());
    res.headers["Connection"] = "close";
    std::ostringstream oss;
    oss << "HTTP/1.1 " << res.status << " " << res.statusText << "\r\n";
    for (const auto &kv : res.headers) {
        oss << kv.first << ": " << kv.second << "\r\n";
    }
    oss << "\r\n";
    oss << res.body;
    sendAll(fd, oss.str());
}

// API payloads are simple newline-delimited key=value pairs.
std::unordered_map<std::string, std::string> parseKvBody(const std::string &body) {
    std::unordered_map<std::string, std::string> map;
    std::istringstream iss(body);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        auto pos = line.find('=');
        if (pos == std::string::npos) continue;
        std::string key = trim(line.substr(0, pos));
        std::string value = trim(line.substr(pos + 1));
        map[key] = value;
    }
    return map;
}

std::string kvBody(const std::map<std::string, std::string> &items) {
    std::ostringstream oss;
    bool first = true;
    for (const auto &kv : items) {
        if (!first) {
            oss << "\n";
        }
        first = false;
        oss << kv.first << "=" << kv.second;
    }
    return oss.str();
}

// Server-side account record containing salted password hash and public key.
struct User {
    std::string username;
    std::vector<uint8_t> salt;
    std::vector<uint8_t> passwordHash;
    std::vector<uint8_t> publicKey;
};

// Metadata stored server-side for each encrypted note (ciphertext only).
struct Note {
    std::string id;
    std::string owner;
    std::string filename;
    std::string mime;
    uint64_t size;
    std::string iv;
    std::string tag;
    std::string ciphertext;
    std::string createdAt;
};

// Represents a temporary, access-controlled sharing URL for a note key.
struct ShareLink {
    std::string token;
    std::string noteId;
    std::string owner;
    std::string recipient;
    uint64_t expiresAt;
    int maxViews;
    int views;
    bool disabled;
    std::string encKey;
    std::string wrapIv;
    std::string wrapTag;
    std::string hkdfSalt;
    std::string nonce;
};

// In-memory storage guarded by a mutex (single-process demo).
struct Database {
    std::mutex mutex;
    std::unordered_map<std::string, User> users;
    std::unordered_map<std::string, Note> notes;
    std::unordered_map<std::string, ShareLink> shares;
};

// Extract/validate Bearer token and return authenticated username if valid.
std::optional<std::string> bearerUsername(const HttpRequest &req, Database &db, const std::vector<uint8_t> &secret) {
    auto it = req.headers.find("authorization");
    if (it == req.headers.end()) {
        return std::nullopt;
    }
    const std::string &value = it->second;
    const std::string prefix = "Bearer ";
    if (value.rfind(prefix, 0) != 0) {
        return std::nullopt;
    }
    std::string token = value.substr(prefix.size());
    JwtPayload payload;
    if (!validateJwt(token, secret, payload)) {
        return std::nullopt;
    }
    std::lock_guard<std::mutex> lock(db.mutex);
    if (db.users.find(payload.sub) == db.users.end()) {
        return std::nullopt;
    }
    return payload.sub;
}

// Very small mime-type detector for user uploads.
std::string detectMime(const std::string &filename) {
    auto dot = filename.find_last_of('.');
    if (dot == std::string::npos) return "application/octet-stream";
    auto ext = filename.substr(dot + 1);
    if (ext == "txt") return "text/plain";
    if (ext == "pdf") return "application/pdf";
    if (ext == "docx") return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    return "application/octet-stream";
}

/*
 * handleRegister services POST /register.
 * Parameters:
 *   - req: expects username/password/public_key body fields.
 *   - db: shared in-memory database guarded by a mutex.
 * Logic:
 *   1) Validate payload and decode the Base64 public key.
 *   2) Salt+hash the password via PBKDF2.
 *   3) Insert a new User record unless the username already exists.
 */
HttpResponse handleRegister(const HttpRequest &req, Database &db) {
    HttpResponse res;
    auto body = parseKvBody(req.body);
    auto username = body["username"];
    auto password = body["password"];
    auto publicKeyB64 = body["public_key"];
    if (username.empty() || password.empty() || publicKeyB64.empty()) {
        res.status = 400;
        res.statusText = "Bad Request";
        res.body = "error=missing_fields";
        return res;
    }
    auto publicKey = base64Decode(publicKeyB64);
    if (publicKey.size() != X25519_KEY_LEN) {
        res.status = 400;
        res.body = "error=invalid_public_key";
        return res;
    }
    User user;
    user.username = username;
    user.salt = randomBytes(PBKDF_SALT_LEN);
    user.passwordHash = pbkdf2(password, user.salt);
    user.publicKey = publicKey;
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        if (db.users.count(username)) {
            res.status = 409;
            res.body = "error=user_exists";
            return res;
        }
        db.users[username] = std::move(user);
    }
    res.body = "status=registered";
    return res;
}

/*
 * handleLogin services POST /login.
 * Parameters:
 *   - req: username/password fields in KV format.
 *   - db: provides stored salt+hash to compare against.
 *   - secret: HMAC key that signs JWTs when credentials check out.
 * Returns either 200 with a token=<jwt> body or 401 on failure.
 */
HttpResponse handleLogin(const HttpRequest &req, Database &db, const std::vector<uint8_t> &secret) {
    HttpResponse res;
    auto body = parseKvBody(req.body);
    auto username = body["username"];
    auto password = body["password"];
    if (username.empty() || password.empty()) {
        res.status = 400;
        res.body = "error=missing_fields";
        return res;
    }
    std::vector<uint8_t> salt;
    std::vector<uint8_t> hash;
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto it = db.users.find(username);
        if (it == db.users.end()) {
            res.status = 401;
            res.body = "error=invalid_credentials";
            return res;
        }
        salt = it->second.salt;
        hash = it->second.passwordHash;
    }
    auto candidate = pbkdf2(password, salt);
    if (candidate != hash) {
        res.status = 401;
        res.body = "error=invalid_credentials";
        return res;
    }
    auto token = buildJwt(username, 3600, secret);
    res.body = kvBody({{"token", token}});
    return res;
}

/*
 * handleUpload services POST /notes.
 * Parameters:
 *   - req: must carry Authorization header and encrypted blob metadata.
 *   - db/secret: db is used to persist metadata while secret validates JWT.
 * Steps:
 *   1) Authenticate bearer token.
 *   2) Validate all expected KV fields (filename, size, iv, tag, ciphertext).
 *   3) Persist metadata under a random note ID for the calling user.
 */
HttpResponse handleUpload(const HttpRequest &req, Database &db, const std::vector<uint8_t> &secret) {
    HttpResponse res;
    auto user = bearerUsername(req, db, secret);
    if (!user) {
        res.status = 401;
        res.body = "error=unauthorized";
        return res;
    }
    auto body = parseKvBody(req.body);
    auto filename = body["filename"];
    auto mime = body.count("mime") ? body["mime"] : detectMime(filename);
    auto sizeStr = body["size"];
    auto iv = body["iv"];
    auto tag = body["tag"];
    auto ciphertext = body["ciphertext"];
    if (filename.empty() || sizeStr.empty() || iv.empty() || tag.empty() || ciphertext.empty()) {
        res.status = 400;
        res.body = "error=missing_fields";
        return res;
    }
    Note note;
    note.id = randomId();
    note.owner = *user;
    note.filename = filename;
    note.mime = mime;
    note.size = std::strtoull(sizeStr.c_str(), nullptr, 10);
    note.iv = iv;
    note.tag = tag;
    note.ciphertext = ciphertext;
    note.createdAt = isoTimestamp();

    // --- ĐOẠN CODE KIỂM THỬ BẮT ĐẦU --- Mở comment để kiểm thử
    // std::cout << "\n[SERVER-SPY] Đang cố gắng đọc nội dung ghi chú..." << std::endl;
    // std::cout << "[SERVER-SPY] ID: " << note.id << std::endl;
    // std::cout << "[SERVER-SPY] Dữ liệu nhận được (Ciphertext): " << note.ciphertext << std::endl;
    // std::cout << "[SERVER-SPY] Kết luận: Server không hiểu nội dung này là gì.\n" << std::endl;
    // --- ĐOẠN CODE KIỂM THỬ KẾT THÚC ---

    {
        std::lock_guard<std::mutex> lock(db.mutex);
        db.notes[note.id] = note;
    }
    res.body = kvBody({{"note_id", note.id}, {"created_at", note.createdAt}});
    return res;
}

/*
 * handleListNotes services GET /notes.
 * Validates the Authorization header, filters notes owned by the requester,
 * and streams back a simple pipe-delimited list for display in the CLI.
 */
HttpResponse handleListNotes(const HttpRequest &req, Database &db, const std::vector<uint8_t> &secret) {
    HttpResponse res;
    auto user = bearerUsername(req, db, secret);
    if (!user) {
        res.status = 401;
        res.body = "error=unauthorized";
        return res;
    }
    std::ostringstream oss;
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        for (const auto &kv : db.notes) {
            if (kv.second.owner == *user) {
                oss << kv.second.id << "|" << kv.second.filename << "|" << kv.second.size << "|" << kv.second.createdAt << "\n";
            }
        }
    }
    res.body = oss.str();
    return res;
}

/*
 * handleGetNote services GET /notes/{id}.
 * After authenticating, it verifies ownership of the requested note and
 * returns the ciphertext, IV, tag, and metadata so the CLI can decrypt locally.
 */
HttpResponse handleGetNote(const HttpRequest &req, const std::string &noteId, Database &db, const std::vector<uint8_t> &secret) {
    HttpResponse res;
    auto user = bearerUsername(req, db, secret);
    if (!user) {
        res.status = 401;
        res.body = "error=unauthorized";
        return res;
    }
    Note note;
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto it = db.notes.find(noteId);
        if (it == db.notes.end() || it->second.owner != *user) {
            res.status = 404;
            res.body = "error=not_found";
            return res;
        }
        note = it->second;
    }
    res.body = kvBody({{"note_id", note.id}, {"filename", note.filename}, {"mime", note.mime}, {"size", std::to_string(note.size)}, {"iv", note.iv}, {"tag", note.tag}, {"ciphertext", note.ciphertext}, {"created_at", note.createdAt}});
    return res;
}

/*
 * handleDeleteNote services DELETE /notes/{id}.
 * Ensures the caller owns the note before removing metadata and any share links
 * referencing the note so stale tokens become invalid automatically.
 */
HttpResponse handleDeleteNote(const HttpRequest &req, const std::string &noteId, Database &db, const std::vector<uint8_t> &secret) {
    HttpResponse res;
    auto user = bearerUsername(req, db, secret);
    if (!user) {
        res.status = 401;
        res.body = "error=unauthorized";
        return res;
    }
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto it = db.notes.find(noteId);
        if (it == db.notes.end() || it->second.owner != *user) {
            res.status = 404;
            res.body = "error=note_not_found";
            return res;
        }
        db.notes.erase(it);
        for (auto sit = db.shares.begin(); sit != db.shares.end();) {
            if (sit->second.noteId == noteId) {
                sit = db.shares.erase(sit);
            } else {
                ++sit;
            }
        }
    }
    res.body = kvBody({{"status", "deleted"}, {"note_id", noteId}});
    return res;
}

/*
 * handleGetPublicKey services GET /users/{username}/pubkey.
 * Lets sharers fetch another user's X25519 public key. Only metadata read, so
 * no Authorization header is required.
 */
HttpResponse handleGetPublicKey(const std::string &username, Database &db) {
    HttpResponse res;
    User user;
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto it = db.users.find(username);
        if (it == db.users.end()) {
            res.status = 404;
            res.body = "error=user_not_found";
            return res;
        }
        user = it->second;
    }
    res.body = kvBody({{"username", user.username}, {"public_key", base64Encode(user.publicKey)}});
    return res;
}

/*
 * handleShare services POST /share.
 * Parameters:
 *   - req: Authorization header + wrapped AES key metadata (enc_note_key etc).
 *   - db/secret: db verifies ownership + recipient existence, secret signs the token.
 *   - baseUrl: used to produce a full share_url for nicer CLI output.
 * Flow: authenticate, validate note/recipient, normalize expires/max views, mint
 * a server-side ShareLink record, and return the share token + URL.
 */
HttpResponse handleShare(const HttpRequest &req, Database &db, const std::vector<uint8_t> &secret, const std::string &baseUrl) {
    HttpResponse res;
    auto owner = bearerUsername(req, db, secret);
    if (!owner) {
        res.status = 401;
        res.body = "error=unauthorized";
        return res;
    }
    auto body = parseKvBody(req.body);
    auto noteId = body["note_id"];
    auto recipient = body["recipient"];
    auto expiresAtStr = body["expires_at"];
    auto maxViewsStr = body["max_views"];
    auto encKey = body["enc_note_key"];
    auto wrapIv = body["wrap_iv"];
    auto wrapTag = body["wrap_tag"];
    auto hkdfSalt = body["hkdf_salt"];
    if (noteId.empty() || recipient.empty() || expiresAtStr.empty() || maxViewsStr.empty() || encKey.empty() || wrapIv.empty() || wrapTag.empty() || hkdfSalt.empty()) {
        res.status = 400;
        res.body = "error=missing_fields";
        return res;
    }
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto noteIt = db.notes.find(noteId);
        if (noteIt == db.notes.end() || noteIt->second.owner != *owner) {
            res.status = 404;
            res.body = "error=note_not_found";
            return res;
        }
        auto recIt = db.users.find(recipient);
        if (recIt == db.users.end()) {
            res.status = 404;
            res.body = "error=recipient_not_found";
            return res;
        }
    }
    uint64_t expiresAt = std::strtoull(expiresAtStr.c_str(), nullptr, 10);
    int maxViews = 0;
    try {
        maxViews = std::stoi(maxViewsStr);
    } catch (...) {
        maxViews = 0;
    }
    if (maxViews <= 0 || expiresAt <= unixTime()) {
        res.status = 400;
        res.body = "error=invalid_share_params";
        return res;
    }
    auto nonceBytes = randomBytes(16);
    std::string nonce = base64Encode(nonceBytes);
    std::string tokenPayload = noteId + "|" + expiresAtStr + "|" + nonce;
    auto tokenBytes = hmacSha256(secret, tokenPayload);
    std::string token = base64UrlEncodeBytes(tokenBytes);
    ShareLink link;
    link.token = token;
    link.noteId = noteId;
    link.owner = *owner;
    link.recipient = recipient;
    link.expiresAt = expiresAt;
    link.maxViews = maxViews;
    link.views = 0;
    link.disabled = false;
    link.encKey = encKey;
    link.wrapIv = wrapIv;
    link.wrapTag = wrapTag;
    link.hkdfSalt = hkdfSalt;
    link.nonce = nonce;
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        db.shares[token] = link;
    }
    std::map<std::string, std::string> resp{{"share_url", baseUrl + "/shared/" + token}, {"token", token}, {"expires_at", expiresAtStr}, {"max_views", std::to_string(maxViews)}};
    res.body = kvBody(resp);
    return res;
}

/*
 * handleSharedFetch services GET /shared/{token}.
 * Steps:
 *   1) Locate ShareLink, note, and owner while enforcing expiry/max views.
 *   2) Recompute HMAC using the server secret and the stored nonce to prevent tampering.
 *   3) Atomically bump view count and disable the link if the limit is reached.
 *   4) Return note ciphertext plus the wrapped AES key material so the client
 *      with the corresponding private key can unwrap it.
 */
HttpResponse handleSharedFetch(const std::string &token, Database &db, const std::vector<uint8_t> &secret) {
    HttpResponse res;
    ShareLink link;
    Note note;
    User owner;
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto it = db.shares.find(token);
        if (it == db.shares.end()) {
            res.status = 404;
            res.body = "error=share_not_found";
            return res;
        }
        if (it->second.disabled || it->second.expiresAt < unixTime() || it->second.views >= it->second.maxViews) {
            res.status = 403;
            res.body = "error=share_expired";
            return res;
        }
        auto noteIt = db.notes.find(it->second.noteId);
        if (noteIt == db.notes.end()) {
            res.status = 404;
            res.body = "error=note_missing";
            return res;
        }
        auto ownerIt = db.users.find(it->second.owner);
        if (ownerIt == db.users.end()) {
            res.status = 404;
            res.body = "error=owner_missing";
            return res;
        }
        link = it->second;
        note = noteIt->second;
        owner = ownerIt->second;
    }
    auto tokenPayload = link.noteId + "|" + std::to_string(link.expiresAt) + "|" + link.nonce;
    auto hmacCheck = hmacSha256(secret, tokenPayload);
    auto provided = base64UrlDecode(token);
    if (provided != hmacCheck) {
        res.status = 403;
        res.body = "error=invalid_token";
        return res;
    }
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto it = db.shares.find(token);
        if (it != db.shares.end()) {
            it->second.views += 1;
            if (it->second.views >= it->second.maxViews) {
                it->second.disabled = true;
            }
            link.views = it->second.views;
        }
    }
    std::map<std::string, std::string> payload{{"note_id", note.id}, {"filename", note.filename}, {"mime", note.mime}, {"size", std::to_string(note.size)}, {"iv", note.iv}, {"tag", note.tag}, {"ciphertext", note.ciphertext}, {"enc_note_key", link.encKey}, {"wrap_iv", link.wrapIv}, {"wrap_tag", link.wrapTag}, {"hkdf_salt", link.hkdfSalt}, {"owner_public_key", base64Encode(owner.publicKey)}, {"expires_at", std::to_string(link.expiresAt)}, {"views", std::to_string(link.views)}, {"max_views", std::to_string(link.maxViews)}};
    res.body = kvBody(payload);
    return res;
}

/*
 * handleRevokeShare services DELETE /share/{token}.
 * Authenticates the caller and ensures they own the share before deleting it so
 * any outstanding URLs immediately stop working.
 */
HttpResponse handleRevokeShare(const HttpRequest &req, const std::string &token, Database &db, const std::vector<uint8_t> &secret) {
    HttpResponse res;
    auto owner = bearerUsername(req, db, secret);
    if (!owner) {
        res.status = 401;
        res.body = "error=unauthorized";
        return res;
    }
    {
        std::lock_guard<std::mutex> lock(db.mutex);
        auto it = db.shares.find(token);
        if (it == db.shares.end()) {
            res.status = 404;
            res.body = "error=share_not_found";
            return res;
        }
        if (it->second.owner != *owner) {
            res.status = 403;
            res.body = "error=forbidden";
            return res;
        }
        db.shares.erase(it);
    }
    res.body = kvBody({{"status", "revoked"}, {"token", token}});
    return res;
}

// Tiny multi-threaded HTTP server dedicated to handling the secure notes API.
class HttpServer {
  public:
    HttpServer(std::string host, int port) : host_(std::move(host)), port_(port) {}

    /*
     * serve(...) boots the blocking accept loop.
     * Parameters:
     *   - db: shared state, passed by reference to each worker thread.
     *   - secret: JWT/HMAC secret shared across requests.
     * Creates the listening socket, binds to host_/port_, and spawns a detached
     * thread per client so handlers can read/parse requests concurrently.
     */
    void serve(Database &db, const std::vector<uint8_t> &secret) {
        int serverFd = socket(AF_INET, SOCK_STREAM, 0);
        if (serverFd < 0) {
            throw std::runtime_error("socket failed");
        }
        int opt = 1;
        setsockopt(serverFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port_);
        if (host_ == "0.0.0.0" || host_ == "*") {
            addr.sin_addr.s_addr = INADDR_ANY;
        } else if (::inet_pton(AF_INET, host_.c_str(), &addr.sin_addr) <= 0) {
            addr.sin_addr.s_addr = INADDR_ANY;
        }
        if (bind(serverFd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
            close(serverFd);
            throw std::runtime_error("bind failed");
        }
        if (listen(serverFd, 16) < 0) {
            close(serverFd);
            throw std::runtime_error("listen failed");
        }
        std::cout << "[server] listening on " << host_ << ":" << port_ << "\n";
        while (true) {
            int client = accept(serverFd, nullptr, nullptr);
            if (client < 0) {
                continue;
            }
            std::thread(&HttpServer::handleConnection, this, client, std::ref(db), std::ref(secret)).detach();
        }
    }

  private:
    /*
     * handleConnection() owns a single TCP client.
     * Reads/parses the HTTP request, pattern-matches on method/path, dispatches
     * to the appropriate handler, and finally serializes the HttpResponse.
     */
    void handleConnection(int clientFd, Database &db, const std::vector<uint8_t> &secret) {
        HttpRequest req;
        if (!readHttpRequest(clientFd, req)) {
            close(clientFd);
            return;
        }
        std::string pathOnly = req.path;
        auto qPos = pathOnly.find('?');
        if (qPos != std::string::npos) {
            pathOnly = pathOnly.substr(0, qPos);
        }
        HttpResponse res;
        std::string shareHost = (host_ == "0.0.0.0" || host_ == "*") ? "127.0.0.1" : host_;
        std::string baseUrl = "http://" + shareHost + ":" + std::to_string(port_);
        if (req.method == "POST" && pathOnly == "/register") {
            res = handleRegister(req, db);
        } else if (req.method == "POST" && pathOnly == "/login") {
            res = handleLogin(req, db, secret);
        } else if (req.method == "POST" && pathOnly == "/notes") {
            res = handleUpload(req, db, secret);
        } else if (req.method == "GET" && pathOnly == "/notes") {
            res = handleListNotes(req, db, secret);
        } else if (req.method == "GET" && pathOnly.rfind("/notes/", 0) == 0) {
            auto noteId = pathOnly.substr(std::string("/notes/").size());
            res = handleGetNote(req, noteId, db, secret);
        } else if (req.method == "DELETE" && pathOnly.rfind("/notes/", 0) == 0) {
            auto noteId = pathOnly.substr(std::string("/notes/").size());
            res = handleDeleteNote(req, noteId, db, secret);
        } else if (req.method == "GET" && pathOnly.rfind("/users/", 0) == 0 && pathOnly.find("/pubkey") != std::string::npos) {
            auto lastSlash = pathOnly.find_last_of('/');
            size_t prefixLen = std::string("/users/").size();
            if (lastSlash != std::string::npos && lastSlash > prefixLen) {
                auto user = pathOnly.substr(prefixLen, lastSlash - prefixLen);
                res = handleGetPublicKey(user, db);
            } else {
                res.status = 400;
                res.body = "error=invalid_request";
            }
        } else if (req.method == "POST" && pathOnly == "/share") {
            res = handleShare(req, db, secret, baseUrl);
        } else if (req.method == "GET" && pathOnly.rfind("/shared/", 0) == 0) {
            auto token = pathOnly.substr(std::string("/shared/").size());
            res = handleSharedFetch(token, db, secret);
        } else if (req.method == "DELETE" && pathOnly.rfind("/share/", 0) == 0) {
            auto token = pathOnly.substr(std::string("/share/").size());
            res = handleRevokeShare(req, token, db, secret);
        } else {
            res.status = 404;
            res.statusText = "Not Found";
            res.body = "error=not_found";
        }
        sendHttpResponse(clientFd, res);
        close(clientFd);
    }

    std::string host_;
    int port_;
};

// Client-side HTTP response holder for CLI usage.
struct SimpleHttpResponse {
    int status{0};
    std::unordered_map<std::string, std::string> headers;
    std::string body;
};

/*
 * httpRequest is a minimal HTTP client used by the CLI.
 * Parameters:
 *   - host/port: remote server location, as configured in clientMenu().
 *   - method/path: HTTP verb and resource to target.
 *   - headers/body: optional headers and KV payloads used by each action.
 * Establishes a blocking TCP connection, writes the serialized request, and
 * returns the parsed status/headers/body to the caller.
 */
SimpleHttpResponse httpRequest(const std::string &host, int port, const std::string &method, const std::string &path, const std::map<std::string, std::string> &headers, const std::string &body) {
    SimpleHttpResponse resp;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        throw std::runtime_error("socket failed");
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0) {
        close(sock);
        throw std::runtime_error("invalid host");
    }
    if (connect(sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        close(sock);
        throw std::runtime_error("connect failed");
    }
    std::ostringstream request;
    request << method << " " << path << " HTTP/1.1\r\n";
    request << "Host: " << host << ":" << port << "\r\n";
    bool hasContentType = false;
    for (const auto &kv : headers) {
        if (toLower(kv.first) == "content-type") {
            hasContentType = true;
        }
        request << kv.first << ": " << kv.second << "\r\n";
    }
    if (!hasContentType) {
        request << "Content-Type: text/plain\r\n";
    }
    request << "Content-Length: " << body.size() << "\r\n";
    request << "Connection: close\r\n\r\n";
    request << body;
    auto reqStr = request.str();
    sendAll(sock, reqStr);
    std::string response;
    char buf[4096];
    ssize_t n;
    while ((n = recv(sock, buf, sizeof(buf), 0)) > 0) {
        response.append(buf, n);
    }
    close(sock);
    auto pos = response.find("\r\n\r\n");
    if (pos == std::string::npos) {
        resp.status = 0;
        return resp;
    }
    std::string headersPart = response.substr(0, pos);
    resp.body = response.substr(pos + 4);
    std::istringstream iss(headersPart);
    std::string statusLine;
    std::getline(iss, statusLine);
    std::istringstream statusStream(statusLine);
    std::string httpVersion;
    statusStream >> httpVersion >> resp.status;
    std::string headerLine;
    while (std::getline(iss, headerLine)) {
        auto colon = headerLine.find(':');
        if (colon == std::string::npos) continue;
        std::string key = trim(headerLine.substr(0, colon));
        std::string value = trim(headerLine.substr(colon + 1));
        resp.headers[toLower(key)] = value;
    }
    auto it = resp.headers.find("content-length");
    if (it != resp.headers.end()) {
        size_t contentLength = static_cast<size_t>(std::stoul(it->second));
        if (resp.body.size() > contentLength) {
            resp.body = resp.body.substr(0, contentLength);
        }
    }
    return resp;
}

// Client-side state, including cached keys/tokens for persistence across runs.
struct ClientContext {
    std::string host{"127.0.0.1"};
    int port{8080};
    std::string username;
    std::string token;
    std::vector<uint8_t> privateKey;
    std::vector<uint8_t> publicKey;
    std::map<std::string, std::vector<uint8_t>> noteKeys;
    std::string statePath;
};

std::string stateFileFor(const std::string &username) {
    return "client_state_" + username + ".txt";
}

// Persist client state to a simple plaintext file per user.
void saveClientState(const ClientContext &ctx) {
    if (ctx.username.empty()) return;
    std::ofstream ofs(stateFileFor(ctx.username));
    ofs << "username=" << ctx.username << "\n";
    ofs << "token=" << ctx.token << "\n";
    ofs << "priv=" << bytesToHex(ctx.privateKey) << "\n";
    ofs << "pub=" << bytesToHex(ctx.publicKey) << "\n";
    for (const auto &kv : ctx.noteKeys) {
        ofs << "note=" << kv.first << "|" << bytesToHex(kv.second) << "\n";
    }
}

// Restore previously saved token/key material (if it exists on disk).
void loadClientState(const std::string &username, ClientContext &ctx) {
    ctx.noteKeys.clear();
    ctx.privateKey.clear();
    ctx.publicKey.clear();
    auto path = stateFileFor(username);
    std::ifstream ifs(path);
    if (!ifs) {
        return;
    }
    ctx.statePath = path;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("note=", 0) == 0) {
            auto rest = line.substr(5);
            auto sep = rest.find('|');
            if (sep == std::string::npos) continue;
            auto id = rest.substr(0, sep);
            auto hex = rest.substr(sep + 1);
            ctx.noteKeys[id] = hexToBytes(hex);
            continue;
        }
        auto pos = line.find('=');
        if (pos == std::string::npos) continue;
        auto key = line.substr(0, pos);
        auto value = line.substr(pos + 1);
        if (key == "priv") {
            ctx.privateKey = hexToBytes(value);
        } else if (key == "pub") {
            ctx.publicKey = hexToBytes(value);
        }
    }
}

// Low-tech prompt helper for the CLI menu; std::flush ensures ordering.
std::string prompt(const std::string &label) {
    std::cout << label;
    std::cout.flush();
    std::string line;
    std::getline(std::cin, line);
    return trim(line);
}

// Guard CLI actions that require an authenticated session.
bool ensureLoggedIn(const ClientContext &ctx) {
    if (ctx.username.empty() || ctx.token.empty()) {
        std::cout << "[client] please login first\n";
        return false;
    }
    return true;
}

/*
 * clientRegister() drives menu option 1.
 * Parameters:
 *   - ctx: mutable client context storing host/port and cached keys.
 * Flow: prompt for credentials, generate a new X25519 keypair, POST /register,
 * and persist the keypair locally so subsequent uploads/shares can work offline.
 */
void clientRegister(ClientContext &ctx) {
    std::string username = prompt("Username: ");
    std::string password = prompt("Password: ");
    if (username.empty() || password.empty()) {
        std::cout << "[client] username/password required\n";
        return;
    }
    auto keypair = generateX25519();
    std::map<std::string, std::string> body{{"username", username}, {"password", password}, {"public_key", base64Encode(keypair.pub)}};
    try {
        auto resp = httpRequest(ctx.host, ctx.port, "POST", "/register", {}, kvBody(body));
        if (resp.status == 200) {
            std::cout << "[client] registered successfully\n";
            ctx.username = username;
            ctx.privateKey = keypair.priv;
            ctx.publicKey = keypair.pub;
            ctx.token.clear();
            ctx.noteKeys.clear();
            saveClientState(ctx);
        } else {
            std::cout << "[client] register failed: " << resp.body << "\n";
        }
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

/*
 * clientLogin() drives menu option 2.
 * Reuses previously saved key material (if any), exchanges username/password
 * for a server-issued JWT, and saves it alongside the cached note keys.
 */
void clientLogin(ClientContext &ctx) {
    std::string username = prompt("Username: ");
    std::string password = prompt("Password: ");
    if (username.empty() || password.empty()) {
        std::cout << "[client] username/password required\n";
        return;
    }
    std::map<std::string, std::string> body{{"username", username}, {"password", password}};
    try {
        auto resp = httpRequest(ctx.host, ctx.port, "POST", "/login", {}, kvBody(body));
        if (resp.status == 200) {
            auto data = parseKvBody(resp.body);
            ctx.username = username;
            loadClientState(username, ctx);
            ctx.token = data["token"];
            if (ctx.privateKey.empty()) {
                std::cout << "[client] warning: missing private key locally; register from this device to enable E2EE features\n";
            }
            saveClientState(ctx);
            std::cout << "[client] logged in\n";
        } else {
            std::cout << "[client] login failed: " << resp.body << "\n";
        }
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

// Utility: load arbitrary file contents into memory before encryption.
std::vector<uint8_t> readFileBytes(const std::string &path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("cannot open file");
    }
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

// Utility: dump decrypted plaintext bytes into a new file.
void writeFileBytes(const std::string &path, const std::vector<uint8_t> &data) {
    std::ofstream ofs(path, std::ios::binary);
    ofs.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
}

/*
 * clientUpload() drives menu option 3.
 * Reads a local file, encrypts it with a randomly generated AES key/IV, POSTs
 * the ciphertext to /notes, and stores the AES key only in client_state_*.
 * Requires a logged-in session, and benefits from having a persisted keypair.
 */
void clientUpload(ClientContext &ctx) {
    if (!ensureLoggedIn(ctx)) return;
    if (ctx.privateKey.empty()) {
        std::cout << "[client] warning: no local keypair; uploading is allowed but sharing/decryption on this device may fail\n";
    }
    std::string path = prompt("Path to file: ");
    if (path.empty()) return;
    try {
        auto data = readFileBytes(path);
        auto key = randomBytes(AES_KEY_LEN);
        auto iv = randomBytes(AES_GCM_IV_LEN);
        AesGcmCiphertext cipher;
        if (!aesGcmEncrypt(key, iv, data, cipher)) {
            std::cout << "[client] encryption failed\n";
            return;
        }
        auto filenamePos = path.find_last_of('/');
        std::string filename = filenamePos == std::string::npos ? path : path.substr(filenamePos + 1);
        std::map<std::string, std::string> body{{"filename", filename}, {"mime", detectMime(filename)}, {"size", std::to_string(data.size())}, {"iv", base64Encode(iv)}, {"tag", base64Encode(cipher.tag)}, {"ciphertext", base64Encode(cipher.ciphertext)}};
        std::map<std::string, std::string> headers{{"Authorization", "Bearer " + ctx.token}};
        auto resp = httpRequest(ctx.host, ctx.port, "POST", "/notes", headers, kvBody(body));
        if (resp.status == 200) {
            auto parsed = parseKvBody(resp.body);
            auto noteId = parsed["note_id"];
            ctx.noteKeys[noteId] = key;
            saveClientState(ctx);
            std::cout << "[client] uploaded note " << noteId << "\n";
        } else {
            std::cout << "[client] upload failed: " << resp.body << "\n";
        }
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

/*
 * clientList() drives menu option 4.
 * Sends GET /notes with the stored JWT and prints the pipe-delimited list.
 */
void clientList(ClientContext &ctx) {
    if (!ensureLoggedIn(ctx)) return;
    try {
        std::map<std::string, std::string> headers{{"Authorization", "Bearer " + ctx.token}};
        auto resp = httpRequest(ctx.host, ctx.port, "GET", "/notes", headers, "");
        if (resp.status == 200) {
            std::cout << resp.body;
        } else {
            std::cout << "[client] list failed: " << resp.body << "\n";
        }
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

// Create directory if it does not exist
bool createDirectory(const std::string& path) {
    try {
        return std::filesystem::create_directories(path);
    } catch (...) {
        return std::filesystem::exists(path);
    }
}

// Retrieve ciphertext and decrypt locally using stored note keys.
void clientDownload(ClientContext &ctx) {
    if (!ensureLoggedIn(ctx)) return;
    std::string noteId = prompt("Note ID: ");
    if (noteId.empty()) return;
    if (!ctx.noteKeys.count(noteId)) {
        std::cout << "[client] missing local note key; cannot decrypt\n";
        return;
    }
    try {
        std::map<std::string, std::string> headers{{"Authorization", "Bearer " + ctx.token}};
        auto resp = httpRequest(ctx.host, ctx.port, "GET", "/notes/" + noteId, headers, "");
        if (resp.status != 200) {
            std::cout << "[client] download failed: " << resp.body << "\n";
            return;
        }
        auto data = parseKvBody(resp.body);
        auto ciphertext = base64Decode(data["ciphertext"]);
        auto iv = base64Decode(data["iv"]);
        auto tag = base64Decode(data["tag"]);
        std::vector<uint8_t> plaintext;
        if (!aesGcmDecrypt(ctx.noteKeys[noteId], iv, ciphertext, tag, plaintext)) {
            std::cout << "[client] decryption failed\n";
            return;
        }
        
        std::string folderName = ctx.username + "_downloaded_notes";
        try {
            std::filesystem::create_directories(folderName);
        } catch (const std::exception& e) {
            std::cout << "[client] cannot create directory: " << e.what() << "\n";
            return;
        }
        
        std::string filename = data["filename"];
        std::string outPath = folderName + "/" + filename;
        
        std::filesystem::path filePath(outPath);
        std::string stem = filePath.stem().string();
        std::string extension = filePath.extension().string();
        
        int counter = 1;
        while (std::filesystem::exists(outPath)) {
            outPath = folderName + "/" + stem + "_" + std::to_string(counter) + extension;
            counter++;
        }
        
        writeFileBytes(outPath, plaintext);
        std::cout << "[client] file saved to " << outPath << "\n";
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

/*
 * clientDeleteNote() drives menu option 8.
 * Issues DELETE /notes/{id} and removes the corresponding cached AES key so
 * local state mirrors the server's view.
 */
void clientDeleteNote(ClientContext &ctx) {
    if (!ensureLoggedIn(ctx)) return;
    std::string noteId = prompt("Note ID to delete: ");
    if (noteId.empty()) return;
    try {
        std::map<std::string, std::string> headers{{"Authorization", "Bearer " + ctx.token}};
        auto resp = httpRequest(ctx.host, ctx.port, "DELETE", "/notes/" + noteId, headers, "");
        if (resp.status == 200) {
            ctx.noteKeys.erase(noteId);
            saveClientState(ctx);
            std::cout << "[client] note deleted\n";
        } else {
            std::cout << "[client] delete failed: " << resp.body << "\n";
        }
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

// Helper to request another user's X25519 public key from the server.
std::optional<std::vector<uint8_t>> fetchPublicKey(ClientContext &ctx, const std::string &username) {
    try {
        auto resp = httpRequest(ctx.host, ctx.port, "GET", "/users/" + username + "/pubkey", {}, "");
        if (resp.status != 200) {
            std::cout << "[client] failed to fetch public key: " << resp.body << "\n";
            return std::nullopt;
        }
        auto data = parseKvBody(resp.body);
        auto bytes = base64Decode(data["public_key"]);
        return bytes;
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
        return std::nullopt;
    }
}

/*
 * clientShare() drives menu option 6.
 * Parameters:
 *   - ctx: must contain the caller's X25519 private key and target note key.
 * Prompts for note ID, recipient username, and TTL/view limits. It then
 * performs Diffie-Hellman with the recipient's public key, uses HKDF to derive
 * a wrapping key tied to the note ID, AES-GCM wraps the per-note key, and
 * registers the share by POSTing to /share.
 */
void clientShare(ClientContext &ctx) {
    if (!ensureLoggedIn(ctx)) return;
    if (ctx.privateKey.empty()) {
        std::cout << "[client] sharing needs local private key. Register on this device first.\n";
        return;
    }
    std::string noteId = prompt("Note ID: ");
    if (!ctx.noteKeys.count(noteId)) {
        std::cout << "[client] unknown note key\n";
        return;
    }
    std::string recipient = prompt("Recipient username: ");
    auto recipientPub = fetchPublicKey(ctx, recipient);
    if (!recipientPub) return;
    std::string expiresInput = prompt("Expires in seconds (>=60, default 3600): ");
    uint64_t expireSeconds = expiresInput.empty() ? 3600 : std::strtoull(expiresInput.c_str(), nullptr, 10);
    if (expireSeconds < 60) expireSeconds = 60;
    std::string maxViewsInput = prompt("Max views (>=1, default 1): ");
    int maxViews = 1;
    if (!maxViewsInput.empty()) {
        try {
            maxViews = std::max(1, std::stoi(maxViewsInput));
        } catch (...) {
            maxViews = 1;
        }
    }
    try {
        auto sharedSecret = deriveSharedSecret(ctx.privateKey, *recipientPub);
        auto salt = randomBytes(16);
        auto wrapKey = hkdfSha256(sharedSecret, salt, std::vector<uint8_t>(noteId.begin(), noteId.end()), AES_KEY_LEN);
        auto wrapIv = randomBytes(AES_GCM_IV_LEN);
        AesGcmCiphertext wrapped;
        if (!aesGcmEncrypt(wrapKey, wrapIv, ctx.noteKeys[noteId], wrapped)) {
            std::cout << "[client] failed to wrap key\n";
            return;
        }
        uint64_t expiresAt = unixTime() + expireSeconds;
        std::map<std::string, std::string> body{{"note_id", noteId}, {"recipient", recipient}, {"expires_at", std::to_string(expiresAt)}, {"max_views", std::to_string(maxViews)}, {"enc_note_key", base64Encode(wrapped.ciphertext)}, {"wrap_iv", base64Encode(wrapIv)}, {"wrap_tag", base64Encode(wrapped.tag)}, {"hkdf_salt", base64Encode(salt)}};
        std::map<std::string, std::string> headers{{"Authorization", "Bearer " + ctx.token}};
        auto resp = httpRequest(ctx.host, ctx.port, "POST", "/share", headers, kvBody(body));
        if (resp.status == 200) {
            std::cout << "[client] share created: " << resp.body << "\n";
        } else {
            std::cout << "[client] share failed: " << resp.body << "\n";
        }
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

// Accept either raw token or full /shared/<token> URL from the user.
std::string extractToken(const std::string &input) {
    auto pos = input.find("/shared/");
    if (pos != std::string::npos) {
        return input.substr(pos + 8);
    }
    return input;
}

/*
 * clientFetchShared() drives menu option 7.
 * Accepts either the raw token or the full URL, fetches /shared/{token}, uses
 * the caller's private key to derive the wrap key, unwraps the AES note key,
 * decrypts the ciphertext, and writes filename.shared.
 */
void clientFetchShared(ClientContext &ctx) {
    if (ctx.privateKey.empty()) {
        std::cout << "[client] private key required to decrypt shared notes\n";
        return;
    }
    std::string tokenInput = prompt("Share token or URL: ");
    if (tokenInput.empty()) return;
    std::string token = extractToken(tokenInput);
    try {
        auto resp = httpRequest(ctx.host, ctx.port, "GET", "/shared/" + token, {}, "");
        if (resp.status != 200) {
            std::cout << "[client] fetch failed: " << resp.body << "\n";
            return;
        }
        auto data = parseKvBody(resp.body);
        auto ownerPub = base64Decode(data["owner_public_key"]);
        auto salt = base64Decode(data["hkdf_salt"]);
        auto wrapIv = base64Decode(data["wrap_iv"]);
        auto wrapTag = base64Decode(data["wrap_tag"]);
        auto encNoteKey = base64Decode(data["enc_note_key"]);
        auto sharedSecret = deriveSharedSecret(ctx.privateKey, ownerPub);
        auto wrapKey = hkdfSha256(sharedSecret, salt, std::vector<uint8_t>(data["note_id"].begin(), data["note_id"].end()), AES_KEY_LEN);
        std::vector<uint8_t> noteKey;
        if (!aesGcmDecrypt(wrapKey, wrapIv, encNoteKey, wrapTag, noteKey)) {
            std::cout << "[client] failed to unwrap note key\n";
            return;
        }
        auto ciphertext = base64Decode(data["ciphertext"]);
        auto noteIv = base64Decode(data["iv"]);
        auto noteTag = base64Decode(data["tag"]);
        std::vector<uint8_t> plaintext;
        if (!aesGcmDecrypt(noteKey, noteIv, ciphertext, noteTag, plaintext)) {
            std::cout << "[client] failed to decrypt note\n";
            return;
        }
        
        std::string folderName = ctx.username + "_shared_notes";
        try {
            std::filesystem::create_directories(folderName);
        } catch (const std::exception& e) {
            std::cout << "[client] cannot create directory: " << e.what() << "\n";
            return;
        }
        
        std::string filename = data["filename"];
        std::string outPath = folderName + "/" + filename;

        std::filesystem::path filePath(outPath);
        std::string stem = filePath.stem().string();
        std::string extension = filePath.extension().string();
        
        int counter = 1;
        while (std::filesystem::exists(outPath)) {
            outPath = folderName + "/" + stem + "_" + std::to_string(counter) + extension;
            counter++;
        }
        
        writeFileBytes(outPath, plaintext);
        std::cout << "[client] shared file saved to " << outPath << "\n";
        
       
        
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

/*
 * clientRevokeShare() drives menu option 9.
 * Extracts the token from user input, calls DELETE /share/{token}, and reports
 * whether the server confirmed the revocation.
 */
void clientRevokeShare(ClientContext &ctx) {
    if (!ensureLoggedIn(ctx)) return;
    std::string tokenInput = prompt("Share token or URL to revoke: ");
    if (tokenInput.empty()) return;
    std::string token = extractToken(tokenInput);
    try {
        std::map<std::string, std::string> headers{{"Authorization", "Bearer " + ctx.token}};
        auto resp = httpRequest(ctx.host, ctx.port, "DELETE", "/share/" + token, headers, "");
        if (resp.status == 200) {
            std::cout << "[client] share revoked\n";
        } else {
            std::cout << "[client] revoke failed: " << resp.body << "\n";
        }
    } catch (const std::exception &ex) {
        std::cout << "[client] error: " << ex.what() << "\n";
    }
}

/*
 * clientMenu() glues the CLI together.
 * Prompts once for host/port, initializes an empty ClientContext, and loops
 * over numeric menu choices until exit/EOF. Each option delegates to the helper
 * functions above so the user can register, authenticate, upload, share, etc.
 */
void clientMenu() {
    ClientContext ctx;
    std::string hostInput = prompt("Server host (default 127.0.0.1): ");
    if (!hostInput.empty()) ctx.host = hostInput;
    std::string portInput = prompt("Server port (default 8080): ");
    if (!portInput.empty()) {
        try {
            ctx.port = std::stoi(portInput);
        } catch (...) {
            ctx.port = 8080;
        }
    }
    while (true) {
        std::cout << "\n-- Secure Notes Client --\n";
        std::cout << "1) Register\n";
        std::cout << "2) Login\n";
        std::cout << "3) Upload encrypted note\n";
        std::cout << "4) List notes\n";
        std::cout << "5) Download note\n";
        std::cout << "6) Share note (create link)\n";
        std::cout << "7) Fetch shared note\n";
        std::cout << "8) Delete note\n";
        std::cout << "9) Revoke share link\n";
        std::cout << "0) Exit\n> ";
        std::string choice;
        std::getline(std::cin, choice);
        if (choice == "1") {
            clientRegister(ctx);
        } else if (choice == "2") {
            clientLogin(ctx);
        } else if (choice == "3") {
            clientUpload(ctx);
        } else if (choice == "4") {
            clientList(ctx);
        } else if (choice == "5") {
            clientDownload(ctx);
        } else if (choice == "6") {
            clientShare(ctx);
        } else if (choice == "7") {
            clientFetchShared(ctx);
        } else if (choice == "8") {
            clientDeleteNote(ctx);
        } else if (choice == "9") {
            clientRevokeShare(ctx);
        } else if (choice == "0" || std::cin.eof()) {
            break;
        }
    }
}

} // namespace

// Entry point toggles between HTTP server mode and interactive CLI client.
int main(int argc, char **argv) {
    if (argc < 2) {
        std::cout << "Usage: " << argv[0] << " --server [host] [port] | --client\n";
        return 0;
    }
    std::vector<uint8_t> serverSecret = randomBytes(32);
    std::string mode = argv[1];
    if (mode == "--server") {
        std::string host = "127.0.0.1";
        int port = 8080;
        if (argc >= 3) {
            host = argv[2];
        }
        if (argc >= 4) {
            port = std::stoi(argv[3]);
        }
        Database db;
        HttpServer server(host, port);
        try {
            server.serve(db, serverSecret);
        } catch (const std::exception &ex) {
            std::cerr << "[server] fatal: " << ex.what() << "\n";
            return 1;
        }
    } else if (mode == "--client") {
        clientMenu();
    } else {
        std::cout << "Unknown mode\n";
    }
    return 0;
}
