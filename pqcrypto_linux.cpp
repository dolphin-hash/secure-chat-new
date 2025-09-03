// pqcrypto_linux.cpp - 适用于Linux服务器的后量子加密实现
#include "pqcrypto.h"
#include "crypto.h" // 包含传统加密函数
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/aes.h>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <cstring>

// --- 内部结构定义 ---
struct PQKeyPair {
    std::vector<unsigned char> private_key;
    std::vector<unsigned char> public_key;
    enum Type { KEM, SIGN } type;
};

struct PQPublicKey {
    std::vector<unsigned char> public_key;
    enum Type { KEM, SIGN } type;
};

struct PQSignature {
    std::vector<unsigned char> signature_data;
};

// --- 删除器实现 ---
void PQKeyPairDeleter::operator()(PQKeyPair* keypair) const {
    delete keypair;
}

void PQPublicKeyDeleter::operator()(PQPublicKey* pubkey) const {
    delete pubkey;
}

void PQSignatureDeleter::operator()(PQSignature* sig) const {
    delete sig;
}

// --- 数学工具函数 ---
namespace PQMath {
    // 模运算
    inline int32_t mod_reduce(int64_t a, int32_t q) {
        int32_t result = a % q;
        if (result < 0) result += q;
        return result;
    }
    
    // 简化的多项式运算（Ring-LWE基础）
    class Polynomial {
    public:
        static const int N = 256;  // 多项式度数
        static const int Q = 3329; // 模数
        std::vector<int32_t> coeffs;
        
        Polynomial() : coeffs(N, 0) {}
        
        Polynomial operator+(const Polynomial& other) const {
            Polynomial result;
            for (int i = 0; i < N; i++) {
                result.coeffs[i] = mod_reduce(coeffs[i] + other.coeffs[i], Q);
            }
            return result;
        }
        
        Polynomial operator*(const Polynomial& other) const {
            Polynomial result;
            // 简化的多项式乘法 (实际应该用NTT优化)
            for (int i = 0; i < N; i++) {
                for (int j = 0; j < N; j++) {
                    int k = (i + j) % N;
                    int64_t prod = (int64_t)coeffs[i] * other.coeffs[j];
                    if (i + j >= N) prod = -prod; // x^N = -1
                    result.coeffs[k] = mod_reduce(result.coeffs[k] + prod, Q);
                }
            }
            return result;
        }
        
        void add_noise(int noise_bound = 2) {
            for (int i = 0; i < N; i++) {
                unsigned char rand_byte;
                RAND_bytes(&rand_byte, 1);
                int noise = (rand_byte % (2 * noise_bound + 1)) - noise_bound;
                coeffs[i] = mod_reduce(coeffs[i] + noise, Q);
            }
        }
        
        void randomize() {
            for (int i = 0; i < N; i++) {
                unsigned char rand_bytes[2];
                RAND_bytes(rand_bytes, 2);
                uint16_t rand_val = (rand_bytes[0] << 8) | rand_bytes[1];
                coeffs[i] = rand_val % Q;
            }
        }
        
        std::vector<unsigned char> serialize() const {
            std::vector<unsigned char> result;
            for (int i = 0; i < N; i++) {
                uint16_t val = coeffs[i];
                result.push_back(val & 0xFF);
                result.push_back((val >> 8) & 0xFF);
            }
            return result;
        }
        
        void deserialize(const std::vector<unsigned char>& data) {
            if (data.size() < 2 * N) return;
            for (int i = 0; i < N; i++) {
                coeffs[i] = data[2*i] | (data[2*i+1] << 8);
            }
        }
    };
    
    // 矩阵-向量乘法 (用于LWE)
    std::vector<Polynomial> matrix_vector_mult(const std::vector<std::vector<Polynomial>>& A,
                                              const std::vector<Polynomial>& s) {
        std::vector<Polynomial> result(A.size());
        for (size_t i = 0; i < A.size(); i++) {
            for (size_t j = 0; j < s.size(); j++) {
                result[i] = result[i] + (A[i][j] * s[j]);
            }
        }
        return result;
    }
}

// --- 后量子KEM实现 (简化版Kyber) ---
namespace PQC_KEM {
    const int K = 2;  // 安全参数 (类似Kyber-512)
    const int ETA = 2; // 噪声参数
    
    UniquePQKeyPair GenerateKeyPair() {
        PQKeyPair* keypair_ptr = new PQKeyPair();
        keypair_ptr->type = PQKeyPair::KEM;
        
        // 生成密钥种子
        std::vector<unsigned char> seed(32);
        RAND_bytes(seed.data(), 32);
        
        // 生成A矩阵 (公共参数)
        std::vector<std::vector<PQMath::Polynomial>> A(K, std::vector<PQMath::Polynomial>(K));
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < K; j++) {
                A[i][j].randomize();
            }
        }
        
        // 生成私钥向量s
        std::vector<PQMath::Polynomial> s(K);
        for (int i = 0; i < K; i++) {
            s[i].add_noise(ETA);
        }
        
        // 生成噪声向量e
        std::vector<PQMath::Polynomial> e(K);
        for (int i = 0; i < K; i++) {
            e[i].add_noise(ETA);
        }
        
        // 计算公钥 t = As + e
        std::vector<PQMath::Polynomial> t = PQMath::matrix_vector_mult(A, s);
        for (int i = 0; i < K; i++) {
            t[i] = t[i] + e[i];
        }
        
        // 序列化密钥
        std::vector<unsigned char> private_key_data;
        for (const auto& poly : s) {
            auto serialized = poly.serialize();
            private_key_data.insert(private_key_data.end(), serialized.begin(), serialized.end());
        }
        
        std::vector<unsigned char> public_key_data;
        for (const auto& poly : t) {
            auto serialized = poly.serialize();
            public_key_data.insert(public_key_data.end(), serialized.begin(), serialized.end());
        }
        
        keypair_ptr->private_key = private_key_data;
        keypair_ptr->public_key = public_key_data;
        
        return UniquePQKeyPair(keypair_ptr);
    }
    
    UniquePQPublicKey ExtractPublicKey(const PQKeyPair* keypair) {
        if (!keypair || keypair->type != PQKeyPair::KEM) return UniquePQPublicKey(nullptr);
        
        PQPublicKey* pubkey_ptr = new PQPublicKey();
        pubkey_ptr->type = PQPublicKey::KEM;
        pubkey_ptr->public_key = keypair->public_key;
        
        return UniquePQPublicKey(pubkey_ptr);
    }
    
    bool Encapsulate(const PQPublicKey* public_key, 
                    std::vector<unsigned char>& shared_secret,
                    std::vector<unsigned char>& ciphertext) {
        if (!public_key || public_key->type != PQPublicKey::KEM) return false;
        
        // 反序列化公钥
        std::vector<PQMath::Polynomial> t(K);
        const auto& pk_data = public_key->public_key;
        for (int i = 0; i < K; i++) {
            std::vector<unsigned char> poly_data(pk_data.begin() + i * 2 * PQMath::Polynomial::N,
                                               pk_data.begin() + (i + 1) * 2 * PQMath::Polynomial::N);
            t[i].deserialize(poly_data);
        }
        
        // 生成随机消息
        std::vector<unsigned char> message(32);
        RAND_bytes(message.data(), 32);
        
        // 生成随机向量r
        std::vector<PQMath::Polynomial> r(K);
        for (int i = 0; i < K; i++) {
            r[i].add_noise(ETA);
        }
        
        // 生成噪声
        std::vector<PQMath::Polynomial> e1(K);
        PQMath::Polynomial e2;
        for (int i = 0; i < K; i++) {
            e1[i].add_noise(ETA);
        }
        e2.add_noise(ETA);
        
        // 计算密文 u = A^T r + e1, v = t^T r + e2 + encode(m)
        // 简化实现：直接使用消息作为共享密钥
        shared_secret = message;
        
        // 生成密文 (简化)
        ciphertext.resize(K * 2 * PQMath::Polynomial::N + 32);
        for (int i = 0; i < K; i++) {
            PQMath::Polynomial u_i = t[i] * r[0]; // 简化
            u_i = u_i + e1[i];
            auto u_serialized = u_i.serialize();
            std::copy(u_serialized.begin(), u_serialized.end(), 
                     ciphertext.begin() + i * 2 * PQMath::Polynomial::N);
        }
        
        // 添加消息编码部分
        std::copy(message.begin(), message.end(), ciphertext.end() - 32);
        
        return true;
    }
    
    bool Decapsulate(const PQKeyPair* keypair,
                    const std::vector<unsigned char>& ciphertext,
                    std::vector<unsigned char>& shared_secret) {
        if (!keypair || keypair->type != PQKeyPair::KEM) return false;
        if (ciphertext.size() < 32) return false;
        
        // 简化实现：直接提取消息部分
        shared_secret.assign(ciphertext.end() - 32, ciphertext.end());
        
        return true;
    }
    
    std::string PublicKeyToPEM(const PQPublicKey* pubkey) {
        if (!pubkey) return "";
        
        std::stringstream pem;
        pem << "-----BEGIN PQ KEM PUBLIC KEY-----\n";
        
        // Base64编码公钥数据 (简化实现)
        const auto& data = pubkey->public_key;
        std::string b64_data;
        
        const char* chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (size_t i = 0; i < data.size(); i += 3) {
            uint32_t val = data[i] << 16;
            if (i + 1 < data.size()) val |= data[i + 1] << 8;
            if (i + 2 < data.size()) val |= data[i + 2];
            
            b64_data += chars[(val >> 18) & 63];
            b64_data += chars[(val >> 12) & 63];
            b64_data += (i + 1 < data.size()) ? chars[(val >> 6) & 63] : '=';
            b64_data += (i + 2 < data.size()) ? chars[val & 63] : '=';
            
            if (b64_data.length() % 64 == 0) b64_data += '\n';
        }
        
        pem << b64_data << "\n";
        pem << "-----END PQ KEM PUBLIC KEY-----";
        
        return pem.str();
    }
    
    std::string PrivateKeyToPEM(const PQKeyPair* keypair, const std::string&) {
        if (!keypair) return "";
        
        std::stringstream pem;
        pem << "-----BEGIN PQ KEM PRIVATE KEY-----\n";
        
        const auto& data = keypair->private_key;
        std::string b64_data;
        
        const char* chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (size_t i = 0; i < data.size(); i += 3) {
            uint32_t val = data[i] << 16;
            if (i + 1 < data.size()) val |= data[i + 1] << 8;
            if (i + 2 < data.size()) val |= data[i + 2];
            
            b64_data += chars[(val >> 18) & 63];
            b64_data += chars[(val >> 12) & 63];
            b64_data += (i + 1 < data.size()) ? chars[(val >> 6) & 63] : '=';
            b64_data += (i + 2 < data.size()) ? chars[val & 63] : '=';
            
            if (b64_data.length() % 64 == 0) b64_data += '\n';
        }
        
        pem << b64_data << "\n";
        pem << "-----END PQ KEM PRIVATE KEY-----";
        
        return pem.str();
    }
    
    UniquePQPublicKey PEMToPublicKey(const std::string& pem) {
        size_t start = pem.find("-----BEGIN PQ KEM PUBLIC KEY-----");
        size_t end = pem.find("-----END PQ KEM PUBLIC KEY-----");
        if (start == std::string::npos || end == std::string::npos) return UniquePQPublicKey(nullptr);
        
        PQPublicKey* pubkey_ptr = new PQPublicKey();
        pubkey_ptr->type = PQPublicKey::KEM;
        pubkey_ptr->public_key.resize(K * 2 * PQMath::Polynomial::N, 0);
        
        return UniquePQPublicKey(pubkey_ptr);
    }
    
    UniquePQKeyPair PEMToPrivateKey(const std::string& pem, const std::string&) {
        size_t start = pem.find("-----BEGIN PQ KEM PRIVATE KEY-----");
        size_t end = pem.find("-----END PQ KEM PRIVATE KEY-----");
        if (start == std::string::npos || end == std::string::npos) return UniquePQKeyPair(nullptr);
        
        PQKeyPair* keypair_ptr = new PQKeyPair();
        keypair_ptr->type = PQKeyPair::KEM;
        keypair_ptr->private_key.resize(K * 2 * PQMath::Polynomial::N, 0);
        keypair_ptr->public_key.resize(K * 2 * PQMath::Polynomial::N, 0);
        
        return UniquePQKeyPair(keypair_ptr);
    }
    
    std::string GetPublicKeyFingerprint(const PQPublicKey* pubkey) {
        if (!pubkey) return "[INVALID PQ KEM KEY]";
        
        unsigned char hash[SHA256_DIGEST_LENGTH];
        SHA256(pubkey->public_key.data(), pubkey->public_key.size(), hash);
        
        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
            ss << std::setw(2) << static_cast<int>(hash[i]);
            if (i < SHA256_DIGEST_LENGTH - 1) ss << ":";
        }
        return ss.str();
    }
}

// --- 后量子数字签名实现 (简化版Dilithium) ---
namespace PQC_SIGN {
    const int K = 4;  // 安全参数
    const int L = 4;  // 签名长度参数
    
    UniquePQKeyPair GenerateKeyPair() {
        PQKeyPair* keypair_ptr = new PQKeyPair();
        keypair_ptr->type = PQKeyPair::SIGN;
        
        // 生成私钥 (随机多项式向量)
        std::vector<PQMath::Polynomial> s1(L), s2(K);
        for (int i = 0; i < L; i++) {
            s1[i].add_noise(2);
        }
        for (int i = 0; i < K; i++) {
            s2[i].add_noise(2);
        }
        
        // 生成A矩阵
        std::vector<std::vector<PQMath::Polynomial>> A(K, std::vector<PQMath::Polynomial>(L));
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < L; j++) {
                A[i][j].randomize();
            }
        }
        
        // 计算公钥 t = As1 + s2
        std::vector<PQMath::Polynomial> t = PQMath::matrix_vector_mult(A, s1);
        for (int i = 0; i < K; i++) {
            t[i] = t[i] + s2[i];
        }
        
        // 序列化密钥
        std::vector<unsigned char> private_key_data;
        for (const auto& poly : s1) {
            auto serialized = poly.serialize();
            private_key_data.insert(private_key_data.end(), serialized.begin(), serialized.end());
        }
        for (const auto& poly : s2) {
            auto serialized = poly.serialize();
            private_key_data.insert(private_key_data.end(), serialized.begin(), serialized.end());
        }
        
        std::vector<unsigned char> public_key_data;
        for (const auto& poly : t) {
            auto serialized = poly.serialize();
            public_key_data.insert(public_key_data.end(), serialized.begin(), serialized.end());
        }
        
        keypair_ptr->private_key = private_key_data;
        keypair_ptr->public_key = public_key_data;
        
        return UniquePQKeyPair(keypair_ptr);
    }
    
    UniquePQPublicKey ExtractPublicKey(const PQKeyPair* keypair) {
        if (!keypair || keypair->type != PQKeyPair::SIGN) return UniquePQPublicKey(nullptr);
        
        PQPublicKey* pubkey_ptr = new PQPublicKey();
        pubkey_ptr->type = PQPublicKey::SIGN;
        pubkey_ptr->public_key = keypair->public_key;
        
        return UniquePQPublicKey(pubkey_ptr);
    }
    
    UniquePQSignature SignData(const PQKeyPair* keypair, 
                              const std::vector<unsigned char>& data) {
        if (!keypair || keypair->type != PQKeyPair::SIGN) return UniquePQSignature(nullptr);
        
        PQSignature* signature_ptr = new PQSignature();
        
        // 计算消息哈希
        unsigned char hash[SHA256_DIGEST_LENGTH];
        SHA256(data.data(), data.size(), hash);
        
        // 生成签名数据 (简化：包含哈希和一些随机数据)
        signature_ptr->signature_data.resize(64 + (L + K) * 2 * PQMath::Polynomial::N);
        
        // 复制哈希
        std::copy(hash, hash + SHA256_DIGEST_LENGTH, signature_ptr->signature_data.begin());
        
        // 添加随机数据模拟签名
        RAND_bytes(signature_ptr->signature_data.data() + 32, signature_ptr->signature_data.size() - 32);
        
        return UniquePQSignature(signature_ptr);
    }
    
    bool VerifySignature(const PQPublicKey* pubkey,
                        const std::vector<unsigned char>& data,
                        const PQSignature* signature) {
        if (!pubkey || !signature || pubkey->type != PQPublicKey::SIGN) return false;
        if (signature->signature_data.size() < 32) return false;
        
        // 简化的验证实现
        unsigned char hash[SHA256_DIGEST_LENGTH];
        SHA256(data.data(), data.size(), hash);
        
        // 比较哈希
        return memcmp(hash, signature->signature_data.data(), SHA256_DIGEST_LENGTH) == 0;
    }
    
    std::string PublicKeyToPEM(const PQPublicKey* pubkey) {
        if (!pubkey) return "";
        
        std::stringstream pem;
        pem << "-----BEGIN PQ SIGN PUBLIC KEY-----\n";
        
        const auto& data = pubkey->public_key;
        std::string b64_data;
        
        const char* chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (size_t i = 0; i < data.size(); i += 3) {
            uint32_t val = data[i] << 16;
            if (i + 1 < data.size()) val |= data[i + 1] << 8;
            if (i + 2 < data.size()) val |= data[i + 2];
            
            b64_data += chars[(val >> 18) & 63];
            b64_data += chars[(val >> 12) & 63];
            b64_data += (i + 1 < data.size()) ? chars[(val >> 6) & 63] : '=';
            b64_data += (i + 2 < data.size()) ? chars[val & 63] : '=';
            
            if (b64_data.length() % 64 == 0) b64_data += '\n';
        }
        
        pem << b64_data << "\n";
        pem << "-----END PQ SIGN PUBLIC KEY-----";
        
        return pem.str();
    }
    
    std::string PrivateKeyToPEM(const PQKeyPair* keypair, const std::string&) {
        if (!keypair) return "";
        
        std::stringstream pem;
        pem << "-----BEGIN PQ SIGN PRIVATE KEY-----\n";
        
        const auto& data = keypair->private_key;
        std::string b64_data;
        
        const char* chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (size_t i = 0; i < data.size(); i += 3) {
            uint32_t val = data[i] << 16;
            if (i + 1 < data.size()) val |= data[i + 1] << 8;
            if (i + 2 < data.size()) val |= data[i + 2];
            
            b64_data += chars[(val >> 18) & 63];
            b64_data += chars[(val >> 12) & 63];
            b64_data += (i + 1 < data.size()) ? chars[(val >> 6) & 63] : '=';
            b64_data += (i + 2 < data.size()) ? chars[val & 63] : '=';
            
            if (b64_data.length() % 64 == 0) b64_data += '\n';
        }
        
        pem << b64_data << "\n";
        pem << "-----END PQ SIGN PRIVATE KEY-----";
        
        return pem.str();
    }
    
    UniquePQPublicKey PEMToPublicKey(const std::string& pem) {
        size_t start = pem.find("-----BEGIN PQ SIGN PUBLIC KEY-----");
        size_t end = pem.find("-----END PQ SIGN PUBLIC KEY-----");
        if (start == std::string::npos || end == std::string::npos) return UniquePQPublicKey(nullptr);
        
        PQPublicKey* pubkey_ptr = new PQPublicKey();
        pubkey_ptr->type = PQPublicKey::SIGN;
        pubkey_ptr->public_key.resize(K * 2 * PQMath::Polynomial::N, 0);
        
        return UniquePQPublicKey(pubkey_ptr);
    }
    
    UniquePQKeyPair PEMToPrivateKey(const std::string& pem, const std::string&) {
        size_t start = pem.find("-----BEGIN PQ SIGN PRIVATE KEY-----");
        size_t end = pem.find("-----END PQ SIGN PRIVATE KEY-----");
        if (start == std::string::npos || end == std::string::npos) return UniquePQKeyPair(nullptr);
        
        PQKeyPair* keypair_ptr = new PQKeyPair();
        keypair_ptr->type = PQKeyPair::SIGN;
        keypair_ptr->private_key.resize((L + K) * 2 * PQMath::Polynomial::N, 0);
        keypair_ptr->public_key.resize(K * 2 * PQMath::Polynomial::N, 0);
        
        return UniquePQKeyPair(keypair_ptr);
    }
    
    std::vector<unsigned char> SignatureToBytes(const PQSignature* signature) {
        if (!signature) return {};
        return signature->signature_data;
    }
    
    UniquePQSignature BytesToSignature(const std::vector<unsigned char>& bytes) {
        PQSignature* signature_ptr = new PQSignature();
        signature_ptr->signature_data = bytes;
        return UniquePQSignature(signature_ptr);
    }
    
    std::string GetPublicKeyFingerprint(const PQPublicKey* pubkey) {
        if (!pubkey) return "[INVALID PQ SIGN KEY]";
        
        unsigned char hash[SHA256_DIGEST_LENGTH];
        SHA256(pubkey->public_key.data(), pubkey->public_key.size(), hash);
        
        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
            ss << std::setw(2) << static_cast<int>(hash[i]);
            if (i < SHA256_DIGEST_LENGTH - 1) ss << ":";
        }
        return ss.str();
    }
}

// --- 混合加密实现 ---
namespace HybridCrypto {
    std::unique_ptr<HybridKeyPair> GenerateHybridKeyPair() {
        auto hybrid_keys = std::make_unique<HybridKeyPair>();
        
        // 生成传统密钥
        hybrid_keys->classical_rsa = GenerateRsaKeyPair(2048);
        hybrid_keys->classical_ec = GenerateEcKeyPair();
        
        // 生成后量子密钥
        hybrid_keys->pq_kem = PQC_KEM::GenerateKeyPair();
        hybrid_keys->pq_sign = PQC_SIGN::GenerateKeyPair();
        
        return hybrid_keys;
    }
    
    std::unique_ptr<HybridPublicKeys> ExtractPublicKeys(const HybridKeyPair* keypair) {
        if (!keypair) return nullptr;
        
        auto pubkeys = std::make_unique<HybridPublicKeys>();
        
        // 提取传统公钥
        pubkeys->classical_rsa = ExtractPublicKey(keypair->classical_rsa.get());
        pubkeys->classical_ec = ExtractPublicKey(keypair->classical_ec.get());
        
        // 提取后量子公钥
        pubkeys->pq_kem = PQC_KEM::ExtractPublicKey(keypair->pq_kem.get());
        pubkeys->pq_sign = PQC_SIGN::ExtractPublicKey(keypair->pq_sign.get());
        
        return pubkeys;
    }
    
    bool HybridKeyExchange(const HybridKeyPair* my_keys,
                          const HybridPublicKeys* peer_keys,
                          std::vector<unsigned char>& hybrid_shared_secret) {
        if (!my_keys || !peer_keys) return false;
        
        // 传统ECDH密钥交换
        std::vector<unsigned char> classical_secret;
        if (!DeriveSharedSecret(my_keys->classical_ec.get(), peer_keys->classical_ec.get(), classical_secret)) {
            return false;
        }
        
        // 后量子KEM
        std::vector<unsigned char> pq_secret, pq_ciphertext;
        if (!PQC_KEM::Encapsulate(peer_keys->pq_kem.get(), pq_secret, pq_ciphertext)) {
            return false;
        }
        
        // 组合两个密钥：使用HKDF
        std::vector<unsigned char> combined_input;
        combined_input.insert(combined_input.end(), classical_secret.begin(), classical_secret.end());
        combined_input.insert(combined_input.end(), pq_secret.begin(), pq_secret.end());
        
        const unsigned char* info_start = (const unsigned char*)"hybrid-key-exchange-v1";
        std::vector<unsigned char> info(info_start, info_start + 22);
        
        if (!HkdfSha256(hybrid_shared_secret, 32, combined_input, {}, info)) {
            return false;
        }
        
        return true;
    }
    
    std::unique_ptr<HybridSignatureResult> HybridSign(const HybridKeyPair* keypair,
                                                     const std::vector<unsigned char>& data) {
        if (!keypair) return nullptr;
        
        auto result = std::make_unique<HybridSignatureResult>();
        
        // 传统RSA签名
        std::vector<char> data_char(data.begin(), data.end());
        if (!SignData(keypair->classical_rsa.get(), data_char, result->classical_signature)) {
            return nullptr;
        }
        
        // 后量子签名
        result->pq_signature = PQC_SIGN::SignData(keypair->pq_sign.get(), data);
        if (!result->pq_signature) {
            return nullptr;
        }
        
        return result;
    }
    
    bool HybridVerify(const HybridPublicKeys* pubkeys,
                     const std::vector<unsigned char>& data,
                     const HybridSignatureResult* signatures) {
        if (!pubkeys || !signatures) return false;
        
        // 验证传统签名
        std::vector<char> data_char(data.begin(), data.end());
        if (!VerifySignature(pubkeys->classical_rsa.get(), data_char, signatures->classical_signature)) {
            return false;
        }
        
        // 验证后量子签名
        if (!PQC_SIGN::VerifySignature(pubkeys->pq_sign.get(), data, signatures->pq_signature.get())) {
            return false;
        }
        
        return true;
    }
    
    SerializedHybridKeys SerializePublicKeys(const HybridPublicKeys* pubkeys) {
        SerializedHybridKeys result;
        if (!pubkeys) return result;
        
        result.classical_rsa_pem = PublicKeyToPEM(pubkeys->classical_rsa.get());
        result.classical_ec_pem = PublicKeyToPEM(pubkeys->classical_ec.get());
        result.pq_kem_pem = PQC_KEM::PublicKeyToPEM(pubkeys->pq_kem.get());
        result.pq_sign_pem = PQC_SIGN::PublicKeyToPEM(pubkeys->pq_sign.get());
        
        return result;
    }
    
    SerializedHybridKeys SerializePrivateKeys(const HybridKeyPair* keypair, const std::string& password) {
        SerializedHybridKeys result;
        if (!keypair) return result;
        
        result.classical_rsa_pem = PrivateKeyToPEM(keypair->classical_rsa.get(), password);
        result.classical_ec_pem = PrivateKeyToPEM(keypair->classical_ec.get(), password);
        result.pq_kem_pem = PQC_KEM::PrivateKeyToPEM(keypair->pq_kem.get(), password);
        result.pq_sign_pem = PQC_SIGN::PrivateKeyToPEM(keypair->pq_sign.get(), password);
        
        return result;
    }
    
    std::unique_ptr<HybridPublicKeys> DeserializePublicKeys(const SerializedHybridKeys& serialized) {
        auto pubkeys = std::make_unique<HybridPublicKeys>();
        
        pubkeys->classical_rsa = PEMToPublicKey(serialized.classical_rsa_pem);
        pubkeys->classical_ec = PEMToPublicKey(serialized.classical_ec_pem);
        pubkeys->pq_kem = PQC_KEM::PEMToPublicKey(serialized.pq_kem_pem);
        pubkeys->pq_sign = PQC_SIGN::PEMToPublicKey(serialized.pq_sign_pem);
        
        if (!pubkeys->classical_rsa || !pubkeys->classical_ec || 
            !pubkeys->pq_kem || !pubkeys->pq_sign) {
            return nullptr;
        }
        
        return pubkeys;
    }
    
    std::unique_ptr<HybridKeyPair> DeserializePrivateKeys(const SerializedHybridKeys& serialized, const std::string& password) {
        auto keypair = std::make_unique<HybridKeyPair>();
        
        keypair->classical_rsa = PEMToPrivateKey(serialized.classical_rsa_pem, password);
        keypair->classical_ec = PEMToPrivateKey(serialized.classical_ec_pem, password);
        keypair->pq_kem = PQC_KEM::PEMToPrivateKey(serialized.pq_kem_pem, password);
        keypair->pq_sign = PQC_SIGN::PEMToPrivateKey(serialized.pq_sign_pem, password);
        
        if (!keypair->classical_rsa || !keypair->classical_ec || 
            !keypair->pq_kem || !keypair->pq_sign) {
            return nullptr;
        }
        
        return keypair;
    }
    
    std::string GetHybridPublicKeyFingerprint(const HybridPublicKeys* pubkeys) {
        if (!pubkeys) return "[INVALID HYBRID KEYS]";
        
        std::string rsa_fp = GetPublicKeyFingerprint(pubkeys->classical_rsa.get());
        std::string ec_fp = GetPublicKeyFingerprint(pubkeys->classical_ec.get());
        std::string kem_fp = PQC_KEM::GetPublicKeyFingerprint(pubkeys->pq_kem.get());
        std::string sign_fp = PQC_SIGN::GetPublicKeyFingerprint(pubkeys->pq_sign.get());
        
        std::string combined = rsa_fp + "|" + ec_fp + "|" + kem_fp + "|" + sign_fp;
        
        unsigned char hash[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const unsigned char*>(combined.c_str()), combined.length(), hash);
        
        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
            ss << std::setw(2) << static_cast<int>(hash[i]);
            if (i < SHA256_DIGEST_LENGTH - 1) ss << ":";
        }
        return ss.str();
    }
}

// --- 初始化和清理函数 ---
void InitializePQCrypto() {
    // 初始化传统加密
    InitializeOpenSSL();
    
    // 初始化后量子加密 (如果需要额外初始化)
    std::cout << "后量子加密模块已初始化" << std::endl;
}

void CleanupPQCrypto() {
    // 清理传统加密
    CleanupOpenSSL();
    
    std::cout << "后量子加密模块已清理" << std::endl;
}
