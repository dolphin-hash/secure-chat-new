// pqcrypto.h - 后量子加密接口 (集成liboqs)
#pragma once

#include <vector>
#include <string>
#include <memory>
#include <cstdint>
#include "crypto.h"

// liboqs头文件
extern "C" {
#include <oqs/oqs.h>
}

// 前向声明
struct PQKeyPair;
struct PQPublicKey;
struct PQSignature;

// --- RAII 智能指针类型定义 ---
struct PQKeyPairDeleter {
    void operator()(PQKeyPair* keypair) const;
};
using UniquePQKeyPair = std::unique_ptr<PQKeyPair, PQKeyPairDeleter>;

struct PQPublicKeyDeleter {
    void operator()(PQPublicKey* pubkey) const;
};
using UniquePQPublicKey = std::unique_ptr<PQPublicKey, PQPublicKeyDeleter>;

struct PQSignatureDeleter {
    void operator()(PQSignature* sig) const;
};
using UniquePQSignature = std::unique_ptr<PQSignature, PQSignatureDeleter>;

// --- 后量子密钥封装机制 (KEM) - 使用真实Kyber-768算法 ---
namespace PQC_KEM {
    // 使用的算法名称
    const char* const ALGORITHM_NAME = OQS_KEM_alg_kyber_768;
    
    // 生成KEM密钥对
    UniquePQKeyPair GenerateKeyPair();
    
    // 提取公钥
    UniquePQPublicKey ExtractPublicKey(const PQKeyPair* keypair);
    
    // 封装：生成共享密钥和密文
    bool Encapsulate(const PQPublicKey* public_key, 
                    std::vector<unsigned char>& shared_secret,
                    std::vector<unsigned char>& ciphertext);
    
    // 解封：从密文恢复共享密钥
    bool Decapsulate(const PQKeyPair* keypair,
                    const std::vector<unsigned char>& ciphertext,
                    std::vector<unsigned char>& shared_secret);
    
    // 密钥序列化
    std::string PublicKeyToPEM(const PQPublicKey* pubkey);
    std::string PrivateKeyToPEM(const PQKeyPair* keypair, const std::string& password);
    UniquePQPublicKey PEMToPublicKey(const std::string& pem);
    UniquePQKeyPair PEMToPrivateKey(const std::string& pem, const std::string& password);
    
    // 获取公钥指纹
    std::string GetPublicKeyFingerprint(const PQPublicKey* pubkey);
    
    // 获取算法参数
    size_t GetPublicKeySize();
    size_t GetSecretKeySize();
    size_t GetCiphertextSize();
    size_t GetSharedSecretSize();
}

// --- 后量子数字签名 - 使用真实Dilithium-3算法 ---
namespace PQC_SIGN {
    // 使用的算法名称
    const char* const ALGORITHM_NAME = OQS_SIG_alg_dilithium_3;
    
    // 生成签名密钥对
    UniquePQKeyPair GenerateKeyPair();
    
    // 提取公钥
    UniquePQPublicKey ExtractPublicKey(const PQKeyPair* keypair);
    
    // 数字签名
    UniquePQSignature SignData(const PQKeyPair* keypair, 
                              const std::vector<unsigned char>& data);
    
    // 签名验证
    bool VerifySignature(const PQPublicKey* pubkey,
                        const std::vector<unsigned char>& data,
                        const PQSignature* signature);
    
    // 密钥序列化
    std::string PublicKeyToPEM(const PQPublicKey* pubkey);
    std::string PrivateKeyToPEM(const PQKeyPair* keypair, const std::string& password);
    UniquePQPublicKey PEMToPublicKey(const std::string& pem);
    UniquePQKeyPair PEMToPrivateKey(const std::string& pem, const std::string& password);
    
    // 签名序列化
    std::vector<unsigned char> SignatureToBytes(const PQSignature* signature);
    UniquePQSignature BytesToSignature(const std::vector<unsigned char>& bytes);
    
    // 获取公钥指纹
    std::string GetPublicKeyFingerprint(const PQPublicKey* pubkey);
    
    // 获取算法参数
    size_t GetPublicKeySize();
    size_t GetSecretKeySize();
    size_t GetSignatureSize();
}

// --- 混合加密接口 ---
namespace HybridCrypto {
    struct HybridKeyPair {
        UniquePKey classical_rsa;      // 传统RSA密钥对
        UniquePKey classical_ec;       // 传统EC密钥对
        UniquePQKeyPair pq_kem;        // 后量子KEM密钥对
        UniquePQKeyPair pq_sign;       // 后量子签名密钥对
    };
    
    struct HybridPublicKeys {
        UniquePKey classical_rsa;      // 传统RSA公钥
        UniquePKey classical_ec;       // 传统EC公钥
        UniquePQPublicKey pq_kem;      // 后量子KEM公钥
        UniquePQPublicKey pq_sign;     // 后量子签名公钥
    };
    
    // 生成混合密钥对
    std::unique_ptr<HybridKeyPair> GenerateHybridKeyPair();
    
    // 提取公钥组合
    std::unique_ptr<HybridPublicKeys> ExtractPublicKeys(const HybridKeyPair* keypair);
    
    // 混合密钥交换：结合ECDH和后量子KEM
    bool HybridKeyExchange(const HybridKeyPair* my_keys,
                          const HybridPublicKeys* peer_keys,
                          std::vector<unsigned char>& hybrid_shared_secret);
    
    // 混合签名：同时使用传统和后量子签名
    struct HybridSignatureResult {
        std::vector<unsigned char> classical_signature;
        UniquePQSignature pq_signature;
    };
    
    std::unique_ptr<HybridSignatureResult> HybridSign(const HybridKeyPair* keypair,
                                                     const std::vector<unsigned char>& data);
    
    // 混合签名验证：两种签名都必须有效
    bool HybridVerify(const HybridPublicKeys* pubkeys,
                     const std::vector<unsigned char>& data,
                     const HybridSignatureResult* signatures);
    
    // 密钥序列化
    struct SerializedHybridKeys {
        std::string classical_rsa_pem;
        std::string classical_ec_pem;
        std::string pq_kem_pem;
        std::string pq_sign_pem;
    };
    
    SerializedHybridKeys SerializePublicKeys(const HybridPublicKeys* pubkeys);
    SerializedHybridKeys SerializePrivateKeys(const HybridKeyPair* keypair, const std::string& password);
    
    std::unique_ptr<HybridPublicKeys> DeserializePublicKeys(const SerializedHybridKeys& serialized);
    std::unique_ptr<HybridKeyPair> DeserializePrivateKeys(const SerializedHybridKeys& serialized, const std::string& password);
    
    // 获取混合公钥指纹
    std::string GetHybridPublicKeyFingerprint(const HybridPublicKeys* pubkeys);
}

// --- 初始化和清理函数 ---
void InitializePQCrypto();
void CleanupPQCrypto();
