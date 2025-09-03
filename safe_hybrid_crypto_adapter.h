// safe_hybrid_crypto_adapter.h - 安全的混合加密适配器
// 添加异常处理和安全检查
#pragma once

#include "crypto.h"
#include "pqcrypto.h"
#include <memory>
#include <string>
#include <vector>
#include <map>
#include <mutex>

// 安全的混合加密适配器类
class SafeHybridCryptoAdapter {
public:
    SafeHybridCryptoAdapter();
    ~SafeHybridCryptoAdapter();
    
    // 安全初始化 - 返回是否成功
    bool SafeInitialize();
    
    // 检查是否已正确初始化
    bool IsInitialized() const { return initialized_; }
    
    // --- 安全的混合密钥管理 ---
    bool TryGenerateHybridKeys();
    bool TryLoadHybridKeys(const std::string& key_path, const std::string& password);
    bool TrySaveHybridKeys(const std::string& key_path, const std::string& password);
    
    // 获取公钥PEM格式（用于网络传输）
    struct HybridPublicKeyPEMs {
        std::string classical_rsa_pem;
        std::string classical_ec_pem;
        std::string pq_kem_pem;
        std::string pq_sign_pem;
        std::string combined_fingerprint;
    };
    
    bool TryGetPublicKeyPEMs(HybridPublicKeyPEMs& result) const;
    
    // 从PEM格式设置对端公钥
    bool TrySetPeerPublicKeys(const std::string& username, const HybridPublicKeyPEMs& peer_keys);
    
    // --- 安全的混合密钥交换 ---
    bool TryPerformHybridKeyExchange(const std::string& peer_username,
                                   std::vector<unsigned char>& hybrid_shared_secret);
    
    // --- 安全的混合签名 ---
    struct HybridSignatureData {
        std::vector<unsigned char> classical_signature;
        std::vector<unsigned char> pq_signature;
    };
    
    bool TryHybridSignData(const std::vector<unsigned char>& data, HybridSignatureData& result);
    bool TryHybridVerifySignature(const std::string& peer_username,
                                const std::vector<unsigned char>& data,
                                const HybridSignatureData& signature);
    
    // 获取传统密钥（用于向后兼容）
    EVP_PKEY* GetClassicalRSAPublicKey() const;
    EVP_PKEY* GetClassicalECSessionKey() const;
    
    // 错误信息
    std::string GetLastError() const { return last_error_; }

private:
    bool initialized_;
    mutable std::string last_error_;
    mutable std::mutex error_mutex_;
    
    // --- 混合密钥存储 ---
    // 传统算法密钥
    UniquePKey rsa_keypair_;           // RSA 2048 密钥对
    UniquePKey ec_keypair_;            // X25519 ECDH 密钥对
    
    // 后量子算法密钥 - 使用liboqs定义的类型
    UniquePQKeyPair pq_kem_keypair_;    // Kyber-768 KEM 密钥对
    UniquePQKeyPair pq_sign_keypair_;   // Dilithium-3 签名密钥对
    
    // 对端公钥映射 (用户名 -> 公钥)
    struct PeerKeys {
        UniquePKey classical_rsa_pubkey;
        UniquePKey classical_ec_pubkey;
        UniquePQPublicKey pq_kem_pubkey;
        UniquePQPublicKey pq_sign_pubkey;
    };
    std::map<std::string, PeerKeys> peer_keys_;
    mutable std::mutex keys_mutex_;
    
    // 设置错误信息
    void SetError(const std::string& error) const;
    
    // 安全检查
    bool CheckInitialized(const std::string& operation) const;
    
    // 内部密钥生成函数
    bool GenerateClassicalKeys();
    bool GeneratePQKeys();
};
