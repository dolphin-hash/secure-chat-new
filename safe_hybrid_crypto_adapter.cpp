// safe_hybrid_crypto_adapter.cpp - 安全的混合加密适配器实现
#include "safe_hybrid_crypto_adapter.h"
#include <iostream>
#include <exception>
#include <sstream>
#include <iomanip>

SafeHybridCryptoAdapter::SafeHybridCryptoAdapter() : initialized_(false) {
    // 构造函数不做任何可能失败的操作
}

SafeHybridCryptoAdapter::~SafeHybridCryptoAdapter() {
    try {
        if (initialized_) {
            // 安全清理后量子算法资源
            CleanupPQCrypto();
            
            // 重置密钥对
            rsa_keypair_.reset();
            ec_keypair_.reset();
            pq_kem_keypair_.reset();
            pq_sign_keypair_.reset();
            
            // 清理对端密钥
            std::lock_guard<std::mutex> lock(keys_mutex_);
            peer_keys_.clear();
        }
    } catch (...) {
        // 析构函数中不抛出异常
    }
}

bool SafeHybridCryptoAdapter::SafeInitialize() {
    try {
        // 1. 初始化后量子加密库
        InitializePQCrypto();
        // std::cout << "后量子加密库初始化成功" << std::endl;
        
        // 2. 生成传统算法密钥
        if (!GenerateClassicalKeys()) {
            SetError("传统算法密钥生成失败");
            return false;
        }
        // std::cout << "传统算法密钥生成成功" << std::endl;
        
        // 3. 生成后量子算法密钥
        if (!GeneratePQKeys()) {
            SetError("后量子算法密钥生成失败");
            return false;
        }
        // std::cout << "后量子算法密钥生成成功" << std::endl;
        
        // std::cout << "混合加密适配器安全初始化成功 - 已具备抗量子攻击能力！" << std::endl;
        initialized_ = true;
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("初始化失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("初始化失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TryGenerateHybridKeys() {
    if (!CheckInitialized("GenerateHybridKeys")) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        // 重新生成传统算法密钥
        if (!GenerateClassicalKeys()) {
            return false;
        }
        
        // 重新生成后量子算法密钥
        if (!GeneratePQKeys()) {
            return false;
        }
        
        // std::cout << "混合密钥重新生成成功" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("密钥生成失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("密钥生成失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TryLoadHybridKeys(const std::string& key_path, const std::string& password) {
    if (!CheckInitialized("LoadHybridKeys")) {
        return false;
    }
    
    try {
        SetError("混合密钥加载功能暂未实现，使用传统加密模式");
        return false;
        
    } catch (const std::exception& e) {
        SetError(std::string("密钥加载失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("密钥加载失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TrySaveHybridKeys(const std::string& key_path, const std::string& password) {
    if (!CheckInitialized("SaveHybridKeys")) {
        return false;
    }
    
    try {
        SetError("混合密钥保存功能暂未实现");
        return false;
        
    } catch (const std::exception& e) {
        SetError(std::string("密钥保存失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("密钥保存失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TryGetPublicKeyPEMs(HybridPublicKeyPEMs& result) const {
    if (!CheckInitialized("GetPublicKeyPEMs")) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        // 1. 获取RSA公钥PEM
        result.classical_rsa_pem = PublicKeyToPEM(rsa_keypair_.get());
        if (result.classical_rsa_pem.empty()) {
            SetError("获取RSA公钥PEM失败");
            return false;
        }
        
        // 2. 获取EC公钥PEM
        result.classical_ec_pem = PublicKeyToPEM(ec_keypair_.get());
        if (result.classical_ec_pem.empty()) {
            SetError("获取EC公钥PEM失败");
            return false;
        }
        
        // 3. 获取Kyber公钥PEM
        auto kem_pubkey = PQC_KEM::ExtractPublicKey(pq_kem_keypair_.get());
        if (!kem_pubkey) {
            SetError("提取Kyber公钥失败");
            return false;
        }
        result.pq_kem_pem = PQC_KEM::PublicKeyToPEM(kem_pubkey.get());
        if (result.pq_kem_pem.empty()) {
            SetError("获取Kyber公钥PEM失败");
            return false;
        }
        
        // 4. 获取Dilithium公钥PEM  
        auto sign_pubkey = PQC_SIGN::ExtractPublicKey(pq_sign_keypair_.get());
        if (!sign_pubkey) {
            SetError("提取Dilithium公钥失败");
            return false;
        }
        result.pq_sign_pem = PQC_SIGN::PublicKeyToPEM(sign_pubkey.get());
        if (result.pq_sign_pem.empty()) {
            SetError("获取Dilithium公钥PEM失败");
            return false;
        }
        
        // 5. 生成组合指纹
        std::ostringstream fingerprint;
        fingerprint << "RSA:" << std::hex << std::hash<std::string>{}(result.classical_rsa_pem) 
                   << "|EC:" << std::hash<std::string>{}(result.classical_ec_pem)
                   << "|KEM:" << std::hash<std::string>{}(result.pq_kem_pem)
                   << "|SIGN:" << std::hash<std::string>{}(result.pq_sign_pem);
        result.combined_fingerprint = fingerprint.str();
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("获取公钥失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("获取公钥失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TrySetPeerPublicKeys(const std::string& username, const HybridPublicKeyPEMs& peer_keys) {
    if (!CheckInitialized("SetPeerPublicKeys")) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        PeerKeys& keys = peer_keys_[username];
        
        // 1. 解析RSA公钥
        keys.classical_rsa_pubkey = PEMToPublicKey(peer_keys.classical_rsa_pem);
        if (!keys.classical_rsa_pubkey) {
            SetError("解析对端RSA公钥失败");
            return false;
        }
        
        // 2. 解析EC公钥
        keys.classical_ec_pubkey = PEMToPublicKey(peer_keys.classical_ec_pem);
        if (!keys.classical_ec_pubkey) {
            SetError("解析对端EC公钥失败");
            return false;
        }
        
        // 3. 解析Kyber公钥
        keys.pq_kem_pubkey = std::move(PQC_KEM::PEMToPublicKey(peer_keys.pq_kem_pem));
        if (!keys.pq_kem_pubkey) {
            SetError("解析对端Kyber公钥失败");
            return false;
        }
        
        // 4. 解析Dilithium公钥
        keys.pq_sign_pubkey = std::move(PQC_SIGN::PEMToPublicKey(peer_keys.pq_sign_pem));
        if (!keys.pq_sign_pubkey) {
            SetError("解析对端Dilithium公钥失败");
            return false;
        }
        
        // std::cout << "成功设置用户 " << username << " 的混合公钥" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("设置对端公钥失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("设置对端公钥失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TryPerformHybridKeyExchange(const std::string& peer_username,
                                                        std::vector<unsigned char>& hybrid_shared_secret) {
    if (!CheckInitialized("PerformHybridKeyExchange")) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        // 1. 查找对端公钥
        auto peer_it = peer_keys_.find(peer_username);
        if (peer_it == peer_keys_.end()) {
            SetError("未找到用户 " + peer_username + " 的公钥");
            return false;
        }
        const PeerKeys& peer_keys = peer_it->second;
        
        // 2. 执行传统ECDH密钥交换
        std::vector<unsigned char> classical_shared_secret;
        if (!DeriveSharedSecret(ec_keypair_.get(), peer_keys.classical_ec_pubkey.get(), classical_shared_secret)) {
            SetError("传统ECDH密钥交换失败");
            return false;
        }
        // std::cout << "传统ECDH密钥交换成功，共享密钥长度: " << classical_shared_secret.size() << " 字节" << std::endl;
        
        // 3. 执行后量子Kyber密钥封装
        std::vector<unsigned char> pq_shared_secret, pq_ciphertext;
        if (!PQC_KEM::Encapsulate(peer_keys.pq_kem_pubkey.get(), pq_shared_secret, pq_ciphertext)) {
            SetError("后量子Kyber密钥封装失败");
            return false;
        }
        // std::cout << "后量子Kyber密钥封装成功，共享密钥长度: " << pq_shared_secret.size() << " 字节" << std::endl;
        
        // 4. 使用HKDF混合两个共享密钥，生成最终的混合共享密钥
        std::vector<unsigned char> combined_input;
        combined_input.insert(combined_input.end(), classical_shared_secret.begin(), classical_shared_secret.end());
        combined_input.insert(combined_input.end(), pq_shared_secret.begin(), pq_shared_secret.end());
        
        std::string salt = "SecureChat-Hybrid-KDF-v1";
        std::string info = "HybridKeyExchange:" + peer_username;
        
        if (!HkdfSha256(hybrid_shared_secret,
                        32, // 输出32字节的混合密钥
                        combined_input, 
                        std::vector<unsigned char>(salt.begin(), salt.end()),
                        std::vector<unsigned char>(info.begin(), info.end()))) {
            SetError("混合密钥派生失败");
            return false;
        }
        
        // std::cout << "混合密钥交换成功！最终共享密钥长度: " << hybrid_shared_secret.size() << " 字节" << std::endl;
        // std::cout << "✅ 已具备量子攻击抗性 - 传统算法+" << PQC_KEM::ALGORITHM_NAME << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("混合密钥交换失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("混合密钥交换失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TryHybridSignData(const std::vector<unsigned char>& data, HybridSignatureData& result) {
    if (!CheckInitialized("HybridSignData")) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        // 1. 使用RSA私钥进行传统签名
        std::vector<char> char_data(data.begin(), data.end());
        if (!SignData(rsa_keypair_.get(), char_data, result.classical_signature)) {
            SetError("传统RSA签名失败");
            return false;
        }
        // std::cout << "传统RSA签名成功，签名长度: " << result.classical_signature.size() << " 字节" << std::endl;
        
        // 2. 使用Dilithium私钥进行后量子签名
        auto pq_signature = PQC_SIGN::SignData(pq_sign_keypair_.get(), data);
        if (!pq_signature) {
            SetError("后量子Dilithium签名失败");
            return false;
        }
        
        // 转换为字节向量
        result.pq_signature = PQC_SIGN::SignatureToBytes(pq_signature.get());
        if (result.pq_signature.empty()) {
            SetError("后量子签名序列化失败");
            return false;
        }
        // std::cout << "后量子Dilithium签名成功，签名长度: " << result.pq_signature.size() << " 字节" << std::endl;
        
        // std::cout << "混合签名完成 - 具备双重认证保护！" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("混合签名失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("混合签名失败: 未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::TryHybridVerifySignature(const std::string& peer_username,
                                                     const std::vector<unsigned char>& data,
                                                     const HybridSignatureData& signature) {
    if (!CheckInitialized("HybridVerifySignature")) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        // 1. 查找对端公钥
        auto peer_it = peer_keys_.find(peer_username);
        if (peer_it == peer_keys_.end()) {
            SetError("未找到用户 " + peer_username + " 的公钥");
            return false;
        }
        const PeerKeys& peer_keys = peer_it->second;
        
        // 2. 验证传统RSA签名
        std::vector<char> char_data(data.begin(), data.end());
        bool classical_valid = VerifySignature(peer_keys.classical_rsa_pubkey.get(), char_data, signature.classical_signature);
        if (!classical_valid) {
            SetError("传统RSA签名验证失败");
            return false;
        }
        // std::cout << "传统RSA签名验证成功" << std::endl;
        
        // 3. 验证后量子Dilithium签名
        auto pq_signature = PQC_SIGN::BytesToSignature(signature.pq_signature);
        if (!pq_signature) {
            SetError("后量子签名反序列化失败");
            return false;
        }
        
        bool pq_valid = PQC_SIGN::VerifySignature(peer_keys.pq_sign_pubkey.get(), data, pq_signature.get());
        if (!pq_valid) {
            SetError("后量子Dilithium签名验证失败");
            return false;
        }
        // std::cout << "后量子Dilithium签名验证成功" << std::endl;
        
        // std::cout << "✅ 混合签名验证成功 - 双重认证通过！" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("混合签名验证失败: ") + e.what());
        return false;
    } catch (...) {
        SetError("混合签名验证失败: 未知异常");
        return false;
    }
}

EVP_PKEY* SafeHybridCryptoAdapter::GetClassicalRSAPublicKey() const {
    if (!CheckInitialized("GetClassicalRSAPublicKey")) {
        return nullptr;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        // 返回RSA公钥（注意：这只是引用，调用者不应该释放）
        return rsa_keypair_.get();
        
    } catch (const std::exception& e) {
        SetError(std::string("获取传统RSA公钥失败: ") + e.what());
        return nullptr;
    } catch (...) {
        SetError("获取传统RSA公钥失败: 未知异常");
        return nullptr;
    }
}

EVP_PKEY* SafeHybridCryptoAdapter::GetClassicalECSessionKey() const {
    if (!CheckInitialized("GetClassicalECSessionKey")) {
        return nullptr;
    }
    
    try {
        std::lock_guard<std::mutex> lock(keys_mutex_);
        
        // 返回EC会话密钥（注意：这只是引用，调用者不应该释放）
        return ec_keypair_.get();
        
    } catch (const std::exception& e) {
        SetError(std::string("获取传统EC会话密钥失败: ") + e.what());
        return nullptr;
    } catch (...) {
        SetError("获取传统EC会话密钥失败: 未知异常");
        return nullptr;
    }
}

void SafeHybridCryptoAdapter::SetError(const std::string& error) const {
    std::lock_guard<std::mutex> lock(error_mutex_);
    last_error_ = error;
    std::cerr << "SafeHybridCryptoAdapter 错误: " << error << std::endl;
}

bool SafeHybridCryptoAdapter::CheckInitialized(const std::string& operation) const {
    if (!initialized_) {
        SetError(operation + ": 适配器未初始化");
        return false;
    }
    return true;
}

// ============================================================================
// 内部密钥生成函数实现
// ============================================================================

bool SafeHybridCryptoAdapter::GenerateClassicalKeys() {
    try {
        // 生成RSA 2048密钥对
        rsa_keypair_ = GenerateRsaKeyPair(2048);
        if (!rsa_keypair_) {
            SetError("RSA密钥对生成失败");
            return false;
        }
        
        // 生成X25519 ECDH密钥对
        ec_keypair_ = GenerateEcKeyPair();
        if (!ec_keypair_) {
            SetError("ECDH密钥对生成失败");
            return false;
        }
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("传统密钥生成异常: ") + e.what());
        return false;
    } catch (...) {
        SetError("传统密钥生成未知异常");
        return false;
    }
}

bool SafeHybridCryptoAdapter::GeneratePQKeys() {
    try {
        // 生成Kyber-768 KEM密钥对
        pq_kem_keypair_ = std::move(PQC_KEM::GenerateKeyPair());
        if (!pq_kem_keypair_) {
            SetError("Kyber-768密钥对生成失败");
            return false;
        }
        
        // 生成Dilithium-3签名密钥对
        pq_sign_keypair_ = std::move(PQC_SIGN::GenerateKeyPair());
        if (!pq_sign_keypair_) {
            SetError("Dilithium-3密钥对生成失败");
            return false;
        }
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("后量子密钥生成异常: ") + e.what());
        return false;
    } catch (...) {
        SetError("后量子密钥生成未知异常");
        return false;
    }
}
