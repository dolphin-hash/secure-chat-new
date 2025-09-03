// pqcrypto.cpp - 后量子加密实现 (集成liboqs)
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

// liboqs相关
extern "C" {
#include <oqs/oqs.h>
}

// --- 内部结构定义 (更新为支持liboqs) ---
struct PQKeyPair {
    std::vector<unsigned char> private_key;
    std::vector<unsigned char> public_key;
    enum Type { KEM, SIGN } type;
    std::string algorithm_name;  // 存储算法名称
    
    PQKeyPair(Type t, const std::string& alg) : type(t), algorithm_name(alg) {}
};

struct PQPublicKey {
    std::vector<unsigned char> public_key;
    enum Type { KEM, SIGN } type;
    std::string algorithm_name;  // 存储算法名称
    
    PQPublicKey(Type t, const std::string& alg) : type(t), algorithm_name(alg) {}
};

struct PQSignature {
    std::vector<unsigned char> signature_data;
    std::string algorithm_name;  // 存储算法名称
    
    PQSignature(const std::string& alg) : algorithm_name(alg) {}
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

// --- liboqs辅助函数 ---
namespace PQUtils {
    // 检查算法是否可用
    bool IsAlgorithmEnabled(const char* algorithm) {
        return OQS_KEM_alg_is_enabled(algorithm) || OQS_SIG_alg_is_enabled(algorithm);
    }
    
    // 安全清零内存
    void SecureClear(void* ptr, size_t size) {
        if (ptr && size > 0) {
            // 使用OQS的安全清零函数
            OQS_MEM_cleanse(ptr, size);
        }
    }
    
    // RAII包装器用于OQS对象
    template<typename T>
    struct OQSDeleter {
        void operator()(T* ptr) const {
            if (ptr) {
                if constexpr (std::is_same_v<T, OQS_KEM>) {
                    OQS_KEM_free(ptr);
                } else if constexpr (std::is_same_v<T, OQS_SIG>) {
                    OQS_SIG_free(ptr);
                }
            }
        }
    };
    
    using UniqueKEM = std::unique_ptr<OQS_KEM, OQSDeleter<OQS_KEM>>;
    using UniqueSIG = std::unique_ptr<OQS_SIG, OQSDeleter<OQS_SIG>>;
}

// --- 后量子KEM实现 (真实Kyber-768) ---
namespace PQC_KEM {
    
    size_t GetPublicKeySize() {
        auto kem = PQUtils::UniqueKEM(OQS_KEM_new(ALGORITHM_NAME));
        return kem ? kem->length_public_key : 0;
    }
    
    size_t GetSecretKeySize() {
        auto kem = PQUtils::UniqueKEM(OQS_KEM_new(ALGORITHM_NAME));
        return kem ? kem->length_secret_key : 0;
    }
    
    size_t GetCiphertextSize() {
        auto kem = PQUtils::UniqueKEM(OQS_KEM_new(ALGORITHM_NAME));
        return kem ? kem->length_ciphertext : 0;
    }
    
    size_t GetSharedSecretSize() {
        auto kem = PQUtils::UniqueKEM(OQS_KEM_new(ALGORITHM_NAME));
        return kem ? kem->length_shared_secret : 0;
    }
    
    UniquePQKeyPair GenerateKeyPair() {
        // 检查算法是否可用
        if (!PQUtils::IsAlgorithmEnabled(ALGORITHM_NAME)) {
            std::cerr << "Kyber-768算法不可用" << std::endl;
            return UniquePQKeyPair(nullptr);
        }
        
        auto kem = PQUtils::UniqueKEM(OQS_KEM_new(ALGORITHM_NAME));
        if (!kem) {
            std::cerr << "无法创建Kyber-768 KEM对象" << std::endl;
            return UniquePQKeyPair(nullptr);
        }
        
        auto keypair_ptr = new PQKeyPair(PQKeyPair::KEM, ALGORITHM_NAME);
        
        // 分配密钥存储空间
        keypair_ptr->public_key.resize(kem->length_public_key);
        keypair_ptr->private_key.resize(kem->length_secret_key);
        
        // 生成密钥对
        OQS_STATUS status = OQS_KEM_keypair(kem.get(), 
                                           keypair_ptr->public_key.data(),
                                           keypair_ptr->private_key.data());
        
        if (status != OQS_SUCCESS) {
            std::cerr << "Kyber-768密钥对生成失败" << std::endl;
            delete keypair_ptr;
            return UniquePQKeyPair(nullptr);
        }
        
        // std::cout << "Kyber-768密钥对生成成功: 公钥=" << kem->length_public_key 
        //           << "字节, 私钥=" << kem->length_secret_key << "字节" << std::endl;
        
        return UniquePQKeyPair(keypair_ptr);
    }
    
    UniquePQPublicKey ExtractPublicKey(const PQKeyPair* keypair) {
        if (!keypair || keypair->type != PQKeyPair::KEM) {
            return UniquePQPublicKey(nullptr);
        }
        
        auto pubkey_ptr = new PQPublicKey(PQPublicKey::KEM, keypair->algorithm_name);
        pubkey_ptr->public_key = keypair->public_key;
        
        return UniquePQPublicKey(pubkey_ptr);
    }
    
    bool Encapsulate(const PQPublicKey* public_key, 
                    std::vector<unsigned char>& shared_secret,
                    std::vector<unsigned char>& ciphertext) {
        if (!public_key || public_key->type != PQPublicKey::KEM) {
            return false;
        }
        
        auto kem = PQUtils::UniqueKEM(OQS_KEM_new(public_key->algorithm_name.c_str()));
        if (!kem) {
            std::cerr << "无法创建KEM对象进行封装" << std::endl;
            return false;
        }
        
        // 准备输出缓冲区
        shared_secret.resize(kem->length_shared_secret);
        ciphertext.resize(kem->length_ciphertext);
        
        // 执行Kyber封装
        OQS_STATUS status = OQS_KEM_encaps(kem.get(),
                                          ciphertext.data(),
                                          shared_secret.data(),
                                          public_key->public_key.data());
        
        if (status != OQS_SUCCESS) {
            std::cerr << "Kyber-768封装失败" << std::endl;
            shared_secret.clear();
            ciphertext.clear();
            return false;
        }
        
        // std::cout << "Kyber-768封装成功: 共享密钥=" << shared_secret.size() 
        //           << "字节, 密文=" << ciphertext.size() << "字节" << std::endl;
        
        return true;
    }
    
    bool Decapsulate(const PQKeyPair* keypair,
                    const std::vector<unsigned char>& ciphertext,
                    std::vector<unsigned char>& shared_secret) {
        if (!keypair || keypair->type != PQKeyPair::KEM) {
            return false;
        }
        
        auto kem = PQUtils::UniqueKEM(OQS_KEM_new(keypair->algorithm_name.c_str()));
        if (!kem) {
            std::cerr << "无法创建KEM对象进行解封" << std::endl;
            return false;
        }
        
        // 验证密文长度
        if (ciphertext.size() != kem->length_ciphertext) {
            std::cerr << "密文长度不正确: 期望=" << kem->length_ciphertext 
                      << ", 实际=" << ciphertext.size() << std::endl;
            return false;
        }
        
        // 准备输出缓冲区
        shared_secret.resize(kem->length_shared_secret);
        
        // 执行Kyber解封
        OQS_STATUS status = OQS_KEM_decaps(kem.get(),
                                          shared_secret.data(),
                                          ciphertext.data(),
                                          keypair->private_key.data());
        
        if (status != OQS_SUCCESS) {
            std::cerr << "Kyber-768解封失败" << std::endl;
            shared_secret.clear();
            return false;
        }
        
        // std::cout << "Kyber-768解封成功: 共享密钥=" << shared_secret.size() << "字节" << std::endl;
        
        return true;
    }
    
    std::string PublicKeyToPEM(const PQPublicKey* pubkey) {
        if (!pubkey) return "";
        
        // 简化实现：使用十六进制编码而非Base64
        std::stringstream pem;
        pem << "-----BEGIN PQ KEM PUBLIC KEY-----\n";
        pem << "Algorithm: " << pubkey->algorithm_name << "\n";
        
        const auto& data = pubkey->public_key;
        for (size_t i = 0; i < data.size(); ++i) {
            if (i % 32 == 0 && i > 0) pem << "\n";
            pem << std::hex << std::setfill('0') << std::setw(2) << (unsigned int)data[i];
        }
        
        pem << "\n-----END PQ KEM PUBLIC KEY-----";
        return pem.str();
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
    
    // 简化实现其他函数
    std::string PrivateKeyToPEM(const PQKeyPair* keypair, const std::string& /* password */) {
        return keypair ? "SIMPLIFIED_PRIVATE_KEY_PEM" : "";
    }
    
    UniquePQPublicKey PEMToPublicKey(const std::string& pem) {
        if (pem.empty()) {
            return UniquePQPublicKey(nullptr);
        }
        
        try {
            // 简化解析：从PEM中提取十六进制数据
            std::istringstream iss(pem);
            std::string line;
            std::string algorithm;
            std::vector<unsigned char> key_data;
            
            bool in_data_section = false;
            
            while (std::getline(iss, line)) {
                if (line.find("-----BEGIN PQ KEM PUBLIC KEY-----") != std::string::npos) {
                    in_data_section = true;
                    continue;
                }
                if (line.find("-----END PQ KEM PUBLIC KEY-----") != std::string::npos) {
                    break;
                }
                if (line.find("Algorithm:") != std::string::npos) {
                    algorithm = line.substr(line.find(":") + 2);
                    continue;
                }
                if (in_data_section && !line.empty() && line.find("Algorithm:") == std::string::npos) {
                    // 解析十六进制数据
                    for (size_t i = 0; i < line.length(); i += 2) {
                        if (i + 1 < line.length()) {
                            std::string hex_byte = line.substr(i, 2);
                            if (std::isxdigit(hex_byte[0]) && std::isxdigit(hex_byte[1])) {
                                unsigned char byte = static_cast<unsigned char>(std::stoi(hex_byte, nullptr, 16));
                                key_data.push_back(byte);
                            }
                        }
                    }
                }
            }
            
            if (algorithm.empty() || key_data.empty()) {
                return UniquePQPublicKey(nullptr);
            }
            
            // 创建公钥对象
            auto pubkey = std::make_unique<PQPublicKey>(PQPublicKey::KEM, algorithm);
            pubkey->public_key = key_data;
            
            return UniquePQPublicKey(pubkey.release());
            
        } catch (const std::exception&) {
            return UniquePQPublicKey(nullptr);
        }
    }
    
    UniquePQKeyPair PEMToPrivateKey(const std::string& pem, const std::string& /* password */) {
        return pem.empty() ? UniquePQKeyPair(nullptr) : UniquePQKeyPair(nullptr);
    }
}

// --- 后量子数字签名实现 (真实Dilithium-3) ---
namespace PQC_SIGN {
    
    size_t GetPublicKeySize() {
        auto sig = PQUtils::UniqueSIG(OQS_SIG_new(ALGORITHM_NAME));
        return sig ? sig->length_public_key : 0;
    }
    
    size_t GetSecretKeySize() {
        auto sig = PQUtils::UniqueSIG(OQS_SIG_new(ALGORITHM_NAME));
        return sig ? sig->length_secret_key : 0;
    }
    
    size_t GetSignatureSize() {
        auto sig = PQUtils::UniqueSIG(OQS_SIG_new(ALGORITHM_NAME));
        return sig ? sig->length_signature : 0;
    }
    
    UniquePQKeyPair GenerateKeyPair() {
        // 检查算法是否可用
        if (!PQUtils::IsAlgorithmEnabled(ALGORITHM_NAME)) {
            std::cerr << "Dilithium-3算法不可用" << std::endl;
            return UniquePQKeyPair(nullptr);
        }
        
        auto sig = PQUtils::UniqueSIG(OQS_SIG_new(ALGORITHM_NAME));
        if (!sig) {
            std::cerr << "无法创建Dilithium-3 SIG对象" << std::endl;
            return UniquePQKeyPair(nullptr);
        }
        
        auto keypair_ptr = new PQKeyPair(PQKeyPair::SIGN, ALGORITHM_NAME);
        
        // 分配密钥存储空间
        keypair_ptr->public_key.resize(sig->length_public_key);
        keypair_ptr->private_key.resize(sig->length_secret_key);
        
        // 生成密钥对
        OQS_STATUS status = OQS_SIG_keypair(sig.get(), 
                                           keypair_ptr->public_key.data(),
                                           keypair_ptr->private_key.data());
        
        if (status != OQS_SUCCESS) {
            std::cerr << "Dilithium-3密钥对生成失败" << std::endl;
            delete keypair_ptr;
            return UniquePQKeyPair(nullptr);
        }
        
        // std::cout << "Dilithium-3密钥对生成成功: 公钥=" << sig->length_public_key 
        //           << "字节, 私钥=" << sig->length_secret_key << "字节" << std::endl;
        
        return UniquePQKeyPair(keypair_ptr);
    }
    
    UniquePQPublicKey ExtractPublicKey(const PQKeyPair* keypair) {
        if (!keypair || keypair->type != PQKeyPair::SIGN) {
            return UniquePQPublicKey(nullptr);
        }
        
        auto pubkey_ptr = new PQPublicKey(PQPublicKey::SIGN, keypair->algorithm_name);
        pubkey_ptr->public_key = keypair->public_key;
        
        return UniquePQPublicKey(pubkey_ptr);
    }
    
    UniquePQSignature SignData(const PQKeyPair* keypair, 
                              const std::vector<unsigned char>& data) {
        if (!keypair || keypair->type != PQKeyPair::SIGN) {
            return UniquePQSignature(nullptr);
        }
        
        auto sig = PQUtils::UniqueSIG(OQS_SIG_new(keypair->algorithm_name.c_str()));
        if (!sig) {
            std::cerr << "无法创建SIG对象进行签名" << std::endl;
            return UniquePQSignature(nullptr);
        }
        
        auto signature_ptr = new PQSignature(keypair->algorithm_name);
        
        // 准备签名缓冲区
        signature_ptr->signature_data.resize(sig->length_signature);
        size_t signature_len = sig->length_signature;
        
        // 执行Dilithium签名
        OQS_STATUS status = OQS_SIG_sign(sig.get(),
                                        signature_ptr->signature_data.data(),
                                        &signature_len,
                                        data.data(),
                                        data.size(),
                                        keypair->private_key.data());
        
        if (status != OQS_SUCCESS) {
            std::cerr << "Dilithium-3签名失败" << std::endl;
            delete signature_ptr;
            return UniquePQSignature(nullptr);
        }
        
        // 调整签名大小
        signature_ptr->signature_data.resize(signature_len);
        
        // std::cout << "Dilithium-3签名成功: 签名长度=" << signature_len << "字节" << std::endl;
        
        return UniquePQSignature(signature_ptr);
    }
    
    bool VerifySignature(const PQPublicKey* pubkey,
                        const std::vector<unsigned char>& data,
                        const PQSignature* signature) {
        if (!pubkey || !signature || pubkey->type != PQPublicKey::SIGN) {
            return false;
        }
        
        auto sig = PQUtils::UniqueSIG(OQS_SIG_new(pubkey->algorithm_name.c_str()));
        if (!sig) {
            std::cerr << "无法创建SIG对象进行验证" << std::endl;
            return false;
        }
        
        // 执行Dilithium签名验证
        OQS_STATUS status = OQS_SIG_verify(sig.get(),
                                          data.data(),
                                          data.size(),
                                          signature->signature_data.data(),
                                          signature->signature_data.size(),
                                          pubkey->public_key.data());
        
        bool is_valid = (status == OQS_SUCCESS);
        
        // std::cout << "Dilithium-3签名验证: " << (is_valid ? "通过" : "失败") << std::endl;
        
        return is_valid;
    }
    
    std::string PublicKeyToPEM(const PQPublicKey* pubkey) {
        if (!pubkey) return "";
        
        // 简化实现：使用十六进制编码
        std::stringstream pem;
        pem << "-----BEGIN PQ SIGN PUBLIC KEY-----\n";
        pem << "Algorithm: " << pubkey->algorithm_name << "\n";
        
        const auto& data = pubkey->public_key;
        for (size_t i = 0; i < data.size(); ++i) {
            if (i % 32 == 0 && i > 0) pem << "\n";
            pem << std::hex << std::setfill('0') << std::setw(2) << (unsigned int)data[i];
        }
        
        pem << "\n-----END PQ SIGN PUBLIC KEY-----";
        return pem.str();
    }
    
    // 简化实现其他函数
    std::string PrivateKeyToPEM(const PQKeyPair* keypair, const std::string& /* password */) {
        return keypair ? "SIMPLIFIED_SIGN_PRIVATE_KEY_PEM" : "";
    }
    
    UniquePQPublicKey PEMToPublicKey(const std::string& pem) {
        if (pem.empty()) {
            return UniquePQPublicKey(nullptr);
        }
        
        try {
            // 简化解析：从PEM中提取十六进制数据（SIGN版本）
            std::istringstream iss(pem);
            std::string line;
            std::string algorithm;
            std::vector<unsigned char> key_data;
            
            bool in_data_section = false;
            
            while (std::getline(iss, line)) {
                if (line.find("-----BEGIN PQ SIGN PUBLIC KEY-----") != std::string::npos) {
                    in_data_section = true;
                    continue;
                }
                if (line.find("-----END PQ SIGN PUBLIC KEY-----") != std::string::npos) {
                    break;
                }
                if (line.find("Algorithm:") != std::string::npos) {
                    algorithm = line.substr(line.find(":") + 2);
                    continue;
                }
                if (in_data_section && !line.empty() && line.find("Algorithm:") == std::string::npos) {
                    // 解析十六进制数据
                    for (size_t i = 0; i < line.length(); i += 2) {
                        if (i + 1 < line.length()) {
                            std::string hex_byte = line.substr(i, 2);
                            if (std::isxdigit(hex_byte[0]) && std::isxdigit(hex_byte[1])) {
                                unsigned char byte = static_cast<unsigned char>(std::stoi(hex_byte, nullptr, 16));
                                key_data.push_back(byte);
                            }
                        }
                    }
                }
            }
            
            if (algorithm.empty() || key_data.empty()) {
                return UniquePQPublicKey(nullptr);
            }
            
            // 创建公钥对象
            auto pubkey = std::make_unique<PQPublicKey>(PQPublicKey::SIGN, algorithm);
            pubkey->public_key = key_data;
            
            return UniquePQPublicKey(pubkey.release());
            
        } catch (const std::exception&) {
            return UniquePQPublicKey(nullptr);
        }
    }
    
    UniquePQKeyPair PEMToPrivateKey(const std::string& pem, const std::string& /* password */) {
        return pem.empty() ? UniquePQKeyPair(nullptr) : UniquePQKeyPair(nullptr);
    }
    
    std::vector<unsigned char> SignatureToBytes(const PQSignature* signature) {
        if (!signature) return {};
        return signature->signature_data;
    }
    
    UniquePQSignature BytesToSignature(const std::vector<unsigned char>& bytes) {
        if (bytes.empty()) return UniquePQSignature(nullptr);
        auto signature_ptr = new PQSignature("unknown");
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
    // std::cout << "后量子加密模块已初始化" << std::endl;
}

void CleanupPQCrypto() {
    // 清理传统加密
    CleanupOpenSSL();
    
    // std::cout << "后量子加密模块已清理" << std::endl;
}
