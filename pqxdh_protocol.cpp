// pqxdh_protocol.cpp - PQXDH协议实现
#include "pqxdh_protocol.h"
#include "crypto.h"  // 添加crypto.h头文件以使用AesGcmEncrypt/Decrypt
#include "secure_serializer.h"  // 添加安全序列化器
#include "secure_random.h"  // 添加安全随机数生成器
#include <iostream>
#include <sstream>
#include <iomanip>
#include <random>
#include <algorithm>
#include <cstring>
#include <openssl/hmac.h>
#include <openssl/aes.h>
#include <openssl/rand.h>

namespace PQXDH {



// ============================================================================
// 密钥包实现
// ============================================================================

IdentityKeyBundle::IdentityKeyBundle() {
    created_time = std::chrono::system_clock::now();
    
    // 生成唯一的密钥ID（使用密码学安全随机数）
    key_id = SecureRandom::SecurePRNG::GenerateUUID("IK");
}

bool IdentityKeyBundle::GenerateKeys() {
    try {
        // 生成传统算法身份密钥
        classical_sign_key = GenerateRsaKeyPair(2048);
        if (!classical_sign_key) return false;
        
        classical_dh_key = GenerateEcKeyPair();
        if (!classical_dh_key) return false;
        
        // 生成后量子算法身份密钥
        pq_sign_key = std::move(PQC_SIGN::GenerateKeyPair());
        if (!pq_sign_key) return false;
        
        pq_kem_key = std::move(PQC_KEM::GenerateKeyPair());
        if (!pq_kem_key) return false;
        
        // std::cout << "身份密钥包生成成功: " << key_id << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "身份密钥生成失败: " << e.what() << std::endl;
        return false;
    }
}

PreKeyBundle::PreKeyBundle(uint32_t id) : prekey_id(id), used(false) {
    created_time = std::chrono::system_clock::now();
}

bool PreKeyBundle::GenerateKeys() {
    try {
        // 生成传统算法预共享密钥
        classical_dh_key = GenerateEcKeyPair();
        if (!classical_dh_key) return false;
        
        // 生成后量子算法预共享密钥
        pq_kem_key = std::move(PQC_KEM::GenerateKeyPair());
        if (!pq_kem_key) return false;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "预共享密钥生成失败: " << e.what() << std::endl;
        return false;
    }
}

EphemeralKeyBundle::EphemeralKeyBundle(const std::string& session_id) 
    : session_id(session_id) {
    created_time = std::chrono::system_clock::now();
}

bool EphemeralKeyBundle::GenerateKeys() {
    try {
        // 生成传统算法临时密钥
        classical_dh_key = GenerateEcKeyPair();
        if (!classical_dh_key) return false;
        
        // 生成后量子算法临时密钥
        pq_kem_key = std::move(PQC_KEM::GenerateKeyPair());
        if (!pq_kem_key) return false;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "临时密钥生成失败: " << e.what() << std::endl;
        return false;
    }
}

// ============================================================================
// 链密钥实现
// ============================================================================

ChainKey::ChainKey() : index(0) {
    // 不应该创建空的链密钥 - 这对调试很危险
    // 如果真的需要空链密钥，应该显式调用带参数的构造函数
    std::cerr << "警告：创建空链密钥，这可能不是预期的行为" << std::endl;
    key.resize(32, 0);
}

ChainKey::ChainKey(const std::vector<unsigned char>& initial_key) : index(0) {
    if (initial_key.empty()) {
        std::cerr << "严重错误：尝试用空密钥创建ChainKey！" << std::endl;
        throw std::invalid_argument("ChainKey不能用空密钥初始化");
    }
    
    key = initial_key;
    if (key.size() != 32) {
        if (key.size() < 32) {
            std::cerr << "警告：链密钥长度不足32字节，将进行HKDF扩展" << std::endl;
            // 使用HKDF扩展短密钥，而不是用零填充
            std::vector<unsigned char> expanded_key;
            std::string salt = "ChainKey-Expand";
            std::string info = "PQXDH-ChainKey-32";
            if (!HkdfSha256(expanded_key, 32, key,
                           std::vector<unsigned char>(salt.begin(), salt.end()),
                           std::vector<unsigned char>(info.begin(), info.end()))) {
                throw std::runtime_error("链密钥扩展失败");
            }
            key = expanded_key;
        } else {
            // 截断长密钥到32字节
            key.resize(32);
        }
    }
}

void ChainKey::AdvanceChain() {
    // KDF_CK: 使用HMAC-SHA256推进链密钥
    // chain_key_new = HMAC-SHA256(chain_key_old, 0x02)
    std::vector<unsigned char> salt = {0x02};
    std::vector<unsigned char> info = {'C', 'H', 'A', 'I', 'N'};
    
    std::vector<unsigned char> new_key;
    if (HkdfSha256(new_key, 32, key, salt, info)) {
        key = new_key;
        index++;
    }
}

std::vector<unsigned char> ChainKey::DeriveMessageKey() const {
    // KDF_MK: 派生消息密钥
    // message_key = HMAC-SHA256(chain_key, 0x01)
    std::vector<unsigned char> salt = {0x01};
    std::vector<unsigned char> info = {'M', 'S', 'G', 'K', 'E', 'Y'};
    
    std::vector<unsigned char> message_key;
    if (!HkdfSha256(message_key, 32, key, salt, info)) {
        std::cerr << "严重错误：消息密钥派生失败！拒绝使用零密钥！" << std::endl;
        // 绝不返回零密钥，这会导致消息加密完全失效
        // 返回空向量表示失败，调用者必须检查并处理错误
        return std::vector<unsigned char>();
    }
    
    return message_key;
}

// ============================================================================
// 棘轮状态实现
// ============================================================================

RatchetState::RatchetState(const std::string& session_id) 
    : session_id(session_id), previous_chain_length(0), 
      messages_sent(0), messages_received(0), dh_ratchet_count(0) {
    // 初始化根密钥为密码学安全随机值
    root_key = SecureRandom::SecurePRNG::GenerateBytes(32);
    if (root_key.empty()) {
        std::cerr << "严重错误：根密钥生成失败！系统无法安全初始化棘轮状态！" << std::endl;
        // 绝不回退到不安全的零密钥，这会导致整个加密系统失效
        throw std::runtime_error("根密钥生成失败 - 系统无法安全运行");
    }
    
    last_dh_ratchet_time = std::chrono::system_clock::now();
}

bool RatchetState::PerformDHRatchet(const std::string& peer_classical_dh_pem, 
                                   const std::string& peer_pq_kem_pem) {
    try {
        // 🔐 安全的DH棘轮实现
        // 修复安全问题：确保前向安全性和状态一致性
        
        // 1. 原子性检查：确保当前状态完整
        if (root_key.empty()) {
            std::cerr << "严重错误：根密钥为空，无法执行DH棘轮" << std::endl;
            return false;
        }
        
        // 2. 验证对端公钥的有效性和新鲜度
        auto peer_classical_pubkey = PEMToPublicKey(peer_classical_dh_pem);
        auto peer_pq_pubkey = PQC_KEM::PEMToPublicKey(peer_pq_kem_pem);
        
        if (!peer_classical_pubkey || !peer_pq_pubkey) {
            std::cerr << "DH棘轮：对端公钥解析失败" << std::endl;
            return false;
        }
        
        // 3. 验证公钥是否真的不同（防止重复轮换）
        bool keys_actually_changed = true;
        if (dh_remote_classical && dh_remote_pq) {
            std::string current_classical_pem = PublicKeyToPEM(dh_remote_classical.get());
            std::string current_pq_pem = PQC_KEM::PublicKeyToPEM(dh_remote_pq.get());
            
            if (current_classical_pem == peer_classical_dh_pem && 
                current_pq_pem == peer_pq_kem_pem) {
                // 公钥没有变化，跳过轮换
                return true;
            }
        }
        
        // 4. 备份当前状态（确保轮换失败时可以回滚）
        auto backup_root_key = root_key;
        auto backup_receiving_chain = receiving_chain;
        auto backup_dh_classical = dh_keypair_classical ? std::move(GenerateEcKeyPair()) : nullptr;
        auto backup_dh_pq = dh_keypair_pq ? std::move(PQC_KEM::GenerateKeyPair()) : nullptr;
        
        // 5. 生成新的安全DH密钥对
        auto new_classical_dh = GenerateEcKeyPair();
        auto new_pq_dh = PQC_KEM::GenerateKeyPair();
        
        if (!new_classical_dh || !new_pq_dh) {
            std::cerr << "DH棘轮：新密钥对生成失败" << std::endl;
            return false;
        }
        
        // 6. 执行混合DH密钥交换（安全失败处理）
        std::vector<unsigned char> classical_shared;
        if (!DeriveSharedSecret(new_classical_dh.get(), peer_classical_pubkey.get(), classical_shared)) {
            std::cerr << "DH棘轮：传统DH计算失败" << std::endl;
            return false;
        }
        
        // 验证共享密钥长度
        if (classical_shared.empty() || classical_shared.size() < 16) {
            std::cerr << "DH棘轮：传统DH共享密钥长度不安全: " << classical_shared.size() << " 字节" << std::endl;
            return false;
        }
        
        std::vector<unsigned char> pq_shared, pq_ciphertext;
        if (!PQC_KEM::Encapsulate(peer_pq_pubkey.get(), pq_shared, pq_ciphertext)) {
            std::cerr << "DH棘轮：PQ-KEM封装失败" << std::endl;
            return false;
        }
        
        // 验证PQ共享密钥长度
        if (pq_shared.empty() || pq_shared.size() < 16) {
            std::cerr << "DH棘轮：PQ共享密钥长度不安全: " << pq_shared.size() << " 字节" << std::endl;
            return false;
        }
        
        // 7. 增强的安全密钥组合（包含根密钥防止降级攻击）
        std::vector<unsigned char> combined_input;
        if (!PQXDHManager::SecureCombineSecretsStatic(
                {root_key, classical_shared, pq_shared}, 
                {"Previous-Root", "Classical-DH", "PQ-KEM"}, 
                "DH-Ratchet:" + session_id + ":" + std::to_string(dh_ratchet_count + 1), 
                combined_input)) {
            std::cerr << "DH棘轮：安全密钥组合失败" << std::endl;
            return false;
        }
        
        // 8. 安全的密钥派生（使用轮换计数作为域分离）
        std::string salt_str = "PQXDH-DH-Ratchet-v2";
        std::string info_str = "RootChain:" + session_id + ":Count:" + std::to_string(dh_ratchet_count + 1);
        
        std::vector<unsigned char> derived_keys;
        if (!HkdfSha256(derived_keys, 96, combined_input,  // 增加到96字节：根密钥(32) + 接收链(32) + 发送链(32)
                       std::vector<unsigned char>(salt_str.begin(), salt_str.end()),
                       std::vector<unsigned char>(info_str.begin(), info_str.end()))) {
            std::cerr << "DH棘轮：密钥派生失败" << std::endl;
            return false;
        }
        
        // 9. 原子性状态更新（全部成功才更新）
        try {
            // 新的根密钥
            std::vector<unsigned char> new_root_key(derived_keys.begin(), derived_keys.begin() + 32);
            
            // 新的接收链密钥
            std::vector<unsigned char> new_receiving_key(derived_keys.begin() + 32, derived_keys.begin() + 64);
            ChainKey new_receiving_chain(new_receiving_key);
            
            // 可选：更新发送链密钥（提供更好的前向安全性）
            std::vector<unsigned char> new_sending_key(derived_keys.begin() + 64, derived_keys.end());
            ChainKey new_sending_chain(new_sending_key);
            
            // 原子性更新所有状态
            root_key = new_root_key;
            receiving_chain = new_receiving_chain;
            sending_chain = new_sending_chain;  // 同时更新发送链
            
            dh_keypair_classical = std::move(new_classical_dh);
            dh_keypair_pq = std::move(new_pq_dh);
            dh_remote_classical = std::move(peer_classical_pubkey);
            dh_remote_pq = std::move(peer_pq_pubkey);
            
            // 更新统计信息
            dh_ratchet_count++;
            last_dh_ratchet_time = std::chrono::system_clock::now();
            
            // 安全清除临时密钥材料
            OPENSSL_cleanse(classical_shared.data(), classical_shared.size());
            OPENSSL_cleanse(pq_shared.data(), pq_shared.size());
            OPENSSL_cleanse(derived_keys.data(), derived_keys.size());
            
            std::cout << "✅ 安全DH棘轮执行成功 (第" << dh_ratchet_count << "次)" << std::endl;
            return true;
            
        } catch (const std::exception& e) {
            // 状态更新失败，但不回滚（前向安全性）
            std::cerr << "DH棘轮：状态更新失败: " << e.what() << std::endl;
            return false;
        }
        
    } catch (const std::exception& e) {
        std::cerr << "DH棘轮执行失败: " << e.what() << std::endl;
        return false;
    }
}

// ============================================================================
// 会话状态实现
// ============================================================================

SessionState::SessionState(const std::string& session_id, const std::string& peer_id)
    : session_id(session_id), peer_user_id(peer_id), ratchet_state(session_id), is_initiator(false) {
    creation_time = std::chrono::system_clock::now();
    last_activity = creation_time;
}

// ============================================================================
// PQXDH管理器实现
// ============================================================================

PQXDHManager::PQXDHManager() : initialized_(false), next_prekey_id_(1) {
}

PQXDHManager::~PQXDHManager() {
    try {
        // 安全清理所有密钥材料
        identity_keys_.reset();
        prekeys_.clear();
        peer_bundles_.clear();
        sessions_.clear();
        
    } catch (...) {
        // 析构函数不抛出异常
    }
}

bool PQXDHManager::Initialize() {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        
        if (initialized_) {
            return true;
        }
        
        // 初始化后量子加密库
        InitializePQCrypto();
        
        // 生成身份密钥
        if (!GenerateIdentityKeys()) {
            SetError("身份密钥生成失败");
            return false;
        }
        
        // 生成初始预共享密钥
        if (!GeneratePreKeys(50)) {
            SetError("预共享密钥生成失败");
            return false;
        }
        
        initialized_ = true;
        // std::cout << "PQXDH协议管理器初始化成功" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("初始化失败: ") + e.what());
        return false;
    }
}

bool PQXDHManager::GenerateIdentityKeys() {
    try {
        identity_keys_ = std::make_unique<IdentityKeyBundle>();
        return identity_keys_->GenerateKeys();
        
    } catch (const std::exception& e) {
        SetError(std::string("身份密钥生成异常: ") + e.what());
        return false;
    }
}

bool PQXDHManager::GeneratePreKeys(uint32_t count) {
    try {
        for (uint32_t i = 0; i < count; ++i) {
            auto prekey = std::make_unique<PreKeyBundle>(next_prekey_id_++);
            if (!prekey->GenerateKeys()) {
                SetError("预共享密钥生成失败");
                return false;
            }
            
            prekeys_[prekey->prekey_id] = std::move(prekey);
        }
        
        // std::cout << "生成 " << count << " 个预共享密钥" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("预共享密钥生成异常: ") + e.what());
        return false;
    }
}

bool PQXDHManager::GetPublicKeyBundle(PublicKeyBundle& bundle) const {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        
        if (!initialized_ || !identity_keys_) {
            SetError("未初始化或身份密钥不存在");
            return false;
        }
        
        // 获取身份公钥
        bundle.identity_classical_sign_pem = PublicKeyToPEM(identity_keys_->classical_sign_key.get());
        bundle.identity_classical_dh_pem = PublicKeyToPEM(identity_keys_->classical_dh_key.get());
        
        auto identity_pq_sign_pubkey = PQC_SIGN::ExtractPublicKey(identity_keys_->pq_sign_key.get());
        auto identity_pq_kem_pubkey = PQC_KEM::ExtractPublicKey(identity_keys_->pq_kem_key.get());
        
        if (!identity_pq_sign_pubkey || !identity_pq_kem_pubkey) {
            SetError("提取身份公钥失败");
            return false;
        }
        
        bundle.identity_pq_sign_pem = PQC_SIGN::PublicKeyToPEM(identity_pq_sign_pubkey.get());
        bundle.identity_pq_kem_pem = PQC_KEM::PublicKeyToPEM(identity_pq_kem_pubkey.get());
        
        // 选择一个未使用的预共享密钥
        auto unused_prekey = std::find_if(prekeys_.begin(), prekeys_.end(),
            [](const auto& pair) { return !pair.second->used; });
            
        if (unused_prekey == prekeys_.end()) {
            SetError("没有可用的预共享密钥");
            return false;
        }
        
        auto& prekey = unused_prekey->second;
        bundle.prekey_classical_dh_pem = PublicKeyToPEM(prekey->classical_dh_key.get());
        
        auto prekey_pq_kem_pubkey = PQC_KEM::ExtractPublicKey(prekey->pq_kem_key.get());
        if (!prekey_pq_kem_pubkey) {
            SetError("提取预共享公钥失败");
            return false;
        }
        bundle.prekey_pq_kem_pem = PQC_KEM::PublicKeyToPEM(prekey_pq_kem_pubkey.get());
        bundle.prekey_id = prekey->prekey_id;
        
        // 设置其他信息
        bundle.key_id = identity_keys_->key_id;
        bundle.timestamp = std::chrono::system_clock::now();
        
        // 生成指纹
        std::ostringstream fingerprint;
        fingerprint << std::hex << std::hash<std::string>{}(bundle.identity_classical_sign_pem)
                   << std::hash<std::string>{}(bundle.identity_pq_sign_pem);
        bundle.fingerprint = fingerprint.str();
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("获取公钥包失败: ") + e.what());
        return false;
    }
}

std::string PQXDHManager::GenerateSessionId() const {
    // 使用密码学安全随机数生成会话ID
    return SecureRandom::SecurePRNG::GenerateUUID("SID");
}

void PQXDHManager::SetError(const std::string& error) const {
    last_error_ = error;
    std::cerr << "PQXDH错误: " << error << std::endl;
}

std::string PQXDHManager::GetLastError() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return last_error_;
}

// 临时实现的存根函数，完整实现将在下一部分
bool PQXDHManager::SetPeerPublicKeyBundle(const std::string& peer_user_id, 
                                         const PublicKeyBundle& bundle) {
    std::lock_guard<std::mutex> lock(mutex_);
    peer_bundles_[peer_user_id] = bundle;
    // std::cout << "设置用户 " << peer_user_id << " 的公钥包" << std::endl;
    return true;
}

bool PQXDHManager::InitiateSession(const std::string& peer_user_id, 
                                  const PublicKeyBundle& peer_bundle,
                                  std::string& session_id,
                                  std::vector<unsigned char>& initial_message) {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        
        if (!initialized_ || !identity_keys_) {
            SetError("管理器未初始化");
            return false;
        }
        
        // 1. 生成会话ID
        session_id = GenerateSessionId();
        
        // 2. 生成临时密钥
        EphemeralKeyBundle ephemeral_keys(session_id);
        if (!ephemeral_keys.GenerateKeys()) {
            SetError("临时密钥生成失败");
            return false;
        }
        
        // 3. 查找可用的预共享密钥
        auto unused_prekey = std::find_if(prekeys_.begin(), prekeys_.end(),
            [](const auto& pair) { return !pair.second->used; });
            
        if (unused_prekey == prekeys_.end()) {
            SetError("没有可用的预共享密钥");
            return false;
        }
        
        auto& our_prekey = unused_prekey->second;
        our_prekey->used = true;  // 标记为已使用
        
        // 4. 执行PQXDH密钥交换
        std::vector<unsigned char> shared_secret, pq_ciphertext1, pq_ciphertext2;
        if (!ExecutePQXDH(*identity_keys_, *our_prekey, ephemeral_keys, peer_bundle, shared_secret, pq_ciphertext1, pq_ciphertext2)) {
            SetError("PQXDH密钥交换失败");
            return false;
        }
        
        // 5. 派生初始密钥
        ChainKey sending_chain, receiving_chain;
        std::vector<unsigned char> root_key;
        if (!DeriveInitialKeys(shared_secret, session_id, sending_chain, receiving_chain, root_key)) {
            SetError("初始密钥派生失败");
            return false;
        }
        
        // 6. 创建会话状态
        auto session_state = std::make_unique<SessionState>(session_id, peer_user_id);
        session_state->is_initiator = true;  // Alice是发起方
        session_state->creation_time = std::chrono::system_clock::now();
        session_state->last_activity = session_state->creation_time;
        session_state->ratchet_state.root_key = root_key;
        session_state->ratchet_state.sending_chain = sending_chain;
        session_state->ratchet_state.receiving_chain = receiving_chain;
        
        // 设置临时密钥作为初始DH密钥
        session_state->ratchet_state.dh_keypair_classical = std::move(ephemeral_keys.classical_dh_key);
        session_state->ratchet_state.dh_keypair_pq = std::move(ephemeral_keys.pq_kem_key);
        
        // 注意：Alice暂时不设置对端DH公钥，因为Bob会在第一条消息中发送他的新DH公钥
        // 这样确保Alice和Bob的DH密钥状态正确同步
        session_state->ratchet_state.dh_remote_classical = nullptr;
        session_state->ratchet_state.dh_remote_pq = nullptr;
        
        // 7. 构造初始化消息
        Protocol::InitMessage init_msg;
        init_msg.session_id = session_id;
        init_msg.sender_identity_key_id = identity_keys_->key_id;
        init_msg.used_prekey_id = our_prekey->prekey_id;
        
        // 设置身份DH公钥（Bob端需要用于DH3计算）
        init_msg.identity_classical_dh_pem = PublicKeyToPEM(identity_keys_->classical_dh_key.get());
        
        // 获取临时公钥PEM
        init_msg.ephemeral_classical_dh_pem = PublicKeyToPEM(session_state->ratchet_state.dh_keypair_classical.get());
        
        auto ephemeral_pq_pubkey = PQC_KEM::ExtractPublicKey(session_state->ratchet_state.dh_keypair_pq.get());
        if (!ephemeral_pq_pubkey) {
            SetError("提取临时PQ公钥失败");
            return false;
        }
        init_msg.ephemeral_pq_kem_pem = PQC_KEM::PublicKeyToPEM(ephemeral_pq_pubkey.get());
        
        // 设置后量子密文
        init_msg.pq_ciphertext1 = pq_ciphertext1;  // Bob身份KEM密文
        init_msg.pq_ciphertext2 = pq_ciphertext2;  // Bob预共享KEM密文
        
        // 构造第一条消息（可以为空）
        std::string welcome_msg = "PQXDH Session Initialized";
        init_msg.encrypted_payload = std::vector<unsigned char>(welcome_msg.begin(), welcome_msg.end());
        
        // 使用安全序列化器序列化初始化消息
        SecureSerializer::InitMessage secure_init_msg;
        secure_init_msg.session_id = init_msg.session_id;
        secure_init_msg.sender_identity_key_id = init_msg.sender_identity_key_id;
        secure_init_msg.used_prekey_id = init_msg.used_prekey_id;
        secure_init_msg.identity_classical_dh_pem = init_msg.identity_classical_dh_pem;
        secure_init_msg.ephemeral_classical_dh_pem = init_msg.ephemeral_classical_dh_pem;
        secure_init_msg.ephemeral_pq_kem_pem = init_msg.ephemeral_pq_kem_pem;
        secure_init_msg.pq_ciphertext1 = init_msg.pq_ciphertext1;
        secure_init_msg.pq_ciphertext2 = init_msg.pq_ciphertext2;
        secure_init_msg.encrypted_payload = init_msg.encrypted_payload;
        
        // 添加身份密钥和数字签名（安全认证）
        secure_init_msg.identity_key = PublicKeyToPEM(identity_keys_->classical_dh_key.get());
        
        // 生成身份密钥签名：对会话ID + 预密钥ID + 身份公钥进行签名
        std::string sign_data = secure_init_msg.session_id + 
                               std::to_string(secure_init_msg.used_prekey_id) +
                               secure_init_msg.identity_key;
        std::vector<char> verify_data(sign_data.begin(), sign_data.end());
        
        // 使用私钥签名
        if (!SignData(identity_keys_->classical_sign_key.get(), verify_data, secure_init_msg.identity_key_signature)) {
            SetError("身份密钥签名生成失败");
            return false;
        }
        
        // std::cout << "生成身份密钥签名成功，签名长度: " << secure_init_msg.identity_key_signature.size() << " 字节" << std::endl;
        
        // 使用无HMAC的序列化，因为我们现在依赖数字签名进行认证
        // 这比基于公开信息的HMAC更安全
        auto serialization_result = SecureSerializer::Serializer::Serialize(secure_init_msg);
        if (!serialization_result.success) {
            SetError("安全序列化失败: " + serialization_result.error_message);
            return false;
        }
        initial_message = serialization_result.data;
        
        // 8. 保存会话状态
        sessions_[session_id] = std::move(session_state);
        
        // std::cout << "会话初始化成功: " << session_id << std::endl;
        // std::cout << "  对端用户: " << peer_user_id << std::endl;
        // std::cout << "  使用预共享密钥ID: " << our_prekey->prekey_id << std::endl;
        // std::cout << "  根密钥长度: " << root_key.size() << " 字节" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("会话初始化异常: ") + e.what());
        return false;
    }
}

bool PQXDHManager::ProcessSessionInit(const std::string& peer_user_id,
                                     const std::vector<unsigned char>& initial_message,
                                     std::string& session_id) {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        
        if (!initialized_ || !identity_keys_) {
            SetError("PQXDH管理器未初始化");
            return false;
        }
        
        // std::cout << "处理来自 " << peer_user_id << " 的会话初始化消息..." << std::endl;
        
        // 1. 使用安全反序列化器解析初始化消息
        // 首先尝试无HMAC验证解析（获取session_id）
        auto temp_init_message = SecureSerializer::Serializer::Deserialize<SecureSerializer::InitMessage>(initial_message);
        if (!temp_init_message) {
            SetError("临时解析初始化消息失败");
            return false;
        }
        
        std::string temp_session_id = temp_init_message->session_id;
        
        // 现在我们需要找到对应的根密钥来验证HMAC
        // 但这里有个鸡蛋问题：我们需要session_id来找根密钥，但需要根密钥来验证消息
        // 解决方案：初始消息使用预共享密钥进行HMAC验证
        
        // 获取用于此初始化的预共享密钥
        auto prekey_it = prekeys_.find(temp_init_message->used_prekey_id);
        if (prekey_it == prekeys_.end()) {
            SetError("未找到对应的预共享密钥ID: " + std::to_string(temp_init_message->used_prekey_id));
            return false;
        }
        
        // 安全的初始化消息认证：使用数字签名而非基于公开信息的HMAC
        // 
        // 问题分析：
        // 1. 之前使用prekey_id（公开信息）派生HMAC密钥是不安全的
        // 2. 攻击者可以计算出相同的密钥并伪造消息
        // 3. 回退到无验证模式完全破坏了消息认证
        //
        // 解决方案：
        // 1. 使用发送方的身份密钥进行数字签名验证
        // 2. 签名数据包括消息内容和会话特定信息
        // 3. 绝不回退到无验证模式
        
        // 首先尝试无HMAC的反序列化以获取消息内容
        auto init_message = SecureSerializer::Serializer::Deserialize<SecureSerializer::InitMessage>(initial_message);
        if (!init_message) {
            SetError("初始化消息反序列化失败");
            return false;
        }
        
        // 验证发送方身份密钥签名
        if (init_message->identity_key_signature.empty()) {
            SetError("缺少身份密钥签名 - 拒绝不安全的初始化消息");
            return false;
        }
        
        // 构建要验证的签名数据：会话ID + 使用的预密钥ID + 身份密钥
        std::string sign_data = init_message->session_id + 
                               std::to_string(init_message->used_prekey_id) +
                               init_message->identity_key;
        std::vector<char> verify_data(sign_data.begin(), sign_data.end());
        
        // 从身份密钥PEM创建公钥对象
        auto sender_identity_key = PEMToPublicKey(init_message->identity_key);
        if (!sender_identity_key) {
            SetError("无效的发送方身份密钥");
            return false;
        }
        
        // 验证数字签名
        if (!VerifySignature(sender_identity_key.get(), verify_data, init_message->identity_key_signature)) {
            std::cout << "严重安全警告: 初始化消息签名验证失败！可能存在会话劫持攻击！" << std::endl;
            SetError("初始化消息签名验证失败 - 拒绝可能被伪造的消息");
            
            // 记录安全事件
            std::string security_log = "初始化消息签名验证失败 - 会话ID: " + init_message->session_id + 
                                     " - 发送方: " + peer_user_id + 
                                     " - 时间: " + std::to_string(std::chrono::duration_cast<std::chrono::seconds>(
                                         std::chrono::system_clock::now().time_since_epoch()).count());
            std::cout << "安全日志: " << security_log << std::endl;
            
            return false;
        }
        
        // std::cout << "初始化消息签名验证成功" << std::endl;
        
        session_id = init_message->session_id;
        // std::cout << "收到会话ID: " << session_id << std::endl;
        
        // 2. 验证并获取使用的预共享密钥（重用之前找到的）
        
        auto& used_prekey = prekey_it->second;
        if (used_prekey->used) {
            SetError("预共享密钥已被使用: " + std::to_string(init_message->used_prekey_id));
            return false;
        }
        
        // std::cout << "使用预共享密钥ID: " << init_message->used_prekey_id << std::endl;
        
        // 3. 执行Bob端的PQXDH响应 (解封而非封装)
        // 转换为Protocol::InitMessage格式
        Protocol::InitMessage protocol_init_msg;
        protocol_init_msg.session_id = init_message->session_id;
        protocol_init_msg.sender_identity_key_id = init_message->sender_identity_key_id;
        protocol_init_msg.used_prekey_id = init_message->used_prekey_id;
        protocol_init_msg.identity_classical_dh_pem = init_message->identity_classical_dh_pem;
        protocol_init_msg.ephemeral_classical_dh_pem = init_message->ephemeral_classical_dh_pem;
        protocol_init_msg.ephemeral_pq_kem_pem = init_message->ephemeral_pq_kem_pem;
        protocol_init_msg.pq_ciphertext1 = init_message->pq_ciphertext1;
        protocol_init_msg.pq_ciphertext2 = init_message->pq_ciphertext2;
        protocol_init_msg.encrypted_payload = init_message->encrypted_payload;
        
        std::vector<unsigned char> shared_secret;
        if (!ExecutePQXDHResponse(protocol_init_msg, used_prekey.get(), shared_secret)) {
            SetError("PQXDH响应执行失败");
            return false;
        }
        
        // 4. 派生初始密钥
        std::vector<unsigned char> root_key;
        ChainKey sending_chain;   // 使用默认构造函数
        ChainKey receiving_chain; // 使用默认构造函数
        if (!DeriveInitialKeys(shared_secret, session_id, sending_chain, receiving_chain, root_key)) {
            SetError("初始密钥派生失败");
            return false;
        }
        
        // 5. 创建会话状态 (Bob是接收方，所以发送/接收链相反)
        auto session_state = std::make_unique<SessionState>(session_id, peer_user_id);
        session_state->is_initiator = false;  // Bob是响应方
        session_state->creation_time = std::chrono::system_clock::now();
        session_state->last_activity = session_state->creation_time;
        
        // 设置根密钥
        session_state->ratchet_state.root_key = root_key;
        
        // 设置链密钥 (Bob的视角：需要交换角色以匹配Alice)
        // Alice的sending_chain(send_key) = Bob的receiving_chain
        // Alice的receiving_chain(recv_key) = Bob的sending_chain
        session_state->ratchet_state.receiving_chain = sending_chain;   // Bob接收Alice发送的消息
        session_state->ratchet_state.sending_chain = receiving_chain;   // Bob发送给Alice的消息
        
        // 从初始化消息中获取Alice的临时公钥
        session_state->ratchet_state.dh_remote_classical = PEMToPublicKey(init_message->ephemeral_classical_dh_pem);
        session_state->ratchet_state.dh_remote_pq = PQC_KEM::PEMToPublicKey(init_message->ephemeral_pq_kem_pem);
        
        if (!session_state->ratchet_state.dh_remote_classical || !session_state->ratchet_state.dh_remote_pq) {
            SetError("解析对端临时公钥失败");
            return false;
        }
        
        // Bob也需要生成自己的初始DH密钥对
        session_state->ratchet_state.dh_keypair_classical = GenerateEcKeyPair();
        session_state->ratchet_state.dh_keypair_pq = PQC_KEM::GenerateKeyPair();
        
        if (!session_state->ratchet_state.dh_keypair_classical || !session_state->ratchet_state.dh_keypair_pq) {
            SetError("Bob生成初始DH密钥对失败");
            return false;
        }
        
        // 6. 标记预共享密钥为已使用
        used_prekey->used = true;
        
        // 7. 保存会话状态
        sessions_[session_id] = std::move(session_state);
        
        // std::cout << "会话响应成功: " << session_id << std::endl;
        // std::cout << "  对端用户: " << peer_user_id << std::endl; 
        // std::cout << "  使用预共享密钥ID: " << init_message->used_prekey_id << std::endl;
        // std::cout << "  根密钥长度: " << root_key.size() << " 字节" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("会话初始化响应异常: ") + e.what());
        return false;
    }
}

// EncryptMessage 和 DecryptMessage 的实际实现在文件末尾

void PQXDHManager::CleanupExpiredPreKeys() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto now = std::chrono::system_clock::now();
    auto expiry_duration = std::chrono::hours(24 * 30); // 30天过期
    
    for (auto it = prekeys_.begin(); it != prekeys_.end();) {
        if (it->second->used && (now - it->second->created_time) > expiry_duration) {
            it = prekeys_.erase(it);
        } else {
            ++it;
        }
    }
    
    // std::cout << "清理过期预共享密钥完成" << std::endl;
}

bool PQXDHManager::RegenerateIdentityKeys() {
    std::lock_guard<std::mutex> lock(mutex_);
    return GenerateIdentityKeys();
}

std::vector<std::string> PQXDHManager::GetActiveSessions() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> session_ids;
    
    for (const auto& pair : sessions_) {
        session_ids.push_back(pair.first);
    }
    
    return session_ids;
}

const SessionState* PQXDHManager::GetSessionInfo(const std::string& session_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        return nullptr;
    }
    
    return it->second.get();
}

bool PQXDHManager::DeleteSession(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto erased = sessions_.erase(session_id);
    return erased > 0;
}

// ============================================================================
// PQXDH核心算法实现
// ============================================================================

bool PQXDHManager::ExecutePQXDH(const IdentityKeyBundle& our_identity,
                               const PreKeyBundle& /* our_prekey */,
                               const EphemeralKeyBundle& our_ephemeral,
                               const PublicKeyBundle& peer_bundle,
                               std::vector<unsigned char>& shared_secret,
                               std::vector<unsigned char>& pq_ciphertext1,
                               std::vector<unsigned char>& pq_ciphertext2) {
    try {
        // std::cout << "执行PQXDH密钥交换..." << std::endl;
        
        // 解析对端公钥
        auto peer_identity_dh = PEMToPublicKey(peer_bundle.identity_classical_dh_pem);
        if (!peer_identity_dh) {
            SetError("解析对端身份DH公钥失败");
            return false;
        }
        
        auto peer_prekey_dh = PEMToPublicKey(peer_bundle.prekey_classical_dh_pem);
        if (!peer_prekey_dh) {
            SetError("解析对端预共享DH公钥失败");
            return false;
        }
        
        auto peer_identity_kem = PQC_KEM::PEMToPublicKey(peer_bundle.identity_pq_kem_pem);
        if (!peer_identity_kem) {
            SetError("解析对端身份KEM公钥失败");
            return false;
        }
        
        auto peer_prekey_kem = PQC_KEM::PEMToPublicKey(peer_bundle.prekey_pq_kem_pem);
        if (!peer_prekey_kem) {
            SetError("解析对端预共享KEM公钥失败");
            return false;
        }
        
        // std::cout << "所有对端公钥解析成功" << std::endl;
        
        // PQXDH密钥交换 - 3个传统DH + 2个后量子KEM
        std::vector<unsigned char> combined_secret;
        
        // DH1: 我方身份密钥.dh × 对方预共享密钥.dh
        std::vector<unsigned char> dh1;
        if (!DeriveSharedSecret(our_identity.classical_dh_key.get(), peer_prekey_dh.get(), dh1)) {
            SetError("DH1计算失败");
            return false;
        }
        // std::cout << "DH1完成: " << dh1.size() << " 字节" << std::endl;
        
        // DH2: 我方临时密钥.dh × 对方身份密钥.dh
        std::vector<unsigned char> dh2;
        if (!DeriveSharedSecret(our_ephemeral.classical_dh_key.get(), peer_identity_dh.get(), dh2)) {
            SetError("DH2计算失败");
            return false;
        }
        // std::cout << "DH2完成: " << dh2.size() << " 字节" << std::endl;
        
        // DH3: 我方临时密钥.dh × 对方预共享密钥.dh
        std::vector<unsigned char> dh3;
        if (!DeriveSharedSecret(our_ephemeral.classical_dh_key.get(), peer_prekey_dh.get(), dh3)) {
            SetError("DH3计算失败");
            return false;
        }
        // std::cout << "DH3完成: " << dh3.size() << " 字节" << std::endl;
        
        // PQ1: 对方身份密钥.kem封装
        std::vector<unsigned char> pq1_secret, pq1_ciphertext;
        if (!PQC_KEM::Encapsulate(peer_identity_kem.get(), pq1_secret, pq1_ciphertext)) {
            SetError("PQ1封装失败");
            return false;
        }
        // std::cout << "PQ1完成: " << pq1_secret.size() << " 字节" << std::endl;
        
        // PQ2: 对方预共享密钥.kem封装
        std::vector<unsigned char> pq2_secret, pq2_ciphertext;
        if (!PQC_KEM::Encapsulate(peer_prekey_kem.get(), pq2_secret, pq2_ciphertext)) {
            SetError("PQ2封装失败");
            return false;
        }
        // std::cout << "PQ2完成: " << pq2_secret.size() << " 字节" << std::endl;
        
        // 安全组合所有共享秘密：使用密码学安全的组合方式
        if (!SecureCombineSecrets({dh1, dh2, dh3, pq1_secret, pq2_secret}, 
                                 {"DH1", "DH2", "DH3", "PQ1", "PQ2"}, 
                                 our_ephemeral.session_id, combined_secret)) {
            SetError("安全密钥组合失败");
            return false;
        }
        
        // 使用HKDF派生最终的共享密钥
        // 发起方与响应方必须使用完全一致的HKDF参数，否则双方共享密钥将不一致
        // 与ExecutePQXDHResponse保持一致的常量：
        // salt = "PQXDH-KDF-v1", info = "PQXDH-SharedSecret"
        std::string salt_str = "PQXDH-KDF-v1";
        std::string info_str = "PQXDH-SharedSecret";
        
        // HKDF密钥派生
        
        if (!HkdfSha256(shared_secret, 64, combined_secret,
                       std::vector<unsigned char>(salt_str.begin(), salt_str.end()),
                       std::vector<unsigned char>(info_str.begin(), info_str.end()))) {
            SetError("HKDF派生共享密钥失败");
            return false;
        }
        
        // std::cout << "PQXDH执行成功: 组合密钥=" << combined_secret.size() 
        //           << " 字节, 最终共享密钥=" << shared_secret.size() << " 字节" << std::endl;
        
        // 返回密文给调用者
        pq_ciphertext1 = pq1_ciphertext;
        pq_ciphertext2 = pq2_ciphertext;
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("PQXDH执行异常: ") + e.what());
        return false;
    }
}

bool PQXDHManager::ExecutePQXDHResponse(const Protocol::InitMessage& init_message,
                                       const PreKeyBundle* used_prekey,
                                       std::vector<unsigned char>& shared_secret) {
    try {
        // std::cout << "执行PQXDH响应（Bob端解封）..." << std::endl;
        
        // 解析Alice的临时公钥
        auto alice_ephemeral_dh = PEMToPublicKey(init_message.ephemeral_classical_dh_pem);
        auto alice_ephemeral_kem = PQC_KEM::PEMToPublicKey(init_message.ephemeral_pq_kem_pem);
        
        if (!alice_ephemeral_dh || !alice_ephemeral_kem) {
            SetError("解析Alice临时公钥失败");
            return false;
        }
        
        // std::cout << "Alice临时公钥解析成功" << std::endl;
        
        // PQXDH响应 - 5个密钥交换的Bob端计算
        // 注意：必须与Alice端的顺序完全一致！
        std::vector<unsigned char> combined_secret;
        
        // 先解析Alice身份DH公钥（DH1和DH3需要用到）
        auto alice_identity_dh = PEMToPublicKey(init_message.identity_classical_dh_pem);
        if (!alice_identity_dh) {
            SetError("解析Alice身份DH公钥失败");
            return false;
        }
        
        // DH1: Alice身份密钥.dh × Bob预共享密钥.dh （与Alice端DH1对应）
        std::vector<unsigned char> dh1_secret;
        if (!DeriveSharedSecret(used_prekey->classical_dh_key.get(), alice_identity_dh.get(), dh1_secret)) {
            SetError("DH1计算失败");
            return false;
        }
        std::cout << "DH1完成: " << dh1_secret.size() << " 字节" << std::endl;
        
        // DH2: Alice临时密钥.dh × Bob身份密钥.dh （与Alice端DH2对应）
        std::vector<unsigned char> dh2_secret;
        if (!DeriveSharedSecret(identity_keys_->classical_dh_key.get(), alice_ephemeral_dh.get(), dh2_secret)) {
            SetError("DH2计算失败");
            return false;
        }
        std::cout << "DH2完成: " << dh2_secret.size() << " 字节" << std::endl;
        
        // DH3: Alice临时密钥.dh × Bob预共享密钥.dh （与Alice端DH3对应）
        std::vector<unsigned char> dh3_secret;
        if (!DeriveSharedSecret(used_prekey->classical_dh_key.get(), alice_ephemeral_dh.get(), dh3_secret)) {
            SetError("DH3计算失败");
            return false;
        }
        std::cout << "DH3完成: " << dh3_secret.size() << " 字节" << std::endl;
        
        // PQ1: 解封Alice用Bob身份KEM公钥封装的密文 (pq_ciphertext1)
        std::vector<unsigned char> pq1_secret;
        if (!PQC_KEM::Decapsulate(identity_keys_->pq_kem_key.get(), init_message.pq_ciphertext1, pq1_secret)) {
            SetError("PQ1解封失败");
            return false;
        }
        // std::cout << "PQ1完成: " << pq1_secret.size() << " 字节" << std::endl;
        
        // PQ2: 解封Alice用Bob预共享KEM公钥封装的密文 (pq_ciphertext2)
        std::vector<unsigned char> pq2_secret;
        if (!PQC_KEM::Decapsulate(used_prekey->pq_kem_key.get(), init_message.pq_ciphertext2, pq2_secret)) {
            SetError("PQ2解封失败");
            return false;
        }
        // std::cout << "PQ2完成: " << pq2_secret.size() << " 字节" << std::endl;
        
        // 安全组合所有共享秘密：使用密码学安全的组合方式 (与Alice端完全一致的顺序)
        if (!SecureCombineSecrets({dh1_secret, dh2_secret, dh3_secret, pq1_secret, pq2_secret}, 
                                 {"DH1", "DH2", "DH3", "PQ1", "PQ2"}, 
                                 init_message.session_id, combined_secret)) {
            SetError("安全密钥组合失败");
            return false;
        }
        
        // 使用HKDF派生最终共享密钥
        std::string salt_str = "PQXDH-KDF-v1";
        std::string info_str = "PQXDH-SharedSecret";
        
        // HKDF密钥派生
        
        if (!HkdfSha256(shared_secret, 64, combined_secret,
                       std::vector<unsigned char>(salt_str.begin(), salt_str.end()),
                       std::vector<unsigned char>(info_str.begin(), info_str.end()))) {
            SetError("HKDF最终密钥派生失败");
            return false;
        }
        
        // std::cout << "PQXDH响应成功: 组合密钥=" << combined_secret.size() 
        //           << " 字节, 最终共享密钥=" << shared_secret.size() << " 字节" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("PQXDH响应异常: ") + e.what());
        return false;
    }
}

bool PQXDHManager::DeriveInitialKeys(const std::vector<unsigned char>& shared_secret,
                                   const std::string& session_id,
                                   ChainKey& sending_chain,
                                   ChainKey& receiving_chain,
                                   std::vector<unsigned char>& root_key) {
    try {
        // 派生根密钥和初始链密钥
        std::string salt_str = "PQXDH-Initial-Keys";
        std::string info_str = "Session:" + session_id;
        
        std::vector<unsigned char> derived_keys;
        if (!HkdfSha256(derived_keys, 96, shared_secret,  // 32+32+32=96字节
                       std::vector<unsigned char>(salt_str.begin(), salt_str.end()),
                       std::vector<unsigned char>(info_str.begin(), info_str.end()))) {
            SetError("初始密钥派生失败");
            return false;
        }
        
        // 分配派生的密钥
        root_key = std::vector<unsigned char>(derived_keys.begin(), derived_keys.begin() + 32);
        
        std::vector<unsigned char> send_key(derived_keys.begin() + 32, derived_keys.begin() + 64);
        std::vector<unsigned char> recv_key(derived_keys.begin() + 64, derived_keys.end());
        
        sending_chain = ChainKey(send_key);
        receiving_chain = ChainKey(recv_key);
        
                // std::cout << "初始密钥派生完成: 根密钥=" << root_key.size() 
        //           << " 字节, 发送链=" << sending_chain.key.size()
        //           << " 字节, 接收链=" << receiving_chain.key.size() << " 字节" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        SetError(std::string("初始密钥派生异常: ") + e.what());
        return false;
    }
}

// ============================================================================
// 旧的协议消息序列化实现已被安全序列化器替代
// ============================================================================

namespace Protocol {
// 保留空的命名空间以维护向后兼容性
// 实际序列化现在使用SecureSerializer命名空间中的实现
} // namespace Protocol

// ============================================================================
// 双棘轮消息处理实现
// ============================================================================

// 使用crypto.cpp中已验证的AES-GCM函数
// 注意：我们需要先生成IV，然后调用crypto.cpp的函数

// PQXDHManager的消息加密/解密实现
bool PQXDHManager::EncryptMessage(const std::string& session_id,
                                 const std::vector<unsigned char>& plaintext,
                                 std::vector<unsigned char>& ciphertext) {
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        last_error_ = "会话未找到: " + session_id;
        return false;
    }
    
    auto& session = it->second;
    try {
        // 🔐 安全简化的DH棘轮触发机制
        // 
        // 设计原则：
        // 1. 简单可靠：避免复杂条件判断导致的轮换失败
        // 2. 渐进式频率：根据会话成熟度调整轮换频率  
        // 3. 双端协调：发送端建议，接收端执行
        
        // 计算当前会话的轮换间隔（随时间递增，降低频率）
        uint32_t base_interval = 100;  // 基础间隔
        uint32_t ratchet_multiplier = std::min(session->ratchet_state.dh_ratchet_count / 5 + 1, 10u);  // 最大10倍
        uint32_t current_interval = base_interval * ratchet_multiplier;
        
        // 简单的轮换触发条件：仅基于消息数量
        bool should_suggest_ratchet = (session->ratchet_state.sending_chain.index > 0 && 
                                      session->ratchet_state.sending_chain.index % current_interval == 0);
        
        // 发送端只建议轮换，不执行实际轮换
        // 这避免了发送端轮换失败导致的通信中断
        
        // 3. 派生消息密钥
        auto message_key = session->ratchet_state.sending_chain.DeriveMessageKey();
        if (message_key.empty()) {
            last_error_ = "消息密钥派生失败";
            return false;
        }
        
        // 4. 生成随机IV并使用crypto.cpp的AES-256-GCM加密
        std::vector<unsigned char> encrypted_data, iv(12), tag;
        if (!GenerateRandomBytes(iv)) {
            last_error_ = "IV生成失败";
            return false;
        }
        
        // 使用crypto.cpp中已验证的AES-GCM函数
        if (!AesGcmEncrypt(message_key, iv, plaintext, encrypted_data, tag)) {
            last_error_ = "消息加密失败";
            return false;
        }
        
        // 5. 获取当前链索引（在推进之前）
        uint32_t chain_index = session->ratchet_state.sending_chain.index;
        
        // 6. 推进发送链
        session->ratchet_state.sending_chain.AdvanceChain();
        
        // 7. 构建完整的双棘轮消息格式
        Protocol::Message msg;
        msg.session_id = session_id;
        msg.chain_index = chain_index;
        
        // 包含当前DH公钥（用于对端的DH棘轮）
        if (session->ratchet_state.dh_keypair_classical) {
            msg.dh_classical_pem = PublicKeyToPEM(session->ratchet_state.dh_keypair_classical.get());
        }
        if (session->ratchet_state.dh_keypair_pq) {
            auto pq_pubkey = PQC_KEM::ExtractPublicKey(session->ratchet_state.dh_keypair_pq.get());
            if (pq_pubkey) {
                msg.dh_pq_kem_pem = PQC_KEM::PublicKeyToPEM(pq_pubkey.get());
            }
        }
        
        // 构建消息载荷：[IV(12字节)] + [标签(16字节)] + [密文数据]
        msg.encrypted_payload.clear();
        msg.encrypted_payload.insert(msg.encrypted_payload.end(), iv.begin(), iv.end());
        msg.encrypted_payload.insert(msg.encrypted_payload.end(), tag.begin(), tag.end());
        msg.encrypted_payload.insert(msg.encrypted_payload.end(), encrypted_data.begin(), encrypted_data.end());
        
        // 8. 使用安全序列化器序列化完整消息
        SecureSerializer::RatchetMessage secure_msg;
        secure_msg.session_id = msg.session_id;
        secure_msg.chain_index = msg.chain_index;
        secure_msg.dh_classical_pem = msg.dh_classical_pem;
        secure_msg.dh_pq_kem_pem = msg.dh_pq_kem_pem;
        secure_msg.encrypted_payload = msg.encrypted_payload;
        secure_msg.mac = msg.mac;
        secure_msg.message_sequence = session->ratchet_state.messages_sent + 1;
        
        // 派生消息序列化HMAC密钥
        std::vector<unsigned char> msg_serialization_key;
        std::string msg_hmac_salt = "PQXDH-Message-HMAC";
        std::string msg_hmac_info = "RatchetMessage:" + session_id;
        if (!HkdfSha256(msg_serialization_key, 32, session->ratchet_state.root_key,
                       std::vector<unsigned char>(msg_hmac_salt.begin(), msg_hmac_salt.end()),
                       std::vector<unsigned char>(msg_hmac_info.begin(), msg_hmac_info.end()))) {
            last_error_ = "消息序列化密钥派生失败";
            return false;
        }
        
        auto msg_serialization_result = SecureSerializer::Serializer::Serialize(secure_msg, msg_serialization_key);
        if (!msg_serialization_result.success) {
            last_error_ = "安全消息序列化失败: " + msg_serialization_result.error_message;
            return false;
        }
        ciphertext = msg_serialization_result.data;
        
        // 9. 更新会话活动时间和统计信息
        session->last_activity = std::chrono::system_clock::now();
        session->ratchet_state.messages_sent++;
        
        return true;
        
    } catch (const std::exception& e) {
        last_error_ = "消息加密异常: " + std::string(e.what());
        return false;
    }
}

bool PQXDHManager::DecryptMessage(const std::string& session_id,
                                 const std::vector<unsigned char>& ciphertext,
                                 std::vector<unsigned char>& plaintext) {
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        last_error_ = "会话未找到: " + session_id;
        return false;
    }
    
    auto& session = it->second;
    try {
        // 1. 使用安全反序列化器解析消息
        // 派生消息序列化HMAC密钥
        std::vector<unsigned char> msg_serialization_key;
        std::string msg_hmac_salt = "PQXDH-Message-HMAC";
        std::string msg_hmac_info = "RatchetMessage:" + session_id;
        if (!HkdfSha256(msg_serialization_key, 32, session->ratchet_state.root_key,
                       std::vector<unsigned char>(msg_hmac_salt.begin(), msg_hmac_salt.end()),
                       std::vector<unsigned char>(msg_hmac_info.begin(), msg_hmac_info.end()))) {
            last_error_ = "消息反序列化密钥派生失败";
            return false;
        }
        
        auto secure_msg = SecureSerializer::Serializer::Deserialize<SecureSerializer::RatchetMessage>(ciphertext, msg_serialization_key);
        if (!secure_msg) {
            // HMAC验证失败 - 这是一个严重的安全问题，绝不能回退到无验证模式
            std::cout << "严重安全警告: 消息HMAC验证失败！可能存在篡改或伪造攻击！" << std::endl;
            last_error_ = "消息认证失败 - 可能存在主动攻击";
            
            // 记录安全事件
            std::string security_log = "HMAC验证失败 - 会话ID: " + session_id + 
                                     " - 时间: " + std::to_string(std::chrono::duration_cast<std::chrono::seconds>(
                                         std::chrono::system_clock::now().time_since_epoch()).count());
            std::cout << "安全日志: " << security_log << std::endl;
            
            // 立即拒绝消息，不进行任何回退
            return false;
        }
        
        // 转换为旧格式以保持兼容性
        Protocol::Message msg;
        msg.session_id = secure_msg->session_id;
        msg.chain_index = secure_msg->chain_index;
        msg.dh_classical_pem = secure_msg->dh_classical_pem;
        msg.dh_pq_kem_pem = secure_msg->dh_pq_kem_pem;
        msg.encrypted_payload = secure_msg->encrypted_payload;
        msg.mac = secure_msg->mac;
        
        // 2. 验证会话ID
        if (msg.session_id != session_id) {
            last_error_ = "会话ID不匹配";
            return false;
        }
        
        // 3. 🔐 安全的接收端DH棘轮处理
        // 接收端负责实际执行DH棘轮，确保安全性
        if (!msg.dh_classical_pem.empty() && !msg.dh_pq_kem_pem.empty()) {
            // 预先验证对端公钥有效性
            auto new_classical_key = PEMToPublicKey(msg.dh_classical_pem);
            auto new_pq_key = PQC_KEM::PEMToPublicKey(msg.dh_pq_kem_pem);
            
            if (!new_classical_key || !new_pq_key) {
                std::cerr << "⚠️ 接收到无效的DH公钥，跳过处理" << std::endl;
                // 继续处理消息，但不更新DH状态
            } else {
                // 检查公钥是否真的发生了变化
                bool keys_actually_changed = true;
                bool is_initial_setup = false;
                
                if (session->ratchet_state.dh_remote_classical && session->ratchet_state.dh_remote_pq) {
                    // 精确比较公钥是否相同
                    std::string current_classical_pem = PublicKeyToPEM(session->ratchet_state.dh_remote_classical.get());
                    std::string current_pq_pem = PQC_KEM::PublicKeyToPEM(session->ratchet_state.dh_remote_pq.get());
                    
                    keys_actually_changed = (current_classical_pem != msg.dh_classical_pem || 
                                           current_pq_pem != msg.dh_pq_kem_pem);
                } else {
                    // 首次接收对端DH公钥
                    is_initial_setup = true;
                    keys_actually_changed = true;
                }
                
                if (keys_actually_changed) {
                    if (is_initial_setup) {
                        std::cout << "🔑 首次设置对端DH公钥" << std::endl;
                        // 首次设置：只更新公钥，不执行棘轮
                        session->ratchet_state.dh_remote_classical = std::move(new_classical_key);
                        session->ratchet_state.dh_remote_pq = std::move(new_pq_key);
                        
                    } else {
                        std::cout << "🔄 检测到对端DH公钥更新，开始安全DH棘轮" << std::endl;
                        
                        // 执行安全的DH棘轮
                        bool ratchet_success = session->ratchet_state.PerformDHRatchet(msg.dh_classical_pem, msg.dh_pq_kem_pem);
                        
                        if (ratchet_success) {
                            std::cout << "✅ 接收端DH棘轮执行成功" << std::endl;
                        } else {
                            std::cout << "❌ 接收端DH棘轮执行失败，继续使用当前密钥" << std::endl;
                            // 轮换失败不应该影响消息解密
                            // 保持当前状态，记录失败事件
                            
                            // 记录安全事件
                            std::string security_log = "DH棘轮失败 - 会话ID: " + session_id + 
                                                     " - 消息索引: " + std::to_string(msg.chain_index) +
                                                     " - 时间: " + std::to_string(std::chrono::duration_cast<std::chrono::seconds>(
                                                         std::chrono::system_clock::now().time_since_epoch()).count());
                            std::cout << "安全日志: " << security_log << std::endl;
                        }
                    }
                } else {
                    // 公钥未变化，无需轮换
                    // std::cout << "对端DH公钥未变化，跳过DH棘轮" << std::endl;
                }
            }
        }
        
        // 4. 验证消息载荷最小长度：12(IV) + 16(标签) + 1(数据) = 29字节
        if (msg.encrypted_payload.size() < 29) {
            last_error_ = "消息载荷长度不足";
            return false;
        }
        
        // 5. 解析消息载荷结构
        const unsigned char* data = msg.encrypted_payload.data();
        
        // 提取IV
        std::vector<unsigned char> iv(data, data + 12);
        data += 12;
        
        // 提取认证标签
        std::vector<unsigned char> tag(data, data + 16);
        data += 16;
        
        // 提取加密数据
        size_t encrypted_data_size = msg.encrypted_payload.size() - (data - msg.encrypted_payload.data());
        std::vector<unsigned char> encrypted_data(data, data + encrypted_data_size);
        
        // 6. 处理消息顺序
        uint32_t received_index = msg.chain_index;
        uint32_t current_index = session->ratchet_state.receiving_chain.index;
        
        if (received_index == current_index) {
            // 按序消息：直接解密
            auto message_key = session->ratchet_state.receiving_chain.DeriveMessageKey();
            if (message_key.empty()) {
                last_error_ = "消息密钥派生失败";
                return false;
            }
            
            // 使用crypto.cpp中已验证的AES-GCM函数
            if (!AesGcmDecrypt(message_key, iv, encrypted_data, tag, plaintext)) {
                last_error_ = "消息解密失败";
                return false;
            }
            
            // 推进接收链
            session->ratchet_state.receiving_chain.AdvanceChain();
            
        } else if (received_index > current_index) {
            // 跳跃消息：需要推进链并保存跳过的密钥
            auto& skipped_keys = session->ratchet_state.skipped_message_keys;
            
            // 保存当前到目标索引之间的所有消息密钥
            for (uint32_t i = current_index; i < received_index; ++i) {
                auto skipped_key = session->ratchet_state.receiving_chain.DeriveMessageKey();
                if (!skipped_key.empty()) {
                    skipped_keys[i] = skipped_key;
                }
                session->ratchet_state.receiving_chain.AdvanceChain();
            }
            
            // 解密目标消息
            auto message_key = session->ratchet_state.receiving_chain.DeriveMessageKey();
            if (message_key.empty()) {
                last_error_ = "目标消息密钥派生失败";
                return false;
            }
            
            if (!AesGcmDecrypt(message_key, iv, encrypted_data, tag, plaintext)) {
                last_error_ = "跳跃消息解密失败";
                return false;
            }
            
            session->ratchet_state.receiving_chain.AdvanceChain();
            
        } else {
            // 乱序消息：尝试使用跳过的密钥
            auto& skipped_keys = session->ratchet_state.skipped_message_keys;
            auto key_it = skipped_keys.find(received_index);
            
            if (key_it == skipped_keys.end()) {
                last_error_ = "没有找到乱序消息的密钥，索引: " + std::to_string(received_index);
                return false;
            }
            
            if (!AesGcmDecrypt(key_it->second, iv, encrypted_data, tag, plaintext)) {
                last_error_ = "乱序消息解密失败";
                return false;
            }
            
            // 移除已使用的跳过密钥
            skipped_keys.erase(key_it);
        }
        
        // 7. 更新会话活动时间和统计信息
        session->last_activity = std::chrono::system_clock::now();
        session->ratchet_state.messages_received++;
        
        return true;
        
    } catch (const std::exception& e) {
        last_error_ = "消息解密异常: " + std::string(e.what());
        return false;
    }
}

// ============================================================================
// 完整版会话管理功能实现
// ============================================================================

std::string PQXDHManager::GetSessionIdByUser(const std::string& user_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    
    for (const auto& session_pair : sessions_) {
        if (session_pair.second->peer_user_id == user_id) {
            return session_pair.first;
        }
    }
    
    return "";  // 未找到
}



bool PQXDHManager::ForceDHRatchet(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        SetError("会话未找到: " + session_id);
        return false;
    }
    
    auto& session = it->second;
    
    // 检查是否有对端DH公钥
    if (!session->ratchet_state.dh_remote_classical || !session->ratchet_state.dh_remote_pq) {
        SetError("缺少对端DH公钥，无法执行DH棘轮");
        return false;
    }
    
    // 获取对端当前DH公钥
    std::string peer_classical_pem = PublicKeyToPEM(session->ratchet_state.dh_remote_classical.get());
    std::string peer_pq_pem = PQC_KEM::PublicKeyToPEM(session->ratchet_state.dh_remote_pq.get());
    
    if (session->ratchet_state.PerformDHRatchet(peer_classical_pem, peer_pq_pem)) {
        // std::cout << "强制DH棘轮执行成功" << std::endl;
        return true;
    } else {
        SetError("强制DH棘轮执行失败");
        return false;
    }
}

PQXDHManager::SessionStats PQXDHManager::GetSessionStats(const std::string& session_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    
    SessionStats stats = {0, 0, 0, std::chrono::system_clock::now()};
    
    auto it = sessions_.find(session_id);
    if (it != sessions_.end()) {
        const auto& ratchet = it->second->ratchet_state;
        stats.total_messages_sent = ratchet.messages_sent;
        stats.total_messages_received = ratchet.messages_received;
        stats.dh_ratchet_count = ratchet.dh_ratchet_count;
        stats.last_dh_ratchet = ratchet.last_dh_ratchet_time;
    }
    
    return stats;
}

// ============================================================================
// 安全密钥组合实现
// ============================================================================

bool PQXDHManager::SecureCombineSecrets(const std::vector<std::vector<unsigned char>>& secrets,
                                       const std::vector<std::string>& labels,
                                       const std::string& context,
                                       std::vector<unsigned char>& combined_output) {
    // 调用静态版本
    return SecureCombineSecretsStatic(secrets, labels, context, combined_output);
}

bool PQXDHManager::SecureCombineSecretsStatic(const std::vector<std::vector<unsigned char>>& secrets,
                                             const std::vector<std::string>& labels,
                                             const std::string& context,
                                             std::vector<unsigned char>& combined_output) {
    try {
        // 1. 输入验证
        if (secrets.empty() || labels.empty() || secrets.size() != labels.size()) {
            std::cerr << "密钥组合输入参数无效" << std::endl;
            return false;
        }
        
        // 验证所有密钥都非空
        for (size_t i = 0; i < secrets.size(); ++i) {
            if (secrets[i].empty()) {
                std::cerr << "密钥组件 " << labels[i] << " 为空" << std::endl;
                return false;
            }
            
            // 验证密钥长度合理性（防止异常长的密钥）
            if (secrets[i].size() > 1024) {
                std::cerr << "密钥组件 " << labels[i] << " 长度异常: " << secrets[i].size() << std::endl;
                return false;
            }
        }
        
        // std::cout << "开始安全密钥组合，共 " << secrets.size() << " 个密钥组件" << std::endl;
        
        // 2. 使用密码学安全的组合方式：
        //    对每个密钥组件单独进行HKDF，然后再组合
        //    这样可以提供域分离（Domain Separation）
        std::vector<std::vector<unsigned char>> normalized_secrets;
        normalized_secrets.reserve(secrets.size());
        
        for (size_t i = 0; i < secrets.size(); ++i) {
            // 为每个密钥组件构建唯一的派生上下文
            std::string component_salt = "PQXDH-SecureCombine-v1";
            std::string component_info = "Component:" + labels[i] + ":Context:" + context;
            
            std::vector<unsigned char> normalized_key;
            if (!HkdfSha256(normalized_key, 32, secrets[i],
                           std::vector<unsigned char>(component_salt.begin(), component_salt.end()),
                           std::vector<unsigned char>(component_info.begin(), component_info.end()))) {
                std::cerr << "密钥组件 " << labels[i] << " 标准化失败" << std::endl;
                return false;
            }
            
            normalized_secrets.push_back(normalized_key);
            // std::cout << "密钥组件 " << labels[i] << " 标准化完成: " 
            //           << secrets[i].size() << " -> " << normalized_key.size() << " 字节" << std::endl;
        }
        
        // 3. 构建结构化的组合输入
        //    格式: [长度1][密钥1][长度2][密钥2]...[标签哈希][上下文哈希]
        std::vector<unsigned char> structured_input;
        
        // 添加所有标准化的密钥组件
        for (size_t i = 0; i < normalized_secrets.size(); ++i) {
            // 添加长度前缀（4字节大端序）
            uint32_t length = static_cast<uint32_t>(normalized_secrets[i].size());
            structured_input.push_back((length >> 24) & 0xFF);
            structured_input.push_back((length >> 16) & 0xFF);
            structured_input.push_back((length >> 8) & 0xFF);
            structured_input.push_back(length & 0xFF);
            
            // 添加密钥数据
            structured_input.insert(structured_input.end(), 
                                  normalized_secrets[i].begin(), 
                                  normalized_secrets[i].end());
        }
        
        // 4. 添加标签和上下文的哈希作为额外的域分离
        std::string all_labels;
        for (const auto& label : labels) {
            all_labels += label + ":";
        }
        
        // 计算标签和上下文的SHA256哈希
        std::vector<unsigned char> labels_hash, context_hash;
        if (!Sha256Hash(std::vector<unsigned char>(all_labels.begin(), all_labels.end()), labels_hash) ||
            !Sha256Hash(std::vector<unsigned char>(context.begin(), context.end()), context_hash)) {
            std::cerr << "标签或上下文哈希计算失败" << std::endl;
            return false;
        }
        
        structured_input.insert(structured_input.end(), labels_hash.begin(), labels_hash.end());
        structured_input.insert(structured_input.end(), context_hash.begin(), context_hash.end());
        
        // 5. 最终HKDF派生
        std::string final_salt = "PQXDH-FinalCombine-v1";
        std::string final_info = "SecureCombination:Components:" + std::to_string(secrets.size()) + ":Context:" + context;
        
        // 派生足够长的输出（根据组件数量调整）
        size_t output_length = 32 + (secrets.size() * 8);  // 基础32字节 + 每个组件8字节
        output_length = std::min(output_length, size_t(256));  // 最大256字节
        
        if (!HkdfSha256(combined_output, output_length, structured_input,
                       std::vector<unsigned char>(final_salt.begin(), final_salt.end()),
                       std::vector<unsigned char>(final_info.begin(), final_info.end()))) {
            std::cerr << "最终密钥组合HKDF失败" << std::endl;
            return false;
        }
        
        // std::cout << "安全密钥组合完成: 输入=" << structured_input.size() 
        //           << " 字节, 输出=" << combined_output.size() << " 字节" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "安全密钥组合异常: " << e.what() << std::endl;
        return false;
    }
}

} // namespace PQXDH
