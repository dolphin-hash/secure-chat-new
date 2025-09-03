// pqxdh_protocol.h - PQXDH协议实现
// 基于Signal协议的后量子增强版本
#pragma once

#include "crypto.h"
#include "pqcrypto.h"
#include <memory>
#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <chrono>
#include <iostream>

namespace PQXDH {

// 前向声明
namespace Protocol {
    struct InitMessage;
}

// ============================================================================
// 密钥类型定义
// ============================================================================

// 身份密钥包 - 长期密钥，用于身份认证
struct IdentityKeyBundle {
    // 传统算法身份密钥
    UniquePKey classical_sign_key;     // RSA签名密钥
    UniquePKey classical_dh_key;       // X25519 DH密钥
    
    // 后量子算法身份密钥
    UniquePQKeyPair pq_sign_key;       // Dilithium-3签名密钥
    UniquePQKeyPair pq_kem_key;        // Kyber-768 KEM密钥
    
    std::string key_id;                // 密钥唯一标识
    std::chrono::system_clock::time_point created_time;
    
    IdentityKeyBundle();
    bool GenerateKeys();
};

// 预共享密钥包 - 一次性密钥，用于会话初始化
struct PreKeyBundle {
    // 传统算法预共享密钥
    UniquePKey classical_dh_key;       // X25519 DH密钥
    
    // 后量子算法预共享密钥  
    UniquePQKeyPair pq_kem_key;        // Kyber-768 KEM密钥
    
    uint32_t prekey_id;                // 预共享密钥ID
    std::chrono::system_clock::time_point created_time;
    bool used;                         // 是否已被使用
    
    PreKeyBundle(uint32_t id);
    bool GenerateKeys();
};

// 临时密钥包 - 会话临时密钥
struct EphemeralKeyBundle {
    // 传统算法临时密钥
    UniquePKey classical_dh_key;       // X25519 DH密钥
    
    // 后量子算法临时密钥
    UniquePQKeyPair pq_kem_key;        // Kyber-768 KEM密钥
    
    std::string session_id;            // 关联的会话ID
    std::chrono::system_clock::time_point created_time;
    
    EphemeralKeyBundle(const std::string& session_id);
    bool GenerateKeys();
};

// 公钥包 - 用于网络传输的公钥信息
struct PublicKeyBundle {
    // 身份公钥
    std::string identity_classical_sign_pem;
    std::string identity_classical_dh_pem;
    std::string identity_pq_sign_pem;
    std::string identity_pq_kem_pem;
    
    // 预共享公钥
    std::string prekey_classical_dh_pem;
    std::string prekey_pq_kem_pem;
    uint32_t prekey_id;
    
    std::string key_id;                // 身份密钥ID
    std::string user_id;               // 用户标识
    std::string fingerprint;           // 组合指纹
    std::chrono::system_clock::time_point timestamp;
};

// ============================================================================
// 会话状态管理
// ============================================================================

// 会话密钥链状态
struct ChainKey {
    std::vector<unsigned char> key;           // 当前链密钥
    uint32_t index;                          // 密钥索引
    
    ChainKey();
    ChainKey(const std::vector<unsigned char>& initial_key);
    
    // 推进链密钥（KDF_CK）
    void AdvanceChain();
    
    // 派生消息密钥（KDF_MK）
    std::vector<unsigned char> DeriveMessageKey() const;
};

// 双棘轮状态
struct RatchetState {
    // DH棘轮密钥
    UniquePKey dh_keypair_classical;         // 当前X25519密钥对
    UniquePQKeyPair dh_keypair_pq;           // 当前Kyber-768密钥对
    
    UniquePKey dh_remote_classical;          // 对端X25519公钥
    UniquePQPublicKey dh_remote_pq;          // 对端Kyber-768公钥
    
    // 链密钥
    ChainKey sending_chain;                  // 发送链
    ChainKey receiving_chain;                // 接收链
    
    // 根密钥
    std::vector<unsigned char> root_key;
    
    // 跳过的消息密钥存储（用于乱序消息处理）
    std::map<uint32_t, std::vector<unsigned char>> skipped_message_keys;
    
    std::string session_id;
    uint32_t previous_chain_length;
    
    // 统计信息
    uint32_t messages_sent;
    uint32_t messages_received;
    uint32_t dh_ratchet_count;
    std::chrono::system_clock::time_point last_dh_ratchet_time;
    
    RatchetState(const std::string& session_id);
    
    // DH棘轮操作
    bool PerformDHRatchet(const std::string& peer_classical_dh_pem, 
                         const std::string& peer_pq_kem_pem);
};

// 会话状态
struct SessionState {
    std::string session_id;
    std::string peer_user_id;
    
    RatchetState ratchet_state;  // 改名并提供访问接口
    
    // 会话元数据
    std::chrono::system_clock::time_point creation_time;  // 与cpp文件一致
    std::chrono::system_clock::time_point last_activity;
    bool is_initiator;  // 改名为is_initiator
    
    SessionState(const std::string& session_id, const std::string& peer_id);
};

// ============================================================================
// PQXDH协议管理器
// ============================================================================

class PQXDHManager {
public:
    PQXDHManager();
    ~PQXDHManager();
    
    // 初始化
    bool Initialize();
    bool IsInitialized() const { return initialized_; }
    
    // --- 密钥管理 ---
    
    // 生成身份密钥
    bool GenerateIdentityKeys();
    
    // 生成预共享密钥（批量）
    bool GeneratePreKeys(uint32_t count = 100);
    
    // 获取公钥包（用于发布）
    bool GetPublicKeyBundle(PublicKeyBundle& bundle) const;
    
    // 设置对端公钥包
    bool SetPeerPublicKeyBundle(const std::string& peer_user_id, 
                               const PublicKeyBundle& bundle);
    
    // --- 会话管理 ---
    
    // 初始化会话（发起方）
    bool InitiateSession(const std::string& peer_user_id, 
                        const PublicKeyBundle& peer_bundle,
                        std::string& session_id,
                        std::vector<unsigned char>& initial_message);
    
    // 响应会话初始化（接收方）
    bool ProcessSessionInit(const std::string& peer_user_id,
                           const std::vector<unsigned char>& initial_message,
                           std::string& session_id);
    
    // --- 消息处理 ---
    
    // 加密消息
    bool EncryptMessage(const std::string& session_id,
                       const std::vector<unsigned char>& plaintext,
                       std::vector<unsigned char>& ciphertext);
    
    // 解密消息
    bool DecryptMessage(const std::string& session_id,
                       const std::vector<unsigned char>& ciphertext,
                       std::vector<unsigned char>& plaintext);
    
    // --- 密钥轮换 ---
    
    // 清理过期预共享密钥
    void CleanupExpiredPreKeys();
    
    // 重新生成身份密钥
    bool RegenerateIdentityKeys();
    
    // --- 状态查询 ---
    
    // 获取会话列表
    std::vector<std::string> GetActiveSessions() const;
    
    // 获取会话信息
    const SessionState* GetSessionInfo(const std::string& session_id) const;
    
    // 删除会话
    bool DeleteSession(const std::string& session_id);
    
    // 获取与特定用户的会话ID
    std::string GetSessionIdByUser(const std::string& user_id) const;
    
    // 清理过期会话
    template<typename Duration>
    void CleanupExpiredSessions(Duration max_idle_time = std::chrono::hours(24)) {
        std::lock_guard<std::mutex> lock(mutex_);
        
        auto now = std::chrono::system_clock::now();
        auto it = sessions_.begin();
        
        while (it != sessions_.end()) {
            auto idle_time = now - it->second->last_activity;
            if (idle_time > max_idle_time) {
                std::cout << "Cleanup expired session: " << it->first << std::endl;
                it = sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }
    
    // 强制触发DH棘轮
    bool ForceDHRatchet(const std::string& session_id);
    
    // 获取会话统计信息
    struct SessionStats {
        uint32_t total_messages_sent;
        uint32_t total_messages_received;
        uint32_t dh_ratchet_count;
        std::chrono::system_clock::time_point last_dh_ratchet;
    };
    SessionStats GetSessionStats(const std::string& session_id) const;
    
    // 错误信息
    std::string GetLastError() const;

private:
    bool initialized_;
    mutable std::string last_error_;
    mutable std::mutex mutex_;
    
    // 密钥存储
    std::unique_ptr<IdentityKeyBundle> identity_keys_;
    std::map<uint32_t, std::unique_ptr<PreKeyBundle>> prekeys_;
    std::map<std::string, PublicKeyBundle> peer_bundles_;
    
    // 会话存储
    std::map<std::string, std::unique_ptr<SessionState>> sessions_;
    
    uint32_t next_prekey_id_;
    
    // 内部辅助函数
    void SetError(const std::string& error) const;
    std::string GenerateSessionId() const;
    
    // PQXDH核心算法
    bool ExecutePQXDH(const IdentityKeyBundle& our_identity,
                     const PreKeyBundle& our_prekey,
                     const EphemeralKeyBundle& our_ephemeral,
                     const PublicKeyBundle& peer_bundle,
                     std::vector<unsigned char>& shared_secret,
                     std::vector<unsigned char>& pq_ciphertext1,
                     std::vector<unsigned char>& pq_ciphertext2);
    
    // PQXDH响应算法 (Bob端解封)
    bool ExecutePQXDHResponse(const Protocol::InitMessage& init_message,
                             const PreKeyBundle* used_prekey,
                             std::vector<unsigned char>& shared_secret);
    
    // 密钥派生
    bool DeriveInitialKeys(const std::vector<unsigned char>& shared_secret,
                          const std::string& session_id,
                          ChainKey& sending_chain,
                          ChainKey& receiving_chain,
                          std::vector<unsigned char>& root_key);
    
    // 安全密钥组合函数
    bool SecureCombineSecrets(const std::vector<std::vector<unsigned char>>& secrets,
                             const std::vector<std::string>& labels,
                             const std::string& context,
                             std::vector<unsigned char>& combined_output);
    
public:
    // 静态版本，供其他类使用
    static bool SecureCombineSecretsStatic(const std::vector<std::vector<unsigned char>>& secrets,
                                          const std::vector<std::string>& labels,
                                          const std::string& context,
                                          std::vector<unsigned char>& combined_output);

private:
};

// ============================================================================
// 协议消息格式
// ============================================================================

namespace Protocol {

// 会话初始化消息
struct InitMessage {
    std::string session_id;
    std::string sender_identity_key_id;
    uint32_t used_prekey_id;
    
    // 用于PQXDH交换的身份公钥
    std::string identity_classical_dh_pem;
    
    // 临时公钥
    std::string ephemeral_classical_dh_pem;
    std::string ephemeral_pq_kem_pem;
    
    // 后量子密文
    std::vector<unsigned char> pq_ciphertext1;
    std::vector<unsigned char> pq_ciphertext2;
    
    // 第一条加密消息
    std::vector<unsigned char> encrypted_payload;
    
    // 序列化/反序列化
    bool SerializeToBytes(std::vector<unsigned char>& output) const;
    
    // 静态工厂方法
    static std::unique_ptr<InitMessage> ParseFromBytes(const std::vector<unsigned char>& input);
};

// 常规消息
struct Message {
    std::string session_id;
    uint32_t chain_index;
    
    // 当前DH公钥（用于棘轮）
    std::string dh_classical_pem;
    std::string dh_pq_kem_pem;
    
    // 加密的消息体
    std::vector<unsigned char> encrypted_payload;
    
    // 消息认证码
    std::vector<unsigned char> mac;
    
    // 序列化/反序列化
    bool SerializeToBytes(std::vector<unsigned char>& output) const;
    bool ParseFromBytes(const std::vector<unsigned char>& input);
};

} // namespace Protocol

} // namespace PQXDH
