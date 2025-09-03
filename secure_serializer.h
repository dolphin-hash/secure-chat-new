// secure_serializer.h - 安全的消息序列化器
// 使用JSON + HMAC验证的安全序列化方案
#pragma once

#include <string>
#include <vector>
#include <chrono>
#include <set>
#include <map>
#include <mutex>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QCryptographicHash>

namespace PQXDH {
namespace SecureSerializer {

// 协议版本
const uint32_t PROTOCOL_VERSION = 1;

// 会话序列号状态
struct SessionSequenceState {
    uint64_t next_send_sequence = 0;
    uint64_t next_receive_sequence = 0;
    std::set<uint64_t> received_sequences; // 用于检测重放攻击
    uint64_t max_window_size = 100; // 最大重排序窗口
    
    // 验证接收到的序列号
    bool ValidateReceivedSequence(uint64_t sequence) {
        // 检查是否已经接收过这个序列号（防重放）
        if (received_sequences.find(sequence) != received_sequences.end()) {
            return false; // 重放攻击
        }
        
        // 检查序列号是否在合理范围内
        if (sequence < next_receive_sequence) {
            // 检查是否在重排序窗口内
            if ((next_receive_sequence - sequence) > max_window_size) {
                return false; // 序列号太旧
            }
        } else if (sequence >= next_receive_sequence + max_window_size) {
            return false; // 序列号太新
        }
        
        // 记录已接收的序列号
        received_sequences.insert(sequence);
        
        // 清理过老的序列号记录
        auto it = received_sequences.begin();
        while (it != received_sequences.end() && *it < next_receive_sequence - max_window_size) {
            it = received_sequences.erase(it);
        }
        
        // 更新下一个期望的序列号
        if (sequence >= next_receive_sequence) {
            next_receive_sequence = sequence + 1;
        }
        
        return true;
    }
    
    // 获取下一个发送序列号
    uint64_t GetNextSendSequence() {
        return next_send_sequence++;
    }
};

// 序列化结果
struct SerializationResult {
    std::vector<unsigned char> data;
    std::string error_message;
    bool success;
    
    SerializationResult() : success(false) {}
};

// 消息类型枚举
enum class MessageType {
    INIT_MESSAGE = 1,
    RATCHET_MESSAGE = 2,
    PUBLIC_KEY_BUNDLE = 3,
    ERROR_MESSAGE = 4,
    SESSION_CONTROL = 5
};

// 基础消息接口
class SecureMessage {
public:
    virtual ~SecureMessage() = default;
    virtual MessageType GetMessageType() const = 0;
    virtual QJsonObject ToJson() const = 0;
    virtual bool FromJson(const QJsonObject& json) = 0;
    virtual std::string GetSessionId() const = 0;
    
    // 获取消息时间戳
    uint64_t GetTimestamp() const { return timestamp_; }
    void SetTimestamp(uint64_t ts) { timestamp_ = ts; }
    
    // 获取协议版本
    uint32_t GetProtocolVersion() const { return PROTOCOL_VERSION; }
    
    // 验证消息时间戳（防重放攻击）
    bool ValidateTimestamp(uint64_t max_age_ms = 300000) const { // 默认5分钟
        auto now = std::chrono::system_clock::now();
        auto current_time = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
        
        // 检查时间戳是否太旧
        if (current_time - timestamp_ > max_age_ms) {
            return false;
        }
        
        // 检查时间戳是否太新（允许一定的时钟偏差）
        if (timestamp_ - current_time > 60000) { // 1分钟时钟偏差
            return false;
        }
        
        return true;
    }
    
protected:
    uint64_t timestamp_ = 0;
    
    // 辅助函数：将vector<unsigned char>转换为Base64字符串
    static std::string VectorToBase64(const std::vector<unsigned char>& data);
    static std::vector<unsigned char> Base64ToVector(const std::string& base64);
    
    // 验证字段是否存在且类型正确
    static bool ValidateStringField(const QJsonObject& json, const QString& field);
    static bool ValidateBytesField(const QJsonObject& json, const QString& field);
    static bool ValidateUIntField(const QJsonObject& json, const QString& field);
};

// 初始化消息
class InitMessage : public SecureMessage {
public:
    std::string session_id;
    std::string sender_identity_key_id;
    uint32_t used_prekey_id = 0;
    
    std::string identity_classical_dh_pem;
    std::string ephemeral_classical_dh_pem;
    std::string ephemeral_pq_kem_pem;
    
    std::vector<unsigned char> pq_ciphertext1;
    std::vector<unsigned char> pq_ciphertext2;
    std::vector<unsigned char> encrypted_payload;
    
    // 安全认证字段
    std::string identity_key;                           // 发送方身份公钥PEM
    std::vector<unsigned char> identity_key_signature;  // 身份密钥签名（防伪造）
    
    MessageType GetMessageType() const override { return MessageType::INIT_MESSAGE; }
    QJsonObject ToJson() const override;
    bool FromJson(const QJsonObject& json) override;
    std::string GetSessionId() const override { return session_id; }
};

// 双棘轮消息
class RatchetMessage : public SecureMessage {
public:
    std::string session_id;
    uint32_t chain_index = 0;
    
    std::string dh_classical_pem;
    std::string dh_pq_kem_pem;
    
    std::vector<unsigned char> encrypted_payload;
    std::vector<unsigned char> mac;
    
    uint64_t message_sequence = 0;
    bool forward_secure = true;
    
    MessageType GetMessageType() const override { return MessageType::RATCHET_MESSAGE; }
    QJsonObject ToJson() const override;
    bool FromJson(const QJsonObject& json) override;
    std::string GetSessionId() const override { return session_id; }
    
    // 验证消息序列号（防止重排序攻击）
    bool ValidateSequence(uint64_t expected_sequence) const {
        return message_sequence == expected_sequence;
    }
    
    // 验证消息序列号是否在预期范围内（允许一定的重排序窗口）
    bool ValidateSequenceWindow(uint64_t expected_sequence, uint64_t window_size = 100) const {
        if (message_sequence < expected_sequence) {
            // 检查是否在重排序窗口内
            return (expected_sequence - message_sequence) <= window_size;
        } else {
            // 序列号应该等于或稍大于期望值
            return (message_sequence - expected_sequence) <= window_size;
        }
    }
};

// 会话状态管理器
class SessionStateManager {
private:
    std::map<std::string, SessionSequenceState> session_states_;
    mutable std::mutex mutex_;
    
public:
    // 获取或创建会话状态
    SessionSequenceState& GetSessionState(const std::string& session_id) {
        std::lock_guard<std::mutex> lock(mutex_);
        return session_states_[session_id];
    }
    
    // 验证接收到的消息序列号
    bool ValidateMessageSequence(const std::string& session_id, uint64_t sequence) {
        std::lock_guard<std::mutex> lock(mutex_);
        return session_states_[session_id].ValidateReceivedSequence(sequence);
    }
    
    // 获取下一个发送序列号
    uint64_t GetNextSendSequence(const std::string& session_id) {
        std::lock_guard<std::mutex> lock(mutex_);
        return session_states_[session_id].GetNextSendSequence();
    }
    
    // 清理会话状态
    void ClearSession(const std::string& session_id) {
        std::lock_guard<std::mutex> lock(mutex_);
        session_states_.erase(session_id);
    }
};

// 序列化器类
class Serializer {
public:
    // 序列化消息
    static SerializationResult Serialize(const SecureMessage& message, 
                                       const std::vector<unsigned char>& hmac_key = {});
    
    // 反序列化消息
    template<typename T>
    static std::unique_ptr<T> Deserialize(const std::vector<unsigned char>& data,
                                        const std::vector<unsigned char>& hmac_key = {});
    
    // 验证消息完整性
    static bool VerifyIntegrity(const std::vector<unsigned char>& data,
                               const std::vector<unsigned char>& hmac_key);
    
private:
    // 常数时间比较函数（防止时序攻击）
    static bool ConstantTimeCompare(const std::vector<unsigned char>& a,
                                   const std::vector<unsigned char>& b);
    
    // 计算HMAC-SHA256
    static std::vector<unsigned char> ComputeHMAC(const std::vector<unsigned char>& data,
                                                 const std::vector<unsigned char>& key);
    
    // 添加完整性保护
    static SerializationResult AddIntegrityProtection(const std::vector<unsigned char>& json_data,
                                                     const std::vector<unsigned char>& hmac_key);
    
    // 验证并移除完整性保护
    static std::vector<unsigned char> RemoveIntegrityProtection(const std::vector<unsigned char>& protected_data,
                                                               const std::vector<unsigned char>& hmac_key);
};

} // namespace SecureSerializer
} // namespace PQXDH
