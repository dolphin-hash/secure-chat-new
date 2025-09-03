// secure_serializer.cpp - 安全序列化器实现
#include "secure_serializer.h"
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QCryptographicHash>
#include <QByteArray>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

namespace PQXDH {
namespace SecureSerializer {

// ============================================================================
// SecureMessage基类实现
// ============================================================================

std::string SecureMessage::VectorToBase64(const std::vector<unsigned char>& data) {
    if (data.empty()) return "";
    
    QByteArray qdata(reinterpret_cast<const char*>(data.data()), data.size());
    return qdata.toBase64().toStdString();
}

std::vector<unsigned char> SecureMessage::Base64ToVector(const std::string& base64) {
    if (base64.empty()) return {};
    
    QByteArray qdata = QByteArray::fromBase64(base64.c_str());
    return std::vector<unsigned char>(qdata.begin(), qdata.end());
}

bool SecureMessage::ValidateStringField(const QJsonObject& json, const QString& field) {
    return json.contains(field) && json[field].isString();
}

bool SecureMessage::ValidateBytesField(const QJsonObject& json, const QString& field) {
    return json.contains(field) && json[field].isString(); // Base64编码的字符串
}

bool SecureMessage::ValidateUIntField(const QJsonObject& json, const QString& field) {
    return json.contains(field) && (json[field].isDouble() || json[field].isString());
}

// ============================================================================
// InitMessage实现
// ============================================================================

QJsonObject InitMessage::ToJson() const {
    QJsonObject json;
    
    // 基础字段
    json["message_type"] = static_cast<int>(GetMessageType());
    json["protocol_version"] = static_cast<int>(GetProtocolVersion());
    json["timestamp"] = static_cast<qint64>(timestamp_);
    
    // 消息特定字段
    json["session_id"] = QString::fromStdString(session_id);
    json["sender_identity_key_id"] = QString::fromStdString(sender_identity_key_id);
    json["used_prekey_id"] = static_cast<int>(used_prekey_id);
    
    // PEM字符串
    json["identity_classical_dh_pem"] = QString::fromStdString(identity_classical_dh_pem);
    json["ephemeral_classical_dh_pem"] = QString::fromStdString(ephemeral_classical_dh_pem);
    json["ephemeral_pq_kem_pem"] = QString::fromStdString(ephemeral_pq_kem_pem);
    
    // 二进制数据（Base64编码）
    json["pq_ciphertext1"] = QString::fromStdString(VectorToBase64(pq_ciphertext1));
    json["pq_ciphertext2"] = QString::fromStdString(VectorToBase64(pq_ciphertext2));
    json["encrypted_payload"] = QString::fromStdString(VectorToBase64(encrypted_payload));
    
    // 安全认证字段
    json["identity_key"] = QString::fromStdString(identity_key);
    json["identity_key_signature"] = QString::fromStdString(VectorToBase64(identity_key_signature));
    
    return json;
}

bool InitMessage::FromJson(const QJsonObject& json) {
    try {
        // 验证必需字段
        if (!ValidateStringField(json, "session_id") ||
            !ValidateStringField(json, "sender_identity_key_id") ||
            !ValidateUIntField(json, "used_prekey_id") ||
            !ValidateStringField(json, "identity_classical_dh_pem") ||
            !ValidateStringField(json, "ephemeral_classical_dh_pem") ||
            !ValidateStringField(json, "ephemeral_pq_kem_pem") ||
            !ValidateBytesField(json, "pq_ciphertext1") ||
            !ValidateBytesField(json, "pq_ciphertext2") ||
            !ValidateBytesField(json, "encrypted_payload") ||
            !ValidateStringField(json, "identity_key") ||
            !ValidateBytesField(json, "identity_key_signature")) {
            return false;
        }
        
        // 解析字段
        session_id = json["session_id"].toString().toStdString();
        sender_identity_key_id = json["sender_identity_key_id"].toString().toStdString();
        used_prekey_id = json["used_prekey_id"].toInt();
        
        identity_classical_dh_pem = json["identity_classical_dh_pem"].toString().toStdString();
        ephemeral_classical_dh_pem = json["ephemeral_classical_dh_pem"].toString().toStdString();
        ephemeral_pq_kem_pem = json["ephemeral_pq_kem_pem"].toString().toStdString();
        
        pq_ciphertext1 = Base64ToVector(json["pq_ciphertext1"].toString().toStdString());
        pq_ciphertext2 = Base64ToVector(json["pq_ciphertext2"].toString().toStdString());
        encrypted_payload = Base64ToVector(json["encrypted_payload"].toString().toStdString());
        
        // 安全认证字段
        identity_key = json["identity_key"].toString().toStdString();
        identity_key_signature = Base64ToVector(json["identity_key_signature"].toString().toStdString());
        
        // 解析时间戳
        if (json.contains("timestamp")) {
            timestamp_ = json["timestamp"].toVariant().toULongLong();
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "消息反序列化失败" << std::endl;
        return false;
    }
}

// ============================================================================
// RatchetMessage实现
// ============================================================================

QJsonObject RatchetMessage::ToJson() const {
    QJsonObject json;
    
    // 基础字段
    json["message_type"] = static_cast<int>(GetMessageType());
    json["protocol_version"] = static_cast<int>(GetProtocolVersion());
    json["timestamp"] = static_cast<qint64>(timestamp_);
    
    // 消息特定字段
    json["session_id"] = QString::fromStdString(session_id);
    json["chain_index"] = static_cast<int>(chain_index);
    json["message_sequence"] = static_cast<qint64>(message_sequence);
    json["forward_secure"] = forward_secure;
    
    // PEM字符串（可选）
    if (!dh_classical_pem.empty()) {
        json["dh_classical_pem"] = QString::fromStdString(dh_classical_pem);
    }
    if (!dh_pq_kem_pem.empty()) {
        json["dh_pq_kem_pem"] = QString::fromStdString(dh_pq_kem_pem);
    }
    
    // 二进制数据
    json["encrypted_payload"] = QString::fromStdString(VectorToBase64(encrypted_payload));
    if (!mac.empty()) {
        json["mac"] = QString::fromStdString(VectorToBase64(mac));
    }
    
    return json;
}

bool RatchetMessage::FromJson(const QJsonObject& json) {
    try {
        // 验证必需字段
        if (!ValidateStringField(json, "session_id") ||
            !ValidateUIntField(json, "chain_index") ||
            !ValidateBytesField(json, "encrypted_payload")) {
            return false;
        }
        
        // 解析字段
        session_id = json["session_id"].toString().toStdString();
        chain_index = json["chain_index"].toInt();
        encrypted_payload = Base64ToVector(json["encrypted_payload"].toString().toStdString());
        
        // 可选字段
        if (json.contains("message_sequence")) {
            message_sequence = json["message_sequence"].toVariant().toULongLong();
        }
        if (json.contains("forward_secure")) {
            forward_secure = json["forward_secure"].toBool();
        }
        if (json.contains("dh_classical_pem")) {
            dh_classical_pem = json["dh_classical_pem"].toString().toStdString();
        }
        if (json.contains("dh_pq_kem_pem")) {
            dh_pq_kem_pem = json["dh_pq_kem_pem"].toString().toStdString();
        }
        if (json.contains("mac")) {
            mac = Base64ToVector(json["mac"].toString().toStdString());
        }
        if (json.contains("timestamp")) {
            timestamp_ = json["timestamp"].toVariant().toULongLong();
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "消息反序列化失败" << std::endl;
        return false;
    }
}

// ============================================================================
// Serializer实现
// ============================================================================

SerializationResult Serializer::Serialize(const SecureMessage& message, 
                                         const std::vector<unsigned char>& hmac_key) {
    SerializationResult result;
    
    try {
        // 设置当前时间戳
        auto now = std::chrono::system_clock::now();
        auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
        const_cast<SecureMessage&>(message).SetTimestamp(timestamp);
        
        // 转换为JSON
        QJsonObject json = message.ToJson();
        
        // 序列化为字节数组
        QJsonDocument doc(json);
        QByteArray json_bytes = doc.toJson(QJsonDocument::Compact);
        std::vector<unsigned char> json_data(json_bytes.begin(), json_bytes.end());
        
        // 添加完整性保护
        if (!hmac_key.empty()) {
            result = AddIntegrityProtection(json_data, hmac_key);
        } else {
            result.data = json_data;
            result.success = true;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        result.success = false;
        result.error_message = "消息序列化失败";
        return result;
    }
}

template<typename T>
std::unique_ptr<T> Serializer::Deserialize(const std::vector<unsigned char>& data,
                                          const std::vector<unsigned char>& hmac_key) {
    try {
        std::vector<unsigned char> json_data;
        
        // 验证并移除完整性保护
        if (!hmac_key.empty()) {
            json_data = RemoveIntegrityProtection(data, hmac_key);
            if (json_data.empty()) {
                std::cerr << "完整性验证失败" << std::endl;
                return nullptr;
            }
        } else {
            json_data = data;
        }
        
        // 解析JSON
        QByteArray json_bytes(reinterpret_cast<const char*>(json_data.data()), json_data.size());
        QJsonParseError error;
        QJsonDocument doc = QJsonDocument::fromJson(json_bytes, &error);
        
        if (error.error != QJsonParseError::NoError) {
            std::cerr << "数据格式解析失败" << std::endl;
            return nullptr;
        }
        
        QJsonObject json = doc.object();
        
        // 创建消息对象并反序列化
        auto message = std::make_unique<T>();
        if (!message->FromJson(json)) {
            std::cerr << "消息反序列化失败" << std::endl;
            return nullptr;
        }
        
        return message;
        
    } catch (const std::exception& e) {
        std::cerr << "消息处理失败" << std::endl;
        return nullptr;
    }
}

// 显式实例化模板
template std::unique_ptr<InitMessage> Serializer::Deserialize<InitMessage>(
    const std::vector<unsigned char>&, const std::vector<unsigned char>&);
template std::unique_ptr<RatchetMessage> Serializer::Deserialize<RatchetMessage>(
    const std::vector<unsigned char>&, const std::vector<unsigned char>&);

bool Serializer::ConstantTimeCompare(const std::vector<unsigned char>& a,
                                    const std::vector<unsigned char>& b) {
    if (a.size() != b.size()) {
        return false;
    }
    
    if (a.empty()) {
        return true;
    }
    
    // 使用OpenSSL的常数时间比较函数
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::vector<unsigned char> Serializer::ComputeHMAC(const std::vector<unsigned char>& data,
                                                   const std::vector<unsigned char>& key) {
    if (key.empty() || data.empty()) return {};
    
    // 使用标准的OpenSSL HMAC-SHA256实现
    std::vector<unsigned char> result(EVP_MAX_MD_SIZE);
    unsigned int result_len = 0;
    
    unsigned char* hmac_result = HMAC(
        EVP_sha256(),                           // 哈希算法
        key.data(), static_cast<int>(key.size()), // HMAC密钥
        data.data(), data.size(),               // 要认证的数据
        result.data(), &result_len              // 输出缓冲区
    );
    
    if (hmac_result == nullptr) {
        std::cerr << "严重错误: HMAC计算失败！" << std::endl;
        return {};
    }
    
    // 调整向量大小为实际HMAC长度
    result.resize(result_len);
    
    return result;
}

SerializationResult Serializer::AddIntegrityProtection(const std::vector<unsigned char>& json_data,
                                                       const std::vector<unsigned char>& hmac_key) {
    SerializationResult result;
    
    try {
        // 计算HMAC
        auto hmac = ComputeHMAC(json_data, hmac_key);
        
        // 构建受保护的数据格式: [4字节长度][JSON数据][32字节HMAC]
        result.data.clear();
        
        // 添加长度前缀（大端序）
        uint32_t length = static_cast<uint32_t>(json_data.size());
        result.data.push_back((length >> 24) & 0xFF);
        result.data.push_back((length >> 16) & 0xFF);
        result.data.push_back((length >> 8) & 0xFF);
        result.data.push_back(length & 0xFF);
        
        // 添加JSON数据
        result.data.insert(result.data.end(), json_data.begin(), json_data.end());
        
        // 添加HMAC
        result.data.insert(result.data.end(), hmac.begin(), hmac.end());
        
        result.success = true;
        return result;
        
    } catch (const std::exception& e) {
        result.success = false;
        result.error_message = "数据保护处理失败";
        return result;
    }
}

std::vector<unsigned char> Serializer::RemoveIntegrityProtection(const std::vector<unsigned char>& protected_data,
                                                                const std::vector<unsigned char>& hmac_key) {
    try {
        // 检查最小长度: 4字节长度 + 32字节HMAC = 36字节
        if (protected_data.size() < 36) {
            std::cerr << "受保护数据长度不足" << std::endl;
            return {};
        }
        
        // 解析长度前缀
        uint32_t length = (static_cast<uint32_t>(protected_data[0]) << 24) |
                         (static_cast<uint32_t>(protected_data[1]) << 16) |
                         (static_cast<uint32_t>(protected_data[2]) << 8) |
                         static_cast<uint32_t>(protected_data[3]);
        
        // 验证长度
        if (length + 4 + 32 != protected_data.size()) {
            std::cerr << "数据长度不匹配" << std::endl;
            return {};
        }
        
        // 提取JSON数据和HMAC
        std::vector<unsigned char> json_data(protected_data.begin() + 4, protected_data.begin() + 4 + length);
        std::vector<unsigned char> received_hmac(protected_data.end() - 32, protected_data.end());
        
        // 验证HMAC（使用常数时间比较防止时序攻击）
        auto computed_hmac = ComputeHMAC(json_data, hmac_key);
        if (!ConstantTimeCompare(computed_hmac, received_hmac)) {
            std::cerr << "完整性验证失败" << std::endl;
            return {};
        }
        
        return json_data;
        
    } catch (const std::exception& e) {
        std::cerr << "数据验证处理失败" << std::endl;
        return {};
    }
}

bool Serializer::VerifyIntegrity(const std::vector<unsigned char>& data,
                                const std::vector<unsigned char>& hmac_key) {
    auto json_data = RemoveIntegrityProtection(data, hmac_key);
    return !json_data.empty();
}

} // namespace SecureSerializer
} // namespace PQXDH
