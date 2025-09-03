// database_encryption_manager.h - 数据库加密管理器
#pragma once

#include <QString>
#include <QSqlDatabase>
#include <vector>
#include <memory>
#include <mutex>
#include "secure_memory.h"
#include "crypto.h"

/**
 * 数据库加密管理器
 * 负责管理聊天记录的加密存储和解密读取
 */
class DatabaseEncryptionManager {
public:
    explicit DatabaseEncryptionManager();
    ~DatabaseEncryptionManager();

    // 初始化加密管理器，基于用户密码派生数据库加密密钥
    bool Initialize(const QString& username, const QString& password);
    
    // 清理敏感数据
    void Cleanup();
    
    // 检查是否已初始化
    bool IsInitialized() const { return initialized_; }
    
    // 加密消息内容
    QString EncryptMessage(const QString& plaintext);
    
    // 解密消息内容
    QString DecryptMessage(const QString& ciphertext);
    
    // 数据库迁移：将现有明文数据库转换为加密格式
    bool MigrateDatabase(QSqlDatabase& database);
    
    // 验证数据库加密状态
    bool IsDatabaseEncrypted(QSqlDatabase& database);
    
    // 创建加密数据库表结构
    bool CreateEncryptedTables(QSqlDatabase& database);

private:
    // 从用户凭据派生数据库加密密钥
    bool DeriveEncryptionKey(const QString& username, const QString& password);
    
    // 检测是否为旧的明文数据
    bool IsLegacyPlaintext(const QString& text);
    
    // 生成随机盐
    std::vector<uint8_t> GenerateRandomSalt(size_t length = 32);
    
    // 使用PBKDF2派生密钥
    bool DeriveKeyPBKDF2(const std::string& password, 
                         const std::vector<uint8_t>& salt,
                         int iterations,
                         std::vector<uint8_t>& derivedKey);
    
    // AES-256-GCM加密
    bool EncryptAESGCM(const std::vector<uint8_t>& key,
                       const std::vector<uint8_t>& plaintext,
                       std::vector<uint8_t>& ciphertext,
                       std::vector<uint8_t>& iv,
                       std::vector<uint8_t>& tag);
    
    // AES-256-GCM解密
    bool DecryptAESGCM(const std::vector<uint8_t>& key,
                       const std::vector<uint8_t>& ciphertext,
                       const std::vector<uint8_t>& iv,
                       const std::vector<uint8_t>& tag,
                       std::vector<uint8_t>& plaintext);
    
    // Base64编码/解码
    QString EncodeBase64(const std::vector<uint8_t>& data);
    std::vector<uint8_t> DecodeBase64(const QString& encoded);
    
    // 密钥存储路径
    QString GetKeyStorePath() const;
    
    // 保存/加载加密参数
    bool SaveEncryptionParams();
    bool LoadEncryptionParams();

private:
    bool initialized_;
    std::unique_ptr<SecureString> encryption_key_;  // 数据库加密密钥
    std::vector<uint8_t> key_salt_;                 // 密钥派生盐
    QString username_;                              // 当前用户名
    mutable std::mutex mutex_;                      // 线程安全
    
    // 加密参数
    static const int PBKDF2_ITERATIONS = 100000;   // PBKDF2迭代次数
    static const size_t KEY_SIZE = 32;              // AES-256密钥大小
    static const size_t IV_SIZE = 12;               // GCM IV大小
    static const size_t TAG_SIZE = 16;              // GCM认证标签大小
    static const size_t SALT_SIZE = 32;             // 盐大小
};
