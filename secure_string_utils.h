#ifndef SECURE_STRING_UTILS_H
#define SECURE_STRING_UTILS_H

#include "secure_memory.h"
#include <string>
#include <vector>
#include <stdexcept>

namespace SecureStringUtils {

/**
 * 安全字符串转换工具
 */
class SecureStringConverter {
public:
    /**
     * 从std::string安全地转换为SecureString
     * 转换后立即清理原始字符串
     */
    static SecureString FromStdString(std::string& source);
    
    /**
     * 从const std::string安全地转换为SecureString
     * 注意：无法清理原始字符串，仅复制内容
     */
    static SecureString FromConstStdString(const std::string& source);
    
    /**
     * 从char*安全地转换为SecureString
     */
    static SecureString FromCString(const char* source, size_t length = 0);
    
    /**
     * 从vector<unsigned char>安全地转换为SecureString
     * 转换后立即清理原始向量
     */
    static SecureString FromVector(std::vector<unsigned char>& source);
    
    /**
     * 安全地连接多个SecureString
     */
    static SecureString ConcatenateSecure(const std::vector<const SecureString*>& strings);
    
    /**
     * 安全地比较两个SecureString（防止时间攻击）
     */
    static bool SecureCompare(const SecureString& a, const SecureString& b);
    
    /**
     * 生成SecureString的安全哈希（用于存储比较）
     */
    static std::vector<unsigned char> SecureHash(const SecureString& input);
};

/**
 * 敏感数据类型枚举
 */
enum class SensitiveDataType {
    PASSWORD,           // 密码
    PRIVATE_KEY,        // 私钥
    SHARED_SECRET,      // 共享密钥
    SESSION_KEY,        // 会话密钥
    NONCE,             // 随机数
    TOKEN,             // 令牌
    HMAC_KEY,          // HMAC密钥
    ENCRYPTION_KEY     // 加密密钥
};

/**
 * 敏感数据包装器
 * 自动管理敏感数据的生命周期和安全性
 */
template<SensitiveDataType DataType>
class SensitiveData {
private:
    SecureString data_;
    bool is_valid_;
    
public:
    SensitiveData() : is_valid_(false) {}
    
    explicit SensitiveData(const std::string& data) 
        : data_(data), is_valid_(true) {}
    
    explicit SensitiveData(SecureString&& data) 
        : data_(std::move(data)), is_valid_(true) {}
    
    // 禁止拷贝
    SensitiveData(const SensitiveData&) = delete;
    SensitiveData& operator=(const SensitiveData&) = delete;
    
    // 允许移动
    SensitiveData(SensitiveData&& other) noexcept 
        : data_(std::move(other.data_)), is_valid_(other.is_valid_) {
        other.is_valid_ = false;
    }
    
    SensitiveData& operator=(SensitiveData&& other) noexcept {
        if (this != &other) {
            data_ = std::move(other.data_);
            is_valid_ = other.is_valid_;
            other.is_valid_ = false;
        }
        return *this;
    }
    
    ~SensitiveData() {
        clear();
    }
    
    void clear() {
        data_.clear();
        is_valid_ = false;
    }
    
    bool isValid() const { return is_valid_; }
    
    const SecureString& get() const { 
        if (!is_valid_) {
            throw std::runtime_error("Accessing invalid sensitive data");
        }
        return data_; 
    }
    
    SecureString& get() { 
        if (!is_valid_) {
            throw std::runtime_error("Accessing invalid sensitive data");
        }
        return data_; 
    }
    
    // 安全的字符串访问（临时使用）
    std::string unsafeString() const {
        if (!is_valid_) return "";
        return data_.toString();
    }
    
    size_t size() const {
        return is_valid_ ? data_.size() : 0;
    }
    
    bool empty() const {
        return !is_valid_ || data_.empty();
    }
};

// 类型别名
using SecurePassword = SensitiveData<SensitiveDataType::PASSWORD>;
using SecurePrivateKey = SensitiveData<SensitiveDataType::PRIVATE_KEY>;
using SecureSharedSecret = SensitiveData<SensitiveDataType::SHARED_SECRET>;
using SecureSessionKey = SensitiveData<SensitiveDataType::SESSION_KEY>;
using SecureNonce = SensitiveData<SensitiveDataType::NONCE>;
using SecureToken = SensitiveData<SensitiveDataType::TOKEN>;
using SecureHMACKey = SensitiveData<SensitiveDataType::HMAC_KEY>;
using SecureEncryptionKey = SensitiveData<SensitiveDataType::ENCRYPTION_KEY>;

}

#endif // SECURE_STRING_UTILS_H
