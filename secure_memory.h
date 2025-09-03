// secure_memory.h - 安全内存管理
#pragma once

#include <vector>
#include <string>
#include <memory>
#include <cstring>
#include <map>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

#include <openssl/crypto.h>

/**
 * 安全字符串类 - 提供内存保护和自动清理
 */
class SecureString {
private:
    std::vector<uint8_t> data_;
    bool locked_;

public:
    SecureString() : locked_(false) {}
    
    SecureString(const std::string& str) : locked_(false) {
        resize(str.size());
        std::memcpy(data_.data(), str.c_str(), str.size());
    }
    
    SecureString(const char* str, size_t len) : locked_(false) {
        resize(len);
        std::memcpy(data_.data(), str, len);
    }
    
    ~SecureString() {
        clear();
    }
    
    // 禁止拷贝，只允许移动
    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;
    
    SecureString(SecureString&& other) noexcept 
        : data_(std::move(other.data_)), locked_(other.locked_) {
        other.locked_ = false;
    }
    
    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            clear();
            data_ = std::move(other.data_);
            locked_ = other.locked_;
            other.locked_ = false;
        }
        return *this;
    }
    
    void resize(size_t size) {
        clear();
        data_.resize(size);
        lockMemory();
    }
    
    void clear() {
        if (!data_.empty()) {
            // 安全清零
            OPENSSL_cleanse(data_.data(), data_.size());
            unlockMemory();
            data_.clear();
        }
    }
    
    const uint8_t* data() const { return data_.data(); }
    uint8_t* data() { return data_.data(); }
    size_t size() const { return data_.size(); }
    bool empty() const { return data_.empty(); }
    
    std::string toString() const {
        return std::string(reinterpret_cast<const char*>(data_.data()), data_.size());
    }
    
private:
    void lockMemory() {
        if (!data_.empty() && !locked_) {
#ifdef _WIN32
            if (VirtualLock(data_.data(), data_.size())) {
                locked_ = true;
            }
#else
            if (mlock(data_.data(), data_.size()) == 0) {
                locked_ = true;
            }
#endif
        }
    }
    
    void unlockMemory() {
        if (locked_) {
#ifdef _WIN32
            VirtualUnlock(data_.data(), data_.size());
#else
            munlock(data_.data(), data_.size());
#endif
            locked_ = false;
        }
    }
};

/**
 * 安全密钥存储接口
 */
class SecureKeyStore {
public:
    virtual ~SecureKeyStore() = default;
    
    virtual bool StoreKey(const std::string& keyId, const SecureString& key) = 0;
    virtual std::unique_ptr<SecureString> RetrieveKey(const std::string& keyId) = 0;
    virtual bool DeleteKey(const std::string& keyId) = 0;
    virtual bool KeyExists(const std::string& keyId) = 0;
    virtual std::vector<std::string> ListKeys() = 0;
    
    // 密钥派生
    virtual std::unique_ptr<SecureString> DeriveKey(
        const std::string& masterKeyId,
        const std::string& context,
        size_t keyLength) = 0;
};

/**
 * 基于文件的安全密钥存储实现
 */
class FileSecureKeyStore : public SecureKeyStore {
private:
    std::string store_path_;
    SecureString master_password_;
    
public:
    FileSecureKeyStore(const std::string& storePath);
    
    bool Initialize(const SecureString& masterPassword);
    
    bool StoreKey(const std::string& keyId, const SecureString& key) override;
    std::unique_ptr<SecureString> RetrieveKey(const std::string& keyId) override;
    bool DeleteKey(const std::string& keyId) override;
    bool KeyExists(const std::string& keyId) override;
    std::vector<std::string> ListKeys() override;
    
    std::unique_ptr<SecureString> DeriveKey(
        const std::string& masterKeyId,
        const std::string& context,
        size_t keyLength) override;
        
private:
    std::string getKeyFilePath(const std::string& keyId);
    bool encryptAndSaveKey(const std::string& filePath, const SecureString& key);
    std::unique_ptr<SecureString> loadAndDecryptKey(const std::string& filePath);
};

/**
 * 内存密钥存储实现（用于临时密钥）
 */
class MemorySecureKeyStore : public SecureKeyStore {
private:
    std::map<std::string, std::unique_ptr<SecureString>> keys_;
    mutable std::mutex mutex_;
    
public:
    bool StoreKey(const std::string& keyId, const SecureString& key) override;
    std::unique_ptr<SecureString> RetrieveKey(const std::string& keyId) override;
    bool DeleteKey(const std::string& keyId) override;
    bool KeyExists(const std::string& keyId) override;
    std::vector<std::string> ListKeys() override;
    
    std::unique_ptr<SecureString> DeriveKey(
        const std::string& masterKeyId,
        const std::string& context,
        size_t keyLength) override;
        
    void ClearAll();
};
