// secure_memory.cpp - 安全内存管理实现
#include "secure_memory.h"
#include <fstream>
#include <filesystem>
#include <mutex>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/aes.h>
// 文件权限设置所需头文件
#ifdef _WIN32
#include <io.h>         // for _chmod
#include <sys/stat.h>   // for _S_IREAD, _S_IWRITE
#else
#include <sys/stat.h>   // for chmod, S_IRUSR, S_IWUSR
#endif

// FileSecureKeyStore 实现
FileSecureKeyStore::FileSecureKeyStore(const std::string& storePath) 
    : store_path_(storePath) {
    // 确保存储目录存在
    std::filesystem::create_directories(storePath);
}

bool FileSecureKeyStore::Initialize(const SecureString& masterPassword) {
    master_password_ = std::move(const_cast<SecureString&>(masterPassword));
    return true;
}

std::string FileSecureKeyStore::getKeyFilePath(const std::string& keyId) {
    return store_path_ + "/" + keyId + ".key";
}

bool FileSecureKeyStore::encryptAndSaveKey(const std::string& filePath, const SecureString& key) {
    // 生成随机盐和IV
    std::vector<uint8_t> salt(32), iv(16);
    if (RAND_bytes(salt.data(), salt.size()) != 1 ||
        RAND_bytes(iv.data(), iv.size()) != 1) {
        return false;
    }
    
    // 从主密码派生加密密钥
    std::vector<uint8_t> derived_key(32);
    if (PKCS5_PBKDF2_HMAC(
        reinterpret_cast<const char*>(master_password_.data()),
        master_password_.size(),
        salt.data(), salt.size(),
        100000, // 迭代次数
        EVP_sha256(),
        derived_key.size(),
        derived_key.data()) != 1) {
        return false;
    }
    
    // AES-256-GCM 加密
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, derived_key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    std::vector<uint8_t> ciphertext(key.size());
    int len;
    if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, key.data(), key.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    // 获取认证标签
    std::vector<uint8_t> tag(16);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tag.size(), tag.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    
    EVP_CIPHER_CTX_free(ctx);
    
    // 写入文件：盐(32) + IV(16) + 标签(16) + 密文
    std::ofstream file(filePath, std::ios::binary);
    if (!file.is_open()) return false;
    
    file.write(reinterpret_cast<const char*>(salt.data()), salt.size());
    file.write(reinterpret_cast<const char*>(iv.data()), iv.size());
    file.write(reinterpret_cast<const char*>(tag.data()), tag.size());
    file.write(reinterpret_cast<const char*>(ciphertext.data()), ciphertext.size());
    
    file.close();
    
    // 🔒 设置安全密钥文件的权限：仅所有者可读写 (600)
#ifdef _WIN32
    // Windows: 使用 _chmod 设置文件权限
    _chmod(filePath.c_str(), _S_IREAD | _S_IWRITE);
#else
    // Unix/Linux: 使用 chmod 设置文件权限为 600 (仅所有者可读写)
    chmod(filePath.c_str(), S_IRUSR | S_IWUSR);
#endif
    
    // 安全清零临时数据
    OPENSSL_cleanse(derived_key.data(), derived_key.size());
    
    return true;
}

std::unique_ptr<SecureString> FileSecureKeyStore::loadAndDecryptKey(const std::string& filePath) {
    std::ifstream file(filePath, std::ios::binary);
    if (!file.is_open()) return nullptr;
    
    // 读取盐、IV、标签
    std::vector<uint8_t> salt(32), iv(16), tag(16);
    file.read(reinterpret_cast<char*>(salt.data()), salt.size());
    file.read(reinterpret_cast<char*>(iv.data()), iv.size());
    file.read(reinterpret_cast<char*>(tag.data()), tag.size());
    
    // 读取密文
    file.seekg(0, std::ios::end);
    size_t file_size = file.tellg();
    size_t ciphertext_size = file_size - salt.size() - iv.size() - tag.size();
    file.seekg(salt.size() + iv.size() + tag.size());
    
    std::vector<uint8_t> ciphertext(ciphertext_size);
    file.read(reinterpret_cast<char*>(ciphertext.data()), ciphertext_size);
    file.close();
    
    // 派生解密密钥
    std::vector<uint8_t> derived_key(32);
    if (PKCS5_PBKDF2_HMAC(
        reinterpret_cast<const char*>(master_password_.data()),
        master_password_.size(),
        salt.data(), salt.size(),
        100000,
        EVP_sha256(),
        derived_key.size(),
        derived_key.data()) != 1) {
        return nullptr;
    }
    
    // AES-256-GCM 解密
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return nullptr;
    
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, derived_key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return nullptr;
    }
    
    auto result = std::make_unique<SecureString>();
    result->resize(ciphertext_size);
    
    int len;
    if (EVP_DecryptUpdate(ctx, result->data(), &len, ciphertext.data(), ciphertext_size) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return nullptr;
    }
    
    // 设置认证标签
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag.size(), tag.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return nullptr;
    }
    
    if (EVP_DecryptFinal_ex(ctx, result->data() + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return nullptr;
    }
    
    EVP_CIPHER_CTX_free(ctx);
    
    // 安全清零临时数据
    OPENSSL_cleanse(derived_key.data(), derived_key.size());
    
    return result;
}

bool FileSecureKeyStore::StoreKey(const std::string& keyId, const SecureString& key) {
    return encryptAndSaveKey(getKeyFilePath(keyId), key);
}

std::unique_ptr<SecureString> FileSecureKeyStore::RetrieveKey(const std::string& keyId) {
    return loadAndDecryptKey(getKeyFilePath(keyId));
}

bool FileSecureKeyStore::DeleteKey(const std::string& keyId) {
    std::string filePath = getKeyFilePath(keyId);
    return std::filesystem::remove(filePath);
}

bool FileSecureKeyStore::KeyExists(const std::string& keyId) {
    return std::filesystem::exists(getKeyFilePath(keyId));
}

std::vector<std::string> FileSecureKeyStore::ListKeys() {
    std::vector<std::string> keys;
    for (const auto& entry : std::filesystem::directory_iterator(store_path_)) {
        if (entry.is_regular_file() && entry.path().extension() == ".key") {
            keys.push_back(entry.path().stem().string());
        }
    }
    return keys;
}

std::unique_ptr<SecureString> FileSecureKeyStore::DeriveKey(
    const std::string& masterKeyId,
    const std::string& context,
    size_t keyLength) {
    
    auto masterKey = RetrieveKey(masterKeyId);
    if (!masterKey) return nullptr;
    
    auto result = std::make_unique<SecureString>();
    result->resize(keyLength);
    
    // 使用HKDF派生密钥
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) return nullptr;
    
    if (EVP_PKEY_derive_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(pctx, masterKey->data(), masterKey->size()) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(pctx, reinterpret_cast<const unsigned char*>(context.c_str()), context.length()) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return nullptr;
    }
    
    size_t outlen = keyLength;
    if (EVP_PKEY_derive(pctx, result->data(), &outlen) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return nullptr;
    }
    
    EVP_PKEY_CTX_free(pctx);
    return result;
}

// MemorySecureKeyStore 实现
bool MemorySecureKeyStore::StoreKey(const std::string& keyId, const SecureString& key) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto newKey = std::make_unique<SecureString>();
    newKey->resize(key.size());
    std::memcpy(newKey->data(), key.data(), key.size());
    keys_[keyId] = std::move(newKey);
    return true;
}

std::unique_ptr<SecureString> MemorySecureKeyStore::RetrieveKey(const std::string& keyId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = keys_.find(keyId);
    if (it == keys_.end()) return nullptr;
    
    auto result = std::make_unique<SecureString>();
    result->resize(it->second->size());
    std::memcpy(result->data(), it->second->data(), it->second->size());
    return result;
}

bool MemorySecureKeyStore::DeleteKey(const std::string& keyId) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = keys_.find(keyId);
    if (it == keys_.end()) return false;
    
    keys_.erase(it);
    return true;
}

bool MemorySecureKeyStore::KeyExists(const std::string& keyId) {
    std::lock_guard<std::mutex> lock(mutex_);
    return keys_.find(keyId) != keys_.end();
}

std::vector<std::string> MemorySecureKeyStore::ListKeys() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> result;
    for (const auto& pair : keys_) {
        result.push_back(pair.first);
    }
    return result;
}

std::unique_ptr<SecureString> MemorySecureKeyStore::DeriveKey(
    const std::string& masterKeyId,
    const std::string& context,
    size_t keyLength) {
    
    auto masterKey = RetrieveKey(masterKeyId);
    if (!masterKey) return nullptr;
    
    auto result = std::make_unique<SecureString>();
    result->resize(keyLength);
    
    // 使用HKDF派生密钥
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) return nullptr;
    
    if (EVP_PKEY_derive_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(pctx, masterKey->data(), masterKey->size()) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(pctx, reinterpret_cast<const unsigned char*>(context.c_str()), context.length()) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return nullptr;
    }
    
    size_t outlen = keyLength;
    if (EVP_PKEY_derive(pctx, result->data(), &outlen) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return nullptr;
    }
    
    EVP_PKEY_CTX_free(pctx);
    return result;
}

void MemorySecureKeyStore::ClearAll() {
    std::lock_guard<std::mutex> lock(mutex_);
    keys_.clear();
}
