#include "secure_string_utils.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <cstring>
#include <algorithm>

namespace SecureStringUtils {

SecureString SecureStringConverter::FromStdString(std::string& source) {
    SecureString result(source);
    
    // 安全清理原始字符串
    OPENSSL_cleanse(const_cast<char*>(source.data()), source.size());
    source.clear();
    source.shrink_to_fit();
    
    return result;
}

SecureString SecureStringConverter::FromConstStdString(const std::string& source) {
    return SecureString(source);
}

SecureString SecureStringConverter::FromCString(const char* source, size_t length) {
    if (!source) return SecureString();
    
    if (length == 0) {
        length = std::strlen(source);
    }
    
    return SecureString(source, length);
}

SecureString SecureStringConverter::FromVector(std::vector<unsigned char>& source) {
    if (source.empty()) return SecureString();
    
    SecureString result(reinterpret_cast<const char*>(source.data()), source.size());
    
    // 安全清理原始向量
    OPENSSL_cleanse(source.data(), source.size());
    source.clear();
    source.shrink_to_fit();
    
    return result;
}

SecureString SecureStringConverter::ConcatenateSecure(const std::vector<const SecureString*>& strings) {
    if (strings.empty()) return SecureString();
    
    // 计算总长度
    size_t total_length = 0;
    for (const auto* str : strings) {
        if (str && !str->empty()) {
            total_length += str->size();
        }
    }
    
    if (total_length == 0) return SecureString();
    
    // 创建结果字符串
    SecureString result;
    result.resize(total_length);
    
    // 复制数据
    size_t offset = 0;
    for (const auto* str : strings) {
        if (str && !str->empty()) {
            std::memcpy(result.data() + offset, str->data(), str->size());
            offset += str->size();
        }
    }
    
    return result;
}

bool SecureStringConverter::SecureCompare(const SecureString& a, const SecureString& b) {
    if (a.size() != b.size()) {
        return false;
    }
    
    if (a.empty() && b.empty()) {
        return true;
    }
    
    // 使用OpenSSL的常时间比较函数
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::vector<unsigned char> SecureStringConverter::SecureHash(const SecureString& input) {
    if (input.empty()) return {};
    
    std::vector<unsigned char> hash(EVP_MAX_MD_SIZE);
    unsigned int hash_len = 0;
    
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, input.data(), input.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, hash.data(), &hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return {};
    }
    
    EVP_MD_CTX_free(ctx);
    hash.resize(hash_len);
    
    return hash;
}

}
