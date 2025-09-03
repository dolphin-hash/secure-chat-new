#include "secure_random.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <openssl/err.h>

namespace SecureRandom {

bool SecurePRNG::GenerateBytes(unsigned char* buffer, size_t size) {
    if (!buffer || size == 0) {
        return false;
    }
    
    // 使用OpenSSL的密码学安全随机数生成器
    int result = RAND_bytes(buffer, static_cast<int>(size));
    if (result != 1) {
        unsigned long error = ERR_get_error();
        std::cerr << "安全随机数生成失败: " << ERR_error_string(error, nullptr) << std::endl;
        return false;
    }
    
    return true;
}

std::vector<unsigned char> SecurePRNG::GenerateBytes(size_t size) {
    std::vector<unsigned char> result(size);
    
    if (!GenerateBytes(result.data(), size)) {
        result.clear();
        return result;
    }
    
    return result;
}

uint32_t SecurePRNG::GenerateUInt32(uint32_t min, uint32_t max) {
    if (min > max) {
        std::swap(min, max);
    }
    
    if (min == max) {
        return min;
    }
    
    // 生成4字节随机数
    uint32_t random_value;
    if (!GenerateBytes(reinterpret_cast<unsigned char*>(&random_value), sizeof(random_value))) {
        // 如果失败，返回最小值作为安全回退
        std::cerr << "警告: 安全随机数生成失败，使用最小值作为回退" << std::endl;
        return min;
    }
    
    // 使用模运算避免偏差
    uint64_t range = static_cast<uint64_t>(max) - min + 1;
    uint64_t scaled = (static_cast<uint64_t>(random_value) * range) >> 32;
    
    return min + static_cast<uint32_t>(scaled);
}

std::string SecurePRNG::GenerateHexString(size_t length) {
    if (length == 0) {
        return "";
    }
    
    // 每个字节生成2个十六进制字符
    size_t bytes_needed = (length + 1) / 2;
    std::vector<unsigned char> random_bytes = GenerateBytes(bytes_needed);
    
    if (random_bytes.empty()) {
        return "";
    }
    
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    
    for (size_t i = 0; i < bytes_needed && ss.str().length() < length; ++i) {
        ss << std::setw(2) << static_cast<int>(random_bytes[i]);
    }
    
    std::string result = ss.str();
    if (result.length() > length) {
        result = result.substr(0, length);
    }
    
    return result;
}

std::string SecurePRNG::GenerateUUID(const std::string& prefix) {
    // 生成16字节随机数据
    std::vector<unsigned char> random_data = GenerateBytes(16);
    if (random_data.empty()) {
        return "";
    }
    
    std::stringstream ss;
    ss << prefix;
    if (!prefix.empty()) {
        ss << "_";
    }
    
    // 格式化为UUID风格：XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX
    ss << std::hex << std::setfill('0');
    
    for (int i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            ss << "-";
        }
        ss << std::setw(2) << static_cast<int>(random_data[i]);
    }
    
    return ss.str();
}

bool SecurePRNG::IsAvailable() {
    // 测试生成1字节随机数
    unsigned char test_byte;
    return GenerateBytes(&test_byte, 1);
}

}
