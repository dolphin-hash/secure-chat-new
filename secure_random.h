#ifndef SECURE_RANDOM_H
#define SECURE_RANDOM_H

#include <vector>
#include <string>
#include <openssl/rand.h>

namespace SecureRandom {

/**
 * 密码学安全的随机数生成器
 * 使用OpenSSL的RAND_bytes，基于系统熵源
 */
class SecurePRNG {
public:
    /**
     * 生成密码学安全的随机字节
     * @param buffer 输出缓冲区
     * @param size 要生成的字节数
     * @return 成功返回true
     */
    static bool GenerateBytes(unsigned char* buffer, size_t size);
    
    /**
     * 生成密码学安全的随机字节向量
     * @param size 要生成的字节数
     * @return 随机字节向量，失败时为空
     */
    static std::vector<unsigned char> GenerateBytes(size_t size);
    
    /**
     * 生成密码学安全的随机整数
     * @param min 最小值（包含）
     * @param max 最大值（包含）
     * @return 随机整数
     */
    static uint32_t GenerateUInt32(uint32_t min = 0, uint32_t max = UINT32_MAX);
    
    /**
     * 生成密码学安全的随机十六进制字符串
     * @param length 字符串长度
     * @return 十六进制字符串，失败时为空
     */
    static std::string GenerateHexString(size_t length);
    
    /**
     * 生成密码学安全的UUID风格字符串
     * @param prefix 前缀
     * @return UUID字符串
     */
    static std::string GenerateUUID(const std::string& prefix = "");
    
    /**
     * 检查随机数生成器是否可用
     * @return 可用返回true
     */
    static bool IsAvailable();
    
private:
    SecurePRNG() = delete;
    ~SecurePRNG() = delete;
    SecurePRNG(const SecurePRNG&) = delete;
    SecurePRNG& operator=(const SecurePRNG&) = delete;
};

}

#endif // SECURE_RANDOM_H
