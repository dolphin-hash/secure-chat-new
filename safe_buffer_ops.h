// safe_buffer_ops.h - 安全的缓冲区操作函数
// 防止缓冲区溢出和边界检查
#pragma once

#include <cstring>
#include <vector>
#include <stdexcept>
#include <algorithm>
#include <cstdint>

namespace SafeBuffer {

// 安全的内存复制操作
class SafeMemoryOperations {
public:
    // 安全的memcpy替代，带边界检查
    template<typename T>
    static bool SafeMemcpy(T* dest, size_t dest_size, const void* src, size_t copy_size) {
        if (!dest || !src) {
            return false;
        }
        
        if (copy_size == 0) {
            return true;
        }
        
        if (copy_size > dest_size || copy_size > SIZE_MAX) {
            return false;
        }
        
        std::memcpy(dest, src, copy_size);
        return true;
    }
    
    // 安全的vector复制
    static bool SafeVectorCopy(std::vector<unsigned char>& dest, const void* src, size_t copy_size) {
        if (!src || copy_size == 0) {
            dest.clear();
            return true;
        }
        
        if (copy_size > SIZE_MAX) {
            return false;
        }
        
        try {
            dest.resize(copy_size);
            std::memcpy(dest.data(), src, copy_size);
            return true;
        } catch (const std::exception&) {
            dest.clear();
            return false;
        }
    }
    
    // 从缓冲区安全读取固定大小数据
    template<typename T>
    static bool SafeRead(T& value, const char*& ptr, const char* end) {
        if (ptr + sizeof(T) > end) {
            return false;
        }
        
        std::memcpy(&value, ptr, sizeof(T));
        ptr += sizeof(T);
        return true;
    }
    
    // 从缓冲区安全读取可变长度数据
    static bool SafeReadBuffer(std::vector<unsigned char>& buffer, size_t size, 
                              const char*& ptr, const char* end) {
        if (size == 0) {
            buffer.clear();
            return true;
        }
        
        if (ptr + size > end || size > SIZE_MAX) {
            return false;
        }
        
        try {
            buffer.resize(size);
            std::memcpy(buffer.data(), ptr, size);
            ptr += size;
            return true;
        } catch (const std::exception&) {
            buffer.clear();
            return false;
        }
    }
    
    // 安全读取字符串
    static bool SafeReadString(std::string& str, size_t size, 
                              const char*& ptr, const char* end) {
        if (size == 0) {
            str.clear();
            return true;
        }
        
        if (ptr + size > end || size > SIZE_MAX) {
            return false;
        }
        
        try {
            str.assign(ptr, size);
            ptr += size;
            return true;
        } catch (const std::exception&) {
            str.clear();
            return false;
        }
    }
    
    // 边界检查
    static bool CheckBounds(const char* ptr, size_t size, const char* end) {
        return ptr && end && (ptr + size <= end) && (size <= SIZE_MAX);
    }
    
    // 安全的指针推进
    static bool SafeAdvancePtr(const char*& ptr, size_t advance, const char* end) {
        if (!CheckBounds(ptr, advance, end)) {
            return false;
        }
        ptr += advance;
        return true;
    }
};

// 安全的数据包解析器
class SafePacketParser {
private:
    const char* data_;
    const char* current_;
    const char* end_;
    
public:
    SafePacketParser(const char* data, size_t size) 
        : data_(data), current_(data), end_(data + size) {
        if (!data || size == 0) {
            data_ = current_ = end_ = nullptr;
        }
    }
    
    // 检查是否还有数据可读
    bool HasData(size_t size = 1) const {
        return current_ && end_ && (current_ + size <= end_);
    }
    
    // 获取剩余数据大小
    size_t RemainingSize() const {
        if (!current_ || !end_ || current_ > end_) {
            return 0;
        }
        return end_ - current_;
    }
    
    // 读取固定大小的数据类型
    template<typename T>
    bool Read(T& value) {
        return SafeMemoryOperations::SafeRead(value, current_, end_);
    }
    
    // 读取缓冲区
    bool ReadBuffer(std::vector<unsigned char>& buffer, size_t size) {
        return SafeMemoryOperations::SafeReadBuffer(buffer, size, current_, end_);
    }
    
    // 读取字符串
    bool ReadString(std::string& str, size_t size) {
        return SafeMemoryOperations::SafeReadString(str, size, current_, end_);
    }
    
    // 跳过指定字节数
    bool Skip(size_t size) {
        return SafeMemoryOperations::SafeAdvancePtr(current_, size, end_);
    }
    
    // 重置到开始位置
    void Reset() {
        current_ = data_;
    }
    
    // 获取当前位置
    const char* CurrentPtr() const {
        return current_;
    }
    
    // 获取结束位置
    const char* EndPtr() const {
        return end_;
    }
};

// 异常类
class BufferOverflowException : public std::runtime_error {
public:
    explicit BufferOverflowException(const std::string& msg) 
        : std::runtime_error("Buffer overflow: " + msg) {}
};

class BufferUnderflowException : public std::runtime_error {
public:
    explicit BufferUnderflowException(const std::string& msg) 
        : std::runtime_error("Buffer underflow: " + msg) {}
};

} // namespace SafeBuffer
