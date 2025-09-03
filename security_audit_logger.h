// security_audit_logger.h - 安全审计日志系统
#pragma once

#include <string>
#include <fstream>
#include <mutex>
#include <chrono>
#include <vector>
#include <memory>
#include <queue>
#include <condition_variable>
#include <atomic>
#include <thread>

/**
 * 安全事件类型
 */
enum class SecurityEventType {
    KEY_EXCHANGE_SUCCESS,
    KEY_EXCHANGE_FAILURE,
    SIGNATURE_VERIFICATION_SUCCESS,
    SIGNATURE_VERIFICATION_FAILURE,
    TRUST_ESTABLISHMENT,
    TRUST_VIOLATION,
    LOGIN_ATTEMPT,
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    MESSAGE_ENCRYPTION,
    MESSAGE_DECRYPTION,
    SUSPICIOUS_ACTIVITY,
    PROTOCOL_VIOLATION,
    RATE_LIMIT_EXCEEDED,
    UNAUTHORIZED_ACCESS_ATTEMPT,
    KEY_ROTATION,
    SESSION_START,
    SESSION_END
};

/**
 * 安全事件严重级别
 */
enum class SecurityLevel {
    INFO,
    WARNING,
    CRITICAL,
    EMERGENCY
};

/**
 * 安全审计事件
 */
struct SecurityAuditEvent {
    std::chrono::system_clock::time_point timestamp;
    SecurityEventType event_type;
    SecurityLevel level;
    std::string source_ip;
    std::string user_id;
    std::string peer_id;
    std::string description;
    std::string additional_data;
    
    // 序列化为JSON格式
    std::string toJson() const;
    
    // 从JSON反序列化
    static SecurityAuditEvent fromJson(const std::string& json);
};

/**
 * 安全审计日志接口
 */
class SecurityAuditLogger {
public:
    // 统计信息结构
    struct Statistics {
        uint64_t total_events = 0;
        uint64_t login_attempts = 0;
        uint64_t login_successes = 0;
        uint64_t login_failures = 0;
        uint64_t key_exchanges = 0;
        uint64_t trust_violations = 0;
        uint64_t suspicious_activities = 0;
        uint64_t encryption_operations = 0;
        uint64_t decryption_operations = 0;
        std::chrono::system_clock::time_point last_activity_time;
    };
    
    virtual ~SecurityAuditLogger() = default;
    
    virtual void LogEvent(const SecurityAuditEvent& event) = 0;
    virtual std::vector<SecurityAuditEvent> GetEvents(
        const std::chrono::system_clock::time_point& start,
        const std::chrono::system_clock::time_point& end,
        SecurityLevel min_level = SecurityLevel::INFO) = 0;
    virtual void ClearOldEvents(const std::chrono::system_clock::time_point& before) = 0;
    virtual void SetLogLevel(SecurityLevel level) = 0;
    
    // 便捷的日志记录方法
    void LogKeyExchange(const std::string& peer, bool success, const std::string& details = "");
    void LogSignatureVerification(const std::string& peer, bool success, const std::string& details = "");
    void LogSuspiciousActivity(const std::string& description, const std::string& source_ip = "", const std::string& user_id = "");
    void LogTrustChange(const std::string& peer, const std::string& reason, bool violation = false);
    void LogLogin(const std::string& user_id, const std::string& source_ip, bool success, const std::string& reason = "");
    void LogMessage(const std::string& operation, const std::string& peer, bool success);
    void LogProtocolViolation(const std::string& description, const std::string& source_ip = "");
};

/**
 * 基于文件的安全审计日志实现
 */
class FileSecurityAuditLogger : public SecurityAuditLogger {
private:
    std::string log_file_path_;
    std::string index_file_path_;
    SecurityLevel min_log_level_;
    std::ofstream log_file_;
    mutable std::mutex mutex_;
    
    // 异步日志队列
    std::queue<SecurityAuditEvent> event_queue_;
    std::mutex queue_mutex_;
    std::condition_variable queue_cv_;
    std::thread worker_thread_;
    std::atomic<bool> stop_worker_;
    
public:
    explicit FileSecurityAuditLogger(const std::string& logFilePath);
    ~FileSecurityAuditLogger();
    
    void LogEvent(const SecurityAuditEvent& event) override;
    std::vector<SecurityAuditEvent> GetEvents(
        const std::chrono::system_clock::time_point& start,
        const std::chrono::system_clock::time_point& end,
        SecurityLevel min_level = SecurityLevel::INFO) override;
    void ClearOldEvents(const std::chrono::system_clock::time_point& before) override;
    void SetLogLevel(SecurityLevel level) override;
    
    // 日志轮转
    void RotateLog(size_t max_size_mb = 100);
    
private:
    void workerThread();
    void writeEventToFile(const SecurityAuditEvent& event);
    std::string formatEvent(const SecurityAuditEvent& event);
    bool shouldLog(SecurityLevel level) const;
};

/**
 * 内存安全审计日志实现（用于测试）
 */
class MemorySecurityAuditLogger : public SecurityAuditLogger {
private:
    std::vector<SecurityAuditEvent> events_;
    SecurityLevel min_log_level_;
    mutable std::mutex mutex_;
    size_t max_events_;
    
public:
    explicit MemorySecurityAuditLogger(size_t maxEvents = 10000);
    
    void LogEvent(const SecurityAuditEvent& event) override;
    std::vector<SecurityAuditEvent> GetEvents(
        const std::chrono::system_clock::time_point& start,
        const std::chrono::system_clock::time_point& end,
        SecurityLevel min_level = SecurityLevel::INFO) override;
    void ClearOldEvents(const std::chrono::system_clock::time_point& before) override;
    void SetLogLevel(SecurityLevel level) override;
    
    void ClearAll();
    size_t GetEventCount() const;

private:
    bool shouldLog(SecurityLevel level) const;
};

/**
 * 复合审计日志器 - 同时输出到多个目标
 */
class CompositeSecurityAuditLogger : public SecurityAuditLogger {
private:
    std::vector<std::unique_ptr<SecurityAuditLogger>> loggers_;
    
public:
    void AddLogger(std::unique_ptr<SecurityAuditLogger> logger);
    
    void LogEvent(const SecurityAuditEvent& event) override;
    std::vector<SecurityAuditEvent> GetEvents(
        const std::chrono::system_clock::time_point& start,
        const std::chrono::system_clock::time_point& end,
        SecurityLevel min_level = SecurityLevel::INFO) override;
    void ClearOldEvents(const std::chrono::system_clock::time_point& before) override;
    void SetLogLevel(SecurityLevel level) override;
};

/**
 * 全局安全审计日志单例
 */
class SecurityAudit {
private:
    static std::unique_ptr<SecurityAuditLogger> instance_;
    static std::mutex instance_mutex_;
    
public:
    static void Initialize(std::unique_ptr<SecurityAuditLogger> logger);
    static SecurityAuditLogger& Instance();
    static void Shutdown();
    
    // 全局便捷方法
    static void LogKeyExchange(const std::string& peer, bool success, const std::string& details = "");
    static void LogSignatureVerification(const std::string& peer, bool success, const std::string& details = "");
    static void LogSuspiciousActivity(const std::string& description, const std::string& source_ip = "", const std::string& user_id = "");
    static void LogTrustChange(const std::string& peer, const std::string& reason, bool violation = false);
    static void LogLogin(const std::string& user_id, const std::string& source_ip, bool success, const std::string& reason = "");
    static void LogMessage(const std::string& operation, const std::string& peer, bool success, const std::string& details = "");
};
