// security_audit_logger.cpp - 安全审计日志系统实现
#include "security_audit_logger.h"
#include <sstream>
#include <iomanip>
#include <fstream>
#include <filesystem>
#include <algorithm>
#include <condition_variable>

// SecurityAuditEvent 实现
std::string SecurityAuditEvent::toJson() const {
    std::ostringstream json;
    auto time_t = std::chrono::system_clock::to_time_t(timestamp);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        timestamp.time_since_epoch()) % 1000;
    
    json << "{";
    json << "\"timestamp\":\"" << std::put_time(std::gmtime(&time_t), "%Y-%m-%dT%H:%M:%S") 
         << "." << std::setfill('0') << std::setw(3) << ms.count() << "Z\",";
    json << "\"event_type\":" << static_cast<int>(event_type) << ",";
    json << "\"level\":" << static_cast<int>(level) << ",";
    json << "\"source_ip\":\"" << source_ip << "\",";
    json << "\"user_id\":\"" << user_id << "\",";
    json << "\"peer_id\":\"" << peer_id << "\",";
    json << "\"description\":\"" << description << "\",";
    json << "\"additional_data\":\"" << additional_data << "\"";
    json << "}";
    
    return json.str();
}

SecurityAuditEvent SecurityAuditEvent::fromJson(const std::string& json) {
    (void)json; // 避免未使用参数警告
    // 简化的JSON解析 - 在实际项目中应使用专业的JSON库
    SecurityAuditEvent event;
    // TODO: 实现完整的JSON解析
    return event;
}

// SecurityAuditLogger 便捷方法实现
void SecurityAuditLogger::LogKeyExchange(const std::string& peer, bool success, const std::string& details) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.event_type = success ? SecurityEventType::KEY_EXCHANGE_SUCCESS : SecurityEventType::KEY_EXCHANGE_FAILURE;
    event.level = success ? SecurityLevel::INFO : SecurityLevel::WARNING;
    event.peer_id = peer;
    event.description = success ? "密钥交换成功" : "密钥交换失败";
    event.additional_data = details;
    LogEvent(event);
}

void SecurityAuditLogger::LogSignatureVerification(const std::string& peer, bool success, const std::string& details) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.event_type = success ? SecurityEventType::SIGNATURE_VERIFICATION_SUCCESS : SecurityEventType::SIGNATURE_VERIFICATION_FAILURE;
    event.level = success ? SecurityLevel::INFO : SecurityLevel::CRITICAL;
    event.peer_id = peer;
    event.description = success ? "数字签名验证成功" : "数字签名验证失败";
    event.additional_data = details;
    LogEvent(event);
}

void SecurityAuditLogger::LogSuspiciousActivity(const std::string& description, const std::string& source_ip, const std::string& user_id) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.event_type = SecurityEventType::SUSPICIOUS_ACTIVITY;
    event.level = SecurityLevel::CRITICAL;
    event.source_ip = source_ip;
    event.user_id = user_id;
    event.description = description;
    LogEvent(event);
}

void SecurityAuditLogger::LogTrustChange(const std::string& peer, const std::string& reason, bool violation) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.event_type = violation ? SecurityEventType::TRUST_VIOLATION : SecurityEventType::TRUST_ESTABLISHMENT;
    event.level = violation ? SecurityLevel::CRITICAL : SecurityLevel::INFO;
    event.peer_id = peer;
    event.description = violation ? "信任关系违反" : "信任关系建立";
    event.additional_data = reason;
    LogEvent(event);
}

void SecurityAuditLogger::LogLogin(const std::string& user_id, const std::string& source_ip, bool success, const std::string& reason) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.event_type = success ? SecurityEventType::LOGIN_SUCCESS : SecurityEventType::LOGIN_FAILURE;
    event.level = success ? SecurityLevel::INFO : SecurityLevel::WARNING;
    event.source_ip = source_ip;
    event.user_id = user_id;
    event.description = success ? "登录成功" : "登录失败";
    event.additional_data = reason;
    LogEvent(event);
}

void SecurityAuditLogger::LogMessage(const std::string& operation, const std::string& peer, bool success) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.event_type = operation == "encrypt" ? SecurityEventType::MESSAGE_ENCRYPTION : SecurityEventType::MESSAGE_DECRYPTION;
    event.level = success ? SecurityLevel::INFO : SecurityLevel::WARNING;
    event.peer_id = peer;
    event.description = operation + (success ? "成功" : "失败");
    LogEvent(event);
}

void SecurityAuditLogger::LogProtocolViolation(const std::string& description, const std::string& source_ip) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.event_type = SecurityEventType::PROTOCOL_VIOLATION;
    event.level = SecurityLevel::CRITICAL;
    event.source_ip = source_ip;
    event.description = description;
    LogEvent(event);
}

// FileSecurityAuditLogger 实现
FileSecurityAuditLogger::FileSecurityAuditLogger(const std::string& logFilePath)
    : log_file_path_(logFilePath)
    , index_file_path_(logFilePath + ".idx")
    , min_log_level_(SecurityLevel::INFO)
    , stop_worker_(false) {
    
    // 确保日志目录存在
    std::filesystem::create_directories(std::filesystem::path(logFilePath).parent_path());
    
    // 打开日志文件
    log_file_.open(log_file_path_, std::ios::app);
    
    // 启动工作线程
    worker_thread_ = std::thread(&FileSecurityAuditLogger::workerThread, this);
}

FileSecurityAuditLogger::~FileSecurityAuditLogger() {
    stop_worker_ = true;
    queue_cv_.notify_all();
    if (worker_thread_.joinable()) {
        worker_thread_.join();
    }
    if (log_file_.is_open()) {
        log_file_.close();
    }
}

void FileSecurityAuditLogger::LogEvent(const SecurityAuditEvent& event) {
    if (!shouldLog(event.level)) return;
    
    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        event_queue_.push(event);
    }
    queue_cv_.notify_one();
}

void FileSecurityAuditLogger::workerThread() {
    while (!stop_worker_) {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        queue_cv_.wait(lock, [this] { return !event_queue_.empty() || stop_worker_; });
        
        while (!event_queue_.empty()) {
            SecurityAuditEvent event = event_queue_.front();
            event_queue_.pop();
            lock.unlock();
            
            writeEventToFile(event);
            
            lock.lock();
        }
    }
}

void FileSecurityAuditLogger::writeEventToFile(const SecurityAuditEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (log_file_.is_open()) {
        log_file_ << formatEvent(event) << std::endl;
        log_file_.flush();
    }
}

std::string FileSecurityAuditLogger::formatEvent(const SecurityAuditEvent& event) {
    std::ostringstream oss;
    auto time_t = std::chrono::system_clock::to_time_t(event.timestamp);
    
    oss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S") << " ";
    
    // 事件级别
    switch (event.level) {
        case SecurityLevel::INFO: oss << "[INFO] "; break;
        case SecurityLevel::WARNING: oss << "[WARN] "; break;
        case SecurityLevel::CRITICAL: oss << "[CRIT] "; break;
        case SecurityLevel::EMERGENCY: oss << "[EMRG] "; break;
    }
    
    // 事件类型
    oss << "[" << static_cast<int>(event.event_type) << "] ";
    
    // 基本信息
    if (!event.user_id.empty()) oss << "User:" << event.user_id << " ";
    if (!event.peer_id.empty()) oss << "Peer:" << event.peer_id << " ";
    if (!event.source_ip.empty()) oss << "IP:" << event.source_ip << " ";
    
    // 描述
    oss << event.description;
    
    // 附加数据
    if (!event.additional_data.empty()) {
        oss << " | " << event.additional_data;
    }
    
    return oss.str();
}

bool FileSecurityAuditLogger::shouldLog(SecurityLevel level) const {
    return level >= min_log_level_;
}

std::vector<SecurityAuditEvent> FileSecurityAuditLogger::GetEvents(
    const std::chrono::system_clock::time_point& start,
    const std::chrono::system_clock::time_point& end,
    SecurityLevel min_level) {
    (void)start;     // 避免未使用参数警告
    (void)end;       // 避免未使用参数警告
    (void)min_level; // 避免未使用参数警告
    
    std::vector<SecurityAuditEvent> events;
    // TODO: 实现从文件读取和过滤事件
    return events;
}

void FileSecurityAuditLogger::ClearOldEvents(const std::chrono::system_clock::time_point& before) {
    (void)before; // 抑制未使用参数警告
    // TODO: 实现清理旧事件
}

void FileSecurityAuditLogger::SetLogLevel(SecurityLevel level) {
    std::lock_guard<std::mutex> lock(mutex_);
    min_log_level_ = level;
}

void FileSecurityAuditLogger::RotateLog(size_t max_size_mb) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (!std::filesystem::exists(log_file_path_)) return;
    
    auto file_size = std::filesystem::file_size(log_file_path_);
    if (file_size > max_size_mb * 1024 * 1024) {
        log_file_.close();
        
        // 重命名当前日志文件
        auto time_t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        std::ostringstream backup_name;
        backup_name << log_file_path_ << "." << std::put_time(std::localtime(&time_t), "%Y%m%d_%H%M%S");
        std::filesystem::rename(log_file_path_, backup_name.str());
        
        // 重新打开日志文件
        log_file_.open(log_file_path_, std::ios::app);
    }
}

// MemorySecurityAuditLogger 实现
MemorySecurityAuditLogger::MemorySecurityAuditLogger(size_t maxEvents)
    : min_log_level_(SecurityLevel::INFO), max_events_(maxEvents) {
}

void MemorySecurityAuditLogger::LogEvent(const SecurityAuditEvent& event) {
    if (!shouldLog(event.level)) return;
    
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(event);
    
    // 保持事件数量在限制内
    if (events_.size() > max_events_) {
        events_.erase(events_.begin(), events_.begin() + (events_.size() - max_events_));
    }
}

std::vector<SecurityAuditEvent> MemorySecurityAuditLogger::GetEvents(
    const std::chrono::system_clock::time_point& start,
    const std::chrono::system_clock::time_point& end,
    SecurityLevel min_level) {
    
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<SecurityAuditEvent> filtered_events;
    
    for (const auto& event : events_) {
        if (event.timestamp >= start && event.timestamp <= end && event.level >= min_level) {
            filtered_events.push_back(event);
        }
    }
    
    return filtered_events;
}

void MemorySecurityAuditLogger::ClearOldEvents(const std::chrono::system_clock::time_point& before) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.erase(
        std::remove_if(events_.begin(), events_.end(),
            [before](const SecurityAuditEvent& event) {
                return event.timestamp < before;
            }),
        events_.end());
}

void MemorySecurityAuditLogger::SetLogLevel(SecurityLevel level) {
    std::lock_guard<std::mutex> lock(mutex_);
    min_log_level_ = level;
}

void MemorySecurityAuditLogger::ClearAll() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
}

size_t MemorySecurityAuditLogger::GetEventCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_.size();
}

bool MemorySecurityAuditLogger::shouldLog(SecurityLevel level) const {
    return level >= min_log_level_;
}

// CompositeSecurityAuditLogger 实现
void CompositeSecurityAuditLogger::AddLogger(std::unique_ptr<SecurityAuditLogger> logger) {
    loggers_.push_back(std::move(logger));
}

void CompositeSecurityAuditLogger::LogEvent(const SecurityAuditEvent& event) {
    for (auto& logger : loggers_) {
        logger->LogEvent(event);
    }
}

std::vector<SecurityAuditEvent> CompositeSecurityAuditLogger::GetEvents(
    const std::chrono::system_clock::time_point& start,
    const std::chrono::system_clock::time_point& end,
    SecurityLevel min_level) {
    
    if (!loggers_.empty()) {
        return loggers_[0]->GetEvents(start, end, min_level);
    }
    return {};
}

void CompositeSecurityAuditLogger::ClearOldEvents(const std::chrono::system_clock::time_point& before) {
    for (auto& logger : loggers_) {
        logger->ClearOldEvents(before);
    }
}

void CompositeSecurityAuditLogger::SetLogLevel(SecurityLevel level) {
    for (auto& logger : loggers_) {
        logger->SetLogLevel(level);
    }
}

// SecurityAudit 单例实现
std::unique_ptr<SecurityAuditLogger> SecurityAudit::instance_;
std::mutex SecurityAudit::instance_mutex_;

void SecurityAudit::Initialize(std::unique_ptr<SecurityAuditLogger> logger) {
    std::lock_guard<std::mutex> lock(instance_mutex_);
    instance_ = std::move(logger);
}

SecurityAuditLogger& SecurityAudit::Instance() {
    std::lock_guard<std::mutex> lock(instance_mutex_);
    if (!instance_) {
        // 默认使用内存日志器
        instance_ = std::make_unique<MemorySecurityAuditLogger>();
    }
    return *instance_;
}

void SecurityAudit::Shutdown() {
    std::lock_guard<std::mutex> lock(instance_mutex_);
    instance_.reset();
}

void SecurityAudit::LogKeyExchange(const std::string& peer, bool success, const std::string& details) {
    Instance().LogKeyExchange(peer, success, details);
}

void SecurityAudit::LogSignatureVerification(const std::string& peer, bool success, const std::string& details) {
    Instance().LogSignatureVerification(peer, success, details);
}

void SecurityAudit::LogSuspiciousActivity(const std::string& description, const std::string& source_ip, const std::string& user_id) {
    Instance().LogSuspiciousActivity(description, source_ip, user_id);
}

void SecurityAudit::LogTrustChange(const std::string& peer, const std::string& reason, bool violation) {
    Instance().LogTrustChange(peer, reason, violation);
}

void SecurityAudit::LogLogin(const std::string& user_id, const std::string& source_ip, bool success, const std::string& reason) {
    Instance().LogLogin(user_id, source_ip, success, reason);
}

void SecurityAudit::LogMessage(const std::string& operation, const std::string& peer, bool success, const std::string& details) {
    SecurityAuditEvent event;
    event.timestamp = std::chrono::system_clock::now();
    if (operation == "encrypt") {
        event.event_type = SecurityEventType::MESSAGE_ENCRYPTION;
    } else if (operation == "decrypt") {
        event.event_type = SecurityEventType::MESSAGE_DECRYPTION;
    } else {
        event.event_type = SecurityEventType::MESSAGE_ENCRYPTION; // 默认
    }
    event.level = success ? SecurityLevel::INFO : SecurityLevel::WARNING;
    event.peer_id = peer;
    event.description = operation + (success ? " 成功" : " 失败");
    event.additional_data = details;
    Instance().LogEvent(event);
}
