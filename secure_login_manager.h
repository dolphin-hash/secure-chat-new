#ifndef SECURE_LOGIN_MANAGER_H
#define SECURE_LOGIN_MANAGER_H

#include <string>
#include <chrono>
#include <map>
#include <mutex>
#include <set>
#include <vector>
#include "secure_random.h"
#include "secure_string_utils.h"

namespace SecureLogin {

// 登录会话状态
struct LoginSession {
    std::string nonce;                                    // 防重放随机数
    std::chrono::steady_clock::time_point created_at;     // 创建时间
    std::chrono::steady_clock::time_point last_activity;  // 最后活动时间
    std::string client_ip;                                // 客户端IP
    int login_attempts;                                   // 登录尝试次数
    bool is_authenticated;                                // 是否已认证
};

// 安全登录管理器
class SecureLoginManager {
public:
    // 单例模式
    static SecureLoginManager& getInstance();
    
    // 生成登录挑战（包含nonce）
    std::string GenerateLoginChallenge(const std::string& client_ip);
    
    // 验证登录响应
    bool ValidateLoginResponse(const std::string& username, 
                              const std::string& nonce,
                              const std::string& rsa_pem,
                              const std::string& ec_pem,
                              const std::vector<unsigned char>& signature,
                              const std::string& client_ip);
    
    // 检查是否存在竞态条件
    bool IsUserLoginInProgress(const std::string& username);
    
    // 标记用户登录开始
    bool StartUserLogin(const std::string& username, const std::string& client_ip);
    
    // 完成用户登录
    void CompleteUserLogin(const std::string& username);
    
    // 清理过期会话
    void CleanupExpiredSessions();
    
    // 检查用户是否已达到最大登录尝试次数
    bool IsUserBlocked(const std::string& client_ip);
    
    // 记录登录失败
    void RecordLoginFailure(const std::string& client_ip);
    
    // 验证会话超时
    bool IsSessionValid(const std::string& username);
    
    // 更新会话活动时间
    void UpdateSessionActivity(const std::string& username);
    
    // 注销用户
    void LogoutUser(const std::string& username);
    
    // 创建安全会话
    bool CreateSecureSession(const std::string& username, const std::string& client_ip);

private:
    SecureLoginManager() = default;
    ~SecureLoginManager() = default;
    SecureLoginManager(const SecureLoginManager&) = delete;
    SecureLoginManager& operator=(const SecureLoginManager&) = delete;
    
    // 生成安全随机nonce
    std::string GenerateSecureNonce();
    
    // 验证nonce的时效性
    bool IsNonceValid(const std::string& nonce);
    
    mutable std::mutex sessions_mutex_;
    std::map<std::string, LoginSession> active_sessions_;  // username -> session
    
    mutable std::mutex challenges_mutex_;
    std::map<std::string, std::chrono::steady_clock::time_point> pending_challenges_;  // nonce -> created_time
    
    mutable std::mutex login_attempts_mutex_;
    std::map<std::string, std::pair<int, std::chrono::steady_clock::time_point>> login_attempts_;  // ip -> (attempts, last_attempt)
    
    mutable std::mutex login_progress_mutex_;
    std::set<std::string> users_in_login_progress_;  // 正在登录过程中的用户名
    
    // 配置参数
    static constexpr int MAX_LOGIN_ATTEMPTS = 5;
    static constexpr std::chrono::minutes LOGIN_BLOCK_DURATION{15};
    static constexpr std::chrono::minutes SESSION_TIMEOUT{30};
    static constexpr std::chrono::minutes CHALLENGE_TIMEOUT{5};
    static constexpr size_t NONCE_SIZE = 32;
};

}

#endif // SECURE_LOGIN_MANAGER_H
