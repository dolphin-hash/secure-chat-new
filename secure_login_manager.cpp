#include "secure_login_manager.h"
#include "crypto.h"
#include <iostream>
#include <iomanip>
#include <sstream>
#include <algorithm>

namespace SecureLogin {

SecureLoginManager& SecureLoginManager::getInstance() {
    static SecureLoginManager instance;
    return instance;
}

std::string SecureLoginManager::GenerateSecureNonce() {
    // 使用密码学安全随机数生成nonce
    return SecureRandom::SecurePRNG::GenerateHexString(NONCE_SIZE * 2);  // *2因为每字节需要2个十六进制字符
}

std::string SecureLoginManager::GenerateLoginChallenge(const std::string& client_ip) {
    // 检查IP是否被阻止
    if (IsUserBlocked(client_ip)) {
        return "";  // 返回空字符串表示被阻止
    }
    
    std::string nonce = GenerateSecureNonce();
    auto now = std::chrono::steady_clock::now();
    
    {
        std::lock_guard<std::mutex> lock(challenges_mutex_);
        pending_challenges_[nonce] = now;
    }
    
    // 清理过期的挑战
    CleanupExpiredSessions();
    
    return nonce;
}

bool SecureLoginManager::IsNonceValid(const std::string& nonce) {
    std::lock_guard<std::mutex> lock(challenges_mutex_);
    
    auto it = pending_challenges_.find(nonce);
    if (it == pending_challenges_.end()) {
        return false;  // nonce不存在
    }
    
    auto now = std::chrono::steady_clock::now();
    if (now - it->second > CHALLENGE_TIMEOUT) {
        pending_challenges_.erase(it);  // 清理过期nonce
        return false;  // nonce已过期
    }
    
    return true;
}

bool SecureLoginManager::ValidateLoginResponse(const std::string& username, 
                                              const std::string& nonce,
                                              const std::string& rsa_pem,
                                              const std::string& ec_pem,
                                              const std::vector<unsigned char>& signature,
                                              const std::string& client_ip) {
    // std::cout << "开始验证用户 '" << username << "' 的登录响应..." << std::endl;
    
    // 1. 验证nonce
    // std::cout << "步骤1: 验证nonce..." << std::endl;
    if (!IsNonceValid(nonce)) {
        std::cout << "登录失败: 无效或过期的nonce for user " << username << std::endl;
        RecordLoginFailure(client_ip);
        return false;
    }
    // std::cout << "nonce验证通过" << std::endl;
    
    // 2. 检查用户是否正在登录过程中（防止竞态条件）
    // std::cout << "步骤2: 检查登录状态..." << std::endl;
    if (IsUserLoginInProgress(username)) {
        std::cout << "登录失败: 用户 " << username << " 正在登录过程中" << std::endl;
        RecordLoginFailure(client_ip);
        return false;
    }
    // std::cout << "登录状态检查通过" << std::endl;
    
    // 3. 开始登录过程
    // std::cout << "步骤3: 开始登录过程..." << std::endl;
    if (!StartUserLogin(username, client_ip)) {
        std::cout << "登录失败: 无法开始登录过程 for user " << username << std::endl;
        RecordLoginFailure(client_ip);
        return false;
    }
    // std::cout << "登录过程启动成功" << std::endl;
    
    // 4. 验证签名（签名应该包含nonce以防重放）
    // std::cout << "步骤4: 解析RSA公钥..." << std::endl;
    auto rsa_pub_key = PEMToPublicKey(rsa_pem);
    if (!rsa_pub_key) {
        std::cout << "登录失败: 无效的RSA公钥 for user " << username << std::endl;
        CompleteUserLogin(username);  // 清理登录状态
        RecordLoginFailure(client_ip);
        return false;
    }
    // std::cout << "RSA公钥解析成功" << std::endl;
    
    // 构建要验证的数据：ec_pem + nonce
    // std::cout << "步骤5: 构建验证数据..." << std::endl;
    std::string data_to_verify = ec_pem + nonce;
    std::vector<char> verify_data(data_to_verify.begin(), data_to_verify.end());
    // std::cout << "验证数据构建完成，大小: " << verify_data.size() << " 字节" << std::endl;
    
    // std::cout << "步骤6: 开始签名验证..." << std::endl;
    if (!VerifySignature(rsa_pub_key.get(), verify_data, signature)) {
        std::cout << "登录失败: 签名验证失败 for user " << username << std::endl;
        CompleteUserLogin(username);  // 清理登录状态
        RecordLoginFailure(client_ip);
        return false;
    }
    // std::cout << "签名验证成功" << std::endl;
    
    // 5. 验证EC公钥的有效性
    // std::cout << "步骤7: 验证EC公钥..." << std::endl;
    auto ec_pub_key = PEMToPublicKey(ec_pem);
    if (!ec_pub_key) {
        std::cout << "登录失败: 无效的EC公钥 for user " << username << std::endl;
        CompleteUserLogin(username);  // 清理登录状态
        RecordLoginFailure(client_ip);
        return false;
    }
    // std::cout << "EC公钥验证成功" << std::endl;
    
    // 6. 消费nonce（防止重放）
    // std::cout << "步骤8: 清理nonce..." << std::endl;
    {
        std::lock_guard<std::mutex> lock(challenges_mutex_);
        pending_challenges_.erase(nonce);
    }
    // std::cout << "nonce清理完成" << std::endl;
    
    // std::cout << "用户 '" << username << "' 登录验证完全成功！" << std::endl;
    return true;
}

bool SecureLoginManager::IsUserLoginInProgress(const std::string& username) {
    std::lock_guard<std::mutex> lock(login_progress_mutex_);
    return users_in_login_progress_.find(username) != users_in_login_progress_.end();
}

bool SecureLoginManager::StartUserLogin(const std::string& username, const std::string& client_ip) {
    (void)client_ip; // 暂时未使用，避免编译警告
    std::lock_guard<std::mutex> lock(login_progress_mutex_);
    
    // 检查是否已经在登录中
    if (users_in_login_progress_.find(username) != users_in_login_progress_.end()) {
        return false;
    }
    
    users_in_login_progress_.insert(username);
    return true;
}

void SecureLoginManager::CompleteUserLogin(const std::string& username) {
    std::lock_guard<std::mutex> lock(login_progress_mutex_);
    users_in_login_progress_.erase(username);
}

bool SecureLoginManager::IsUserBlocked(const std::string& client_ip) {
    std::lock_guard<std::mutex> lock(login_attempts_mutex_);
    
    auto it = login_attempts_.find(client_ip);
    if (it == login_attempts_.end()) {
        return false;  // 没有记录，未被阻止
    }
    
    auto now = std::chrono::steady_clock::now();
    if (now - it->second.second > LOGIN_BLOCK_DURATION) {
        login_attempts_.erase(it);  // 清理过期记录
        return false;
    }
    
    return it->second.first >= MAX_LOGIN_ATTEMPTS;
}

void SecureLoginManager::RecordLoginFailure(const std::string& client_ip) {
    std::lock_guard<std::mutex> lock(login_attempts_mutex_);
    
    auto now = std::chrono::steady_clock::now();
    auto it = login_attempts_.find(client_ip);
    
    if (it == login_attempts_.end()) {
        login_attempts_[client_ip] = {1, now};
    } else {
        // 如果上次失败超过阻止持续时间，重置计数
        if (now - it->second.second > LOGIN_BLOCK_DURATION) {
            login_attempts_[client_ip] = {1, now};
        } else {
            login_attempts_[client_ip] = {it->second.first + 1, now};
        }
    }
    
    if (login_attempts_[client_ip].first >= MAX_LOGIN_ATTEMPTS) {
        std::cout << "IP " << client_ip << " 已被阻止，登录失败次数过多" << std::endl;
    }
}

bool SecureLoginManager::IsSessionValid(const std::string& username) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    
    auto it = active_sessions_.find(username);
    if (it == active_sessions_.end()) {
        return false;
    }
    
    auto now = std::chrono::steady_clock::now();
    if (now - it->second.last_activity > SESSION_TIMEOUT) {
        active_sessions_.erase(it);  // 清理过期会话
        return false;
    }
    
    return it->second.is_authenticated;
}

void SecureLoginManager::UpdateSessionActivity(const std::string& username) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    
    auto it = active_sessions_.find(username);
    if (it != active_sessions_.end()) {
        it->second.last_activity = std::chrono::steady_clock::now();
    }
}

void SecureLoginManager::LogoutUser(const std::string& username) {
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        active_sessions_.erase(username);
    }
    
    {
        std::lock_guard<std::mutex> lock(login_progress_mutex_);
        users_in_login_progress_.erase(username);
    }
}

void SecureLoginManager::CleanupExpiredSessions() {
    auto now = std::chrono::steady_clock::now();
    
    // 清理过期的挑战
    {
        std::lock_guard<std::mutex> lock(challenges_mutex_);
        auto it = pending_challenges_.begin();
        while (it != pending_challenges_.end()) {
            if (now - it->second > CHALLENGE_TIMEOUT) {
                it = pending_challenges_.erase(it);
            } else {
                ++it;
            }
        }
    }
    
    // 清理过期的会话
    {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        auto it = active_sessions_.begin();
        while (it != active_sessions_.end()) {
            if (now - it->second.last_activity > SESSION_TIMEOUT) {
                // std::cout << "会话超时，清理用户: " << it->first << std::endl;
                it = active_sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }
    
    // 清理过期的登录尝试记录
    {
        std::lock_guard<std::mutex> lock(login_attempts_mutex_);
        auto it = login_attempts_.begin();
        while (it != login_attempts_.end()) {
            if (now - it->second.second > LOGIN_BLOCK_DURATION) {
                it = login_attempts_.erase(it);
            } else {
                ++it;
            }
        }
    }
}

bool SecureLoginManager::CreateSecureSession(const std::string& username, const std::string& client_ip) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    
    auto now = std::chrono::steady_clock::now();
    LoginSession session;
    session.created_at = now;
    session.last_activity = now;
    session.client_ip = client_ip;
    session.login_attempts = 0;
    session.is_authenticated = true;
    
    active_sessions_[username] = session;
    return true;
}

}
