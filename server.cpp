// server.cpp - v12.0 (支持离线消息存储的Linux版本)
#include "safe_buffer_ops.h"
#include "secure_login_manager.h"
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include <mutex>
#include <algorithm>
#include <map>
#include <sqlite3.h>
#include <chrono>
#include <atomic>
#include "crypto.h"
#include "pqcrypto.h"

// --- Linux 网络编程头文件 ---
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h> // 用于TCP_NODELAY
#include <unistd.h>
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>  // 用于socket非阻塞模式
#include <unistd.h> // 用于access函数检查文件存在性
// #include <sys/select.h> // 用于select函数 - 不再需要

// --- SSL/TLS 头文件 --- - 移除
// #include <openssl/ssl.h>
// #include <openssl/err.h>
// #include <openssl/x509.h>
// #include <openssl/x509_vfy.h>

// --- 为跨平台兼容性定义 Windows 类型 ---
typedef int SOCKET;
#define INVALID_SOCKET -1
#define SOCKET_ERROR -1
#define closesocket(s) close(s)

#define DEFAULT_PORT "8889"
#define MAX_BUFFER_SIZE 131072

// --- 消息类型枚举 (必须与客户端完全一致) ---
enum class MessageType : uint8_t {
    LOGIN_CHALLENGE_REQUEST = 9,  // 新增：请求登录挑战
    LOGIN_CHALLENGE_RESPONSE = 10, // 新增：登录挑战响应
    LOGIN_REQUEST_PFS = 11,       // 修改：原来的登录请求（保留向后兼容）
    LOGIN_SUCCESS = 2,
    LOGIN_FAILURE = 3,
    LOGIN_BLOCKED = 4,            // 新增：登录被阻止
    USER_LIST_UPDATE_PFS = 12,    // 修改：调整编号
    CHAT_MESSAGE_PFS = 13,        // 修改：调整编号
    PRIVATE_MESSAGE_PFS = 14,     // 修改：调整编号
    HEARTBEAT = 20,
    USER_LOGOUT = 21,             // 新增：用户优雅退出通知
    FILE_TRANSFER_REQUEST  = 30,
    FILE_TRANSFER_ACCEPT   = 31,
    FILE_TRANSFER_REJECT   = 32,
    FILE_CHUNK             = 33,
    FILE_TRANSFER_COMPLETE = 34,
    FILE_TRANSFER_ERROR    = 35,
    MESSAGE_RECEIPT_DELIVERED = 40,
    MESSAGE_RECEIPT_READ      = 41,
    
    // --- PQXDH抗量子协议新增类型 ---
    PQXDH_LOGIN_REQUEST   = 49, // PQXDH登录请求 (C->S)
    PQXDH_INIT_REQUEST    = 50, // PQXDH初始化请求 (C->S->C)
    PQXDH_INIT_RESPONSE   = 51, // PQXDH初始化响应 (C->S->C)
    PQXDH_SESSION_MESSAGE = 52, // PQXDH会话消息 (C->S->C)
    
    // --- 密钥更新类型 ---
    KEY_UPDATE_REQUEST    = 60, // 密钥更新请求 (C->S)
    KEY_UPDATE_SUCCESS    = 61, // 密钥更新成功确认 (S->C)
    KEY_UPDATE_FAILURE    = 62, // 密钥更新失败 (S->C)
};

// --- 用户信息结构 ---
struct UserInfo {
    SOCKET socket;
    // SSL* ssl;  // SSL连接对象 - 移除
    UniquePKey rsa_pub_key;
    UniquePKey ec_pub_key;
    std::string rsa_pem_cache;
    std::string ec_pem_cache;
    std::chrono::steady_clock::time_point last_heartbeat;
};

std::map<std::string, UserInfo> g_clients;
std::mutex g_clients_mutex;
sqlite3* g_db;
std::mutex g_db_mutex;
std::atomic<bool> g_server_running(true);

// --- SSL/TLS 全局变量 --- - 移除
// SSL_CTX* g_ssl_ctx = nullptr;

// --- 函数前向声明 ---
void BroadcastUserListPFS();
// bool InitializeSSL(); // 移除
// void CleanupSSL(); // 移除
// SSL* AcceptSSLConnection(SOCKET socket); // 移除

// --- 网络数据包收发函数 ---
bool SendPacket(SOCKET socket, const std::vector<char>& packet) {
    if (socket == INVALID_SOCKET || packet.empty()) return false;
    
    // 验证数据包大小
    if (packet.size() > MAX_BUFFER_SIZE) {
        std::cerr << "尝试发送过大的数据包 " << packet.size() << std::endl;
        return false;
    }
    
    uint32_t packet_size = htonl(packet.size());
    
    // 安全发送包大小
    int bytes_sent = send(socket, (char*)&packet_size, sizeof(packet_size), 0);
    if (bytes_sent <= 0) {
        int socket_error = errno;
        std::cerr << "发送包大小失败, socket错误代码: " << socket_error << " (" << strerror(socket_error) << ")" << std::endl;
        
        // 添加详细的错误分析
        if (socket_error == EAGAIN || socket_error == EWOULDBLOCK) {
            std::cerr << "发送缓冲区满，等待重试" << std::endl;
        } else if (socket_error == EPIPE || socket_error == ECONNRESET) {
            std::cerr << "连接已重置或断开" << std::endl;
        } else {
            std::cerr << "发送包大小失败, 底层socket错误，可能是连接被重置" << std::endl;
            std::cerr << "errno: " << socket_error << " (" << strerror(socket_error) << ")" << std::endl;
        }
        
        return false;
    }
    if (bytes_sent != sizeof(packet_size)) {
        std::cerr << "包大小发送不完整" << std::endl;
        return false;
    }
    
    // 分块发送数据包内容
    size_t total_sent = 0;
    while (total_sent < packet.size()) {
        size_t remaining = packet.size() - total_sent;
        size_t chunk_size = std::min(remaining, static_cast<size_t>(8192)); // 8KB块
        
        bytes_sent = send(socket, packet.data() + total_sent, chunk_size, 0);
        if (bytes_sent <= 0) {
            int socket_error = errno;
            std::cerr << "发送数据包内容失败, socket错误代码: " << socket_error << " (" << strerror(socket_error) << ")" << std::endl;
            return false;
        }
        
        total_sent += bytes_sent;
    }
    
    // 确保数据立即发送，不被缓冲
    // BIO_flush(SSL_get_wbio(ssl)); // 移除
    
    return true;
}

bool ReceivePacket(SOCKET socket, std::vector<char>& out_packet) {
    uint32_t packet_size_n;
    
    // 先真正读取包大小字段（不使用MSG_PEEK）
    int bytes_received = recv(socket, (char*)&packet_size_n, sizeof(packet_size_n), 0);
    if (bytes_received <= 0) {
        int socket_error = errno;
        if (bytes_received == 0) {
            std::cout << "客户端正常关闭连接（recv返回0）" << std::endl;
        } else if (socket_error == EAGAIN || socket_error == EWOULDBLOCK) {
            std::cerr << "接收超时或需要重试" << std::endl;
        } else if (socket_error == ECONNRESET || socket_error == EPIPE) {
            std::cerr << "连接已重置或断开" << std::endl;
        } else {
            std::cerr << "接收包大小失败, recv返回: " << bytes_received << std::endl;
            std::cerr << "errno: " << socket_error << " (" << strerror(socket_error) << ")" << std::endl;
        }
        return false;
    }
    
    // 验证接收到的字节数是否正确
    if (bytes_received != sizeof(packet_size_n)) {
        std::cerr << "包大小字段接收不完整" << std::endl;
        return false;
    }
    
    uint32_t packet_size_h = ntohl(packet_size_n);
    
    std::cout << "调试：收到包头，原始值: " << packet_size_n << ", 转换后大小: " << packet_size_h << std::endl;
    
    // 增强的大小验证
    if (packet_size_h == 0) {
        std::cerr << "数据包大小为0" << std::endl;
        return false;
    }
    
    if (packet_size_h > MAX_BUFFER_SIZE) {
        std::cerr << "数据包大小 " << packet_size_h << " 超出限制 " << MAX_BUFFER_SIZE << std::endl;
        return false;
    }
    
    // 使用SafeBuffer进行安全的内存分配
    try {
        out_packet.clear();
        out_packet.reserve(packet_size_h);
        out_packet.resize(packet_size_h);
    } catch (const std::exception& e) {
        std::cerr << "无法分配内存用于数据包: " << e.what() << std::endl;
        return false;
    }
    
    // 安全接收数据包内容
    size_t total_received = 0;
    while (total_received < packet_size_h) {
        size_t remaining = packet_size_h - total_received;
        size_t chunk_size = std::min(remaining, static_cast<size_t>(8192)); // 8KB块
        
        bytes_received = recv(socket, out_packet.data() + total_received, chunk_size, 0);
        if (bytes_received <= 0) {
            int socket_error = errno;
            if (socket_error == EAGAIN || socket_error == EWOULDBLOCK) {
                std::cerr << "接收数据包内容超时或需要重试" << std::endl;
            } else if (socket_error == ECONNRESET || socket_error == EPIPE) {
                std::cerr << "连接已重置或断开" << std::endl;
            } else {
                std::cerr << "接收数据包内容失败, 底层socket错误，可能是连接被重置" << std::endl;
                std::cerr << "errno: " << socket_error << " (" << strerror(socket_error) << ")" << std::endl;
            }
            out_packet.clear();
            return false;
        }
        
        total_received += bytes_received;
    }
    
    return true;
}


// --- 数据库辅助函数 ---
void init_database() {
    if (sqlite3_open("chat_server.db", &g_db)) {
        std::cerr << "无法打开数据库: " << sqlite3_errmsg(g_db) << std::endl;
        exit(1);
    }
    char* err_msg = 0;
    const char* sql = "CREATE TABLE IF NOT EXISTS offline_messages ("
                      "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                      "recipient TEXT NOT NULL,"
                      "packet BLOB NOT NULL,"
                      "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP);";
    if (sqlite3_exec(g_db, sql, 0, 0, &err_msg) != SQLITE_OK) {
        std::cerr << "SQL " << err_msg << std::endl;
        sqlite3_free(err_msg);
        exit(1);
    }
    
    // 清理损坏的离线消息
    const char* cleanup_sql = "DELETE FROM offline_messages WHERE packet IS NULL OR LENGTH(packet) = 0 OR LENGTH(packet) > 131072;";
    if (sqlite3_exec(g_db, cleanup_sql, 0, 0, &err_msg) != SQLITE_OK) {
        std::cerr << "清理损坏消息失败: " << err_msg << std::endl;
        sqlite3_free(err_msg);
    } else {
        std::cout << "已清理损坏的离线消息" << std::endl;
    }
    
    // 显示离线消息统计
    sqlite3_stmt* count_stmt;
    const char* count_sql = "SELECT COUNT(*) FROM offline_messages;";
    if (sqlite3_prepare_v2(g_db, count_sql, -1, &count_stmt, 0) == SQLITE_OK) {
        if (sqlite3_step(count_stmt) == SQLITE_ROW) {
            int count = sqlite3_column_int(count_stmt, 0);
            std::cout << "数据库中有 " << count << " 条离线消息待发送" << std::endl;
        }
    }
    sqlite3_finalize(count_stmt);
}

void store_offline_message(const std::string& recipient, const std::vector<char>& packet) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    sqlite3_stmt* stmt;
    const char* sql = "INSERT INTO offline_messages (recipient, packet) VALUES (?, ?);";
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, 0) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, recipient.c_str(), recipient.length(), SQLITE_STATIC);
        sqlite3_bind_blob(stmt, 2, packet.data(), packet.size(), SQLITE_STATIC);
        if (sqlite3_step(stmt) != SQLITE_DONE) {
            std::cerr << "数据库插入失败: " << sqlite3_errmsg(g_db) << std::endl;
        }
    }
    sqlite3_finalize(stmt);
}

void send_offline_messages(const std::string& username, SOCKET user_socket) {
    std::lock_guard<std::mutex> lock(g_db_mutex);
    sqlite3_stmt* stmt;
    const char* sql_select = "SELECT id, packet FROM offline_messages WHERE recipient = ? ORDER BY timestamp ASC;";
    
    if (sqlite3_prepare_v2(g_db, sql_select, -1, &stmt, 0) != SQLITE_OK) {
        std::cerr << "准备离线消息查询失败: " << sqlite3_errmsg(g_db) << std::endl;
        return;
    }
    
    sqlite3_bind_text(stmt, 1, username.c_str(), username.length(), SQLITE_STATIC);

    std::vector<int> sent_ids;
    int message_count = 0;
    const int MAX_OFFLINE_MESSAGES_PER_SESSION = 50; // 限制每次最多处理50条消息
    
    while (sqlite3_step(stmt) == SQLITE_ROW && message_count < MAX_OFFLINE_MESSAGES_PER_SESSION) {
        int msg_id = sqlite3_column_int(stmt, 0);
        const char* packet_data = (const char*)sqlite3_column_blob(stmt, 1);
        int packet_size = sqlite3_column_bytes(stmt, 1);
        
        // 验证数据包数据
        if (!packet_data || packet_size <= 0 || packet_size > MAX_BUFFER_SIZE) {
            std::cerr << "跳过无效的离线消息，ID: " << msg_id << ", 大小: " << packet_size << std::endl;
            sent_ids.push_back(msg_id); // 删除无效消息
            continue;
        }
        
        std::vector<char> packet(packet_data, packet_data + packet_size);
        message_count++;
        
        // 添加详细日志
        std::cout << "正在发送离线消息 #" << message_count << " 给用户 '" << username 
                  << "'，消息ID: " << msg_id << ", 大小: " << packet_size << " 字节" << std::endl;
        
        if (SendPacket(user_socket, packet)) {
            sent_ids.push_back(msg_id);
            std::cout << "离线消息 #" << message_count << " 发送成功" << std::endl;
        } else {
            std::cerr << "离线消息 #" << message_count << " 发送失败，停止发送剩余消息" << std::endl;
            break; // 发送失败时停止，避免连接进一步损坏
        }
    }
    sqlite3_finalize(stmt);
    
    std::cout << "为用户 '" << username << "' 处理了 " << message_count << " 条离线消息，成功发送 " << sent_ids.size() << " 条" << std::endl;

    if (!sent_ids.empty()) {
        std::cout << "开始清理已发送的离线消息..." << std::endl;
        std::string sql_delete = "DELETE FROM offline_messages WHERE id IN (";
        for (size_t i = 0; i < sent_ids.size(); ++i) {
            sql_delete += (i == 0 ? "?" : ",?");
        }
        sql_delete += ");";
        
        if (sqlite3_prepare_v2(g_db, sql_delete.c_str(), -1, &stmt, 0) == SQLITE_OK) {
            for (size_t i = 0; i < sent_ids.size(); ++i) {
                sqlite3_bind_int(stmt, i + 1, sent_ids[i]);
            }
            if (sqlite3_step(stmt) != SQLITE_DONE) {
                std::cerr << "数据库删除失败: " << sqlite3_errmsg(g_db) << std::endl;
            }
        }
        sqlite3_finalize(stmt);
        std::cout << "离线消息清理完成，删除了 " << sent_ids.size() << " 条消息" << std::endl;
    } else {
        std::cout << "没有需要清理的离线消息" << std::endl;
    }
    
    std::cout << "send_offline_messages 函数执行完成" << std::endl;
}

// 检测断开的连接 - 增强版本，支持多种检测方式
bool IsSocketConnected(SOCKET sock) {
    if (sock == INVALID_SOCKET) {
        return false;
    }
    
    // 第一步：使用SO_ERROR检查socket错误状态
    int socket_error = 0;
    socklen_t len = sizeof(socket_error);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &socket_error, &len) != 0) {
        // 如果getsockopt失败，socket可能已经被关闭，不要打印错误日志
        return false;
    }
    if (socket_error != 0) {
        return false;
    }
    
    // 第二步：使用select检查socket状态
    fd_set read_fds, write_fds, error_fds;
    FD_ZERO(&read_fds);
    FD_ZERO(&write_fds);  
    FD_ZERO(&error_fds);
    FD_SET(sock, &read_fds);
    FD_SET(sock, &error_fds);
    
    struct timeval timeout;
    timeout.tv_sec = 0;
    timeout.tv_usec = 1000; // 1ms超时
    
    int select_result = select(sock + 1, &read_fds, NULL, &error_fds, &timeout);
    
    if (select_result < 0) {
        std::cout << "连接检测: select失败 - " << strerror(errno) << std::endl;
        return false;
    }
    
    // 检查错误文件描述符集
    if (FD_ISSET(sock, &error_fds)) {
        std::cout << "连接检测: socket在错误集合中，连接异常" << std::endl;
        return false;
    }
    
    if (select_result == 0) {
        // 超时，没有事件，连接可能正常
        return true;
    } else if (FD_ISSET(sock, &read_fds)) {
        // 有数据可读，使用recv验证
        char buffer[1];
        int result = recv(sock, buffer, 1, MSG_PEEK | MSG_DONTWAIT);
        if (result == 0) {
            std::cout << "连接检测: recv返回0，连接已被对端关闭" << std::endl;
            return false;
        } else if (result < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                // 非阻塞模式下的正常情况，说明没有数据但连接正常
                return true;
            } else if (errno == ECONNRESET || errno == EPIPE || errno == ENOTCONN) {
                std::cout << "连接检测: recv检测到连接重置或断开，错误码=" << errno << " (" << strerror(errno) << ")" << std::endl;
                return false;
            } else {
                std::cout << "连接检测: recv其他错误，错误码=" << errno << " (" << strerror(errno) << ")" << std::endl;
                return false;
            }
        }
        return true; // 有数据可读，连接正常
    }
    
    return true; // 默认认为连接正常
}

// 清理断开的连接
void CleanupDisconnectedClients() {
    std::vector<std::string> disconnected_users;
    
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        auto now = std::chrono::steady_clock::now();
        
        for (auto it = g_clients.begin(); it != g_clients.end();) {
            const std::string& username = it->first;
            UserInfo& info = it->second;
            
            // 检查心跳超时（30秒无心跳视为断开，更快检测断线）
            auto time_since_heartbeat = std::chrono::duration_cast<std::chrono::seconds>(now - info.last_heartbeat).count();
            bool heartbeat_timeout = time_since_heartbeat > 30;
            
            // 为刚登录的用户提供更长的宽限期（避免在登录流程中被误清理）
            bool is_recent_login = time_since_heartbeat < 15; // 15秒内的登录给予宽限
            bool socket_disconnected = false;
            
            if (!is_recent_login) {
                socket_disconnected = !IsSocketConnected(info.socket);
                if (socket_disconnected) {
                    std::cout << "用户 '" << username << "' socket连接检测失败，距离登录: " << time_since_heartbeat << " 秒" << std::endl;
                }
            } else {
                std::cout << "用户 '" << username << "' 刚登录 " << time_since_heartbeat << " 秒，跳过socket连接检测（保护期内）" << std::endl;
            }
            
            if (heartbeat_timeout || socket_disconnected) {
                std::cout << "=== 用户连接清理开始 ===" << std::endl;
                std::cout << "用户: '" << username << "'" << std::endl;
                std::cout << "Socket ID: " << info.socket << std::endl;
                std::cout << "断开原因分析:" << std::endl;
                std::cout << "  - 心跳超时: " << (heartbeat_timeout ? "是" : "否") << " (距离上次心跳: " << time_since_heartbeat << "秒)" << std::endl;
                std::cout << "  - Socket断开: " << (socket_disconnected ? "是" : "否") << std::endl;
                std::cout << "  - 检测时间: " << std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count() << std::endl;
                
                closesocket(info.socket);
                disconnected_users.push_back(username);
                
                // 清理安全会话
                auto& login_manager = SecureLogin::SecureLoginManager::getInstance();
                login_manager.LogoutUser(username);
                
                it = g_clients.erase(it);
                std::cout << "用户 '" << username << "' 清理完成" << std::endl;
                std::cout << "=== 连接清理结束 ===" << std::endl;
            } else {
                ++it;
            }
        }
    }
    
    // 如果有用户断开，更新用户列表
    if (!disconnected_users.empty()) {
        BroadcastUserListPFS();
    }
}

// 心跳检测线程
void HeartbeatMonitor() {
    while (g_server_running) {
        std::this_thread::sleep_for(std::chrono::seconds(5)); // 每5秒检查一次，更快检测断线
        CleanupDisconnectedClients();
    }
}


// --- 广播与中继函数 ---
void BroadcastUserListPFS() {
    std::vector<char> packet;
    std::vector<SOCKET> recipient_sockets;
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        if (g_clients.empty()) return;
        packet.push_back(static_cast<char>(MessageType::USER_LIST_UPDATE_PFS));
        uint16_t user_count = htons(g_clients.size());
        packet.insert(packet.end(), (char*)&user_count, (char*)&user_count + sizeof(user_count));
        for (const auto& pair : g_clients) {
            const std::string& username = pair.first;
            const UserInfo& info = pair.second;
            const std::string& rsa_pem = info.rsa_pem_cache;
            const std::string& ec_pem = info.ec_pem_cache;
            uint8_t name_len = username.length();
            packet.push_back(name_len);
            packet.insert(packet.end(), username.begin(), username.end());
            uint16_t rsa_pem_len = htons(rsa_pem.length());
            packet.insert(packet.end(), (char*)&rsa_pem_len, (char*)&rsa_pem_len + sizeof(rsa_pem_len));
            packet.insert(packet.end(), rsa_pem.begin(), rsa_pem.end());
            uint16_t ec_pem_len = htons(ec_pem.length());
            packet.insert(packet.end(), (char*)&ec_pem_len, (char*)&ec_pem_len + sizeof(ec_pem_len));
            packet.insert(packet.end(), ec_pem.begin(), ec_pem.end());
            recipient_sockets.push_back(info.socket);
        }
    }
    std::cout << "准备广播用户列表，包大小: " << packet.size() << " 字节，目标socket数: " << recipient_sockets.size() << std::endl;
    for (SOCKET socket : recipient_sockets) {
        std::cout << "向socket " << socket << " 发送用户列表更新..." << std::endl;
        if (!SendPacket(socket, packet)) {
            std::cout << "错误：向socket " << socket << " 发送用户列表更新失败，包大小: " << packet.size() << " 字节" << std::endl;
        } else {
            std::cout << "成功向socket " << socket << " 发送用户列表更新" << std::endl;
        }
    }
}

void RelayPacketToRecipient(const std::vector<char>& packet) {
    if (packet.size() < 3) return;
    
    MessageType msg_type = static_cast<MessageType>(packet[0]);
    std::string recipient_name;
    
    const char* p = packet.data() + 1; // 跳过消息类型
    const char* end = packet.data() + packet.size();
    
    if (msg_type == MessageType::PRIVATE_MESSAGE_PFS) {
        // 私聊消息格式：消息类型 | 目标用户名长度 | 目标用户名 | 发送者名称长度 | 发送者名称 | ...
        if (p >= end) return;
        uint8_t target_name_len = *p++;
        if (p + target_name_len > end) return;
        recipient_name = std::string(p, target_name_len);
        std::cout << "转发私聊消息给: " << recipient_name << std::endl;
    } else {
        // 其他消息类型（回执等）：消息类型 | 接收者名称长度 | 接收者名称 | ...
        if (p >= end) return;
        uint8_t recipient_len = *p++;
        if (p + recipient_len > end) return;
        recipient_name = std::string(p, recipient_len);
        std::cout << "转发消息回执给: " << recipient_name << std::endl;
    }
    
    SOCKET recipient_socket = INVALID_SOCKET;
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        auto it = g_clients.find(recipient_name);
        if (it != g_clients.end()) {
            recipient_socket = it->second.socket;
        } else {
            std::cout << "用户 '" << recipient_name << "' 不在线，消息已存储。" << std::endl;
            store_offline_message(recipient_name, packet);
        }
    }

    if (recipient_socket != INVALID_SOCKET) {
        if (SendPacket(recipient_socket, packet)) {
            std::cout << "消息转发成功给: " << recipient_name << std::endl;
        } else {
            std::cout << "消息转发失败给: " << recipient_name << std::endl;
        }
    }
}

// --- 客户端处理函数 ---
void HandleClient(SOCKET clientSocket, std::string client_ip) {
    std::cout << "==========新客户端连接处理==========" << std::endl;
    std::cout << "客户端IP: " << client_ip << ", Socket: " << clientSocket << std::endl;
    
    std::string username;
    auto& login_manager = SecureLogin::SecureLoginManager::getInstance();
    
    // 首先进行SSL握手 - 移除
    // SSL* ssl = AcceptSSLConnection(clientSocket);
    // if (!ssl) {
    //     std::cerr << "SSL握手失败，关闭连接" << std::endl;
    //     closesocket(clientSocket);
    //     return;
    // }
    // std::cout << "客户端 " << client_ip << " SSL握手成功，开始应用层处理" << std::endl;
    
    std::vector<char> packet;
    // 循环处理登录前的消息
    // if (ReceivePacket(ssl, packet)) { // 改为 clientSocket
    if (ReceivePacket(clientSocket, packet)) {
        if (packet.empty()) {
            std::cout << "收到空包，断开连接" << std::endl;
            // SSL_shutdown(ssl); // 移除
            // SSL_free(ssl); // 移除
            close(clientSocket);
            return;
        }
        
        MessageType msg_type = static_cast<MessageType>(packet[0]);
        
        // 添加调试信息
        std::cout << "收到来自 " << client_ip << " 的消息类型: " << (int)msg_type << std::endl;
        
        if (msg_type == MessageType::LOGIN_CHALLENGE_REQUEST) {
            std::cout << "收到LOGIN_CHALLENGE_REQUEST，开始处理登录挑战..." << std::endl;
            std::cout << "数据包大小: " << packet.size() << " 字节" << std::endl;
            
            // 处理挑战请求
            if (packet.size() < 2) {
                close(clientSocket);
                return;
            }
            
            SafeBuffer::SafePacketParser parser(packet.data() + 1, packet.size() - 1);
            uint8_t name_len;
            if (!parser.Read(name_len)) {
                close(clientSocket);
                return;
            }
            
            std::string requested_name;
            if (!parser.ReadString(requested_name, name_len)) {
                close(clientSocket);
                return;
            }
            
            // 生成挑战nonce
            std::string nonce = login_manager.GenerateLoginChallenge(client_ip);
            if (nonce.empty()) {
                // IP被阻止
                SendPacket(clientSocket, { (char)MessageType::LOGIN_BLOCKED });
                // SafeCleanupSSL(ssl, "IP被阻止 - " + client_ip); // 移除
                close(clientSocket);
                return;
            }
            
            // 发送挑战响应
            std::vector<char> challenge_packet;
            challenge_packet.push_back(static_cast<char>(MessageType::LOGIN_CHALLENGE_RESPONSE));
            uint8_t nonce_len = nonce.length();
            challenge_packet.push_back(nonce_len);
            challenge_packet.insert(challenge_packet.end(), nonce.begin(), nonce.end());
            
            if (!SendPacket(clientSocket, challenge_packet)) {
                std::cerr << "发送挑战响应失败给客户端 " << client_ip << std::endl;
                // SafeCleanupSSL(ssl, "发送挑战响应失败 - " + client_ip); // 移除
                close(clientSocket);
                return;
            }
            
            std::cout << "挑战响应已发送给客户端 " << client_ip << "，等待登录响应..." << std::endl;
            std::cout << "挑战响应包大小: " << challenge_packet.size() << " 字节, nonce长度: " << (int)nonce_len << std::endl;
            
            // 验证连接状态
            std::cout << "验证连接状态..." << std::endl;
            // if (IsSSLConnected(ssl)) { // 改为 clientSocket
            if (IsSocketConnected(clientSocket)) {
                std::cout << "连接状态正常" << std::endl;
            } else {
                std::cout << "警告：连接状态异常" << std::endl;
            }
            
            // 等待登录响应
            std::cout << "等待客户端 " << client_ip << " 的登录响应..." << std::endl;
            // if (!ReceivePacket(ssl, packet)) { // 改为 clientSocket
            if (!ReceivePacket(clientSocket, packet)) {
                std::cout << "接收登录响应失败" << std::endl;
                // SSL_shutdown(ssl); // 移除
                // SSL_free(ssl); // 移除
                close(clientSocket);
                return;
            }
            std::cout << "开始读取客户端 " << client_ip << " 的登录响应包..." << std::endl;
            msg_type = static_cast<MessageType>(packet[0]);
        }
        
        if (msg_type == MessageType::LOGIN_REQUEST_PFS) {
            // 处理登录请求（包含nonce响应）
            SafeBuffer::SafePacketParser parser(packet.data() + 1, packet.size() - 1);
            
            uint8_t name_len;
            if (!parser.Read(name_len)) {
                std::cout << "Failed to read name length in login request" << std::endl;
                close(clientSocket);
                return;
            }
            
            std::string requested_name;
            if (!parser.ReadString(requested_name, name_len)) {
                std::cout << "Failed to read requested name in login request" << std::endl;
                close(clientSocket);
                return;
            }
            
            // 读取nonce
            uint8_t nonce_len;
            if (!parser.Read(nonce_len)) {
                std::cout << "Failed to read nonce length" << std::endl;
                close(clientSocket);
                return;
            }
            
            std::string nonce;
            if (!parser.ReadString(nonce, nonce_len)) {
                std::cout << "Failed to read nonce" << std::endl;
                close(clientSocket);
                return;
            }
            
            uint16_t rsa_pem_len_n;
            if (!parser.Read(rsa_pem_len_n)) {
                std::cout << "Failed to read RSA PEM length" << std::endl;
                close(clientSocket);
                return;
            }
            uint16_t rsa_pem_len = ntohs(rsa_pem_len_n);
            
            std::string rsa_pem;
            if (!parser.ReadString(rsa_pem, rsa_pem_len)) {
                std::cout << "Failed to read RSA PEM" << std::endl;
                close(clientSocket);
                return;
            }
            
            uint16_t ec_pem_len_n;
            if (!parser.Read(ec_pem_len_n)) {
                std::cout << "Failed to read EC PEM length" << std::endl;
                close(clientSocket);
                return;
            }
            uint16_t ec_pem_len = ntohs(ec_pem_len_n);
            
            std::string ec_pem;
            if (!parser.ReadString(ec_pem, ec_pem_len)) {
                std::cout << "Failed to read EC PEM" << std::endl;
                close(clientSocket);
                return;
            }

            uint16_t sig_len_n;
            if (!parser.Read(sig_len_n)) {
                std::cout << "Failed to read signature length" << std::endl;
                close(clientSocket);
                return;
            }
            uint16_t sig_len = ntohs(sig_len_n);
            
            std::vector<unsigned char> signature;
            if (!parser.ReadBuffer(signature, sig_len)) {
                std::cout << "Failed to read signature" << std::endl;
                close(clientSocket);
                return;
            }

            // 🔐 解析能力扩展字段（可选）
            bool has_pqxdh_capability = false;
            std::string pqxdh_key_id;
            
            if (parser.RemainingSize() > 0) {
                uint8_t capability_flag;
                if (parser.Read(capability_flag)) {
                    if (capability_flag == 0x01) {
                        // 有扩展能力
                        uint8_t capability_type;
                        if (parser.Read(capability_type) && capability_type == 0x50) {
                            // PQXDH能力
                            has_pqxdh_capability = true;
                            std::cout << "检测到客户端支持PQXDH抗量子协议" << std::endl;
                            
                            // 读取PQXDH密钥ID（可选）
                            uint8_t key_id_len;
                            if (parser.Read(key_id_len) && key_id_len > 0) {
                                if (parser.ReadString(pqxdh_key_id, key_id_len)) {
                                    std::cout << "客户端PQXDH密钥ID: " << pqxdh_key_id << std::endl;
                                }
                            }
                        }
                    }
                }
            }

            // 使用安全登录管理器验证登录
            std::cout << "准备调用ValidateLoginResponse验证用户 '" << requested_name << "'..." << std::endl;
            if (login_manager.ValidateLoginResponse(requested_name, nonce, rsa_pem, ec_pem, signature, client_ip)) {
                std::cout << "ValidateLoginResponse返回成功，继续登录流程..." << std::endl;
                std::cout << "获取客户端互斥锁..." << std::endl;
                
                // 验证通过后立即设置username，避免作用域问题
                username = requested_name;
                
                {
                    std::lock_guard<std::mutex> lock(g_clients_mutex);
                    std::cout << "客户端互斥锁获取成功" << std::endl;
                    
                    // 检查用户是否已经在线（双重检查并清理无效连接）
                    std::cout << "检查用户 '" << requested_name << "' 是否已在线..." << std::endl;
                    auto existing_user_it = g_clients.find(requested_name);
                    if (existing_user_it != g_clients.end()) {
                        std::cout << "发现用户 '" << requested_name << "' 可能已在线，验证连接状态..." << std::endl;
                        
                        // 验证现有连接是否真的有效
                        bool is_existing_connection_valid = IsSocketConnected(existing_user_it->second.socket);
                        auto now = std::chrono::steady_clock::now();
                        auto time_since_heartbeat = std::chrono::duration_cast<std::chrono::seconds>(
                            now - existing_user_it->second.last_heartbeat).count();
                        bool heartbeat_expired = time_since_heartbeat > 30; // 30秒无心跳认为过期
                        
                        std::cout << "现有连接验证结果:" << std::endl;
                        std::cout << "  - Socket连接有效: " << (is_existing_connection_valid ? "是" : "否") << std::endl;
                        std::cout << "  - 距离上次心跳: " << time_since_heartbeat << "秒" << std::endl;
                        std::cout << "  - 心跳过期: " << (heartbeat_expired ? "是" : "否") << std::endl;
                        
                        if (!is_existing_connection_valid || heartbeat_expired) {
                            std::cout << "现有连接已失效，清理旧连接允许重新登录..." << std::endl;
                            
                            // 清理旧连接
                            closesocket(existing_user_it->second.socket);
                            login_manager.LogoutUser(requested_name);
                            g_clients.erase(existing_user_it);
                            
                            std::cout << "旧连接已清理，允许用户 '" << requested_name << "' 重新登录" << std::endl;
                        } else {
                            std::cout << "用户 '" << requested_name << "' 确实在线且连接有效，拒绝重复登录" << std::endl;
                            login_manager.CompleteUserLogin(requested_name);
                            SendPacket(clientSocket, { (char)MessageType::LOGIN_FAILURE });
                            close(clientSocket);
                            return;
                        }
                    }
                    std::cout << "用户不在线，继续登录流程..." << std::endl;
                    
                    // 由于ValidateLoginResponse已经验证了公钥有效性，直接创建用户会话
                    std::cout << "公钥已验证，创建用户会话..." << std::endl;
                    auto now = std::chrono::steady_clock::now();
                    g_clients[username] = {clientSocket, nullptr, nullptr, rsa_pem, ec_pem, now};
                    
                    // 创建安全会话
                    std::cout << "创建安全会话..." << std::endl;
                    login_manager.CreateSecureSession(username, client_ip);
                    std::cout << "完成登录过程..." << std::endl;
                    login_manager.CompleteUserLogin(username);
                    
                    std::cout << "发送LOGIN_SUCCESS消息..." << std::endl;
                    if (!SendPacket(clientSocket, { (char)MessageType::LOGIN_SUCCESS })) {
                        std::cout << "发送LOGIN_SUCCESS失败，连接可能已断开" << std::endl;
                        login_manager.CompleteUserLogin(requested_name);
                        close(clientSocket);
                        return;
                    }
                    std::cout << "=== 用户登录成功 ===" << std::endl;
                    std::cout << "用户: '" << username << "'" << std::endl;
                    std::cout << "协议: " << (has_pqxdh_capability ? "PQXDH抗量子协议" : "传统协议") << std::endl;
                    if (has_pqxdh_capability && !pqxdh_key_id.empty()) {
                        std::cout << "PQXDH密钥ID: " << pqxdh_key_id << std::endl;
                    }
                    std::cout << "来源IP: " << client_ip << std::endl;
                    std::cout << "Socket ID: " << clientSocket << std::endl;
                    std::cout << "登录时间: " << std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count() << std::endl;
                    std::cout << "当前在线用户数: " << g_clients.size() << std::endl;
                    std::cout << "===================" << std::endl;
                    
                    // 立即更新心跳时间，避免在发送离线消息时被心跳检测误判为断开
                    auto it = g_clients.find(username);
                    if (it != g_clients.end()) {
                        it->second.last_heartbeat = std::chrono::steady_clock::now();
                        std::cout << "已为用户 '" << username << "' 初始化心跳时间" << std::endl;
                    }
                } // 🔓 释放 g_clients_mutex 锁
            } else {
                // 登录验证失败
                std::cout << "ValidateLoginResponse返回失败，发送LOGIN_FAILURE..." << std::endl;
                // SendPacket(ssl, { (char)MessageType::LOGIN_FAILURE }); // 改为 clientSocket
                SendPacket(clientSocket, { (char)MessageType::LOGIN_FAILURE });
                // SafeCleanupSSL(ssl, "HandleClient错误清理"); // 移除
                close(clientSocket);
                return;
            }
        } else {
            // 不支持的消息类型或协议错误
            std::cout << "收到不支持的登录消息类型 " << (int)msg_type << " from " << client_ip 
                      << " (期望: LOGIN_CHALLENGE_REQUEST=" << (int)MessageType::LOGIN_CHALLENGE_REQUEST 
                      << " 或 LOGIN_REQUEST_PFS=" << (int)MessageType::LOGIN_REQUEST_PFS << ")" << std::endl;
            // SSL_shutdown(ssl); // 移除
            // SSL_free(ssl); // 移除
            close(clientSocket);
            return;
        }
    } else {
        // 接收数据包失败
        // SSL_shutdown(ssl); // 移除
        // SSL_free(ssl); // 移除
        close(clientSocket);
        return;
    }
    
    // 最后的安全检查：确保username已正确设置
    if (username.empty()) {
        std::cout << "错误：登录流程结束但username仍为空，这表示可能存在逻辑错误" << std::endl;
        SendPacket(clientSocket, { (char)MessageType::LOGIN_FAILURE });
        close(clientSocket);
        return;
    }
    
    std::cout << "用户 '" << username << "' 从 " << client_ip << " 登录成功. Socket: " << clientSocket << std::endl;
    
    // 在广播和离线消息发送前，检查socket状态
    if (!IsSocketConnected(clientSocket)) {
        std::cout << "警告：登录成功后检测到socket已断开，清理并退出" << std::endl;
        {
            std::lock_guard<std::mutex> lock(g_clients_mutex);
            auto it = g_clients.find(username);
            if (it != g_clients.end()) {
                g_clients.erase(it);
            }
        }
        login_manager.LogoutUser(username);
        close(clientSocket);
        return;
    }
    
    // 登录成功后立即广播用户列表更新，让所有在线用户看到新用户
    std::cout << "登录流程完成，广播用户列表更新..." << std::endl;
    BroadcastUserListPFS();
    std::cout << "用户列表广播完成" << std::endl;
    
    // 暂时禁用离线消息发送，避免登录后立即的网络活动
    std::cout << "跳过离线消息发送（测试模式）" << std::endl;
    
    std::cout << "进入主消息循环..." << std::endl;
    
    // 重用之前的packet变量
    // while(ReceivePacket(ssl, packet)) { // 改为 clientSocket
    while(ReceivePacket(clientSocket, packet)) {
        if(packet.empty()) continue;
        
        // 检查连接状态
        // if (!IsSSLConnected(ssl)) { // 改为 clientSocket
        if (!IsSocketConnected(clientSocket)) {
            // std::cout << "检测到用户 '" << username << "' SSL连接异常，准备断开" << std::endl; // 修改日志
            std::cout << "检测到用户 '" << username << "' Socket连接异常，准备断开" << std::endl;
            // std::cout << "SSL状态详情: shutdown=" << SSL_get_shutdown(ssl) << ", pending=" << SSL_pending(ssl) << std::endl; // 移除
            break;
        }
        
        // 检查会话有效性和更新活动时间
        if (!login_manager.IsSessionValid(username)) {
            std::cout << "会话已过期，断开用户: " << username << std::endl;
            break;
        }
        login_manager.UpdateSessionActivity(username);
        
        // 定期清理过期会话
        static auto last_cleanup = std::chrono::steady_clock::now();
        auto now = std::chrono::steady_clock::now();
        if (now - last_cleanup > std::chrono::minutes(1)) {
            login_manager.CleanupExpiredSessions();
            last_cleanup = now;
        }
        
        MessageType msgType = static_cast<MessageType>(packet[0]);
        switch (msgType) {
            case MessageType::CHAT_MESSAGE_PFS: {
                // 解析消息包以获取发送者和接收者信息
                if (packet.size() < 2) break;
                const char* p = packet.data() + 1;
                const char* packet_end = packet.data() + packet.size();
                
                // 跳过发送者名称
                if (p >= packet_end) break;
                uint8_t sender_name_len = *p++;
                if (p + sender_name_len > packet_end) break;
                p += sender_name_len; // 跳过发送者名称
                
                // 跳过消息ID
                if (p >= packet_end) break;
                uint8_t msg_id_len = *p++;
                if (p + msg_id_len > packet_end) break;
                p += msg_id_len; // 跳过消息ID
                
                // 使用安全的缓冲区操作跳过IV、Tag和消息密文
                if (!SafeBuffer::SafeMemoryOperations::CheckBounds(p, 12 + 16 + 4, packet_end)) break;
                p += 12 + 16; // 跳过IV和Tag
                
                uint32_t main_ciphertext_len_n;
                if (!SafeBuffer::SafeMemoryOperations::SafeMemcpy(&main_ciphertext_len_n, sizeof(main_ciphertext_len_n), p, sizeof(main_ciphertext_len_n))) break;
                uint32_t main_ciphertext_len = ntohl(main_ciphertext_len_n);
                p += sizeof(main_ciphertext_len_n) + main_ciphertext_len;
                
                // 使用安全的缓冲区操作获取接收者数量
                if (!SafeBuffer::SafeMemoryOperations::CheckBounds(p, 2, packet_end)) break;
                uint16_t recipient_count_n;
                if (!SafeBuffer::SafeMemoryOperations::SafeMemcpy(&recipient_count_n, sizeof(recipient_count_n), p, sizeof(recipient_count_n))) break;
                uint16_t recipient_count = ntohs(recipient_count_n);
                p += sizeof(recipient_count_n);
                
                // 收集所有接收者名称
                std::vector<std::string> recipients;
                for (int i = 0; i < recipient_count && p < packet_end; ++i) {
                    if (p >= packet_end) break;
                    uint8_t name_len = *p++;
                    if (p + name_len > packet_end) break;
                    std::string recipient_name(p, name_len);
                    recipients.push_back(recipient_name);
                    p += name_len;
                    
                    // 使用安全的缓冲区操作跳过包装密钥相关数据
                    if (!SafeBuffer::SafeMemoryOperations::CheckBounds(p, 12 + 16 + 2, packet_end)) break;
                    p += 12 + 16; // 跳过wrap_iv和wrap_tag
                    
                    uint16_t wrapped_key_len_n;
                    if (!SafeBuffer::SafeMemoryOperations::SafeMemcpy(&wrapped_key_len_n, sizeof(wrapped_key_len_n), p, sizeof(wrapped_key_len_n))) break;
                    uint16_t wrapped_key_len = ntohs(wrapped_key_len_n);
                    p += sizeof(wrapped_key_len_n) + wrapped_key_len;
                }
                
                // 发送给在线用户或存储为离线消息
                {
                    std::lock_guard<std::mutex> lock(g_clients_mutex);
                    for (const std::string& recipient : recipients) {
                        if (recipient == username) continue; // 不发送给自己
                        
                        auto it = g_clients.find(recipient);
                        if (it != g_clients.end()) {
                            // 用户在线，直接发送
                            SendPacket(it->second.socket, packet);
                        } else {
                            // 用户离线，存储消息
                            std::cout << "用户 '" << recipient << "' 不在线，消息已存储。" << std::endl;
                            store_offline_message(recipient, packet);
                        }
                    }
                }
                break;
            }
            case MessageType::PRIVATE_MESSAGE_PFS:
                RelayPacketToRecipient(packet);
                break;
            case MessageType::FILE_TRANSFER_REQUEST:
            case MessageType::FILE_TRANSFER_ACCEPT:
            case MessageType::FILE_TRANSFER_REJECT:
            case MessageType::FILE_CHUNK:
            case MessageType::FILE_TRANSFER_COMPLETE:
            case MessageType::FILE_TRANSFER_ERROR:
            case MessageType::MESSAGE_RECEIPT_DELIVERED:
            case MessageType::MESSAGE_RECEIPT_READ:
                RelayPacketToRecipient(packet);
                break;
            case MessageType::HEARTBEAT:
                // 更新心跳时间
                {
                    std::lock_guard<std::mutex> lock(g_clients_mutex);
                    auto it = g_clients.find(username);
                    if (it != g_clients.end()) {
                        it->second.last_heartbeat = std::chrono::steady_clock::now();
                    }
                }
                break;
            case MessageType::USER_LOGOUT:
                // 处理用户优雅退出通知
                std::cout << "收到用户 '" << username << "' 的优雅退出通知，立即清理..." << std::endl;
                {
                    std::lock_guard<std::mutex> lock(g_clients_mutex);
                    auto it = g_clients.find(username);
                    if (it != g_clients.end()) {
                        closesocket(it->second.socket);
                        g_clients.erase(it);
                        
                        // 清理安全会话
                        auto& login_manager = SecureLogin::SecureLoginManager::getInstance();
                        login_manager.LogoutUser(username);
                        
                        std::cout << "用户 '" << username << "' 已优雅退出并清理完成" << std::endl;
                    }
                }
                // 立即广播用户列表更新
                BroadcastUserListPFS();
                // 退出消息处理循环，让线程结束
                goto cleanup_exit;
                break;
            case MessageType::KEY_UPDATE_REQUEST: {
                // 处理密钥更新请求
                std::cout << "收到来自用户 '" << username << "' 的密钥更新请求" << std::endl;
                
                if (packet.size() < 2) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                
                // 解析密钥更新请求
                const char* p = packet.data() + 1;
                const char* packet_end = packet.data() + packet.size();
                
                // 解析用户名
                if (p >= packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                uint8_t req_username_len = *p++;
                if (p + req_username_len > packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                std::string req_username(p, req_username_len);
                p += req_username_len;
                
                // 验证用户名是否匹配
                if (req_username != username) {
                    std::cout << "密钥更新请求用户名不匹配: " << req_username << " vs " << username << std::endl;
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                
                // 解析RSA公钥
                if (p + 2 > packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                uint16_t rsa_pem_len_n;
                memcpy(&rsa_pem_len_n, p, sizeof(rsa_pem_len_n));
                uint16_t rsa_pem_len = ntohs(rsa_pem_len_n);
                p += sizeof(rsa_pem_len_n);
                
                if (p + rsa_pem_len > packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                std::string new_rsa_pem(p, rsa_pem_len);
                p += rsa_pem_len;
                
                // 解析EC公钥
                if (p + 2 > packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                uint16_t ec_pem_len_n;
                memcpy(&ec_pem_len_n, p, sizeof(ec_pem_len_n));
                uint16_t ec_pem_len = ntohs(ec_pem_len_n);
                p += sizeof(ec_pem_len_n);
                
                if (p + ec_pem_len > packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                std::string new_ec_pem(p, ec_pem_len);
                p += ec_pem_len;
                
                // 解析签名
                if (p + 2 > packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                uint16_t sig_len_n;
                memcpy(&sig_len_n, p, sizeof(sig_len_n));
                uint16_t sig_len = ntohs(sig_len_n);
                p += sizeof(sig_len_n);
                
                if (p + sig_len > packet_end) {
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                std::vector<unsigned char> signature(p, p + sig_len);
                
                // 验证RSA公钥有效性
                auto rsa_pub_key = PEMToPublicKey(new_rsa_pem);
                if (!rsa_pub_key) {
                    std::cout << "密钥更新失败: 无效的RSA公钥 for user " << username << std::endl;
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                
                // 验证EC公钥有效性
                auto ec_pub_key = PEMToPublicKey(new_ec_pem);
                if (!ec_pub_key) {
                    std::cout << "密钥更新失败: 无效的EC公钥 for user " << username << std::endl;
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                    break;
                }
                
                // 验证签名（签名内容：ec_pem + username + "key_update"）
                std::string data_to_verify = new_ec_pem + username + "key_update";
                std::vector<char> verify_data(data_to_verify.begin(), data_to_verify.end());
                if (VerifySignature(rsa_pub_key.get(), verify_data, signature)) {
                    // 更新用户的公钥
                    {
                        std::lock_guard<std::mutex> lock(g_clients_mutex);
                        auto it = g_clients.find(username);
                        if (it != g_clients.end()) {
                            it->second.rsa_pem_cache = new_rsa_pem;
                            it->second.ec_pem_cache = new_ec_pem;
                            
                            std::cout << "用户 '" << username << "' 的密钥已成功更新" << std::endl;
                        }
                    }
                    
                    // 发送成功确认
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_SUCCESS });
                    
                    // 立即广播更新的用户列表
                    BroadcastUserListPFS();
                    
                } else {
                    std::cout << "用户 '" << username << "' 的密钥更新验证失败" << std::endl;
                    SendPacket(clientSocket, { (char)MessageType::KEY_UPDATE_FAILURE });
                }
                break;
            }
            default:
                std::cerr << "收到来自用户 '" << username << "' 的未知消息类型: " << (int)msgType << std::endl;
                break;
        }
    }

cleanup_exit:
    std::cout << "用户 '" << username << "' 已断开连接。" << std::endl;
    
    // 安全清理用户连接和会话 - 避免double free
    bool should_cleanup_ssl = false; // 这个变量不再需要，但保留以防万一
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        auto it = g_clients.find(username);
        if (it != g_clients.end()) {
            if (it->second.socket == clientSocket) {
                std::cout << "正在清理用户 '" << username << "' 的连接..." << std::endl;
                // should_cleanup_ssl = true; // 移除
                closesocket(it->second.socket);
                g_clients.erase(it);
                
                // 清理安全会话
                login_manager.LogoutUser(username);
                
                BroadcastUserListPFS();
            } else {
                 std::cout << "用户 '" << username << "' 已经用新的socket重新登录，旧的socket将被线程正常清理" << std::endl;
            }
        } else {
            std::cout << "用户 '" << username << "' 已经被优雅退出处理清理，无需重复清理" << std::endl;
        }
    }
    
    // 清理SSL连接 - 移除
    // if (should_cleanup_ssl && ssl) {
    //     SafeCleanupSSL(ssl, "HandleClient结束 - 用户: " + username);
    // } else if (ssl) {
    //     // SSL对象已经被其他地方清理，只需要设置为nullptr避免重复清理
    //     ssl = nullptr;
    // }
}


// OpenSSL初始化和清理函数已移除（纯TCP模式）

int main() {
    // InitializeOpenSSL(); // 移除
    InitializePQCrypto();
    init_database();
    
    // 初始化SSL/TLS - 移除
    // if (!InitializeSSL()) {
    //     std::cerr << "SSL初始化失败，服务器退出" << std::endl;
    //     return 1;
    // }
    
    SOCKET listenSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (listenSocket == INVALID_SOCKET) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    if (setsockopt(listenSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
        closesocket(listenSocket);
        return 1;
    }
    
    sockaddr_in serverAddr;
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(atoi(DEFAULT_PORT));
    serverAddr.sin_addr.s_addr = INADDR_ANY;
    
    if (bind(listenSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
        perror("bind");
        closesocket(listenSocket);
        return 1;
    }
    if (listen(listenSocket, SOMAXCONN) == SOCKET_ERROR) {
        perror("listen");
        closesocket(listenSocket);
        return 1;
    }

    // 打印详细的服务器状态信息
    std::cout << "加密聊天室服务器 (v12.0 - TCP Only) 已在端口 " << DEFAULT_PORT << " 启动...\n";
    std::cout << "==========服务器网络状态==========" << std::endl;
    std::cout << "监听端口: " << DEFAULT_PORT << std::endl;
    std::cout << "监听地址: 0.0.0.0 (所有接口)" << std::endl;
    std::cout << "Socket文件描述符: " << listenSocket << std::endl;
    // std::cout << "SSL/TLS: 已启用" << std::endl; // 修改
    std::cout << "SSL/TLS: 已禁用" << std::endl;
    std::cout << "最大连接队列: " << SOMAXCONN << std::endl;
    
    // 获取实际绑定的地址和端口
    sockaddr_in actualAddr;
    socklen_t actualAddrLen = sizeof(actualAddr);
    if (getsockname(listenSocket, (sockaddr*)&actualAddr, &actualAddrLen) == 0) {
        std::cout << "实际绑定端口: " << ntohs(actualAddr.sin_port) << std::endl;
    }
    
    std::cout << "服务器启动完成，开始监听连接..." << std::endl;
    std::cout << "客户端可以连接到: dolphinenc.me:8889" << std::endl;
    std::cout << "========================================" << std::endl;

    // 启动心跳检测线程
    std::thread heartbeat_thread(HeartbeatMonitor);
    heartbeat_thread.detach();

    while (true) {
        std::cout << "等待客户端连接..." << std::endl;
        
        sockaddr_in clientAddr;
        socklen_t clientAddrLen = sizeof(clientAddr);
        SOCKET clientSocket = accept(listenSocket, (sockaddr*)&clientAddr, &clientAddrLen);
        
        if (clientSocket != INVALID_SOCKET) {
            std::string client_ip = inet_ntoa(clientAddr.sin_addr);
            std::cout << "接受到新连接! 客户端IP: " << client_ip 
                      << ", Socket: " << clientSocket << std::endl;
                      
            std::thread clientThread(HandleClient, clientSocket, client_ip);
            clientThread.detach(); 
        } else {
            std::cerr << "accept() 失败: ";
            perror("accept");
            
            // 检查是否是致命错误
            if (errno == EINTR) {
                std::cout << "accept被信号中断，继续监听..." << std::endl;
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                std::cout << "accept非阻塞返回，继续监听..." << std::endl;
                continue;
            } else {
                std::cerr << "严重错误，退出服务器" << std::endl;
                break;
            }
        }
    }
    
    // CleanupSSL(); // 移除
    closesocket(listenSocket);
    // CleanupOpenSSL(); // 移除
    return 0;
}
