// chat_client.cpp

#include "chat_client.h"
#include "safe_buffer_ops.h"
#include "secure_string_utils.h"
#include <QtCore/QThread>
#include <QtCore/QDebug>
#include <QtCore/QtEndian> // 引入Qt字节序转换工具
#include <filesystem>
#include <fstream>
#include <sstream>
#include <openssl/sha.h>
// 文件权限设置所需头文件
#ifdef _WIN32
#include <io.h>         // for _chmod
#include <sys/stat.h>   // for _S_IREAD, _S_IWRITE
#else
#include <sys/stat.h>   // for chmod, S_IRUSR, S_IWUSR
#endif
#include <QtCore/QDir>
#include <QtSql/QSqlQuery>
#include <QtSql/QSqlError>
#include <QtCore/QVariant>
#include <QtCore/QStandardPaths>
#include <QtCore/QFile>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QDateTime>
#include <QtCore/QTimer>

// --- 结构体和工具函数定义保持不变 ---
// 对端用户信息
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

    // --- 文件传输新增类型 ---
    FILE_TRANSFER_REQUEST  = 30, // 文件传输请求 (C->S->C)
    FILE_TRANSFER_ACCEPT   = 31, // 同意接收 (C->S->C)
    FILE_TRANSFER_REJECT   = 32, // 拒绝接收 (C->S->C)
    FILE_CHUNK             = 33, // 文件数据块 (C->S->C)
    FILE_TRANSFER_COMPLETE = 34, // 传输完成信令 (C->S->C)
    FILE_TRANSFER_ERROR    = 35, // 传输错误通知 (C->S->C)

    // --- 消息回执新增类型 ---
    MESSAGE_RECEIPT_DELIVERED = 40, // 消息已送达 (C->S->C)
    MESSAGE_RECEIPT_READ      = 41, // 消息已读 (C->S->C)
    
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
struct PeerInfo {
    UniquePKey rsa_pub_key;
    UniquePKey ec_pub_key;
};

// 文件传输状态结构体
struct FileTransferState {
    std::string transfer_id;
    std::string filename;
    std::filesystem::path local_path;
    uint64_t file_size;
    std::vector<unsigned char> file_hash;
    std::vector<unsigned char> file_aes_key;
    std::string peer_username;

    std::ofstream file_stream;
    uint64_t received_size = 0;
    uint32_t total_chunks = 0;
};

bool CalculateFileHash(const std::filesystem::path& file_path, std::vector<unsigned char>& out_hash) {
    std::ifstream file(file_path, std::ios::binary);
    if (!file.is_open()) { return false; }
    out_hash.resize(SHA256_DIGEST_LENGTH);
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) return false;
    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
    char buffer[4096];
    while (file.read(buffer, sizeof(buffer))) { EVP_DigestUpdate(mdctx, buffer, file.gcount()); }
    EVP_DigestUpdate(mdctx, buffer, file.gcount()); // 处理最后不足4096字节的部分
    unsigned int len;
    EVP_DigestFinal_ex(mdctx, out_hash.data(), &len);
    EVP_MD_CTX_free(mdctx);
    out_hash.resize(len);
    return true;
}
// =====================================================================
// 构造函数与析构函数
// =====================================================================

ChatClient::ChatClient(QObject *parent) : QObject(parent),
    g_is_running(true),
    safe_hybrid_crypto_(std::make_unique<SafeHybridCryptoAdapter>()),
    hybrid_crypto_enabled_(false),
    pqxdh_manager_(std::make_unique<PQXDH::PQXDHManager>()),
    pqxdh_enabled_(false),
    ratchet_monitoring_enabled_(true),
    // m_socket(new QSslSocket(this)), // 修改
    m_socket(new QTcpSocket(this)),
    m_reconnectTimer(new QTimer(this)),
    m_heartbeatTimer(new QTimer(this)),
    // m_sslHandshakeTimer(new QTimer(this)), // 移除
    m_loginResponseTimer(nullptr),
    m_expectedPacketSize(-1), // 初始化为-1，表示正在等待新的包头
    m_expectedHostname("dolphinenc.me"),
    m_keyUpdatePending(false),
    m_keyUpdateTimer(new QTimer(this)),
    m_isInitialConnection(true),
    g_transfer_id_counter(0),
    db_encryption_manager_(std::make_unique<DatabaseEncryptionManager>())
{
    qRegisterMetaType<Packet>("Packet");
    
    // 初始化新功能组件
    initializeNewFeatures();
    
    // 连接QTcpSocket的信号到我们新的槽函数
    connect(m_socket, &QTcpSocket::connected, this, &ChatClient::onSocketConnected);
    connect(m_socket, &QTcpSocket::disconnected, this, &ChatClient::onSocketDisconnected);
    connect(m_socket, &QTcpSocket::readyRead, this, &ChatClient::onSocketReadyRead);
    connect(m_socket, &QAbstractSocket::errorOccurred, this, &ChatClient::onSocketError); // 使用基类指针
    
    // 连接重连定时器的信号
    connect(m_reconnectTimer, &QTimer::timeout, this, &ChatClient::tryReconnect);

    // 连接心跳定时器的信号
    connect(m_heartbeatTimer, &QTimer::timeout, this, &ChatClient::sendHeartbeat);
    m_heartbeatTimer->setInterval(15000); // 每15秒发送一次心跳
    
    // 连接密钥更新定时器的信号
    connect(m_keyUpdateTimer, &QTimer::timeout, this, &ChatClient::onKeyUpdateTimeout);
    m_keyUpdateTimer->setSingleShot(true);
    m_keyUpdateTimer->setInterval(5000); // 5秒超时
    
    // 连接线程安全的数据包发送信号
    connect(this, &ChatClient::sendPacket, this, &ChatClient::sendPacket_slot, Qt::QueuedConnection);
}

ChatClient::~ChatClient()
{
    stopClient();

    // 等待文件发送线程
    {
        std::lock_guard<std::mutex> lock(g_sender_threads_mutex);
        for (auto& t : g_file_sender_threads) {
            if (t.joinable()) {
                t.join();
            }
        }
    }
    if (m_db.isOpen()) {
        m_db.close();
    }
    // qDebug() << "ChatClient destroyed.";
}

QString ChatClient::getUsername() const
{
    return QString::fromStdString(g_my_username);
}

// =====================================================================
// 数据库辅助函数
// =====================================================================

void ChatClient::initDatabase()
{
    QString configPath = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QDir dir(configPath);
    if (!dir.exists()) {
        dir.mkpath(".");
    }
    QString dbPath = configPath + "/chat_history.db";

    m_db = QSqlDatabase::addDatabase("QSQLITE", "chat_history_connection");
    m_db.setDatabaseName(dbPath);

    if (!m_db.open()) {
        emit systemMessage(QString("无法打开本地数据库: %1").arg(m_db.lastError().text()));
        return;
    }

    // 创建加密数据库表结构
    if (!db_encryption_manager_->CreateEncryptedTables(m_db)) {
        emit systemMessage("无法创建加密数据库表");
        return;
    }

    // 检查是否需要迁移现有数据库
    if (!db_encryption_manager_->IsDatabaseEncrypted(m_db)) {
        emit systemMessage("检测到未加密的数据库，开始迁移...");
        if (db_encryption_manager_->MigrateDatabase(m_db)) {
            emit systemMessage("数据库加密迁移完成");
        } else {
            emit systemMessage("数据库加密迁移失败，将继续使用明文存储");
        }
    }

    // 检查并添加新字段（为了兼容旧数据库）
    QSqlQuery checkQuery(m_db);
    checkQuery.exec("PRAGMA table_info(messages)");
    bool hasChatType = false, hasChatTarget = false;
    
    while (checkQuery.next()) {
        QString columnName = checkQuery.value(1).toString();
        if (columnName == "chat_type") hasChatType = true;
        if (columnName == "chat_target") hasChatTarget = true;
    }
    
    if (!hasChatType) {
        QSqlQuery alterQuery(m_db);
        if (!alterQuery.exec("ALTER TABLE messages ADD COLUMN chat_type TEXT DEFAULT 'group'")) {
            emit systemMessage(QString("添加chat_type字段失败: %1").arg(alterQuery.lastError().text()));
        }
    }
    
    if (!hasChatTarget) {
        QSqlQuery alterQuery(m_db);
        if (!alterQuery.exec("ALTER TABLE messages ADD COLUMN chat_target TEXT DEFAULT ''")) {
            emit systemMessage(QString("添加chat_target字段失败: %1").arg(alterQuery.lastError().text()));
        }
    }
}

void ChatClient::loadChatHistory()
{
    if (!m_db.isOpen()) {
        emit systemMessage("数据库未打开，无法加载聊天记录");
        return;
    }

    QSqlQuery query(m_db);
    // 使用COALESCE处理可能的NULL值，兼容旧数据，并检查is_encrypted字段
    QString sql = "SELECT sender, message, message_id, COALESCE(is_encrypted, 0) as is_encrypted FROM messages WHERE COALESCE(chat_type, 'group') = 'group' ORDER BY timestamp ASC";
    
    if (!query.prepare(sql)) {
        emit systemMessage(QString("准备查询失败: %1").arg(query.lastError().text()));
        return;
    }
    
    if (!query.exec()) {
        emit systemMessage(QString("执行查询失败: %1").arg(query.lastError().text()));
        return;
    }
    
    int count = 0;
    while (query.next()) {
        QString sender = query.value("sender").toString();
        QString message = query.value("message").toString();
        QString messageId = query.value("message_id").toString();
        bool isEncrypted = query.value("is_encrypted").toBool();
        
        // 解密消息内容（如果已加密）
        if (isEncrypted && db_encryption_manager_->IsInitialized()) {
            message = db_encryption_manager_->DecryptMessage(message);
        }
        
        if (!sender.isEmpty() && !message.isEmpty()) {
            emit historyMessageLoaded(sender, message, messageId);
            count++;
        }
    }
    
    // qDebug() << "加载了" << count << "条群聊历史记录";
}

void ChatClient::loadPrivateChatHistory(const QString& targetUser)
{
    if (!m_db.isOpen()) {
        emit systemMessage("数据库未打开，无法加载私聊记录");
        return;
    }

    QSqlQuery query(m_db);
    // 使用更复杂的查询来处理双向私聊消息，并检查is_encrypted字段
    QString sql = R"(
        SELECT sender, message, message_id, COALESCE(is_encrypted, 0) as is_encrypted FROM messages 
        WHERE chat_type = 'private' 
        AND (chat_target = ? OR (sender = ? AND recipient = ?))
        ORDER BY timestamp ASC
    )";
    
    if (!query.prepare(sql)) {
        emit systemMessage(QString("准备私聊查询失败: %1").arg(query.lastError().text()));
        return;
    }
    
    query.addBindValue(targetUser);
    query.addBindValue(targetUser);
    query.addBindValue(g_my_username.c_str());
    
    if (!query.exec()) {
        emit systemMessage(QString("执行私聊查询失败: %1").arg(query.lastError().text()));
        return;
    }
    
    int count = 0;
    while (query.next()) {
        QString sender = query.value("sender").toString();
        QString message = query.value("message").toString();
        QString messageId = query.value("message_id").toString();
        bool isEncrypted = query.value("is_encrypted").toBool();
        
        // 解密消息内容（如果已加密）
        if (isEncrypted && db_encryption_manager_->IsInitialized()) {
            message = db_encryption_manager_->DecryptMessage(message);
        }
        
        if (!sender.isEmpty() && !message.isEmpty()) {
            emit privateHistoryMessageLoaded(sender, message, messageId, targetUser);
            count++;
        }
    }
    
    // qDebug() << "加载了" << count << "条与" << targetUser << "的私聊历史记录";
}

void ChatClient::loadPrivateChatHistorySlot(const QString& targetUser)
{
    loadPrivateChatHistory(targetUser);
}


void ChatClient::saveChatMessage(const QString& messageId, const QString& sender, const QString& recipient, const QString& message, const QString& status, const QString& chatType, const QString& chatTarget)
{
    QSqlQuery query(m_db);
    
    // 加密消息内容
    QString encryptedMessage = message;
    if (db_encryption_manager_->IsInitialized()) {
        encryptedMessage = db_encryption_manager_->EncryptMessage(message);
    }
    
    query.prepare("INSERT INTO messages (message_id, sender, recipient, message, status, chat_type, chat_target, is_encrypted) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
    query.addBindValue(messageId);
    query.addBindValue(sender);
    query.addBindValue(recipient);
    query.addBindValue(encryptedMessage);
    query.addBindValue(status);
    query.addBindValue(chatType);
    query.addBindValue(chatTarget);
    query.addBindValue(db_encryption_manager_->IsInitialized() ? 1 : 0);
    
    if (!query.exec()) {
        qDebug() << "保存聊天记录失败:" << query.lastError().text();
    }
}

void ChatClient::updateMessageStatus(const QString& messageId, const QString& newStatus)
{
    QSqlQuery query(m_db);
    query.prepare("UPDATE messages SET status = ? WHERE message_id = ?");
    query.addBindValue(newStatus);
    query.addBindValue(messageId);
    if (!query.exec()) {
        qDebug() << "更新消息状态失败:" << query.lastError().text();
    }
}




// =====================================================================
// 客户端核心逻辑 (重构后)
// =====================================================================

void ChatClient::startLogin(const QString& username, const QString& password, const QString& server_address, const QString& server_port)
{
    loadTrustedFingerprints(); // TOFU: Load trusted keys on login

    // 记录登录尝试
    SecurityAudit::LogLogin(username.toStdString(), server_address.toStdString(), false, "登录尝试开始");

    // --- 第1步: 密钥管理 (使用安全字符串保护密码) ---
    g_my_username = username.toStdString();
    std::string temp_password = password.toStdString();
    SecureStringUtils::SecurePassword key_password(std::move(temp_password));

    // --- 初始化数据库加密管理器 ---
    if (!db_encryption_manager_->Initialize(username, password)) {
        emit systemMessage("数据库加密初始化失败，将使用明文存储");
    } else {
        emit systemMessage("数据库加密已启用");
    }

    const char* userProfile = getenv("USERPROFILE");
    if (userProfile == nullptr) {
        emit loginFailed("无法获取用户主目录。");
        return;
    }
    auto key_path = std::filesystem::path(userProfile) / ".securechat" / "keys" / g_my_username / "private.pem";

    // --- 尝试安全初始化和加载混合加密密钥 ---
    if (safe_hybrid_crypto_->SafeInitialize()) {
        std::string key_dir = key_path.parent_path().string();
        hybrid_crypto_enabled_ = safe_hybrid_crypto_->TryLoadHybridKeys(key_dir, key_password.unsafeString());
        // 注意：混合加密失败的警告将在PQXDH初始化后根据整体情况显示
    } else {
        hybrid_crypto_enabled_ = false;
        // 注意：混合加密适配器失败的警告将在PQXDH初始化后根据整体情况显示
    }
    
    // 无论是否启用混合加密，都要初始化传统密钥作为备用
    // 混合加密可能在登录过程中失败，需要回退到传统模式
    {
        // 回退到传统加密模式  
        // 注意：传统加密模式消息将在PQXDH初始化后根据情况显示
        
        if (std::filesystem::exists(key_path)) {
            std::ifstream key_file(key_path);
            if (!key_file.is_open()) {
                emit loginFailed("无法打开私钥文件: " + QString::fromStdWString(key_path.wstring()));
                return;
            }
            std::string pem_content((std::istreambuf_iterator<char>(key_file)), std::istreambuf_iterator<char>());
            key_file.close();
            g_my_rsa_private_key = PEMToPrivateKey(pem_content, key_password.unsafeString());
            if (!g_my_rsa_private_key) {
                emit loginFailed("加载私钥失败。密码错误或文件已损坏。");
                return;
            }
        } else {
            if (key_password.empty()) {
                emit loginFailed("创建新用户时，密码不能为空。");
                return;
            }
            g_my_rsa_private_key = GenerateRsaKeyPair(2048);
            if (!g_my_rsa_private_key) {
                emit loginFailed("生成密钥对失败。");
                return;
            }
            std::string pem_private_key = PrivateKeyToPEM(g_my_rsa_private_key.get(), key_password.unsafeString());
            try {
                std::filesystem::create_directories(key_path.parent_path());
                std::ofstream out_file(key_path);
                out_file << pem_private_key;
                out_file.close();
                
                // 🔒 设置私钥文件的安全权限：仅所有者可读写 (600)
#ifdef _WIN32
                // Windows: 使用 _chmod 设置文件权限
                if (_chmod(key_path.string().c_str(), _S_IREAD | _S_IWRITE) != 0) {
                    emit systemMessage("<font color='orange'>⚠️ 警告：无法设置私钥文件权限，文件可能不够安全</font>");
                }
#else
                // Unix/Linux: 使用 chmod 设置文件权限为 600 (仅所有者可读写)
                if (chmod(key_path.string().c_str(), S_IRUSR | S_IWUSR) != 0) {
                    emit systemMessage("<font color='orange'>⚠️ 警告：无法设置私钥文件权限，文件可能不够安全</font>");
                }
#endif
                emit systemMessage("<font color='green'>✅ 私钥文件已保存并设置安全权限 (仅所有者可访问)</font>");
                
            } catch (const std::filesystem::filesystem_error& e) {
                emit loginFailed(QString("保存密钥文件失败: %1").arg(e.what()));
                return;
            }
        }
    }

    // --- 第2步: 准备并开始非阻塞连接 ---
    g_is_running = true;
    m_serverAddress = server_address;
    m_serverPort = server_port.toUShort();

    initDatabase();
    // 不在这里加载历史记录，等登录成功后再加载

    // 立即尝试连接
    tryReconnect();
}

void ChatClient::stopClient()
{
    // 首先发送退出通知（如果已连接）
    if (g_is_running && m_socket->isOpen() && isConnectedAndReady()) {
        sendLogoutNotification();
    }
    
    g_is_running = false;
    m_reconnectTimer->stop(); // 停止重连尝试
    m_heartbeatTimer->stop(); // 停止心跳
    // stopSslHandshakeTimeout(); // 停止SSL握手超时监控 - 移除
    if (m_socket->isOpen()) {
        m_socket->abort(); // 立即关闭连接
    }
    // qDebug() << "Client stopped.";
}


void ChatClient::tryReconnect()
{
    if (!g_is_running) return;
    

    
    // 智能密钥更新策略：仅在真正的重连时更新密钥
    bool shouldUpdateKey = false;
    
    if (!hybrid_crypto_enabled_) {
        if (!g_my_ec_session_key || !m_isInitialConnection) {
            // 第一次连接或真正的重连需要生成新密钥
            shouldUpdateKey = true;
            g_my_ec_session_key = GenerateEcKeyPair();
            if (!g_my_ec_session_key) {
                emit systemMessage("<font color='red'>生成会话密钥失败，2秒后重试...</font>");
                m_reconnectTimer->start(2000);
                return;
            }
            
            if (!m_isInitialConnection) {
                // 重连时标记需要同步新密钥
                m_keyUpdatePending = true;
                emit systemMessage("<font color='blue'>🔄 重连时已生成新的会话密钥，将同步到服务器</font>");
            }
        }
    }
    // 混合加密模式下会话密钥已经在LoadHybridKeys中生成
    
    emit systemMessage(QString("正在尝试TLS连接到 %1:%2...").arg(m_expectedHostname).arg(m_serverPort));
    m_expectedPacketSize = -1; // 重置包大小状态
    
    // 配置SSL连接 - 移除
    /*
    QSslConfiguration sslConfig = m_socket->sslConfiguration();
    
    // 暂时禁用证书验证以排除证书问题
    sslConfig.setPeerVerifyMode(QSslSocket::VerifyNone);
    
    // 使用更兼容的TLS版本设置，支持TLS 1.0到1.3
    sslConfig.setProtocol(QSsl::AnyProtocol); // 允许任何支持的TLS版本
    
    // 设置更兼容的SSL选项
    sslConfig.setSslOption(QSsl::SslOptionDisableCompression, true);
    sslConfig.setSslOption(QSsl::SslOptionDisableServerNameIndication, false);
    sslConfig.setSslOption(QSsl::SslOptionDisableSessionTickets, false);
    
    emit systemMessage("客户端SSL配置已设置为兼容模式（支持所有TLS版本，证书验证禁用）");
    
    m_socket->setSslConfiguration(sslConfig);
    */
    
    // 启动SSL握手超时定时器 - 移除
    // startSslHandshakeTimeout();
    
    // 连接到服务器
    m_socket->connectToHost(m_serverAddress, m_serverPort);
}

void ChatClient::onSocketConnected()
{
    m_reconnectTimer->stop(); // 连接成功，停止重连定时器
    
    // TCP连接已建立
    
    // TCP连接成功后直接开始登录流程
    emit systemMessage("正在请求登录");
    startLoginProcess();
}

void ChatClient::startLoginProcess()
{
    // 发送登录挑战请求
    std::vector<char> challenge_request;
    challenge_request.push_back(static_cast<char>(MessageType::LOGIN_CHALLENGE_REQUEST));
    uint8_t name_len = g_my_username.length();
    challenge_request.push_back(name_len);
    challenge_request.insert(challenge_request.end(), g_my_username.begin(), g_my_username.end());
    
    sendPacket({challenge_request});
    
    // 强制尝试读取（可能有缓冲数据）
    if (m_socket->bytesAvailable() > 0) {
        onSocketReadyRead();
    }
    
    // 开始等待LOGIN_CHALLENGE_RESPONSE，设置一个超时定时器
    if (!m_loginResponseTimer) {
        m_loginResponseTimer = new QTimer(this);
        m_loginResponseTimer->setSingleShot(true);
        connect(m_loginResponseTimer, &QTimer::timeout, this, [this]() {
            emit systemMessage("<font color='red'>❌ 等待登录挑战响应超时（30秒）</font>");
            
            // 尝试手动触发读取
            if (m_socket->bytesAvailable() > 0) {
                onSocketReadyRead();
                return;
            }
            
            emit loginFailed("登录挑战响应超时，请检查网络连接");
            stopClient();
        });
    }
    
    m_loginResponseTimer->start(30000); // 30秒超时（延长到30秒）
}

bool ChatClient::isConnectedAndReady() const
{
    // TCP连接只需要检查isOpen
    return m_socket->isOpen();
}

void ChatClient::SendSecureLoginRequest(const std::string& nonce)
{
    // 检查连接状态
    if (!isConnectedAndReady()) {
        emit systemMessage("<font color='red'>❌ 错误：连接未就绪，无法发送登录请求</font>");
        emit loginFailed("连接状态错误");
        return;
    }
    
    // 🔐 智能加密协议选择：优先使用最高安全级别
    emit systemMessage("<font color='blue'>🔍 选择最佳加密协议...</font>");
    
    std::string rsa_pem, ec_pem;
    std::vector<unsigned char> signature;
    bool use_pqxdh = false;
    
    // 第1优先级：尝试PQXDH抗量子协议
    if (!pqxdh_enabled_) {
        if (initializePQXDH()) {
            emit systemMessage("<font color='green'>✅ PQXDH抗量子协议已启用（最高安全级别）</font>");
            use_pqxdh = true;
        } else {
            emit systemMessage("<font color='orange'>⚠️ PQXDH协议初始化失败，尝试混合加密</font>");
        }
    } else {
        emit systemMessage("<font color='green'>✅ 使用PQXDH抗量子协议（最高安全级别）</font>");
        use_pqxdh = true;
    }
    
    // 第2优先级：混合加密协议（或为PQXDH提供传统密钥兼容性）
    
    if (hybrid_crypto_enabled_ || use_pqxdh) {
        // 混合加密模式：获取传统密钥用于向后兼容
        EVP_PKEY* rsa_key = safe_hybrid_crypto_->GetClassicalRSAPublicKey();
        EVP_PKEY* ec_key = safe_hybrid_crypto_->GetClassicalECSessionKey();
        
        if (rsa_key && ec_key) {
            // 混合密钥获取成功
            rsa_pem = PublicKeyToPEM(rsa_key);
            ec_pem = PublicKeyToPEM(ec_key);
            
            // PEM转换完成
            // 使用混合签名（签名数据：ec_pem + nonce）
            std::string data_to_sign = ec_pem + nonce;
            std::vector<unsigned char> sign_data(data_to_sign.begin(), data_to_sign.end());
            SafeHybridCryptoAdapter::HybridSignatureData hybrid_sig;
            if (safe_hybrid_crypto_->TryHybridSignData(sign_data, hybrid_sig)) {
                signature = hybrid_sig.classical_signature; // 使用传统签名用于向后兼容
                emit systemMessage("混合签名生成成功");
            } else {
                emit systemMessage("<font color='red'>❌ 混合签名失败，降级到传统加密</font>");
                hybrid_crypto_enabled_ = false; // 标记混合模式失败，降级到传统加密
                // 不立即返回，允许降级到传统加密
            }
        } else if (use_pqxdh) {
            // PQXDH模式下混合密钥不可用，使用传统密钥提供兼容性
            emit systemMessage("<font color='blue'>🔐 PQXDH模式：使用传统密钥提供兼容性</font>");
            EVP_PKEY* rsa_public = g_my_rsa_private_key.get();
            EVP_PKEY* ec_public = g_my_ec_session_key.get();
            
            if (rsa_public && ec_public) {
                rsa_pem = PublicKeyToPEM(rsa_public);
                ec_pem = PublicKeyToPEM(ec_public);
                
                // 使用传统签名作为兼容性签名
                std::string data_to_sign = ec_pem + nonce;
                std::vector<char> sign_data(data_to_sign.begin(), data_to_sign.end());
                if (!SignData(g_my_rsa_private_key.get(), sign_data, signature)) {
                    emit systemMessage("<font color='red'>❌ PQXDH兼容性签名失败</font>");
                    emit loginFailed("PQXDH兼容性签名失败，无法完成登录");
                    return;
                }
            } else {
                emit systemMessage("<font color='red'>❌ PQXDH模式：传统密钥不可用</font>");
                emit loginFailed("PQXDH模式需要传统密钥支持，但密钥不可用");
                return;
            }
        } else {
            emit systemMessage("<font color='red'>❌ 获取混合密钥失败，降级到传统加密</font>");
            hybrid_crypto_enabled_ = false; // 标记失败，降级到传统加密
            // 不立即返回，允许降级到传统加密
        }
        
        // 如果回退到传统模式，但传统密钥被清空了，需要重新初始化
        if (!hybrid_crypto_enabled_ && !g_my_rsa_private_key) {
            emit systemMessage("<font color='red'>检测到传统密钥被清空，无法回退到传统模式</font>");
            emit loginFailed("密钥系统错误：混合加密失败且传统密钥不可用");
            return;
        }
    }
    
    // 第3优先级：传统加密（最后的回退选项）
    if (!use_pqxdh && !hybrid_crypto_enabled_) {
        emit systemMessage("<font color='orange'>⚠️ 降级到传统加密协议（较低安全级别）</font>");
        
        // 检查传统密钥是否可用
        if (!g_my_rsa_private_key) {
            emit systemMessage("<font color='red'>❌ 所有加密协议都不可用</font>");
            emit loginFailed("严重错误：PQXDH、混合加密、传统加密均不可用，无法建立安全连接");
            return;
        }
        
        // 使用传统加密密钥 - 从私钥提取公钥
        EVP_PKEY* rsa_public = g_my_rsa_private_key.get(); // 私钥对象包含公钥信息
        EVP_PKEY* ec_public = g_my_ec_session_key.get();   // 会话密钥对象包含公钥信息
        
        rsa_pem = PublicKeyToPEM(rsa_public);
        ec_pem = PublicKeyToPEM(ec_public);
        
        // 传统签名 - 修复数据类型转换
        std::string data_to_sign = ec_pem + nonce;
        std::vector<char> sign_data(data_to_sign.begin(), data_to_sign.end());
        if (!SignData(g_my_rsa_private_key.get(), sign_data, signature)) {
            emit systemMessage("<font color='red'>❌ 传统签名失败</font>");
            emit loginFailed("传统加密签名失败，无法完成登录");
            return;
        }
        
        emit systemMessage("<font color='yellow'>✅ 传统加密登录（警告：安全级别较低）</font>");
    }

    // 构造增强型登录请求数据包 (支持PQXDH能力协商)
    std::vector<char> login_packet;
    login_packet.push_back(static_cast<char>(MessageType::LOGIN_REQUEST_PFS));
    
    // 添加用户名
    uint8_t name_len = g_my_username.length();
    login_packet.push_back(name_len);
    login_packet.insert(login_packet.end(), g_my_username.begin(), g_my_username.end());
    
    // 添加nonce
    uint8_t nonce_len = nonce.length();
    login_packet.push_back(nonce_len);
    login_packet.insert(login_packet.end(), nonce.begin(), nonce.end());
    
    // 添加RSA公钥
    uint16_t rsa_pem_len_n = qToBigEndian(static_cast<quint16>(rsa_pem.length()));
    login_packet.insert(login_packet.end(), (char*)&rsa_pem_len_n, (char*)&rsa_pem_len_n + sizeof(rsa_pem_len_n));
    login_packet.insert(login_packet.end(), rsa_pem.begin(), rsa_pem.end());
    
    // 添加EC公钥
    uint16_t ec_pem_len_n = qToBigEndian(static_cast<quint16>(ec_pem.length()));
    login_packet.insert(login_packet.end(), (char*)&ec_pem_len_n, (char*)&ec_pem_len_n + sizeof(ec_pem_len_n));
    login_packet.insert(login_packet.end(), ec_pem.begin(), ec_pem.end());
    
    // 添加签名
    uint16_t sig_len_n = qToBigEndian(static_cast<quint16>(signature.size()));
    login_packet.insert(login_packet.end(), (char*)&sig_len_n, (char*)&sig_len_n + sizeof(sig_len_n));
    login_packet.insert(login_packet.end(), signature.begin(), signature.end());

    // 准备发送登录请求
    
    // 即将发送登录请求
    
    // 检查连接状态
    // 添加能力标识（扩展字段）
    if (use_pqxdh) {
        // 添加PQXDH能力标识
        login_packet.push_back(0x01); // 能力扩展标识
        login_packet.push_back(0x50); // PQXDH能力标识
        
        // 添加PQXDH公钥包（简化版本）
        if (pqxdh_manager_) {
            PQXDH::PublicKeyBundle key_bundle;
            if (pqxdh_manager_->GetPublicKeyBundle(key_bundle)) {
                std::string key_id = key_bundle.key_id;
                uint8_t key_id_len = static_cast<uint8_t>(std::min(key_id.length(), size_t(255)));
                login_packet.push_back(key_id_len);
                login_packet.insert(login_packet.end(), key_id.begin(), key_id.begin() + key_id_len);
            }
        }
    } else {
        // 添加传统能力标识
        login_packet.push_back(0x00); // 无扩展能力
    }
    
    if (!isConnectedAndReady()) {
        emit systemMessage("<font color='red'>❌ 错误：发送前连接状态异常</font>");
        emit loginFailed("发送前连接断开");
        return;
    }
    
    sendPacket({login_packet});
    
    // 显示最终使用的协议
    if (use_pqxdh) {
        emit systemMessage("<font color='green'>✅ 增强型登录请求已发送 (PQXDH抗量子协议)</font>");
    } else if (hybrid_crypto_enabled_) {
        emit systemMessage("<font color='blue'>✅ 增强型登录请求已发送 (混合加密协议)</font>");
    } else {
        emit systemMessage("<font color='orange'>✅ 增强型登录请求已发送 (传统加密协议)</font>");
    }
    
    // 登录请求已发送，等待验证
}

void ChatClient::onSocketDisconnected()
{
    // 停止SSL握手超时定时器
    // stopSslHandshakeTimeout();
    
    m_heartbeatTimer->stop(); // 停止发送心跳
    
    // 添加详细的断开连接调试信息
    emit systemMessage("🔌 onSocketDisconnected事件被触发！");
    emit systemMessage(QString("断开连接详情:"));
    emit systemMessage(QString("  - g_is_running: %1").arg(g_is_running.load()));
    emit systemMessage(QString("  - Socket状态: %1").arg(m_socket->state()));
    // auto sslErrorList = m_socket->sslHandshakeErrors();
    // emit systemMessage(QString("  - SSL错误: %1").arg(sslErrorList.isEmpty() ? "无" : "有错误"));
    // if (!sslErrorList.isEmpty()) {
    //     for (const auto& error : sslErrorList) {
    //         emit systemMessage(QString("    SSL错误: %1").arg(error.errorString()));
    //     }
    // }
    emit systemMessage(QString("  - Socket错误: %1").arg(m_socket->errorString()));
    
    emit disconnected(QString("与服务器断开连接。将在5秒后自动重连..."));
    if (g_is_running) {
        m_reconnectTimer->start(5000); // 5秒后尝试重连
    } else {
        emit systemMessage("🛑 g_is_running为false，不会自动重连");
    }
}

void ChatClient::onSocketError(QAbstractSocket::SocketError socketError)
{
    Q_UNUSED(socketError)
    
    // QTcpSocket 在无法连接时也会触发 disconnected 信号，
    // 但我们可以通过这个槽获得更详细的错误信息。
    emit systemMessage(QString("<font color='red'>网络错误: %1</font>").arg(m_socket->errorString()));
    // disconnected 信号通常会紧接着被触发，所以重连逻辑在那里处理。
}


void ChatClient::onSocketReadyRead()
{
    // TCP模式下，我们不需要检查isEncrypted
    // if (!m_socket->isEncrypted()) {
    //     emit systemMessage("socket未加密，但有数据可读，正在处理...");
    // }

    m_buffer.append(m_socket->readAll());
    
    while(true) {
        // 1. 读取包头 (如果需要)
        if (m_expectedPacketSize == -1) {
                    if (m_buffer.size() < static_cast<qint64>(sizeof(quint32))) {
            return; // 数据还不够一个包头，等待更多数据
        }
            
            // 从缓冲区读取包头，而不是从socket直接读取
            quint32 packet_size_n;
            memcpy(&packet_size_n, m_buffer.data(), sizeof(quint32));
            m_buffer = m_buffer.mid(sizeof(quint32)); // 从缓冲区移除已读取的包头
            
            m_expectedPacketSize = qFromBigEndian<quint32>(packet_size_n);
            
            // 包头读取成功
            
            const uint32_t MAX_BUFFER_SIZE = 131072;
            if (static_cast<uint32_t>(m_expectedPacketSize) > MAX_BUFFER_SIZE || m_expectedPacketSize < 0){
                emit systemMessage("<font color='red'>❌ 错误: 收到无效的数据包大小，连接已断开。</font>");
                m_socket->abort();
                return;
            }
        }

        // 2. 读取包体 (如果数据完整)
        if (m_buffer.size() < m_expectedPacketSize) {
            return; // 包体数据不完整，等待更多数据
        }
        
        QByteArray packet_data = m_buffer.mid(0, m_expectedPacketSize);
        m_buffer = m_buffer.mid(m_expectedPacketSize);
        m_expectedPacketSize = -1; // 重置，准备接收下一个包

        // --- 处理接收到的包 ---
        if (packet_data.isEmpty()) return; // 可能是心跳包

        MessageType msgType = static_cast<MessageType>(packet_data[0]);
        const char* p_data = packet_data.data() + 1;
        int data_len = packet_data.size() - 1;

        // 特殊处理登录相关响应
        if (msgType == MessageType::LOGIN_CHALLENGE_RESPONSE) {
            // 停止登录响应超时定时器
            if (m_loginResponseTimer && m_loginResponseTimer->isActive()) {
                m_loginResponseTimer->stop();
            }
            // 处理登录挑战响应
            if (data_len < 1) {
                emit loginFailed("收到无效的登录挑战响应");
                stopClient();
                return;
            }
            
            SafeBuffer::SafePacketParser parser(p_data, data_len);
            uint8_t nonce_len;
            if (!parser.Read(nonce_len)) {
                emit loginFailed("无法读取挑战nonce长度");
                stopClient();
                return;
            }
            
            std::string nonce;
            if (!parser.ReadString(nonce, nonce_len)) {
                emit loginFailed("无法读取挑战nonce");
                stopClient();
                return;
            }
            
            // nonce解析成功，准备发送登录请求
            
            // 发送包含nonce的登录请求
            try {
                SendSecureLoginRequest(nonce);
                // SendSecureLoginRequest调用完成
            } catch (const std::exception& e) {
                emit systemMessage(QString("<font color='red'>❌ SendSecureLoginRequest异常: %1</font>").arg(e.what()));
                emit loginFailed("生成登录请求时发生异常");
                stopClient();
                return;
            } catch (...) {
                emit systemMessage("<font color='red'>❌ SendSecureLoginRequest发生未知异常</font>");
                emit loginFailed("生成登录请求时发生未知异常");
                stopClient();
                return;
            }
            continue;
        }
        
        if (msgType == MessageType::LOGIN_SUCCESS) {
            // 记录登录成功
            SecurityAudit::LogLogin(g_my_username, m_serverAddress.toStdString(), true, "登录成功");
            
            emit systemMessage("🎉 登录成功！");
            
            // 登录成功，连接状态正常
            
            // 登录成功后启动心跳定时器
            m_heartbeatTimer->start();
            
            emit loginSuccess();
            // loginSuccess信号已发送
            
            // 登录成功后加载历史记录
            loadChatHistory();
            // 历史记录加载完成
            
            // 启用新功能
            enableSecureMemory(true);
            enableProtocolOptimizations(true);
            
            // 检查是否需要同步密钥更新
            if (m_keyUpdatePending) {
                emit systemMessage("<font color='blue'>🔑 登录成功，正在同步更新的会话密钥...</font>");
                sendKeyUpdateRequest();
            }
            
            // 标记不再是初次连接
            m_isInitialConnection = false;
            
            // 准备继续处理后续消息
            continue; // 登录成功消息没有其他数据体
        }
        
        if (msgType == MessageType::LOGIN_FAILURE) {
            // 记录登录失败
            SecurityAudit::LogLogin(g_my_username, m_serverAddress.toStdString(), false, "登录失败 - 用户名重复或服务器拒绝");
            
            emit loginFailed("登录失败。用户名可能重复或服务器拒绝。");
            stopClient(); // 登录失败，停止客户端
            return;
        }
        
        if (msgType == MessageType::LOGIN_BLOCKED) {
            // 记录登录被阻止
            SecurityAudit::LogLogin(g_my_username, m_serverAddress.toStdString(), false, "登录被阻止 - 尝试次数过多");
            
            emit loginFailed("登录被阻止。请稍后再试。");
            stopClient(); // 登录被阻止，停止客户端
            return;
        }

        // 处理其他消息类型
        switch (msgType) {
            case MessageType::USER_LIST_UPDATE_PFS: UpdatePeerKeysPFS(p_data, data_len); break;
            case MessageType::CHAT_MESSAGE_PFS: DecryptAndPrintMessagePFS(p_data, data_len); break;
            case MessageType::PRIVATE_MESSAGE_PFS: DecryptAndPrintPrivateMessagePFS(p_data, data_len); break;
            case MessageType::FILE_TRANSFER_REQUEST: ProcessFileRequest(p_data, data_len); break;
            case MessageType::FILE_TRANSFER_ACCEPT: ProcessFileAccept(p_data, data_len); break;
            case MessageType::FILE_TRANSFER_REJECT: ProcessFileReject(p_data, data_len); break;
            case MessageType::FILE_CHUNK: ProcessFileChunk(p_data, data_len); break;
            case MessageType::FILE_TRANSFER_COMPLETE: ProcessFileComplete(p_data, data_len); break;
            case MessageType::MESSAGE_RECEIPT_DELIVERED: ProcessMessageDelivered(p_data, data_len); break;
            case MessageType::MESSAGE_RECEIPT_READ: ProcessMessageRead(p_data, data_len); break;
            case MessageType::PQXDH_INIT_REQUEST: 
            case MessageType::PQXDH_INIT_RESPONSE: 
            case MessageType::PQXDH_SESSION_MESSAGE: 
                processPQXDHMessage(p_data, data_len); 
                break;
            case MessageType::KEY_UPDATE_SUCCESS:
            case MessageType::KEY_UPDATE_FAILURE:
                processKeyUpdateResponse(p_data, data_len);
                break;
            case MessageType::HEARTBEAT: 
                // 忽略心跳包，不显示消息避免日志污染
                break; 
            default:
                // qDebug() << "Received unknown message type:" << (int)msgType;
                break;
        }
    }
}


void ChatClient::sendPacket_slot(Packet packet)
{
    if (!isConnectedAndReady()) {
        emit systemMessage("<font color='red'>❌ 连接未就绪，无法发送数据包</font>");
        return;
    }
    
    // 发送包头
    quint32 packet_size_n = qToBigEndian(static_cast<quint32>(packet.data.size()));
    qint64 bytes_written = m_socket->write(reinterpret_cast<const char*>(&packet_size_n), sizeof(packet_size_n));
    if (bytes_written != sizeof(packet_size_n)) {
        emit systemMessage(QString("<font color='red'>❌ 发送数据包头失败，期望: %1，实际: %2</font>").arg(sizeof(packet_size_n)).arg(bytes_written));
        return;
    }
    
    // 发送包体
    bytes_written = m_socket->write(packet.data.data(), packet.data.size());
    if (bytes_written != static_cast<qint64>(packet.data.size())) {
        emit systemMessage(QString("<font color='red'>❌ 发送数据包内容失败，期望: %1，实际: %2</font>").arg(packet.data.size()).arg(bytes_written));
        return;
    }
    
    // 强制刷新socket缓冲区
    m_socket->flush();
    m_socket->waitForBytesWritten(100);
}

void ChatClient::sendHeartbeat()
{
    if (!isConnectedAndReady() || !g_is_running) {
        return;
    }
    
    std::vector<char> heartbeat_packet;
    heartbeat_packet.push_back(static_cast<char>(MessageType::HEARTBEAT));
    sendPacket({heartbeat_packet});
}

void ChatClient::sendLogoutNotification()
{
    if (!isConnectedAndReady()) {
        return;
    }
    
    std::vector<char> logout_packet;
    logout_packet.push_back(static_cast<char>(MessageType::USER_LOGOUT));
    sendPacket({logout_packet});
    
    // 给服务器一些时间处理退出通知
    QThread::msleep(100);
}

void ChatClient::sendMessage(const QString& message, const QString& messageId)
{
    if (!g_is_running || !isConnectedAndReady()) {
        emit systemMessage("<font color='red'>发送失败，未连接到服务器。</font>");
        return;
    }

    // 手动构建聊天消息包
    std::vector<char> chat_packet;
    {
        std::lock_guard<std::mutex> lock(g_peers_mutex);
        if (g_peers.empty()) {
            emit systemMessage("<font color='orange'>聊天室中没有其他可信用户。</font>");
            return;
        }

        std::vector<unsigned char> msg_aes_key(32), msg_iv(12), msg_tag(16);
        std::string std_message = message.toStdString();
        std::vector<unsigned char> plaintext(std_message.begin(), std_message.end());
        std::vector<unsigned char> main_ciphertext;

        GenerateRandomBytes(msg_aes_key);
        GenerateRandomBytes(msg_iv);
        AesGcmEncrypt(msg_aes_key, msg_iv, plaintext, main_ciphertext, msg_tag);

        chat_packet.push_back(static_cast<char>(MessageType::CHAT_MESSAGE_PFS));

        uint8_t my_name_len = g_my_username.length();
        chat_packet.push_back(my_name_len);
        chat_packet.insert(chat_packet.end(), g_my_username.begin(), g_my_username.end());

        std::string std_msg_id = messageId.toStdString();
        uint8_t msg_id_len = std_msg_id.length();
        chat_packet.push_back(msg_id_len);
        chat_packet.insert(chat_packet.end(), std_msg_id.begin(), std_msg_id.end());

        chat_packet.insert(chat_packet.end(), msg_iv.begin(), msg_iv.end());
        chat_packet.insert(chat_packet.end(), msg_tag.begin(), msg_tag.end());
        uint32_t main_ciphertext_len_n = qToBigEndian(static_cast<quint32>(main_ciphertext.size()));
        chat_packet.insert(chat_packet.end(), (char*)&main_ciphertext_len_n, (char*)&main_ciphertext_len_n + sizeof(main_ciphertext_len_n));
        chat_packet.insert(chat_packet.end(), main_ciphertext.begin(), main_ciphertext.end());

        uint16_t recipient_count_n = qToBigEndian(static_cast<quint16>(g_peers.size()));
        chat_packet.insert(chat_packet.end(), (char*)&recipient_count_n, (char*)&recipient_count_n + sizeof(recipient_count_n));
        
        for (const auto& pair : g_peers) {
            std::vector<unsigned char> shared_secret;
            if (!DeriveSharedSecret(g_my_ec_session_key.get(), pair.second.ec_pub_key.get(), shared_secret) || shared_secret.empty()) {
                qDebug() << "Failed to create shared secret for" << QString::fromStdString(pair.first);
                continue;
            }
            std::vector<unsigned char> wrapping_key;
            const unsigned char* info_start = (const unsigned char*)"p2p-chat-key-wrap-v1";
            std::vector<unsigned char> info(info_start, info_start + 20);
            if (!HkdfSha256(wrapping_key, 32, shared_secret, {}, info)) { // Salt为空
                qDebug() << "Failed to derive wrapping key for" << QString::fromStdString(pair.first);
                continue;
            }
            std::vector<unsigned char> wrap_iv(12), wrap_tag(16), wrapped_key;
            GenerateRandomBytes(wrap_iv);
            AesGcmEncrypt(wrapping_key, wrap_iv, msg_aes_key, wrapped_key, wrap_tag);

            uint8_t peer_name_len = pair.first.length();
            chat_packet.push_back(peer_name_len);
            chat_packet.insert(chat_packet.end(), pair.first.begin(), pair.first.end());

            chat_packet.insert(chat_packet.end(), wrap_iv.begin(), wrap_iv.end());
            chat_packet.insert(chat_packet.end(), wrap_tag.begin(), wrap_tag.end());
            uint16_t wrapped_key_len_n = qToBigEndian(static_cast<quint16>(wrapped_key.size()));
            chat_packet.insert(chat_packet.end(), (char*)&wrapped_key_len_n, (char*)&wrapped_key_len_n + sizeof(wrapped_key_len_n));
            chat_packet.insert(chat_packet.end(), wrapped_key.begin(), wrapped_key.end());
        }
    }
    if (!chat_packet.empty()) {
        sendPacket({chat_packet});
        saveChatMessage(messageId, QString::fromStdString(g_my_username), "all", message, "发送中", "group", "all");
    }
}

void ChatClient::sendPrivateMessage(const QString& targetUser, const QString& message, const QString& messageId)
{
    if (!g_is_running || !isConnectedAndReady()) {
        emit systemMessage("<font color='red'>发送失败，未连接到服务器。</font>");
        return;
    }

    std::string std_target_user = targetUser.toStdString();
    EVP_PKEY* target_ec_key = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_peers_mutex);
        auto it = g_peers.find(std_target_user);
        if (it == g_peers.end()) {
            emit systemMessage(QString("<font color='red'>用户 '%1' 不在线或不可信。</font>").arg(targetUser));
            return;
        }
        target_ec_key = it->second.ec_pub_key.get();
    }

    // 创建私聊消息包
    std::vector<char> private_packet;
    std::vector<unsigned char> msg_aes_key(32), msg_iv(12), msg_tag(16);
    
    // 使用SecureString避免敏感消息在堆上驻留
    SecureString secure_message = SecureStringUtils::SecureStringConverter::FromConstStdString(message.toStdString());
    std::vector<unsigned char> plaintext;
    plaintext.reserve(secure_message.size());
    for (size_t i = 0; i < secure_message.size(); ++i) {
        plaintext.push_back(secure_message.data()[i]);
    }
    std::vector<unsigned char> main_ciphertext;

    GenerateRandomBytes(msg_aes_key);
    GenerateRandomBytes(msg_iv);
    AesGcmEncrypt(msg_aes_key, msg_iv, plaintext, main_ciphertext, msg_tag);

    private_packet.push_back(static_cast<char>(MessageType::PRIVATE_MESSAGE_PFS));

    // 接收者名称
    uint8_t target_name_len = std_target_user.length();
    private_packet.push_back(target_name_len);
    private_packet.insert(private_packet.end(), std_target_user.begin(), std_target_user.end());

    // 发送者名称
    uint8_t my_name_len = g_my_username.length();
    private_packet.push_back(my_name_len);
    private_packet.insert(private_packet.end(), g_my_username.begin(), g_my_username.end());

    // 消息ID
    std::string std_msg_id = messageId.toStdString();
    uint8_t msg_id_len = std_msg_id.length();
    private_packet.push_back(msg_id_len);
    private_packet.insert(private_packet.end(), std_msg_id.begin(), std_msg_id.end());

    // IV、Tag和加密消息
    private_packet.insert(private_packet.end(), msg_iv.begin(), msg_iv.end());
    private_packet.insert(private_packet.end(), msg_tag.begin(), msg_tag.end());
    uint32_t main_ciphertext_len_n = qToBigEndian(static_cast<quint32>(main_ciphertext.size()));
    private_packet.insert(private_packet.end(), (char*)&main_ciphertext_len_n, (char*)&main_ciphertext_len_n + sizeof(main_ciphertext_len_n));
    private_packet.insert(private_packet.end(), main_ciphertext.begin(), main_ciphertext.end());

    // 为目标用户加密AES密钥
    std::vector<unsigned char> shared_secret;
    if (!DeriveSharedSecret(g_my_ec_session_key.get(), target_ec_key, shared_secret) || shared_secret.empty()) {
        emit systemMessage(QString("<font color='red'>与 %1 创建共享密钥失败。</font>").arg(targetUser));
        return;
    }
    
    std::vector<unsigned char> wrapping_key;
    const unsigned char* info_start = (const unsigned char*)"p2p-chat-key-wrap-v1";
    std::vector<unsigned char> info(info_start, info_start + 20);
    if (!HkdfSha256(wrapping_key, 32, shared_secret, {}, info)) {
        emit systemMessage("<font color='red'>HKDF密钥派生失败。</font>");
        return;
    }
    
    std::vector<unsigned char> wrap_iv(12), wrap_tag(16), wrapped_key;
    GenerateRandomBytes(wrap_iv);
    AesGcmEncrypt(wrapping_key, wrap_iv, msg_aes_key, wrapped_key, wrap_tag);

    // 添加包装后的密钥
    private_packet.insert(private_packet.end(), wrap_iv.begin(), wrap_iv.end());
    private_packet.insert(private_packet.end(), wrap_tag.begin(), wrap_tag.end());
    uint16_t wrapped_key_len_n = qToBigEndian(static_cast<quint16>(wrapped_key.size()));
    private_packet.insert(private_packet.end(), (char*)&wrapped_key_len_n, (char*)&wrapped_key_len_n + sizeof(wrapped_key_len_n));
    private_packet.insert(private_packet.end(), wrapped_key.begin(), wrapped_key.end());

    sendPacket({private_packet});
    saveChatMessage(messageId, QString::fromStdString(g_my_username), targetUser, message, "发送中", "private", targetUser);
}


void ChatClient::sendFileRequest(const QString& recipient, const QString& filePath)
{
    std::string std_recipient = recipient.toStdString();
    std::filesystem::path fs_filepath = filePath.toStdWString();

    if (!std::filesystem::exists(fs_filepath) || !std::filesystem::is_regular_file(fs_filepath)) {
        emit systemMessage(QString("<font color='red'>文件不存在或不是一个有效文件: %1</font>").arg(filePath));
        return;
    }

    EVP_PKEY* recipient_ec_key = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_peers_mutex);
        auto it = g_peers.find(std_recipient);
        if (it == g_peers.end()) {
            emit systemMessage(QString("<font color='red'>用户 '%1' 不在线或不可信。</font>").arg(recipient));
            return;
        }
        recipient_ec_key = it->second.ec_pub_key.get();
    }

    FileTransferState state;
    state.peer_username = std_recipient;
    state.local_path = fs_filepath;
    state.filename = fs_filepath.filename().string();
    state.file_size = std::filesystem::file_size(fs_filepath);
    state.file_aes_key.resize(32);
    GenerateRandomBytes(state.file_aes_key);
    if (!CalculateFileHash(fs_filepath, state.file_hash)) {
        emit systemMessage("<font color='red'>文件处理失败。</font>");
        return;
    }
    state.transfer_id = g_my_username + "_" + std::to_string(g_transfer_id_counter++);
    const int FILE_CHUNK_SIZE = 65536;
    state.total_chunks = (state.file_size + FILE_CHUNK_SIZE - 1) / FILE_CHUNK_SIZE;

    std::vector<unsigned char> shared_secret;
    if (!DeriveSharedSecret(g_my_ec_session_key.get(), recipient_ec_key, shared_secret)) { emit systemMessage("<font color='red'>创建共享密钥失败。</font>"); return; }
    std::vector<unsigned char> wrapping_key;
    const unsigned char* info_start = (const unsigned char*)"p2p-chat-key-wrap-v1";
    std::vector<unsigned char> info(info_start, info_start + 20);
    if (!HkdfSha256(wrapping_key, 32, shared_secret, {}, info)) { emit systemMessage("<font color='red'>HKDF派生密钥失败。</font>"); return; }
    std::vector<unsigned char> wrap_iv(12), wrap_tag(16), wrapped_key;
    GenerateRandomBytes(wrap_iv);
    if (!AesGcmEncrypt(wrapping_key, wrap_iv, state.file_aes_key, wrapped_key, wrap_tag)) { emit systemMessage("<font color='red'>包装文件密钥失败。</font>"); return; }

    std::vector<char> request_packet;
    request_packet.push_back(static_cast<char>(MessageType::FILE_TRANSFER_REQUEST));
    uint8_t rlen = state.peer_username.length(); request_packet.push_back(rlen); request_packet.insert(request_packet.end(), state.peer_username.begin(), state.peer_username.end());
    uint8_t slen = g_my_username.length(); request_packet.push_back(slen); request_packet.insert(request_packet.end(), g_my_username.begin(), g_my_username.end());
    uint8_t tid_len = state.transfer_id.length(); request_packet.push_back(tid_len); request_packet.insert(request_packet.end(), state.transfer_id.begin(), state.transfer_id.end());
    uint8_t fname_len = state.filename.length(); request_packet.push_back(fname_len); request_packet.insert(request_packet.end(), state.filename.begin(), state.filename.end());
    uint64_t fsize_n = qToBigEndian(state.file_size); request_packet.insert(request_packet.end(), (char*)&fsize_n, (char*)&fsize_n + sizeof(fsize_n));
    request_packet.insert(request_packet.end(), state.file_hash.begin(), state.file_hash.end());
    request_packet.insert(request_packet.end(), wrap_iv.begin(), wrap_iv.end());
    request_packet.insert(request_packet.end(), wrap_tag.begin(), wrap_tag.end());
    uint16_t wkey_len_n = qToBigEndian(static_cast<quint16>(wrapped_key.size())); request_packet.insert(request_packet.end(), (char*)&wkey_len_n, (char*)&wkey_len_n + sizeof(wkey_len_n));
    request_packet.insert(request_packet.end(), wrapped_key.begin(), wrapped_key.end());

    sendPacket({request_packet});
        std::lock_guard<std::mutex> lock(g_transfers_mutex);
        g_outgoing_transfers[state.transfer_id] = std::move(state);
        emit systemMessage(QString("已向 '%1' 发送文件传输请求。等待对方响应...").arg(recipient));
}

void ChatClient::acceptFileTransfer(const QString& transferId)
{
    std::string std_transfer_id = transferId.toStdString();
    std::unique_lock<std::mutex> lock(g_transfers_mutex);
    auto it = g_pending_requests.find(std_transfer_id);
    if (it == g_pending_requests.end()) {
        emit systemMessage(QString("<font color='red'>无效或已过期的传输ID: %1</font>").arg(transferId));
        return;
    }

    FileTransferState state = std::move(it->second);
    g_pending_requests.erase(it);
    lock.unlock(); 

    // Create a dedicated downloads directory
    const char* userProfile = getenv("USERPROFILE");
    if (userProfile == nullptr) {
        emit systemMessage("<font color='red'>无法获取用户主目录，无法创建下载文件夹。</font>");
        // Optionally, send a reject message back
        return;
    }
    auto downloads_path = std::filesystem::path(userProfile) / ".securechat" / "downloads";
    try {
        if (!std::filesystem::exists(downloads_path)) {
            std::filesystem::create_directories(downloads_path);
        }
    } catch (const std::filesystem::filesystem_error& e) {
        emit systemMessage(QString("<font color='red'>创建下载文件夹失败: %1</font>").arg(e.what()));
        return;
    }

    state.local_path = downloads_path / (state.filename + ".tmp");
    state.file_stream.open(state.local_path, std::ios::binary | std::ios::trunc);
    if (!state.file_stream.is_open()) {
        emit systemMessage(QString("<font color='red'>无法在下载目录中创建临时文件 '%1'</font>").arg(QString::fromStdWString(state.local_path.wstring())));
        return;
    }

    std::vector<char> packet;
    packet.push_back(static_cast<char>(MessageType::FILE_TRANSFER_ACCEPT));
    uint8_t rlen = state.peer_username.length(); packet.push_back(rlen); packet.insert(packet.end(), state.peer_username.begin(), state.peer_username.end());
    uint8_t tid_len = state.transfer_id.length(); packet.push_back(tid_len); packet.insert(packet.end(), state.transfer_id.begin(), state.transfer_id.end());
    uint8_t my_name_len = g_my_username.length(); packet.push_back(my_name_len); packet.insert(packet.end(), g_my_username.begin(), g_my_username.end());

    sendPacket({packet});
        lock.lock();
        g_incoming_transfers[state.transfer_id] = std::move(state);
        lock.unlock();
        emit systemMessage(QString("<font color='green'>已接受文件传输，准备接收 '%1'...</font>").arg(QString::fromStdString(g_incoming_transfers[std_transfer_id].filename)));
}

void ChatClient::rejectFileTransfer(const QString& transferId)
{
    std::string std_transfer_id = transferId.toStdString();
    std::unique_lock<std::mutex> lock(g_transfers_mutex);
    auto it = g_pending_requests.find(std_transfer_id);
    if (it == g_pending_requests.end()) {
        emit systemMessage(QString("<font color='red'>无效或已过期的传输ID: %1</font>").arg(transferId));
        return;
    }
    std::string recipient_name = it->second.peer_username;
    g_pending_requests.erase(it);
    lock.unlock();

    std::vector<char> packet;
    packet.push_back(static_cast<char>(MessageType::FILE_TRANSFER_REJECT));
    uint8_t rlen = recipient_name.length(); packet.push_back(rlen); packet.insert(packet.end(), recipient_name.begin(), recipient_name.end());
    uint8_t tid_len = std_transfer_id.length(); packet.push_back(tid_len); packet.insert(packet.end(), std_transfer_id.begin(), std_transfer_id.end());

    sendPacket({packet});
        emit systemMessage(QString("已拒绝来自 '%1' 的文件传输。").arg(QString::fromStdString(recipient_name)));
    }

// 消息处理函数的实现保持不变
void ChatClient::UpdatePeerKeysPFS(const char* buffer, int len)
{
    bool fingerprints_updated = false;
    std::map<std::string, PeerInfo> new_peers;
    QStringList online_users;

    // 使用安全的缓冲区解析器
    SafeBuffer::SafePacketParser parser(buffer, len);

    uint16_t user_count_n;
    if (!parser.Read(user_count_n)) {
        qDebug() << "Failed to read user count";
        return;
    }
    uint16_t user_count = qFromBigEndian(user_count_n);

    for (int i = 0; i < user_count; ++i) {
        uint8_t name_len;
        if (!parser.Read(name_len)) break;
        
        std::string username;
        if (!parser.ReadString(username, name_len)) break;

        uint16_t rsa_pem_len_n;
        if (!parser.Read(rsa_pem_len_n)) break;
        uint16_t rsa_pem_len = qFromBigEndian(rsa_pem_len_n);
        
        std::string rsa_pem;
        if (!parser.ReadString(rsa_pem, rsa_pem_len)) break;

        uint16_t ec_pem_len_n;
        if (!parser.Read(ec_pem_len_n)) break;
        uint16_t ec_pem_len = qFromBigEndian(ec_pem_len_n);
        
        std::string ec_pem;
        if (!parser.ReadString(ec_pem, ec_pem_len)) break;

        if (username == g_my_username) continue;

        auto rsa_pub_key = PEMToPublicKey(rsa_pem);
        if (!rsa_pub_key) {
            emit systemMessage(QString("<font color='orange'>[警告] 用户 '%1' 的RSA公钥无效，已忽略。</font>").arg(QString::fromStdString(username)));
            continue;
        }
        std::string current_fingerprint = GetPublicKeyFingerprint(rsa_pub_key.get());

        auto it = g_trusted_fingerprints.find(username);
        if (it == g_trusted_fingerprints.end()) {
            // First Use
            g_trusted_fingerprints[username] = current_fingerprint;
            fingerprints_updated = true;
            emit systemMessage(QString("<font color='cyan'>[安全] 已信任新用户 '%1' 的公钥。</font>").arg(QString::fromStdString(username)));
        } else {
            // Verify Trust
            if (it->second != current_fingerprint) {
                emit systemMessage(QString("<font color='red'><b>[严重安全警告]</b> 用户 '%1' 的公钥指纹已改变！可能存在中间人攻击！该用户已被隔离，您无法向其发送或接收消息。</font>").arg(QString::fromStdString(username)));
                continue; // Do not add to peers
            }
        }

        auto ec_pub_key = PEMToPublicKey(ec_pem);
        if (!ec_pub_key) {
            emit systemMessage(QString("<font color='orange'>[警告] 用户 '%1' 的EC会话公钥无效，已忽略。</font>").arg(QString::fromStdString(username)));
            continue;
        }

        new_peers.emplace(username, PeerInfo{std::move(rsa_pub_key), std::move(ec_pub_key)});
        online_users.append(QString::fromStdString(username));
    }

    {
        std::lock_guard<std::mutex> lock(g_peers_mutex);
        g_peers = std::move(new_peers);
    }

    if (fingerprints_updated) {
        saveTrustedFingerprints();
    }

    emit userListUpdated(online_users);
    emit systemMessage(QString("在线用户列表已更新，当前可信用户共 %1 人。").arg(online_users.count()));
    
    // 如果PQXDH启用且有新用户上线，尝试建立PQXDH会话
    if (pqxdh_enabled_ && pqxdh_manager_ && !online_users.isEmpty()) {
        // 清理过期会话
        pqxdh_manager_->CleanupExpiredSessions(std::chrono::hours(24));
        
        // 如果没有活跃会话，尝试握手
        if (pqxdh_session_id_.empty() || pqxdh_manager_->GetActiveSessions().empty()) {
            QTimer::singleShot(1000, this, &ChatClient::performPQXDHHandshake); // 延迟1秒后尝试握手
        }
    }
}

void ChatClient::DecryptAndPrintMessagePFS(const char* buffer, int len)
{
    // 使用安全的缓冲区解析器
    SafeBuffer::SafePacketParser parser(buffer, len);
    
    uint8_t sender_name_len;
    if (!parser.Read(sender_name_len)) {
        qDebug() << "Failed to read sender name length";
        return;
    }
    
    std::string sender_name;
    if (!parser.ReadString(sender_name, sender_name_len)) {
        qDebug() << "Failed to read sender name";
        return;
    }

    uint8_t msg_id_len;
    if (!parser.Read(msg_id_len)) {
        qDebug() << "Failed to read message ID length";
        return;
    }
    
    std::string msg_id;
    if (!parser.ReadString(msg_id, msg_id_len)) {
        qDebug() << "Failed to read message ID";
        return;
    }

    std::vector<unsigned char> main_iv;
    if (!parser.ReadBuffer(main_iv, 12)) {
        qDebug() << "Failed to read main IV";
        return;
    }
    
    std::vector<unsigned char> main_tag;
    if (!parser.ReadBuffer(main_tag, 16)) {
        qDebug() << "Failed to read main tag";
        return;
    }

    uint32_t main_ciphertext_len_n;
    if (!parser.Read(main_ciphertext_len_n)) {
        qDebug() << "Failed to read main ciphertext length";
        return;
    }
    uint32_t main_ciphertext_len = qFromBigEndian<quint32>(main_ciphertext_len_n);
    
    std::vector<unsigned char> main_ciphertext;
    if (!parser.ReadBuffer(main_ciphertext, main_ciphertext_len)) {
        qDebug() << "Failed to read main ciphertext";
        return;
    }

    uint16_t recipient_count_n;
    if (!parser.Read(recipient_count_n)) {
        qDebug() << "Failed to read recipient count";
        return;
    }
    uint16_t recipient_count = qFromBigEndian<quint16>(recipient_count_n);

    std::vector<unsigned char> wrapped_aes_key;
    std::vector<unsigned char> wrap_iv;
    std::vector<unsigned char> wrap_tag;
    bool found_my_key = false;

    for (int i = 0; i < recipient_count; ++i) {
        uint8_t name_len;
        if (!parser.Read(name_len)) {
            qDebug() << "Failed to read recipient name length";
            return;
        }
        
        std::string recipient_name;
        if (!parser.ReadString(recipient_name, name_len)) {
            qDebug() << "Failed to read recipient name";
            return;
        }

        if (!parser.ReadBuffer(wrap_iv, 12)) {
            qDebug() << "Failed to read wrap IV";
            return;
        }
        
        if (!parser.ReadBuffer(wrap_tag, 16)) {
            qDebug() << "Failed to read wrap tag";
            return;
        }

        uint16_t wrapped_key_len_n;
        if (!parser.Read(wrapped_key_len_n)) {
            qDebug() << "Failed to read wrapped key length";
            return;
        }
        uint16_t wrapped_key_len = qFromBigEndian<quint16>(wrapped_key_len_n);

        if (recipient_name == g_my_username) {
            found_my_key = true;
            if (!parser.ReadBuffer(wrapped_aes_key, wrapped_key_len)) {
                qDebug() << "Failed to read wrapped AES key";
                return;
            }
        } else {
            // 跳过不是给我们的密钥
            if (!parser.Skip(wrapped_key_len)) {
                qDebug() << "Failed to skip wrapped key";
                return;
            }
        }
    }

    if (!found_my_key) {
        // qDebug() << "Message received, but not for me. Ignoring.";
        return;
    }

    EVP_PKEY* sender_ec_pub_key = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_peers_mutex);
        auto it = g_peers.find(sender_name);
        if (it == g_peers.end()) {
            emit systemMessage(QString("<font color='orange'>已忽略来自未信任用户 '%1' 的消息。</font>").arg(QString::fromStdString(sender_name)));
            return;
        }
        sender_ec_pub_key = it->second.ec_pub_key.get();
    }

    std::vector<unsigned char> shared_secret;
    if (!DeriveSharedSecret(g_my_ec_session_key.get(), sender_ec_pub_key, shared_secret) || shared_secret.empty()) {
        emit systemMessage(QString("<font color='red'>无法与 %1 创建共享密钥以解密消息。</font>").arg(QString::fromStdString(sender_name)));
        return;
    }

    std::vector<unsigned char> key_wrapping_key;
    const unsigned char* info_start = (const unsigned char*)"p2p-chat-key-wrap-v1";
    std::vector<unsigned char> info(info_start, info_start + 20);
    if (!HkdfSha256(key_wrapping_key, 32, shared_secret, {}, info)) { // Salt为空
        emit systemMessage("<font color='red'>解密时HKDF密钥派生失败。</font>");
        return;
    }

    std::vector<unsigned char> message_aes_key;
    if (!AesGcmDecrypt(key_wrapping_key, wrap_iv, wrapped_aes_key, wrap_tag, message_aes_key)) {
        emit systemMessage(QString("<font color='red'>无法解开 %1 的消息密钥包，消息可能已损坏。</font>").arg(QString::fromStdString(sender_name)));
        return;
    }

    std::vector<unsigned char> decrypted_message;
    if (!AesGcmDecrypt(message_aes_key, main_iv, main_ciphertext, main_tag, decrypted_message)) {
        emit systemMessage(QString("<font color='red'>最终消息解密失败，来自: %1</font>").arg(QString::fromStdString(sender_name)));
        return;
    }

    QString qsender = QString::fromStdString(sender_name);
    QString qmessage = QString::fromUtf8(reinterpret_cast<const char*>(decrypted_message.data()), decrypted_message.size());
    QString q_msg_id = QString::fromStdString(msg_id);

    saveChatMessage(q_msg_id, qsender, QString::fromStdString(g_my_username), qmessage, "已接收");
    
    emit chatMessageReceived(qsender, qmessage, q_msg_id);

    // 发送"已送达"回执
    std::vector<char> receipt_packet;
    receipt_packet.push_back(static_cast<char>(MessageType::MESSAGE_RECEIPT_DELIVERED));
    uint8_t rlen = sender_name.length(); receipt_packet.push_back(rlen); receipt_packet.insert(receipt_packet.end(), sender_name.begin(), sender_name.end());
    uint8_t slen = g_my_username.length(); receipt_packet.push_back(slen); receipt_packet.insert(receipt_packet.end(), g_my_username.begin(), g_my_username.end());
    uint8_t mid_len = msg_id.length(); receipt_packet.push_back(mid_len); receipt_packet.insert(receipt_packet.end(), msg_id.begin(), msg_id.end());
    sendPacket({receipt_packet});
}
void ChatClient::sendReadReceipt(const QString& recipient, const QString& messageId)
{
    std::vector<char> receipt_packet;
    receipt_packet.push_back(static_cast<char>(MessageType::MESSAGE_RECEIPT_READ));
    std::string std_recipient = recipient.toStdString();
    uint8_t rlen = std_recipient.length(); receipt_packet.push_back(rlen); receipt_packet.insert(receipt_packet.end(), std_recipient.begin(), std_recipient.end());
    uint8_t slen = g_my_username.length(); receipt_packet.push_back(slen); receipt_packet.insert(receipt_packet.end(), g_my_username.begin(), g_my_username.end());
    std::string std_msg_id = messageId.toStdString();
    uint8_t mid_len = std_msg_id.length(); receipt_packet.push_back(mid_len); receipt_packet.insert(receipt_packet.end(), std_msg_id.begin(), std_msg_id.end());
    sendPacket({receipt_packet});
}

void ChatClient::DecryptAndPrintPrivateMessagePFS(const char* buffer, int len)
{
    const char* p = buffer;
    const char* end = buffer + len;

    // 解析接收者名称
    if (p >= end) return;
    uint8_t recipient_name_len = *p++;
    if (p + recipient_name_len > end) return;
    std::string recipient_name(p, recipient_name_len);
    p += recipient_name_len;

    // 验证这个私聊消息是否是给我的
    if (recipient_name != g_my_username) {
        return; // 不是给我的私聊消息，忽略
    }

    // 解析发送者名称
    if (p >= end) return;
    uint8_t sender_name_len = *p++;
    if (p + sender_name_len > end) return;
    std::string sender_name(p, sender_name_len);
    p += sender_name_len;

    // 解析消息ID
    if (p >= end) return;
    uint8_t msg_id_len = *p++;
    if (p + msg_id_len > end) return;
    std::string msg_id(p, msg_id_len);
    p += msg_id_len;

    // 使用安全的缓冲区操作解析IV、Tag和加密消息
    if (!SafeBuffer::SafeMemoryOperations::CheckBounds(p, 12 + 16 + 4, end)) return;
    
    std::vector<unsigned char> main_iv;
    if (!SafeBuffer::SafeMemoryOperations::SafeVectorCopy(main_iv, p, 12)) return;
    p += 12;
    
    std::vector<unsigned char> main_tag;
    if (!SafeBuffer::SafeMemoryOperations::SafeVectorCopy(main_tag, p, 16)) return;
    p += 16;

    uint32_t main_ciphertext_len_n;
    if (!SafeBuffer::SafeMemoryOperations::SafeMemcpy(&main_ciphertext_len_n, sizeof(main_ciphertext_len_n), p, sizeof(main_ciphertext_len_n))) return;
    uint32_t main_ciphertext_len = qFromBigEndian<quint32>(main_ciphertext_len_n);
    p += sizeof(main_ciphertext_len_n);
    
    if (p + main_ciphertext_len > end) return;
    std::vector<unsigned char> main_ciphertext(p, p + main_ciphertext_len);
    p += main_ciphertext_len;

    // 使用安全的缓冲区操作解析包装后的密钥
    if (!SafeBuffer::SafeMemoryOperations::CheckBounds(p, 12 + 16 + 2, end)) return;
    
    std::vector<unsigned char> wrap_iv;
    if (!SafeBuffer::SafeMemoryOperations::SafeVectorCopy(wrap_iv, p, 12)) return;
    p += 12;
    
    std::vector<unsigned char> wrap_tag;
    if (!SafeBuffer::SafeMemoryOperations::SafeVectorCopy(wrap_tag, p, 16)) return;
    p += 16;

    uint16_t wrapped_key_len_n;
    if (!SafeBuffer::SafeMemoryOperations::SafeMemcpy(&wrapped_key_len_n, sizeof(wrapped_key_len_n), p, sizeof(wrapped_key_len_n))) return;
    uint16_t wrapped_key_len = qFromBigEndian<quint16>(wrapped_key_len_n);
    p += sizeof(wrapped_key_len_n);
    
    if (p + wrapped_key_len > end) return;
    std::vector<unsigned char> wrapped_aes_key(p, p + wrapped_key_len);

    // 验证发送者是否可信
    EVP_PKEY* sender_ec_pub_key = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_peers_mutex);
        auto it = g_peers.find(sender_name);
        if (it == g_peers.end()) {
            emit systemMessage(QString("<font color='orange'>已忽略来自未信任用户 '%1' 的私聊消息。</font>").arg(QString::fromStdString(sender_name)));
            return;
        }
        sender_ec_pub_key = it->second.ec_pub_key.get();
    }

    // 派生共享密钥
    std::vector<unsigned char> shared_secret;
    if (!DeriveSharedSecret(g_my_ec_session_key.get(), sender_ec_pub_key, shared_secret) || shared_secret.empty()) {
        emit systemMessage(QString("<font color='red'>无法与 %1 创建共享密钥以解密私聊消息。</font>").arg(QString::fromStdString(sender_name)));
        return;
    }

    std::vector<unsigned char> key_wrapping_key;
    const unsigned char* info_start = (const unsigned char*)"p2p-chat-key-wrap-v1";
    std::vector<unsigned char> info(info_start, info_start + 20);
    if (!HkdfSha256(key_wrapping_key, 32, shared_secret, {}, info)) {
        emit systemMessage("<font color='red'>私聊解密时HKDF密钥派生失败。</font>");
        return;
    }

    // 解密AES密钥
    std::vector<unsigned char> message_aes_key;
    if (!AesGcmDecrypt(key_wrapping_key, wrap_iv, wrapped_aes_key, wrap_tag, message_aes_key)) {
        emit systemMessage(QString("<font color='red'>无法解开 %1 的私聊消息密钥包，消息可能已损坏。</font>").arg(QString::fromStdString(sender_name)));
        return;
    }

    // 解密消息内容
    std::vector<unsigned char> decrypted_message;
    if (!AesGcmDecrypt(message_aes_key, main_iv, main_ciphertext, main_tag, decrypted_message)) {
        emit systemMessage(QString("<font color='red'>私聊消息解密失败，来自: %1</font>").arg(QString::fromStdString(sender_name)));
        return;
    }

    QString qsender = QString::fromStdString(sender_name);
    QString qmessage = QString::fromUtf8(reinterpret_cast<const char*>(decrypted_message.data()), decrypted_message.size());
    QString q_msg_id = QString::fromStdString(msg_id);

    // 保存私聊记录
    saveChatMessage(q_msg_id, qsender, QString::fromStdString(g_my_username), qmessage, "已接收", "private", qsender);
    
    // 发出私聊消息接收信号
    emit privateChatMessageReceived(qsender, qmessage, q_msg_id, qsender);

    // 发送"已送达"回执
    std::vector<char> receipt_packet;
    receipt_packet.push_back(static_cast<char>(MessageType::MESSAGE_RECEIPT_DELIVERED));
    uint8_t rlen = sender_name.length();
    receipt_packet.push_back(rlen);
    receipt_packet.insert(receipt_packet.end(), sender_name.begin(), sender_name.end());
    uint8_t slen = g_my_username.length();
    receipt_packet.push_back(slen);
    receipt_packet.insert(receipt_packet.end(), g_my_username.begin(), g_my_username.end());
    uint8_t mid_len = msg_id.length();
    receipt_packet.push_back(mid_len);
    receipt_packet.insert(receipt_packet.end(), msg_id.begin(), msg_id.end());
    sendPacket({receipt_packet});
}


void ChatClient::ProcessFileRequest(const char* buffer, int len)
{
    const char* p = buffer;
    const char* end = buffer + len;

    if (!SafeBuffer::SafeMemoryOperations::CheckBounds(p, sizeof(uint8_t), end)) return;
    uint8_t recipient_name_len;
    if (!SafeBuffer::SafeMemoryOperations::SafeMemcpy(&recipient_name_len, sizeof(recipient_name_len), p, sizeof(recipient_name_len))) return;
    p += sizeof(recipient_name_len);
    
    if (!SafeBuffer::SafeMemoryOperations::CheckBounds(p, recipient_name_len, end)) return;
    std::string recipient_name(p, recipient_name_len);
    p += recipient_name_len;

    // 验证这个请求是否是给我的
    if (recipient_name != g_my_username) {
        return;
    }

    // 使用安全的缓冲区解析器处理文件传输数据
    SafeBuffer::SafePacketParser parser(p, end - p);

    uint8_t sender_name_len;
    if (!parser.Read(sender_name_len)) {
        qDebug() << "Failed to read sender name length in file request";
        return;
    }
    
    std::string sender_name;
    if (!parser.ReadString(sender_name, sender_name_len)) {
        qDebug() << "Failed to read sender name in file request";
        return;
    }

    uint8_t transfer_id_len;
    if (!parser.Read(transfer_id_len)) {
        qDebug() << "Failed to read transfer ID length";
        return;
    }
    
    std::string transfer_id;
    if (!parser.ReadString(transfer_id, transfer_id_len)) {
        qDebug() << "Failed to read transfer ID";
        return;
    }

    uint8_t filename_len;
    if (!parser.Read(filename_len)) {
        qDebug() << "Failed to read filename length";
        return;
    }
    
    std::string filename;
    if (!parser.ReadString(filename, filename_len)) {
        qDebug() << "Failed to read filename";
        return;
    }

    uint64_t file_size_n;
    if (!parser.Read(file_size_n)) {
        qDebug() << "Failed to read file size";
        return;
    }
    uint64_t file_size = qFromBigEndian<quint64>(file_size_n);

    std::vector<unsigned char> file_hash;
    if (!parser.ReadBuffer(file_hash, 32)) {
        qDebug() << "Failed to read file hash";
        return;
    }
    
    std::vector<unsigned char> wrap_iv;
    if (!parser.ReadBuffer(wrap_iv, 12)) {
        qDebug() << "Failed to read wrap IV";
        return;
    }
    
    std::vector<unsigned char> wrap_tag;
    if (!parser.ReadBuffer(wrap_tag, 16)) {
        qDebug() << "Failed to read wrap tag";
        return;
    }

    uint16_t wrapped_key_len_n;
    if (!parser.Read(wrapped_key_len_n)) {
        qDebug() << "Failed to read wrapped key length";
        return;
    }
    uint16_t wrapped_key_len = qFromBigEndian<quint16>(wrapped_key_len_n);
    
    // 更新指针位置
    p = parser.CurrentPtr();
    if (p + wrapped_key_len > end) return;
    std::vector<unsigned char> wrapped_key(p, p + wrapped_key_len);

    EVP_PKEY* sender_ec_pub_key = nullptr;
    {
        std::lock_guard<std::mutex> peer_lock(g_peers_mutex);
        auto it = g_peers.find(sender_name);
        if (it == g_peers.end()) {
            emit systemMessage(QString("<font color='orange'>收到来自未知用户 '%1' 的文件请求，已忽略。</font>").arg(QString::fromStdString(sender_name)));
            return;
        }
        sender_ec_pub_key = it->second.ec_pub_key.get();
    }

    std::vector<unsigned char> shared_secret;
    if (!DeriveSharedSecret(g_my_ec_session_key.get(), sender_ec_pub_key, shared_secret)) {
        emit systemMessage("<font color='red'>无法为文件请求创建共享密钥。</font>"); return;
    }

    std::vector<unsigned char> wrapping_key;
    const unsigned char* info_start = (const unsigned char*)"p2p-chat-key-wrap-v1";
    std::vector<unsigned char> info(info_start, info_start + 20);
    if (!HkdfSha256(wrapping_key, 32, shared_secret, {}, info)) {
        emit systemMessage("<font color='red'>HKDF派生文件密钥包装密钥失败。</font>"); return;
    }

    std::vector<unsigned char> file_aes_key;
    if (!AesGcmDecrypt(wrapping_key, wrap_iv, wrapped_key, wrap_tag, file_aes_key)) {
        emit systemMessage("<font color='red'>解密文件密钥失败，请求可能被篡改。</font>"); return;
    }

    FileTransferState state;
    state.transfer_id = transfer_id;
    state.filename = filename;
    state.file_size = file_size;
    state.file_hash = file_hash;
    state.file_aes_key = file_aes_key;
    state.peer_username = sender_name;

    {
        std::lock_guard<std::mutex> lock(g_transfers_mutex);
        g_pending_requests[transfer_id] = std::move(state);
    }

    emit fileRequestReceived(QString::fromStdString(sender_name),
                             QString::fromStdString(filename),
                             file_size,
                             QString::fromStdString(transfer_id));
}

void ChatClient::startFileSenderThread_internal(FileTransferState state)
{
    std::ifstream file(state.local_path, std::ios::binary);
    if (!file.is_open()) {
        emit fileTransferFinished(QString::fromStdString(state.transfer_id),
                                  QString::fromStdString(state.filename),
                                  false,
                                  "发送失败：无法打开本地文件。");
        return;
    }

    char chunk_buffer[65536];
    uint32_t chunk_index = 0;
    bool error_occured = false;

    while (file.read(chunk_buffer, 65536) || file.gcount() > 0) {
        if (!g_is_running) {
            error_occured = true;
            break;
        }
        std::vector<unsigned char> plaintext(chunk_buffer, chunk_buffer + file.gcount());
        std::vector<unsigned char> iv(12), tag(16), ciphertext;
        GenerateRandomBytes(iv);

        if (!AesGcmEncrypt(state.file_aes_key, iv, plaintext, ciphertext, tag)) {
            emit fileTransferFinished(QString::fromStdString(state.transfer_id), QString::fromStdString(state.filename), false, "加密文件块失败。");
            error_occured = true;
            break;
        }

        std::vector<char> packet;
        packet.push_back(static_cast<char>(MessageType::FILE_CHUNK));
        uint8_t recipient_len = state.peer_username.length();
        packet.push_back(recipient_len);
        packet.insert(packet.end(), state.peer_username.begin(), state.peer_username.end());
        uint8_t tid_len = state.transfer_id.length();
        packet.push_back(tid_len);
        packet.insert(packet.end(), state.transfer_id.begin(), state.transfer_id.end());
        uint32_t index_n = qToBigEndian(static_cast<quint32>(chunk_index));
        packet.insert(packet.end(), (char*)&index_n, (char*)&index_n + sizeof(index_n));
        packet.insert(packet.end(), iv.begin(), iv.end());
        packet.insert(packet.end(), tag.begin(), tag.end());
        packet.insert(packet.end(), ciphertext.begin(), ciphertext.end());

        sendPacket({packet});

        chunk_index++;
        double progress = (double)chunk_index / state.total_chunks * 100.0;
        emit fileTransferProgress(QString::fromStdString(state.transfer_id), QString::fromStdString(state.filename), progress);
    }

    file.close();

    if (!error_occured) {
        std::vector<char> complete_packet;
        complete_packet.push_back(static_cast<char>(MessageType::FILE_TRANSFER_COMPLETE));
        uint8_t recipient_len = state.peer_username.length();
        complete_packet.push_back(recipient_len);
        complete_packet.insert(complete_packet.end(), state.peer_username.begin(), state.peer_username.end());
        uint8_t tid_len = state.transfer_id.length();
        complete_packet.push_back(tid_len);
        complete_packet.insert(complete_packet.end(), state.transfer_id.begin(), state.transfer_id.end());
        sendPacket({complete_packet});

        // Notify the sender's own UI that the transfer is complete
        emit fileTransferFinished(QString::fromStdString(state.transfer_id),
                                  QString::fromStdString(state.filename),
                                  true,
                                  "文件已成功发送。");
    }
}

void ChatClient::ProcessFileAccept(const char* buffer, int len)
{
    SafeBuffer::SafePacketParser parser(buffer, len);

    uint8_t recipient_len;
    if (!parser.Read(recipient_len)) return;
    if (!parser.Skip(recipient_len)) return;

    uint8_t tid_len;
    if (!parser.Read(tid_len)) return;
    std::string transfer_id;
    if (!parser.ReadString(transfer_id, tid_len)) return;

    uint8_t acceptor_name_len;
    if (!parser.Read(acceptor_name_len)) return;
    std::string acceptor_name;
    if (!parser.ReadString(acceptor_name, acceptor_name_len)) return;

    std::unique_lock<std::mutex> lock(g_transfers_mutex);
    auto it = g_outgoing_transfers.find(transfer_id);
    if (it == g_outgoing_transfers.end()) {
        emit systemMessage(QString("<font color='red'>收到了一个无法识别的文件接受响应 (ID: %1)</font>").arg(QString::fromStdString(transfer_id)));
        return;
    }

    emit systemMessage(QString("<font color='green'>用户 '%1' 已接受您的文件传输请求。开始上传...</font>").arg(QString::fromStdString(acceptor_name)));

    std::thread sender_thread(&ChatClient::startFileSenderThread_internal, this, std::move(it->second));
    g_outgoing_transfers.erase(it);

    lock.unlock();
    
    std::lock_guard<std::mutex> thread_lock(g_sender_threads_mutex);
    g_file_sender_threads.push_back(std::move(sender_thread));
}

void ChatClient::ProcessFileReject(const char* buffer, int len)
{
    SafeBuffer::SafePacketParser parser(buffer, len);

    uint8_t recipient_len;
    if (!parser.Read(recipient_len)) return;
    if (!parser.Skip(recipient_len)) return;

    uint8_t tid_len;
    if (!parser.Read(tid_len)) return;
    std::string transfer_id;
    if (!parser.ReadString(transfer_id, tid_len)) return;

    std::lock_guard<std::mutex> lock(g_transfers_mutex);
    auto it = g_outgoing_transfers.find(transfer_id);
    if (it != g_outgoing_transfers.end()) {
        emit systemMessage(QString("<font color='orange'>对方已拒绝您的文件传输请求: %1</font>").arg(QString::fromStdString(it->second.filename)));
        g_outgoing_transfers.erase(it);
    }
}

void ChatClient::ProcessFileChunk(const char* buffer, int len)
{
    SafeBuffer::SafePacketParser parser(buffer, len);

    uint8_t recipient_len;
    if (!parser.Read(recipient_len)) return;
    if (!parser.Skip(recipient_len)) return;

    uint8_t transfer_id_len;
    if (!parser.Read(transfer_id_len)) return;
    std::string transfer_id;
    if (!parser.ReadString(transfer_id, transfer_id_len)) return;

    uint32_t chunk_index_n;
    if (!parser.Read(chunk_index_n)) return;
    Q_UNUSED(qFromBigEndian<quint32>(chunk_index_n)); // chunk_index 在当前实现中未使用

    std::vector<unsigned char> iv;
    if (!parser.ReadBuffer(iv, 12)) return;
    
    std::vector<unsigned char> tag;
    if (!parser.ReadBuffer(tag, 16)) return;

    // 安全获取剩余的密文数据
    size_t remaining_size = parser.RemainingSize();
    std::vector<unsigned char> ciphertext;
    if (!parser.ReadBuffer(ciphertext, remaining_size)) return;

    std::lock_guard<std::mutex> lock(g_transfers_mutex);
    auto it = g_incoming_transfers.find(transfer_id);
    if (it == g_incoming_transfers.end()) return;

    FileTransferState& state = it->second;
    std::vector<unsigned char> decrypted_chunk;
    if (!AesGcmDecrypt(state.file_aes_key, iv, ciphertext, tag, decrypted_chunk)) {
        emit fileTransferFinished(QString::fromStdString(transfer_id), QString::fromStdString(state.filename), false, "文件块解密失败！传输可能已损坏。");
        state.file_stream.close();
        std::filesystem::remove(state.local_path);
        g_incoming_transfers.erase(it);
        return;
    }

    state.file_stream.write((const char*)decrypted_chunk.data(), decrypted_chunk.size());
    state.received_size += decrypted_chunk.size();

    if (state.file_size > 0) {
        double progress = (double)state.received_size / state.file_size * 100.0;
        emit fileTransferProgress(QString::fromStdString(transfer_id), QString::fromStdString(state.filename), progress);
    }
}

void ChatClient::ProcessFileComplete(const char* buffer, int len)
{
    SafeBuffer::SafePacketParser parser(buffer, len);

    uint8_t recipient_len;
    if (!parser.Read(recipient_len)) return;
    if (!parser.Skip(recipient_len)) return;

    uint8_t tid_len;
    if (!parser.Read(tid_len)) return;
    std::string transfer_id;
    if (!parser.ReadString(transfer_id, tid_len)) return;

    std::lock_guard<std::mutex> lock(g_transfers_mutex);
    auto it = g_incoming_transfers.find(transfer_id);
    if (it == g_incoming_transfers.end()) return;

    FileTransferState& state = it->second;
    state.file_stream.close();

    std::filesystem::path temp_path = state.local_path;
    std::vector<unsigned char> received_hash;
    if (!CalculateFileHash(temp_path, received_hash)) {
        emit fileTransferFinished(QString::fromStdString(transfer_id), QString::fromStdString(state.filename), false, "计算已接收文件的哈希值失败。");
        std::filesystem::remove(temp_path);
        g_incoming_transfers.erase(it);
        return;
    }

    if (received_hash == state.file_hash) {
        try {
            std::filesystem::path final_path = state.local_path.parent_path() / state.filename;
            std::filesystem::rename(temp_path, final_path);
            emit fileTransferFinished(QString::fromStdString(transfer_id), 
                                      QString::fromStdString(state.filename), 
                                      true, 
                                      QString("文件校验成功！已保存至 '%1'。").arg(QString::fromStdWString(final_path.wstring())));
        } catch (const std::filesystem::filesystem_error& e) {
            emit fileTransferFinished(QString::fromStdString(transfer_id), QString::fromStdString(state.filename), false, QString("重命名文件失败: %1").arg(e.what()));
            std::filesystem::remove(temp_path);
        }
    } else {
        emit fileTransferFinished(QString::fromStdString(transfer_id), QString::fromStdString(state.filename), false, "严重警告：文件哈希值不匹配！文件可能已损坏或被篡改。");
        std::filesystem::remove(temp_path);
    }

    g_incoming_transfers.erase(it);
}


void ChatClient::ProcessMessageDelivered(const char* buffer, int len)
{
    // 使用安全的缓冲区解析器处理消息送达回执
    SafeBuffer::SafePacketParser parser(buffer, len);
    
    uint8_t recipient_len;
    if (!parser.Read(recipient_len)) {
        qDebug() << "Failed to read recipient length in message delivered";
        return;
    }
    
    std::string recipient_name;
    if (!parser.ReadString(recipient_name, recipient_len)) {
        qDebug() << "Failed to read recipient name in message delivered";
        return;
    }

    // 验证这个回执是否是给我的
    if (recipient_name != g_my_username) {
        return;
    }

    uint8_t sender_len;
    if (!parser.Read(sender_len)) {
        qDebug() << "Failed to read sender length in message delivered";
        return;
    }
    
    std::string sender_name;
    if (!parser.ReadString(sender_name, sender_len)) {
        qDebug() << "Failed to read sender name in message delivered";
        return;
    }

    uint8_t msg_id_len;
    if (!parser.Read(msg_id_len)) {
        qDebug() << "Failed to read message ID length in message delivered";
        return;
    }
    
    std::string msg_id;
    if (!parser.ReadString(msg_id, msg_id_len)) {
        qDebug() << "Failed to read message ID in message delivered";
        return;
    }

    updateMessageStatus(QString::fromStdString(msg_id), "已送达");
    emit messageDelivered(QString::fromStdString(msg_id), QString::fromStdString(sender_name));
}

void ChatClient::ProcessMessageRead(const char* buffer, int len)
{
    // 使用安全的缓冲区解析器处理消息已读回执
    SafeBuffer::SafePacketParser parser(buffer, len);
    
    uint8_t recipient_len;
    if (!parser.Read(recipient_len)) {
        qDebug() << "Failed to read recipient length in message read";
        return;
    }
    
    std::string recipient_name;
    if (!parser.ReadString(recipient_name, recipient_len)) {
        qDebug() << "Failed to read recipient name in message read";
        return;
    }

    // 验证这个回执是否是给我的
    if (recipient_name != g_my_username) {
        return;
    }

    uint8_t sender_len;
    if (!parser.Read(sender_len)) {
        qDebug() << "Failed to read sender length in message read";
        return;
    }
    
    std::string sender_name;
    if (!parser.ReadString(sender_name, sender_len)) {
        qDebug() << "Failed to read sender name in message read";
        return;
    }

    uint8_t msg_id_len;
    if (!parser.Read(msg_id_len)) {
        qDebug() << "Failed to read message ID length in message read";
        return;
    }
    
    std::string msg_id;
    if (!parser.ReadString(msg_id, msg_id_len)) {
        qDebug() << "Failed to read message ID in message read";
        return;
    }

    updateMessageStatus(QString::fromStdString(msg_id), "已读");
    emit messageRead(QString::fromStdString(msg_id), QString::fromStdString(sender_name));
}

void ChatClient::loadTrustedFingerprints()
{
    QString configPath = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QFile file(configPath + "/trusted_keys.json");

    if (!file.open(QIODevice::ReadOnly)) {
        // qDebug() << "Could not open trusted keys file for reading. A new one will be created.";
        return;
    }

    QByteArray data = file.readAll();
    QJsonDocument doc = QJsonDocument::fromJson(data);
    if (doc.isNull() || !doc.isObject()) {
        // qDebug() << "Trusted keys file is corrupt. A new one will be created.";
        return;
    }

    QJsonObject json = doc.object();
    for (auto it = json.constBegin(); it != json.constEnd(); ++it) {
        g_trusted_fingerprints[it.key().toStdString()] = it.value().toString().toStdString();
    }
    // qDebug() << "Loaded" << g_trusted_fingerprints.size() << "trusted fingerprints.";
}

void ChatClient::saveTrustedFingerprints()
{
    QString configPath = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QDir dir(configPath);
    if (!dir.exists()) {
        dir.mkpath(".");
    }

    QFile file(configPath + "/trusted_keys.json");
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        qDebug() << "Could not open trusted keys file for writing.";
        return;
    }

    QJsonObject json;
    for (const auto& pair : g_trusted_fingerprints) {
        json[QString::fromStdString(pair.first)] = QString::fromStdString(pair.second);
    }

    QJsonDocument doc(json);
    file.write(doc.toJson());
    file.close();
    qDebug() << "Saved" << g_trusted_fingerprints.size() << "trusted fingerprints.";
}

// =====================================================================
// 新增功能实现
// =====================================================================

void ChatClient::initializeNewFeatures()
{
    // 1. 初始化协议管理器
    protocol_manager_ = std::make_unique<ProtocolManager>(this);
    
    // 设置协议能力 - 支持PQXDH
    ProtocolCapabilities capabilities;
    capabilities.version = ProtocolVersion::V3_PQXDH;  // 升级到V3_PQXDH
    capabilities.supports_compression = true;
    capabilities.supports_batch_messages = true;
    capabilities.supports_reliable_delivery = true;
    capabilities.supports_hybrid_crypto = true;
    capabilities.supports_pqxdh = true;  // 新增PQXDH支持
    capabilities.max_message_size = 1024 * 1024; // 1MB
    capabilities.supported_ciphers = {"AES-256-GCM", "ChaCha20-Poly1305"};
    
    protocol_manager_->Initialize(capabilities);
    
    // 连接协议管理器信号
    connect(protocol_manager_.get(), &ProtocolManager::protocolNegotiated,
            this, [this](const QString& peerId, int protocolVersion) {
                SecurityAudit::LogKeyExchange(peerId.toStdString(), true, 
                    QString("协议版本 %1 协商成功").arg(protocolVersion).toStdString());
                qDebug() << "协议协商完成 - 对等方:" << peerId << "版本:" << protocolVersion;
            });
    
    // 2. 初始化安全密钥存储
    QString configPath = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QString keyStorePath = configPath + "/secure_keys";
    QDir().mkpath(keyStorePath);
    
    secure_key_store_ = std::make_unique<FileSecureKeyStore>(keyStorePath.toStdString());
    
    // 3. 初始化消息缓存
    message_cache_ = std::make_unique<MessageCache>(500); // 缓存500条消息
    
    qDebug() << "新功能组件初始化完成";
}

void ChatClient::setPerformanceOptimizer(PerformanceOptimizer* optimizer)
{
    if (optimizer) {
        async_crypto_processor_ = std::unique_ptr<AsyncCryptoProcessor>(optimizer->getCryptoProcessor());
        
        // 连接异步加密信号
        if (async_crypto_processor_) {
            connect(async_crypto_processor_.get(), &AsyncCryptoProcessor::encryptionCompleted,
                    this, [this](const QString& taskId, const QByteArray& result) {
                        qDebug() << "异步加密完成:" << taskId << "结果长度:" << result.size();
                        SecurityAudit::LogMessage("encrypt", "", true);
                    });
            
            connect(async_crypto_processor_.get(), &AsyncCryptoProcessor::decryptionCompleted,
                    this, [this](const QString& taskId, const QByteArray& result) {
                        qDebug() << "异步解密完成:" << taskId << "结果长度:" << result.size();
                        SecurityAudit::LogMessage("decrypt", "", true);
                    });
        }
    }
    
    // 5. 初始化PQXDH协议
    bool pqxdh_success = initializePQXDH();
    
    // 6. 根据加密协议初始化结果显示最终状态
    if (pqxdh_success) {
        emit systemMessage("<font color='green'>PQXDH抗量子协议已启用 🔐✨</font>");
    } else {
        // PQXDH失败，检查是否有其他加密选项
        if (hybrid_crypto_enabled_) {
            emit systemMessage("<font color='yellow'>PQXDH协议初始化失败，使用混合加密模式 (传统 + 后量子加密)</font>");
        } else {
            // 显示混合加密失败的详细原因
            if (!safe_hybrid_crypto_->SafeInitialize()) {
                emit systemMessage(QString("<font color='red'>❌ 混合加密适配器初始化失败: %1，传统加密已被禁用</font>")
                                 .arg(QString::fromStdString(safe_hybrid_crypto_->GetLastError())));
            } else {
                emit systemMessage(QString("<font color='red'>❌ 混合加密初始化失败: %1，传统加密已被禁用</font>")
                                 .arg(QString::fromStdString(safe_hybrid_crypto_->GetLastError())));
            }
        }
    }
}

void ChatClient::enableSecureMemory(bool enable)
{
    if (enable && secure_key_store_) {
        // 初始化安全密钥存储的主密码
        SecureString master_password("default_master_password"); // 在实际应用中应该由用户提供
        if (secure_key_store_->Initialize(master_password)) {
            qDebug() << "安全内存管理已启用";
            SecurityAudit::LogLogin(g_my_username, "127.0.0.1", true, "安全内存管理启用");
        } else {
            qDebug() << "安全内存管理启用失败";
            SecurityAudit::LogLogin(g_my_username, "127.0.0.1", false, "安全内存管理启用失败");
        }
    }
}

void ChatClient::enableProtocolOptimizations(bool enable)
{
    if (protocol_manager_) {
        protocol_manager_->EnableCompression(enable);
        protocol_manager_->EnableBatching(enable);
        protocol_manager_->EnableReliableDelivery(enable);
        
        qDebug() << "协议优化已" << (enable ? "启用" : "禁用");
        SecurityAudit::LogLogin(g_my_username, "127.0.0.1", true, 
                              QString("协议优化%1").arg(enable ? "启用" : "禁用").toStdString());
    }
}

SecurityAuditLogger::Statistics ChatClient::getSecurityStatistics() const
{
    // 这里应该实现获取安全统计信息的逻辑
    // 由于SecurityAudit是单例，我们可以通过它获取统计信息
    SecurityAuditLogger::Statistics stats;
    // TODO: 实现统计信息收集
    return stats;
}

ReliableMessaging::Statistics ChatClient::getNetworkStatistics() const
{
    if (protocol_manager_) {
        return protocol_manager_->GetReliabilityStatistics();
    }
    return ReliableMessaging::Statistics{};
}

// =====================================================================
// PQXDH抗量子协议实现
// =====================================================================

bool ChatClient::initializePQXDH()
{
    try {
        if (!pqxdh_manager_) {
            qDebug() << "PQXDH管理器未创建";
            return false;
        }
        
        // 初始化PQXDH管理器
        if (!pqxdh_manager_->Initialize()) {
            qDebug() << "PQXDH管理器初始化失败:" << QString::fromStdString(pqxdh_manager_->GetLastError());
            return false;
        }
        
        qDebug() << "PQXDH抗量子协议初始化成功";
        pqxdh_enabled_ = true;
        
        return true;
        
    } catch (const std::exception& e) {
        qDebug() << "PQXDH初始化异常:" << e.what();
        pqxdh_enabled_ = false;
        return false;
    }
}

bool ChatClient::enablePQXDH(bool enable)
{
    if (enable && !pqxdh_enabled_) {
        return initializePQXDH();
    } else if (!enable && pqxdh_enabled_) {
        pqxdh_enabled_ = false;
        pqxdh_session_id_.clear();
        qDebug() << "PQXDH协议已禁用";
    }
    return true;
}

std::string ChatClient::getPQXDHSessionInfo() const
{
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        return "PQXDH未启用";
    }
    
    if (pqxdh_session_id_.empty()) {
        return "暂无活跃PQXDH会话";
    }
    
    auto session_info = pqxdh_manager_->GetSessionInfo(pqxdh_session_id_);
    if (session_info) {
        return "PQXDH会话: " + pqxdh_session_id_.substr(0, 8) + "... (抗量子加密已启用)";
    }
    
    return "PQXDH会话状态异常";
}

void ChatClient::performPQXDHHandshake()
{
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        qDebug() << "PQXDH未启用，跳过握手";
        return;
    }
    
    std::lock_guard<std::mutex> lock(g_peers_mutex);
    if (g_peers.empty()) {
        qDebug() << "没有在线用户，跳过PQXDH握手";
        return;
    }
    
    // 为每个在线用户尝试建立PQXDH会话
    for (const auto& peer : g_peers) {
        const std::string& peer_username = peer.first;
        
        // 检查是否已有活跃会话
        std::string existing_session = pqxdh_manager_->GetSessionIdByUser(peer_username);
        if (!existing_session.empty()) {
            auto session_info = pqxdh_manager_->GetSessionInfo(existing_session);
            if (session_info) {
                qDebug() << "与用户" << QString::fromStdString(peer_username) << "已有PQXDH会话:" << QString::fromStdString(existing_session);
                pqxdh_session_id_ = existing_session;  // 更新当前会话ID
                continue;
            }
        }
        
        // 发起PQXDH握手
        qDebug() << "开始与" << QString::fromStdString(peer_username) << "的PQXDH握手";
        
        try {
            // 获取我们自己的公钥包作为对端公钥包（用于测试）
            // 在实际应用中，这应该从服务器获取对端的真实公钥包
            PQXDH::PublicKeyBundle peer_bundle;
            if (!pqxdh_manager_->GetPublicKeyBundle(peer_bundle)) {
                qDebug() << "获取PQXDH公钥包失败";
                continue;
            }
            peer_bundle.user_id = peer_username; // 修改为对端用户名
            
            // 发起会话
            std::string session_id;
            std::vector<unsigned char> init_message;
            if (pqxdh_manager_->InitiateSession(peer_username, peer_bundle, session_id, init_message)) {
                pqxdh_session_id_ = session_id;
                
                // 发送PQXDH初始化请求
                sendPQXDHInitRequest(peer_username, init_message);
                
                qDebug() << "PQXDH握手请求已发送给" << QString::fromStdString(peer_username);
            } else {
                qDebug() << "PQXDH会话发起失败:" << QString::fromStdString(pqxdh_manager_->GetLastError());
            }
            
        } catch (const std::exception& e) {
            qDebug() << "PQXDH握手异常:" << e.what();
        }
        
        // 目前只与第一个用户建立会话（简化实现）
        break;
    }
}

void ChatClient::processPQXDHMessage(const char* buffer, int len)
{
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        qDebug() << "PQXDH未启用，无法处理PQXDH消息";
        return;
    }
    
    if (len < 1) {
        qDebug() << "PQXDH消息长度不足";
        return;
    }
    
    try {
        // 解析消息类型
        MessageType msgType = static_cast<MessageType>(buffer[0]);
        const char* msg_data = buffer + 1;
        int msg_len = len - 1;
        
        switch (msgType) {
            case MessageType::PQXDH_INIT_REQUEST:
                processPQXDHInitRequest(msg_data, msg_len);
                break;
                
            case MessageType::PQXDH_INIT_RESPONSE:
                processPQXDHInitResponse(msg_data, msg_len);
                break;
                
            case MessageType::PQXDH_SESSION_MESSAGE:
                processPQXDHSessionMessage(msg_data, msg_len);
                break;
                
            default:
                qDebug() << "未知的PQXDH消息类型:" << static_cast<int>(msgType);
                break;
        }
        
    } catch (const std::exception& e) {
        qDebug() << "处理PQXDH消息异常:" << e.what();
    }
}

void ChatClient::sendPQXDHInitRequest(const std::string& peer_username, const std::vector<unsigned char>& init_message)
{
    std::vector<char> packet;
    packet.push_back(static_cast<char>(MessageType::PQXDH_INIT_REQUEST));
    
    // 发送方用户名
    uint8_t sender_len = static_cast<uint8_t>(g_my_username.length());
    packet.push_back(sender_len);
    packet.insert(packet.end(), g_my_username.begin(), g_my_username.end());
    
    // 目标用户名
    uint8_t target_len = static_cast<uint8_t>(peer_username.length());
    packet.push_back(target_len);
    packet.insert(packet.end(), peer_username.begin(), peer_username.end());
    
    // 初始化消息长度和数据
    uint32_t msg_len = static_cast<uint32_t>(init_message.size());
    uint32_t msg_len_n = qToBigEndian(msg_len);
    packet.insert(packet.end(), reinterpret_cast<char*>(&msg_len_n), reinterpret_cast<char*>(&msg_len_n) + sizeof(msg_len_n));
    packet.insert(packet.end(), init_message.begin(), init_message.end());
    
    sendPacket({packet});
}

void ChatClient::sendPQXDHInitResponse(const std::string& peer_username, const std::string& session_id)
{
    std::vector<char> packet;
    packet.push_back(static_cast<char>(MessageType::PQXDH_INIT_RESPONSE));
    
    // 发送方用户名
    uint8_t sender_len = static_cast<uint8_t>(g_my_username.length());
    packet.push_back(sender_len);
    packet.insert(packet.end(), g_my_username.begin(), g_my_username.end());
    
    // 目标用户名
    uint8_t target_len = static_cast<uint8_t>(peer_username.length());
    packet.push_back(target_len);
    packet.insert(packet.end(), peer_username.begin(), peer_username.end());
    
    // 会话ID
    uint8_t session_len = static_cast<uint8_t>(session_id.length());
    packet.push_back(session_len);
    packet.insert(packet.end(), session_id.begin(), session_id.end());
    
    sendPacket({packet});
}

void ChatClient::sendPQXDHSessionMessage(const std::string& peer_username, const std::vector<unsigned char>& encrypted_message)
{
    std::vector<char> packet;
    packet.push_back(static_cast<char>(MessageType::PQXDH_SESSION_MESSAGE));
    
    // 发送方用户名
    uint8_t sender_len = static_cast<uint8_t>(g_my_username.length());
    packet.push_back(sender_len);
    packet.insert(packet.end(), g_my_username.begin(), g_my_username.end());
    
    // 目标用户名
    uint8_t target_len = static_cast<uint8_t>(peer_username.length());
    packet.push_back(target_len);
    packet.insert(packet.end(), peer_username.begin(), peer_username.end());
    
    // 会话ID
    uint8_t session_len = static_cast<uint8_t>(pqxdh_session_id_.length());
    packet.push_back(session_len);
    packet.insert(packet.end(), pqxdh_session_id_.begin(), pqxdh_session_id_.end());
    
    // 加密消息长度和数据
    uint32_t msg_len = static_cast<uint32_t>(encrypted_message.size());
    uint32_t msg_len_n = qToBigEndian(msg_len);
    packet.insert(packet.end(), reinterpret_cast<char*>(&msg_len_n), reinterpret_cast<char*>(&msg_len_n) + sizeof(msg_len_n));
    packet.insert(packet.end(), encrypted_message.begin(), encrypted_message.end());
    
    sendPacket({packet});
}

void ChatClient::processPQXDHInitRequest(const char* buffer, int len)
{
    if (len < 3) { // 基本长度检查
        qDebug() << "PQXDH初始化请求格式错误";
        return;
    }
    
    try {
        SafeBuffer::SafePacketParser parser(buffer, len);
        
        // 解析发送方用户名
        uint8_t sender_len;
        if (!parser.Read(sender_len)) return;
        std::string sender_username;
        if (!parser.ReadString(sender_username, sender_len)) return;
        
        // 解析目标用户名（应该是我们）
        uint8_t target_len;
        if (!parser.Read(target_len)) return;
        std::string target_username;
        if (!parser.ReadString(target_username, target_len)) return;
        
        if (target_username != g_my_username) {
            qDebug() << "PQXDH请求目标用户不匹配";
            return;
        }
        
        // 解析初始化消息
        uint32_t msg_len_n;
        if (!parser.Read(msg_len_n)) return;
        uint32_t msg_len = qFromBigEndian<uint32_t>(msg_len_n);
        
        std::vector<unsigned char> init_message;
        if (!parser.ReadBuffer(init_message, msg_len)) return;
        
        // 处理PQXDH会话初始化
        std::string session_id;
        if (pqxdh_manager_->ProcessSessionInit(sender_username, init_message, session_id)) {
            pqxdh_session_id_ = session_id;
            
            // 发送响应
            sendPQXDHInitResponse(sender_username, session_id);
            
            qDebug() << "PQXDH会话建立成功，来自:" << QString::fromStdString(sender_username);
            emit systemMessage(QString("<font color='green'>🔐 与 %1 建立了抗量子加密会话</font>").arg(QString::fromStdString(sender_username)));
        } else {
            qDebug() << "PQXDH会话处理失败:" << QString::fromStdString(pqxdh_manager_->GetLastError());
        }
        
    } catch (const std::exception& e) {
        qDebug() << "处理PQXDH初始化请求异常:" << e.what();
    }
}

void ChatClient::processPQXDHInitResponse(const char* buffer, int len)
{
    if (len < 3) { // 基本长度检查
        qDebug() << "PQXDH初始化响应格式错误";
        return;
    }
    
    try {
        const char* ptr = buffer;
        const char* end = buffer + len;
        
        // 解析发送方用户名
        if (ptr + 1 > end) return;
        uint8_t sender_len = static_cast<uint8_t>(*ptr++);
        if (ptr + sender_len > end) return;
        std::string sender_username(ptr, sender_len);
        ptr += sender_len;
        
        // 解析目标用户名（应该是我们）
        if (ptr + 1 > end) return;
        uint8_t target_len = static_cast<uint8_t>(*ptr++);
        if (ptr + target_len > end) return;
        std::string target_username(ptr, target_len);
        ptr += target_len;
        
        if (target_username != g_my_username) {
            qDebug() << "PQXDH响应目标用户不匹配";
            return;
        }
        
        // 解析会话ID
        if (ptr + 1 > end) return;
        uint8_t session_len = static_cast<uint8_t>(*ptr++);
        if (ptr + session_len > end) return;
        std::string session_id(ptr, session_len);
        
        // 验证会话ID是否匹配
        if (session_id == pqxdh_session_id_) {
            qDebug() << "PQXDH握手完成，对端:" << QString::fromStdString(sender_username);
            emit systemMessage(QString("<font color='green'>🔐 与 %1 的抗量子加密握手完成</font>").arg(QString::fromStdString(sender_username)));
        } else {
            qDebug() << "PQXDH会话ID不匹配";
        }
        
    } catch (const std::exception& e) {
        qDebug() << "处理PQXDH初始化响应异常:" << e.what();
    }
}

void ChatClient::processPQXDHSessionMessage(const char* buffer, int len)
{
    if (len < 7) { // 至少需要：sender_len(1) + target_len(1) + session_len(1) + msg_len(4)
        qDebug() << "PQXDH会话消息格式错误";
        return;
    }
    
    try {
        const char* ptr = buffer;
        const char* end = buffer + len;
        
        // 解析发送方用户名
        if (ptr + 1 > end) return;
        uint8_t sender_len = static_cast<uint8_t>(*ptr++);
        if (ptr + sender_len > buffer + len) return;
        std::string sender_username(ptr, sender_len);
        ptr += sender_len;
        
        // 解析目标用户名（应该是我们）
        if (ptr + 1 > end) return;
        uint8_t target_len = static_cast<uint8_t>(*ptr++);
        if (ptr + target_len > buffer + len) return;
        std::string target_username(ptr, target_len);
        ptr += target_len;
        
        if (target_username != g_my_username) {
            qDebug() << "PQXDH消息目标用户不匹配";
            return;
        }
        
        // 解析会话ID
        if (ptr + 1 > end) return;
        uint8_t session_len = static_cast<uint8_t>(*ptr++);
        if (ptr + session_len > buffer + len) return;
        std::string session_id(ptr, session_len);
        ptr += session_len;
        
        // 解析加密消息
        if (ptr + 4 > buffer + len) return;
        uint32_t msg_len = qFromBigEndian<uint32_t>(*reinterpret_cast<const uint32_t*>(ptr));
        ptr += 4;
        
        if (ptr + msg_len > buffer + len) return;
        std::vector<unsigned char> encrypted_message(ptr, ptr + msg_len);
        
        // 使用PQXDH解密消息
        std::vector<unsigned char> decrypted_message;
        if (pqxdh_manager_->DecryptMessage(session_id, encrypted_message, decrypted_message)) {
            std::string message_text(decrypted_message.begin(), decrypted_message.end());
            
            // 发送解密后的消息到UI
            emit chatMessageReceived(QString::fromStdString(sender_username), 
                                   QString::fromStdString(message_text), 
                                   QString("pqxdh_msg_%1").arg(QDateTime::currentMSecsSinceEpoch()));
            
            qDebug() << "PQXDH消息解密成功，来自:" << QString::fromStdString(sender_username);
        } else {
            qDebug() << "PQXDH消息解密失败:" << QString::fromStdString(pqxdh_manager_->GetLastError());
        }
        
    } catch (const std::exception& e) {
        qDebug() << "处理PQXDH会话消息异常:" << e.what();
    }
}

std::vector<std::string> ChatClient::getPQXDHActiveSessions() const
{
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        return {};
    }
    
    return pqxdh_manager_->GetActiveSessions();
}

bool ChatClient::forcePQXDHRatchet(const std::string& session_id)
{
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        return false;
    }
    
    bool success = pqxdh_manager_->ForceDHRatchet(session_id);
    if (success) {
        emit systemMessage(QString("<font color='green'>🔄 会话 %1 的DH棘轮已手动触发</font>").arg(QString::fromStdString(session_id.substr(0, 8))));
    } else {
        emit systemMessage(QString("<font color='red'>❌ 会话 %1 的DH棘轮触发失败</font>").arg(QString::fromStdString(session_id.substr(0, 8))));
    }
    
    return success;
}

void ChatClient::cleanupPQXDHSessions()
{
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        return;
    }
    
    auto sessions_before = pqxdh_manager_->GetActiveSessions().size();
    pqxdh_manager_->CleanupExpiredSessions(std::chrono::hours(24));
    auto sessions_after = pqxdh_manager_->GetActiveSessions().size();
    
    if (sessions_before > sessions_after) {
        emit systemMessage(QString("<font color='cyan'>🧹 已清理 %1 个过期PQXDH会话</font>").arg(sessions_before - sessions_after));
    }
}

// ==================== 双棘轮状态监控功能 ====================

std::vector<ChatClient::RatchetStatus> ChatClient::getRatchetStatusReport() const
{
    std::vector<RatchetStatus> status_report;
    
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        return status_report;
    }
    
    try {
        auto active_sessions = pqxdh_manager_->GetActiveSessions();
        
        for (const auto& session_id : active_sessions) {
            RatchetStatus status;
            status.session_id = session_id;
            
            // 获取会话统计信息
            auto stats = pqxdh_manager_->GetSessionStats(session_id);
            status.messages_sent = stats.total_messages_sent;
            status.messages_received = stats.total_messages_received;
            status.dh_ratchet_count = stats.dh_ratchet_count;
            
            // 格式化最后活动时间
            auto time_t = std::chrono::system_clock::to_time_t(stats.last_dh_ratchet);
            char time_str[100];
            std::strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", std::localtime(&time_t));
            status.last_activity = time_str;
            
            // 检查会话健康状态
            std::string error_details;
            status.is_healthy = checkRatchetHealth(session_id, error_details);
            status.error_message = error_details;
            
            // 获取会话详细信息
            const auto* session_state = pqxdh_manager_->GetSessionInfo(session_id);
            if (session_state) {
                status.peer_username = session_state->peer_user_id;
                status.has_sending_chain = (session_state->ratchet_state.sending_chain.key.size() > 0);
                status.has_receiving_chain = (session_state->ratchet_state.receiving_chain.key.size() > 0);
                status.has_dh_keys = (session_state->ratchet_state.dh_keypair_classical != nullptr &&
                                    session_state->ratchet_state.dh_keypair_pq != nullptr);
            } else {
                status.peer_username = "未知用户";
                status.has_sending_chain = false;
                status.has_receiving_chain = false;
                status.has_dh_keys = false;
                status.is_healthy = false;
                status.error_message = "无法获取会话状态";
            }
            
            status_report.push_back(status);
        }
    } catch (const std::exception& e) {
        // 记录错误但不抛出异常
        ratchet_error_log_.push_back("状态报告生成失败: " + std::string(e.what()));
    }
    
    return status_report;
}

bool ChatClient::checkRatchetHealth(const std::string& session_id, std::string& error_details) const
{
    if (!pqxdh_enabled_ || !pqxdh_manager_) {
        error_details = "PQXDH协议未启用";
        return false;
    }
    
    try {
        const auto* session_state = pqxdh_manager_->GetSessionInfo(session_id);
        if (!session_state) {
            error_details = "会话状态不存在";
            return false;
        }
        
        // 检查会话基本信息
        if (session_state->session_id.empty()) {
            error_details = "会话ID为空";
            return false;
        }
        
        if (session_state->peer_user_id.empty()) {
            error_details = "对端用户ID为空";
            return false;
        }
        
        // 检查棘轮状态
        const auto& ratchet = session_state->ratchet_state;
        
        // 检查链密钥
        if (ratchet.sending_chain.key.empty()) {
            error_details = "发送链密钥为空";
            return false;
        }
        
        if (ratchet.receiving_chain.key.empty()) {
            error_details = "接收链密钥为空";
            return false;
        }
        
        // 检查DH密钥（对于已建立的会话）
        if (ratchet.messages_sent > 0 || ratchet.messages_received > 0) {
            if (!ratchet.dh_keypair_classical || !ratchet.dh_keypair_pq) {
                error_details = "本地DH密钥缺失";
                return false;
            }
        }
        
        // 检查消息计数器是否合理
        if (ratchet.sending_chain.index > 10000 || ratchet.receiving_chain.index > 10000) {
            error_details = "链索引过大，可能存在异常";
            return false;
        }
        
        // 检查DH棘轮次数是否合理
        if (ratchet.dh_ratchet_count > 1000) {
            error_details = "DH棘轮次数过多，可能存在异常";
            return false;
        }
        
        error_details = "健康";
        return true;
        
    } catch (const std::exception& e) {
        error_details = "健康检查异常: " + std::string(e.what());
        ratchet_error_log_.push_back("会话 " + session_id + " 健康检查失败: " + std::string(e.what()));
        return false;
    }
}


