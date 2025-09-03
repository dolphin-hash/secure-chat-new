// chat_client.h

#ifndef CHAT_CLIENT_H
#define CHAT_CLIENT_H

#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QStringList>
#include <QtNetwork/QSslSocket>
#include <QtNetwork/QSslConfiguration>
#include <QtNetwork/QSslCertificate>
#include <QtNetwork/QSslError>
#include <QtNetwork/QSslCipher>
#include <QtCore/QTimer>
#include <QtSql/QSqlDatabase>
#include <map>
#include <mutex>
#include <vector>
#include <thread>
#include <memory>
#include "crypto.h"
#include "safe_hybrid_crypto_adapter.h"
#include "pqxdh_protocol.h"
#include "security_audit_logger.h"
#include "protocol_manager.h"
#include "performance_optimizer.h"
#include "secure_memory.h"
#include "database_encryption_manager.h"
#include <QTimer>
#include <QHostAddress>
#include <QThread>
#include <QTcpSocket>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <vector> // 添加

// Forward declare to resolve dependency
class ChatClient; 

// A wrapper for std::vector<char> to be used in signals/slots
struct Packet {
    std::vector<char> data;
};
Q_DECLARE_METATYPE(Packet);


struct PeerInfo;
struct FileTransferState;

class ChatClient : public QObject
{
    Q_OBJECT

public:
    explicit ChatClient(QObject *parent = nullptr);
    ~ChatClient();

    QString getUsername() const;
    
    // --- 新增功能接口 ---
    void setPerformanceOptimizer(PerformanceOptimizer* optimizer);
    void enableSecureMemory(bool enable);
    void enableProtocolOptimizations(bool enable);
    SecurityAuditLogger::Statistics getSecurityStatistics() const;
    ReliableMessaging::Statistics getNetworkStatistics() const;
    
    // --- PQXDH抗量子协议接口 ---
    bool enablePQXDH(bool enable);
    bool isPQXDHEnabled() const { return pqxdh_enabled_ && pqxdh_manager_; }
    std::string getPQXDHSessionInfo() const;
    
    // 获取PQXDH详细统计信息
    std::vector<std::string> getPQXDHActiveSessions() const;
    bool forcePQXDHRatchet(const std::string& session_id);
    void cleanupPQXDHSessions();
    
    // --- 双棘轮状态监控接口 ---
    struct RatchetStatus {
        std::string session_id;
        std::string peer_username;
        bool is_healthy;
        std::string error_message;
        uint32_t messages_sent;
        uint32_t messages_received;
        uint32_t dh_ratchet_count;
        std::string last_activity;
        bool has_sending_chain;
        bool has_receiving_chain;
        bool has_dh_keys;
    };
    
    std::vector<RatchetStatus> getRatchetStatusReport() const;
    bool checkRatchetHealth(const std::string& session_id, std::string& error_details) const;
    void enableRatchetMonitoring(bool enable) { ratchet_monitoring_enabled_ = enable; }
    bool isRatchetMonitoringEnabled() const { return ratchet_monitoring_enabled_; }
    
    // 安全登录相关函数
    void SendSecureLoginRequest(const std::string& nonce);
    void startLoginProcess();
    
    // SSL连接状态检查
    bool isConnectedAndReady() const;
    
    // SSL握手超时处理
    // void startSslHandshakeTimeout(); // 移除
    // void stopSslHandshakeTimeout(); // 移除

private:
    // --- 成员变量 ---
    UniquePKey g_my_rsa_private_key;
    UniquePKey g_my_ec_session_key;
    std::string g_my_username;
    std::map<std::string, PeerInfo> g_peers;
    std::map<std::string, std::string> g_trusted_fingerprints;
    std::mutex g_peers_mutex;
    std::atomic<bool> g_is_running;
    
    // --- 混合加密支持 ---
    std::unique_ptr<SafeHybridCryptoAdapter> safe_hybrid_crypto_;
    bool hybrid_crypto_enabled_;
    
    // --- PQXDH抗量子协议支持 ---
    std::unique_ptr<PQXDH::PQXDHManager> pqxdh_manager_;
    bool pqxdh_enabled_;
    std::string pqxdh_session_id_;  // 当前活跃的PQXDH会话ID
    
    // --- 双棘轮状态监控 ---
    bool ratchet_monitoring_enabled_;
    mutable std::vector<std::string> ratchet_error_log_;
    
    // --- 新增功能组件 ---
    std::unique_ptr<ProtocolManager> protocol_manager_;
    std::unique_ptr<FileSecureKeyStore> secure_key_store_;
    std::unique_ptr<AsyncCryptoProcessor> async_crypto_processor_;
    std::unique_ptr<MessageCache> message_cache_;

    // --- 网络部分 ---
    QTcpSocket *m_socket;
    QTimer *m_reconnectTimer;
    QTimer *m_heartbeatTimer;
    QTimer *m_loginResponseTimer; // 登录响应超时定时器
    QString m_serverAddress;
    quint16 m_serverPort;
    qint64 m_expectedPacketSize;
    
    // --- SSL/TLS 相关 ---
    QString m_expectedHostname;
    QByteArray m_buffer; // 添加 m_buffer 声明
    
    // --- 密钥同步状态 ---
    bool m_keyUpdatePending;        // 密钥更新是否待同步
    QTimer *m_keyUpdateTimer;       // 密钥更新超时定时器
    bool m_isInitialConnection;     // 是否为初次连接（非重连）

    // --- 文件传输 ---
    std::map<std::string, FileTransferState> g_incoming_transfers;
    std::map<std::string, FileTransferState> g_outgoing_transfers;
    std::map<std::string, FileTransferState> g_pending_requests;
    std::mutex g_transfers_mutex;
    std::atomic<uint64_t> g_transfer_id_counter;
    std::vector<std::thread> g_file_sender_threads;
    std::mutex g_sender_threads_mutex;

    // --- 数据库 ---
    QSqlDatabase m_db;
    std::unique_ptr<DatabaseEncryptionManager> db_encryption_manager_;

    // --- 消息处理函数 ---
    void UpdatePeerKeysPFS(const char* buffer, int len);
    void DecryptAndPrintMessagePFS(const char* buffer, int len);
    
    // --- 新增功能初始化 ---
    void initializeNewFeatures();
    
    // --- PQXDH协议内部函数 ---
    bool initializePQXDH();
    void performPQXDHHandshake();
    void processPQXDHMessage(const char* buffer, int len);
    void sendPQXDHInitRequest(const std::string& peer_username, const std::vector<unsigned char>& init_message);
    void sendPQXDHInitResponse(const std::string& peer_username, const std::string& session_id);
    void sendPQXDHSessionMessage(const std::string& peer_username, const std::vector<unsigned char>& encrypted_message);
    void processPQXDHInitRequest(const char* buffer, int len);
    void processPQXDHInitResponse(const char* buffer, int len);
    void processPQXDHSessionMessage(const char* buffer, int len);
    void DecryptAndPrintPrivateMessagePFS(const char* buffer, int len);
    void ProcessFileRequest(const char* buffer, int len);
    void ProcessFileAccept(const char* buffer, int len);
    void ProcessFileReject(const char* buffer, int len);
    void ProcessFileChunk(const char* buffer, int len);
    void ProcessFileComplete(const char* buffer, int len);
    void ProcessMessageDelivered(const char* buffer, int len);
    void ProcessMessageRead(const char* buffer, int len);
    void startFileSenderThread_internal(FileTransferState state);
    
    // --- 密钥同步函数 ---
    void sendKeyUpdateRequest();
    void processKeyUpdateResponse(const char* buffer, int len);
    void onKeyUpdateTimeout();
    
    // --- 内部辅助函数 ---
    void loadTrustedFingerprints();
    void saveTrustedFingerprints();
    
    // --- 数据库辅助函数 ---
    void initDatabase();
    void loadChatHistory();
    void loadPrivateChatHistory(const QString& targetUser);
    void saveChatMessage(const QString& messageId, const QString& sender, const QString& recipient, const QString& message, const QString& status, const QString& chatType = "group", const QString& chatTarget = "");
    void updateMessageStatus(const QString& messageId, const QString& newStatus);


public slots:
    // --- UI调用的槽函数 ---
    void startLogin(const QString& username, const QString& password, const QString& server_address, const QString& server_port);
    void stopClient();
    void sendMessage(const QString& message, const QString& messageId);
    void sendPrivateMessage(const QString& targetUser, const QString& message, const QString& messageId);
    void sendFileRequest(const QString& recipient, const QString& filePath);
    void acceptFileTransfer(const QString& transferId);
    void rejectFileTransfer(const QString& transferId);
    void sendReadReceipt(const QString& recipient, const QString& messageId);
    void loadPrivateChatHistorySlot(const QString& targetUser);

private slots:
    // --- 网络事件槽 ---
    void onSocketConnected();
    void onSocketDisconnected();
    void onSocketReadyRead();
    void tryReconnect();
    void onSocketError(QAbstractSocket::SocketError socketError);
    void sendPacket_slot(Packet packet);
    void sendHeartbeat();
    void sendLogoutNotification();  // 新增：发送退出通知
    
    // --- SSL/TLS 事件槽 --- - 移除
    // void onSslHandshakeTimeout();
    // void onSslErrors(const QList<QSslError>& errors);
    // void onEncrypted();

signals:
    void loginSuccess();
    void loginFailed(const QString& reason);
    void disconnected(const QString& reason);
    void systemMessage(const QString& message);
    void chatMessageReceived(const QString& sender, const QString& message, const QString& messageId);
    void privateChatMessageReceived(const QString& sender, const QString& message, const QString& messageId, const QString& targetUser);
    void userListUpdated(const QStringList& users);
    void fileRequestReceived(const QString& sender, const QString& filename, quint64 filesize, const QString& transferId);
    void fileTransferProgress(const QString& transferId, const QString& filename, double percentage);
    void fileTransferFinished(const QString& transferId, const QString& filename, bool success, const QString& message);
    void sendPacket(Packet packet);
    void messageDelivered(const QString& messageId, const QString& recipient);
    void messageRead(const QString& messageId, const QString& recipient);
    void historyMessageLoaded(const QString& sender, const QString& message, const QString& messageId);
    void privateHistoryMessageLoaded(const QString& sender, const QString& message, const QString& messageId, const QString& targetUser);
    
    // --- 双棘轮状态监控信号 ---
    void ratchetStatusChanged(const QString& session_id, bool is_healthy, const QString& error_message);
    void ratchetErrorOccurred(const QString& session_id, const QString& error_details);
    void ratchetStatisticsUpdated();
};

#endif // CHAT_CLIENT_H
