// protocol_manager.h - 协议版本管理和消息重传机制
#pragma once

#include <vector>
#include <map>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <atomic>
#include <QtCore/QTimer>
#include <QtCore/QObject>

/**
 * 协议版本枚举
 */
enum class ProtocolVersion : uint8_t {
    V1_CLASSIC = 1,     // 原始传统加密协议
    V2_HYBRID = 2,      // 混合加密协议
    V3_PQXDH = 3        // PQXDH抗量子协议
};

/**
 * 消息类型扩展（添加确认机制）
 */
enum class ExtendedMessageType : uint8_t {
    // 原有消息类型保持兼容
    LOGIN_REQUEST_PFS = 10,
    LOGIN_SUCCESS = 2,
    LOGIN_FAILURE = 3,
    USER_LIST_UPDATE_PFS = 11,
    CHAT_MESSAGE_PFS = 12,
    PRIVATE_MESSAGE_PFS = 13,
    HEARTBEAT = 20,
    FILE_TRANSFER_REQUEST = 30,
    FILE_TRANSFER_ACCEPT = 31,
    FILE_TRANSFER_REJECT = 32,
    FILE_CHUNK = 33,
    FILE_TRANSFER_COMPLETE = 34,
    FILE_TRANSFER_ERROR = 35,
    MESSAGE_RECEIPT_DELIVERED = 40,
    MESSAGE_RECEIPT_READ = 41,
    
    // 新增协议管理消息
    PROTOCOL_NEGOTIATION_REQUEST = 50,
    PROTOCOL_NEGOTIATION_RESPONSE = 51,
    
    // 新增可靠性消息
    MESSAGE_ACK = 60,
    MESSAGE_NACK = 61,
    MESSAGE_RESEND_REQUEST = 62,
    
    // 批量消息支持
    BATCH_MESSAGE = 70,
    
    // 压缩消息支持
    COMPRESSED_MESSAGE = 80
};

/**
 * 消息确认状态
 */
enum class MessageAckStatus {
    PENDING,        // 等待确认
    ACKNOWLEDGED,   // 已确认
    TIMEOUT,        // 超时
    FAILED          // 失败
};

/**
 * 待确认消息信息
 */
struct PendingMessage {
    std::string message_id;
    std::vector<char> packet_data;
    std::chrono::steady_clock::time_point send_time;
    std::chrono::seconds timeout;
    int retry_count;
    int max_retries;
    std::function<void(MessageAckStatus)> callback;
    
    // 默认构造函数
    PendingMessage() 
        : send_time(std::chrono::steady_clock::now())
        , timeout(std::chrono::seconds(30))
        , retry_count(0)
        , max_retries(3) {}
    
    PendingMessage(const std::string& id, const std::vector<char>& data, 
                   std::chrono::seconds timeout_sec = std::chrono::seconds(30),
                   int max_retry = 3)
        : message_id(id), packet_data(data), send_time(std::chrono::steady_clock::now())
        , timeout(timeout_sec), retry_count(0), max_retries(max_retry) {}
};

/**
 * 协议能力信息
 */
struct ProtocolCapabilities {
    ProtocolVersion version;
    bool supports_compression;
    bool supports_batch_messages;
    bool supports_reliable_delivery;
    bool supports_hybrid_crypto;
    bool supports_pqxdh;        // 新增：PQXDH抗量子协议支持
    uint32_t max_message_size;
    std::vector<std::string> supported_ciphers;
    
    // 添加缺失的方法声明
    bool SupportsFeature(const std::string& feature) const;
    std::vector<unsigned char> Serialize() const;
    static ProtocolCapabilities Deserialize(const std::vector<unsigned char>& data);
};

/**
 * 协议协商器
 */
class ProtocolNegotiator {
private:
    ProtocolCapabilities local_capabilities_;
    std::map<std::string, ProtocolCapabilities> peer_capabilities_;
    mutable std::mutex capabilities_mutex_;
    
public:
    ProtocolNegotiator();
    
    void SetLocalCapabilities(const ProtocolCapabilities& capabilities);
    ProtocolCapabilities GetLocalCapabilities() const;
    
    ProtocolVersion NegotiateProtocol(const std::string& peer_id, 
                                     const ProtocolCapabilities& peer_caps);
    
    bool IsCompatible(ProtocolVersion version) const;
    ProtocolCapabilities GetPeerCapabilities(const std::string& peer_id) const;
    void UpdatePeerCapabilities(const std::string& peer_id, 
                               const ProtocolCapabilities& capabilities);
    
    // 协商最佳配置
    ProtocolCapabilities NegotiateBestConfiguration(const std::string& peer_id) const;
};

/**
 * 可靠消息传递管理器
 */
class ReliableMessaging : public QObject {
    Q_OBJECT
    
private:
    std::map<std::string, PendingMessage> pending_messages_;
    mutable std::mutex pending_mutex_;
    QTimer* retry_timer_;
    std::atomic<uint64_t> message_id_counter_;
    
    // 统计信息
    std::atomic<uint64_t> total_sent_;
    std::atomic<uint64_t> total_acked_;
    std::atomic<uint64_t> total_timeout_;
    std::atomic<uint64_t> total_failed_;
    
    // 添加缺失的成员变量
    bool enabled_;
    int max_retries_;
    int ack_timeout_ms_;

    
public:
    explicit ReliableMessaging(QObject* parent = nullptr);
    ~ReliableMessaging();
    
    // 发送需要确认的消息
    std::string SendWithAck(const std::vector<char>& packet, 
                           std::chrono::seconds timeout = std::chrono::seconds(30),
                           int max_retries = 3,
                           std::function<void(MessageAckStatus)> callback = nullptr);
    
    // 处理接收到的确认
    void HandleAck(const std::string& message_id, bool success = true);
    
    // 处理接收到的消息（发送确认）
    void HandleIncomingMessage(const std::string& message_id);
    
    // 生成唯一消息ID
    std::string GenerateMessageId();
    
    // 获取统计信息
    struct Statistics {
        uint64_t total_sent;
        uint64_t total_acked;
        uint64_t total_timeout;
        uint64_t total_failed;
        double success_rate;
        size_t pending_count;
    };
    Statistics GetStatistics() const;
    
    // 清理过期消息
    void CleanupExpiredMessages();
    
    // 添加缺失的方法声明
    void SetEnabled(bool enabled);
    
private slots:
    void onRetryTimer();
    
signals:
    void messageAcknowledged(const QString& messageId);
    void messageTimeout(const QString& messageId);
    void messageFailed(const QString& messageId);
    void sendPacket(const std::vector<char>& packet);
    
private:
    void resendTimedOutMessages();
    bool isMessageExpired(const PendingMessage& msg) const;
};

/**
 * 消息压缩器
 */
class MessageCompressor {
public:
    virtual ~MessageCompressor() = default;
    
    virtual std::vector<char> Compress(const std::vector<char>& data) = 0;
    virtual std::vector<char> Decompress(const std::vector<char>& compressed_data) = 0;
    virtual std::string GetAlgorithmName() const = 0;
    virtual double GetCompressionRatio(const std::vector<char>& data) const = 0;
};

/**
 * LZ4压缩器实现
 */
class LZ4Compressor : public MessageCompressor {
public:
    std::vector<char> Compress(const std::vector<char>& data) override;
    std::vector<char> Decompress(const std::vector<char>& compressed_data) override;
    std::string GetAlgorithmName() const override { return "LZ4"; }
    double GetCompressionRatio(const std::vector<char>& data) const override;
};

/**
 * 批量消息处理器
 */
class BatchMessageProcessor : public QObject {
    Q_OBJECT
private:
    std::vector<std::vector<char>> message_batch_;
    mutable std::mutex batch_mutex_;
    size_t max_batch_size_;
    std::chrono::milliseconds batch_timeout_;
    std::chrono::steady_clock::time_point last_batch_time_;
    QTimer* batch_timer_;
    
public:
    explicit BatchMessageProcessor(QObject* parent = nullptr,
                                  size_t max_size = 10, 
                                  std::chrono::milliseconds timeout = std::chrono::milliseconds(100));
    
    // 添加消息到批次
    void AddMessage(const std::vector<char>& message);
    
    // 强制发送当前批次
    void FlushBatch();
    
    // 处理接收到的批量消息
    std::vector<std::vector<char>> ProcessBatchMessage(const std::vector<char>& batch_data);
    
    // 序列化批次消息
    std::vector<char> SerializeBatch(const std::vector<std::vector<char>>& messages);
    
signals:
    void batchReady(const std::vector<char>& batch_data);
    
private slots:
    void onBatchTimeout();
    
private:
    bool shouldFlushBatch() const;
};

/**
 * 协议管理器主类
 */
class ProtocolManager : public QObject {
    Q_OBJECT
    
private:
    std::unique_ptr<ProtocolNegotiator> negotiator_;
    std::unique_ptr<ReliableMessaging> reliable_messaging_;
    std::unique_ptr<MessageCompressor> compressor_;
    std::unique_ptr<BatchMessageProcessor> batch_processor_;
    
    std::map<std::string, ProtocolVersion> peer_protocols_;
    mutable std::mutex peer_protocols_mutex_;
    
    bool compression_enabled_;
    bool batching_enabled_;
    bool reliable_delivery_enabled_;
    
    // 添加缺失的成员变量
    ProtocolCapabilities local_capabilities_;
    ProtocolVersion current_version_;
    
public:
    explicit ProtocolManager(QObject* parent = nullptr);
    ~ProtocolManager();
    
    // 初始化协议管理器
    bool Initialize(const ProtocolCapabilities& local_capabilities);
    
    // 协议协商
    void StartProtocolNegotiation(const std::string& peer_id);
    void HandleProtocolNegotiation(const std::string& peer_id, 
                                  const std::vector<char>& negotiation_data);
    
    // 消息发送（根据协议版本选择最佳方式）
    void SendMessage(const std::string& peer_id, const std::vector<char>& message,
                    bool require_ack = false);
    
    // 消息接收处理
    void HandleIncomingMessage(const std::string& peer_id, 
                              ExtendedMessageType msg_type,
                              const std::vector<char>& message_data);
    
    // 配置管理
    void EnableCompression(bool enable) { compression_enabled_ = enable; }
    void EnableBatching(bool enable) { batching_enabled_ = enable; }
    void EnableReliableDelivery(bool enable) { reliable_delivery_enabled_ = enable; }
    
    bool IsCompressionEnabled() const { return compression_enabled_; }
    bool IsBatchingEnabled() const { return batching_enabled_; }
    bool IsReliableDeliveryEnabled() const { return reliable_delivery_enabled_; }
    
    // 获取对等方协议版本
    ProtocolVersion GetPeerProtocol(const std::string& peer_id) const;
    
    // 统计信息
    ReliableMessaging::Statistics GetReliabilityStatistics() const;
    

    
signals:
    void protocolNegotiated(const QString& peerId, int protocolVersion);
    void messageReceived(const QString& peerId, const QByteArray& message);
    void sendRawPacket(const QByteArray& packet);
    void messageAcknowledged(const QString& messageId);
    void messageTimeout(const QString& messageId);
    
private slots:
    void onMessageBatchReady(const std::vector<char>& batch_data);
    void onReliableMessageAck(const QString& messageId);
    void onReliableMessageTimeout(const QString& messageId);
    
private:
    std::vector<char> prepareMessage(const std::string& peer_id, 
                                   const std::vector<char>& message);
    std::vector<char> processIncomingMessage(const std::string& peer_id,
                                           const std::vector<char>& raw_message);
};
