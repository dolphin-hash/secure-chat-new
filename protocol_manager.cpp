// protocol_manager.cpp - 协议版本管理和消息重传机制实现
#include "protocol_manager.h"
#include <QtCore/QTimer>
#include <QtCore/QDebug>
#include <QtCore/QRandomGenerator>
#include <chrono>
#include <sstream>

// =====================================================================
// ProtocolCapabilities 实现
// =====================================================================

bool ProtocolCapabilities::SupportsFeature(const std::string& feature) const {
    if (feature == "compression" && version >= ProtocolVersion::V2_HYBRID) {
        return supports_compression;
    }
    if (feature == "hybrid_crypto" && version >= ProtocolVersion::V2_HYBRID) {
        return supports_hybrid_crypto;
    }
    if (feature == "batch_messages" && version >= ProtocolVersion::V2_HYBRID) {
        return supports_batch_messages;
    }
    if (feature == "reliable_delivery" && version >= ProtocolVersion::V2_HYBRID) {
        return supports_reliable_delivery;
    }
    if (feature == "pqxdh" && version >= ProtocolVersion::V3_PQXDH) {
        return supports_pqxdh;
    }
    return false;
}

std::vector<unsigned char> ProtocolCapabilities::Serialize() const {
    std::vector<unsigned char> data;
    data.push_back(static_cast<uint8_t>(version));
    data.push_back(supports_compression ? 1 : 0);
    data.push_back(supports_batch_messages ? 1 : 0);
    data.push_back(supports_reliable_delivery ? 1 : 0);
    data.push_back(supports_hybrid_crypto ? 1 : 0);
    data.push_back(supports_pqxdh ? 1 : 0);
    
    // 序列化 max_message_size (4 bytes)
    uint32_t size = static_cast<uint32_t>(max_message_size);
    data.push_back((size >> 24) & 0xFF);
    data.push_back((size >> 16) & 0xFF);
    data.push_back((size >> 8) & 0xFF);
    data.push_back(size & 0xFF);
    
    return data;
}

ProtocolCapabilities ProtocolCapabilities::Deserialize(const std::vector<unsigned char>& data) {
    ProtocolCapabilities caps;
    caps.version = ProtocolVersion::V1_CLASSIC;
    caps.supports_compression = false;
    caps.supports_batch_messages = false;
    caps.supports_reliable_delivery = false;
    caps.supports_hybrid_crypto = false;
    caps.supports_pqxdh = false;
    caps.max_message_size = 1024;
    
    if (data.size() >= 6) {
        caps.version = static_cast<ProtocolVersion>(data[0]);
        caps.supports_compression = data[1] != 0;
        caps.supports_batch_messages = data[2] != 0;
        caps.supports_reliable_delivery = data[3] != 0;
        caps.supports_hybrid_crypto = data[4] != 0;
        caps.supports_pqxdh = data[5] != 0;
        
        if (data.size() >= 10) {
            caps.max_message_size = (static_cast<uint32_t>(data[6]) << 24) |
                                   (static_cast<uint32_t>(data[7]) << 16) |
                                   (static_cast<uint32_t>(data[8]) << 8) |
                                   static_cast<uint32_t>(data[9]);
        }
    }
    return caps;
}

// =====================================================================
// ProtocolNegotiator 实现
// =====================================================================

ProtocolNegotiator::ProtocolNegotiator() {
    // 设置默认本地能力
    local_capabilities_.version = ProtocolVersion::V2_HYBRID;
    local_capabilities_.supports_compression = true;
    local_capabilities_.supports_batch_messages = true;
    local_capabilities_.supports_reliable_delivery = true;
    local_capabilities_.supports_hybrid_crypto = true;
    local_capabilities_.max_message_size = 1024 * 1024; // 1MB
}

void ProtocolNegotiator::SetLocalCapabilities(const ProtocolCapabilities& capabilities) {
    std::lock_guard<std::mutex> lock(capabilities_mutex_);
    local_capabilities_ = capabilities;
}

ProtocolCapabilities ProtocolNegotiator::GetLocalCapabilities() const {
    std::lock_guard<std::mutex> lock(capabilities_mutex_);
    return local_capabilities_;
}

ProtocolVersion ProtocolNegotiator::NegotiateProtocol(const std::string& peer_id, 
                                                    const ProtocolCapabilities& peer_caps) {
    std::lock_guard<std::mutex> lock(capabilities_mutex_);
    
    // 选择最低的协议版本以确保兼容性
    ProtocolVersion negotiated_version = std::min(local_capabilities_.version, peer_caps.version);
    
    // 更新对等方能力
    peer_capabilities_[peer_id] = peer_caps;
    
    return negotiated_version;
}

bool ProtocolNegotiator::IsCompatible(ProtocolVersion version) const {
    std::lock_guard<std::mutex> lock(capabilities_mutex_);
    return version <= local_capabilities_.version;
}

ProtocolCapabilities ProtocolNegotiator::GetPeerCapabilities(const std::string& peer_id) const {
    std::lock_guard<std::mutex> lock(capabilities_mutex_);
    auto it = peer_capabilities_.find(peer_id);
    if (it != peer_capabilities_.end()) {
        return it->second;
    }
    return ProtocolCapabilities{}; // 默认能力
}

void ProtocolNegotiator::UpdatePeerCapabilities(const std::string& peer_id, 
                                               const ProtocolCapabilities& capabilities) {
    std::lock_guard<std::mutex> lock(capabilities_mutex_);
    peer_capabilities_[peer_id] = capabilities;
}

ProtocolCapabilities ProtocolNegotiator::NegotiateBestConfiguration(const std::string& peer_id) const {
    std::lock_guard<std::mutex> lock(capabilities_mutex_);
    auto it = peer_capabilities_.find(peer_id);
    if (it == peer_capabilities_.end()) {
        return ProtocolCapabilities{};
    }
    
    const auto& peer_caps = it->second;
    ProtocolCapabilities negotiated = local_capabilities_;
    
    // 选择最低的协议版本
    negotiated.version = std::min(local_capabilities_.version, peer_caps.version);
    
    // 只有双方都支持的功能才启用
    negotiated.supports_compression = local_capabilities_.supports_compression && peer_caps.supports_compression;
    negotiated.supports_batch_messages = local_capabilities_.supports_batch_messages && peer_caps.supports_batch_messages;
    negotiated.supports_reliable_delivery = local_capabilities_.supports_reliable_delivery && peer_caps.supports_reliable_delivery;
    negotiated.supports_hybrid_crypto = local_capabilities_.supports_hybrid_crypto && peer_caps.supports_hybrid_crypto;
    
    // 选择较小的消息大小限制
    negotiated.max_message_size = std::min(local_capabilities_.max_message_size, peer_caps.max_message_size);
    
    return negotiated;
}

// =====================================================================
// ReliableMessaging 实现
// =====================================================================

ReliableMessaging::ReliableMessaging(QObject* parent)
    : QObject(parent)
    , retry_timer_(new QTimer(this))
    , message_id_counter_(0)
    , total_sent_(0)
    , total_acked_(0)
    , total_timeout_(0)
    , total_failed_(0)
    , enabled_(false)
    , max_retries_(3)
    , ack_timeout_ms_(5000)
{
    connect(retry_timer_, &QTimer::timeout, this, &ReliableMessaging::onRetryTimer);
    retry_timer_->setSingleShot(false);
    retry_timer_->setInterval(1000); // 每秒检查一次
}

ReliableMessaging::~ReliableMessaging() {
    if (retry_timer_) {
        retry_timer_->stop();
    }
}

void ReliableMessaging::SetEnabled(bool enabled) {
    enabled_ = enabled;
    if (enabled_) {
        retry_timer_->start();
    } else {
        retry_timer_->stop();
        std::lock_guard<std::mutex> lock(pending_mutex_);
        pending_messages_.clear();
    }
}

std::string ReliableMessaging::SendWithAck(const std::vector<char>& packet, 
                                          std::chrono::seconds timeout,
                                          int max_retries,
                                          std::function<void(MessageAckStatus)> callback) {
    if (!enabled_) {
        // 直接发送，不等待确认
        emit sendPacket(packet);
        return "";
    }
    
    std::string msg_id = GenerateMessageId();
    
    PendingMessage pending(msg_id, packet, timeout, max_retries);
    pending.callback = callback;
    
    {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        pending_messages_.emplace(msg_id, std::move(pending));
    }
    
    // 发送消息
    emit sendPacket(packet);
    
    // 更新统计
    total_sent_++;
    
    return msg_id;
}

void ReliableMessaging::HandleAck(const std::string& message_id, bool success) {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    auto it = pending_messages_.find(message_id);
    if (it != pending_messages_.end()) {
        if (success) {
            total_acked_++;
            if (it->second.callback) {
                it->second.callback(MessageAckStatus::ACKNOWLEDGED);
            }
            emit messageAcknowledged(QString::fromStdString(message_id));
        } else {
            total_failed_++;
            if (it->second.callback) {
                it->second.callback(MessageAckStatus::FAILED);
            }
            emit messageFailed(QString::fromStdString(message_id));
        }
        pending_messages_.erase(it);
    }
}

void ReliableMessaging::HandleIncomingMessage(const std::string& message_id) {
    // 自动发送确认
    // 这里应该构造ACK消息并发送，目前简化处理
    // qDebug() << "处理接收消息并发送确认:" << QString::fromStdString(message_id);
}

std::string ReliableMessaging::GenerateMessageId() {
    auto timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return std::to_string(timestamp) + "_" + std::to_string(message_id_counter_++);
}

ReliableMessaging::Statistics ReliableMessaging::GetStatistics() const {
    Statistics stats;
    stats.total_sent = total_sent_.load();
    stats.total_acked = total_acked_.load();
    stats.total_timeout = total_timeout_.load();
    stats.total_failed = total_failed_.load();
    stats.success_rate = stats.total_sent > 0 ? 
        static_cast<double>(stats.total_acked) / stats.total_sent : 0.0;
    
    {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        stats.pending_count = pending_messages_.size();
    }
    
    return stats;
}

void ReliableMessaging::CleanupExpiredMessages() {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    auto now = std::chrono::steady_clock::now();
    auto it = pending_messages_.begin();
    
    while (it != pending_messages_.end()) {
        if (isMessageExpired(it->second)) {
            total_timeout_++;
            if (it->second.callback) {
                it->second.callback(MessageAckStatus::TIMEOUT);
            }
            emit messageTimeout(QString::fromStdString(it->first));
            it = pending_messages_.erase(it);
        } else {
            ++it;
        }
    }
}

void ReliableMessaging::onRetryTimer() {
    if (!enabled_) return;
    
    resendTimedOutMessages();
    CleanupExpiredMessages();
}

void ReliableMessaging::resendTimedOutMessages() {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    auto now = std::chrono::steady_clock::now();
    
    for (auto& pair : pending_messages_) {
        auto& pending = pair.second;
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - pending.send_time);
        
        if (elapsed >= std::chrono::seconds(5) && pending.retry_count < pending.max_retries) {
            // 重新发送
            pending.retry_count++;
            pending.send_time = now;
            emit sendPacket(pending.packet_data);
            // qDebug() << "重新发送消息:" << QString::fromStdString(pending.message_id) 
            //          << "重试次数:" << pending.retry_count;
        }
    }
}

bool ReliableMessaging::isMessageExpired(const PendingMessage& msg) const {
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - msg.send_time);
    return elapsed >= msg.timeout && msg.retry_count >= msg.max_retries;
}

// =====================================================================
// LZ4Compressor 实现（简化版本）
// =====================================================================

std::vector<char> LZ4Compressor::Compress(const std::vector<char>& data) {
    // 简化实现：这里应该使用实际的LZ4压缩库
    // 目前只是复制数据
    std::vector<char> compressed = data;
    // qDebug() << "LZ4压缩:" << data.size() << "字节";
    return compressed;
}

std::vector<char> LZ4Compressor::Decompress(const std::vector<char>& compressed_data) {
    // 简化实现：这里应该使用实际的LZ4解压库
    // 目前只是复制数据
    std::vector<char> decompressed = compressed_data;
    // qDebug() << "LZ4解压:" << compressed_data.size() << "字节";
    return decompressed;
}

double LZ4Compressor::GetCompressionRatio(const std::vector<char>& data) const {
    Q_UNUSED(data)
    // 简化实现：返回假定的压缩比
    return 0.7; // 假设70%的压缩比
}

// =====================================================================
// BatchMessageProcessor 实现
// =====================================================================

BatchMessageProcessor::BatchMessageProcessor(QObject* parent, size_t max_size, std::chrono::milliseconds timeout)
    : QObject(parent)
    , max_batch_size_(max_size)
    , batch_timeout_(timeout)
    , last_batch_time_(std::chrono::steady_clock::now())
    , batch_timer_(new QTimer(this))
{
    connect(batch_timer_, &QTimer::timeout, this, &BatchMessageProcessor::onBatchTimeout);
    batch_timer_->setSingleShot(false);
    batch_timer_->setInterval(static_cast<int>(timeout.count()));
}

void BatchMessageProcessor::AddMessage(const std::vector<char>& message) {
    std::lock_guard<std::mutex> lock(batch_mutex_);
    message_batch_.push_back(message);
    
    if (!batch_timer_->isActive()) {
        batch_timer_->start();
        last_batch_time_ = std::chrono::steady_clock::now();
    }
    
    if (shouldFlushBatch()) {
        FlushBatch();
    }
}

void BatchMessageProcessor::FlushBatch() {
    std::vector<std::vector<char>> batch_to_send;
    
    {
        std::lock_guard<std::mutex> lock(batch_mutex_);
        if (message_batch_.empty()) return;
        
        batch_to_send = std::move(message_batch_);
        message_batch_.clear();
        batch_timer_->stop();
    }
    
    auto batch_data = SerializeBatch(batch_to_send);
    emit batchReady(batch_data);
    
    // qDebug() << "发送批次消息，包含" << batch_to_send.size() << "条消息";
}

std::vector<std::vector<char>> BatchMessageProcessor::ProcessBatchMessage(const std::vector<char>& batch_data) {
    std::vector<std::vector<char>> messages;
    
    // 简化的反序列化实现
    // 实际实现应该包含长度前缀等
    if (!batch_data.empty()) {
        messages.push_back(batch_data); // 简化：将整个数据作为一条消息
    }
    
    return messages;
}

std::vector<char> BatchMessageProcessor::SerializeBatch(const std::vector<std::vector<char>>& messages) {
    std::vector<char> batch_data;
    
    // 简化的序列化实现
    // 实际实现应该包含消息数量、长度前缀等
    for (const auto& message : messages) {
        batch_data.insert(batch_data.end(), message.begin(), message.end());
    }
    
    return batch_data;
}

void BatchMessageProcessor::onBatchTimeout() {
    std::lock_guard<std::mutex> lock(batch_mutex_);
    if (!message_batch_.empty()) {
        FlushBatch();
    }
}

bool BatchMessageProcessor::shouldFlushBatch() const {
    return message_batch_.size() >= max_batch_size_;
}

// =====================================================================
// ProtocolManager 实现
// =====================================================================

ProtocolManager::ProtocolManager(QObject* parent)
    : QObject(parent)
    , negotiator_(std::make_unique<ProtocolNegotiator>())
    , reliable_messaging_(std::make_unique<ReliableMessaging>(this))
    , compressor_(std::make_unique<LZ4Compressor>())
    , batch_processor_(std::make_unique<BatchMessageProcessor>(this))
    , compression_enabled_(false)
    , batching_enabled_(false)
    , reliable_delivery_enabled_(false)
    , current_version_(ProtocolVersion::V1_CLASSIC)
{
    // 连接信号
    connect(reliable_messaging_.get(), &ReliableMessaging::messageAcknowledged,
            this, &ProtocolManager::onReliableMessageAck);
    connect(reliable_messaging_.get(), &ReliableMessaging::messageTimeout,
            this, &ProtocolManager::onReliableMessageTimeout);
    connect(batch_processor_.get(), &BatchMessageProcessor::batchReady,
            this, &ProtocolManager::onMessageBatchReady);
}

ProtocolManager::~ProtocolManager() = default;

bool ProtocolManager::Initialize(const ProtocolCapabilities& local_capabilities) {
    local_capabilities_ = local_capabilities;
    current_version_ = local_capabilities.version;
    
    if (negotiator_) {
        negotiator_->SetLocalCapabilities(local_capabilities);
    }
    
    // qDebug() << "协议管理器初始化 - 版本:" << static_cast<int>(current_version_);
    return true;
}

void ProtocolManager::StartProtocolNegotiation(const std::string& peer_id) {
    if (!negotiator_) return;
    
    auto local_caps = negotiator_->GetLocalCapabilities();
    auto negotiation_data = local_caps.Serialize();
    
    // 发送协商请求
    std::vector<char> request_packet(negotiation_data.begin(), negotiation_data.end());
    // 这里应该通过网络发送，目前简化处理
    // qDebug() << "开始协议协商 -" << QString::fromStdString(peer_id);
}

void ProtocolManager::HandleProtocolNegotiation(const std::string& peer_id, 
                                               const std::vector<char>& negotiation_data) {
    if (!negotiator_) return;
    
    std::vector<unsigned char> data(negotiation_data.begin(), negotiation_data.end());
    auto peer_caps = ProtocolCapabilities::Deserialize(data);
    
    // 协商协议版本
    auto negotiated_version = negotiator_->NegotiateProtocol(peer_id, peer_caps);
    
    {
        std::lock_guard<std::mutex> lock(peer_protocols_mutex_);
        peer_protocols_[peer_id] = negotiated_version;
    }
    
    emit protocolNegotiated(QString::fromStdString(peer_id), static_cast<int>(negotiated_version));
    
    // qDebug() << "协议协商完成 - 对等方:" << QString::fromStdString(peer_id) 
    //          << "版本:" << static_cast<int>(negotiated_version);
}

void ProtocolManager::SendMessage(const std::string& peer_id, const std::vector<char>& message, bool require_ack) {
    auto prepared_message = prepareMessage(peer_id, message);
    
    if (require_ack && reliable_messaging_ && reliable_delivery_enabled_) {
        reliable_messaging_->SendWithAck(prepared_message);
    } else if (batching_enabled_ && batch_processor_) {
        batch_processor_->AddMessage(prepared_message);
    } else {
        // 直接发送
        QByteArray raw_packet(prepared_message.data(), prepared_message.size());
        emit sendRawPacket(raw_packet);
    }
}

void ProtocolManager::HandleIncomingMessage(const std::string& peer_id, 
                                          ExtendedMessageType msg_type,
                                          const std::vector<char>& message_data) {
    Q_UNUSED(msg_type)
    
    auto processed_message = processIncomingMessage(peer_id, message_data);
    
    QByteArray message_bytes(processed_message.data(), processed_message.size());
    emit messageReceived(QString::fromStdString(peer_id), message_bytes);
}

ProtocolVersion ProtocolManager::GetPeerProtocol(const std::string& peer_id) const {
    std::lock_guard<std::mutex> lock(peer_protocols_mutex_);
    auto it = peer_protocols_.find(peer_id);
    if (it != peer_protocols_.end()) {
        return it->second;
    }
    return ProtocolVersion::V1_CLASSIC; // 默认版本
}

ReliableMessaging::Statistics ProtocolManager::GetReliabilityStatistics() const {
    if (reliable_messaging_) {
        return reliable_messaging_->GetStatistics();
    }
    return ReliableMessaging::Statistics{};
}

void ProtocolManager::onMessageBatchReady(const std::vector<char>& batch_data) {
    QByteArray raw_packet(batch_data.data(), batch_data.size());
    emit sendRawPacket(raw_packet);
}

void ProtocolManager::onReliableMessageAck(const QString& messageId) {
    emit messageAcknowledged(messageId);
}

void ProtocolManager::onReliableMessageTimeout(const QString& messageId) {
    emit messageTimeout(messageId);
}

std::vector<char> ProtocolManager::prepareMessage(const std::string& peer_id, 
                                                 const std::vector<char>& message) {
    std::vector<char> prepared = message;
    
    // 根据协议版本和配置处理消息
    if (compression_enabled_ && compressor_) {
        prepared = compressor_->Compress(prepared);
    }
    
    // 可以在这里添加其他处理逻辑
    Q_UNUSED(peer_id)
    
    return prepared;
}

std::vector<char> ProtocolManager::processIncomingMessage(const std::string& peer_id,
                                                        const std::vector<char>& raw_message) {
    std::vector<char> processed = raw_message;
    
    // 根据协议版本解压缩等
    if (compression_enabled_ && compressor_) {
        processed = compressor_->Decompress(processed);
    }
    
    Q_UNUSED(peer_id)
    
    return processed;
}

