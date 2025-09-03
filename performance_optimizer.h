// performance_optimizer.h - 性能优化组件
#pragma once

#include <QtCore/QObject>
#include <QtCore/QThread>
#include <QtCore/QThreadPool>
#include <QtCore/QRunnable>
#include <QtCore/QTimer>
#include <QtCore/QMutex>
#include <QtCore/QQueue>
#include <QtCore/QCache>
#include <QtSql/QSqlDatabase>
#include <QtSql/QSqlQuery>
#include <QtCore/QUrl>
#include <atomic>
#include <memory>
#include <future>
#include <functional>
#include <vector>
#include <chrono>

/**
 * 异步任务基类
 */
class AsyncTask : public QObject, public QRunnable {
    Q_OBJECT
    
public:
    AsyncTask(const QString& taskId, QObject* parent = nullptr);
    virtual ~AsyncTask() = default;
    
    QString getTaskId() const { return task_id_; }
    void setAutoDelete(bool autoDelete) { QRunnable::setAutoDelete(autoDelete); }
    
    void run() override final;
    
signals:
    void taskCompleted(const QString& taskId, const QVariant& result);
    void taskError(const QString& taskId, const QString& error);
    void taskProgress(const QString& taskId, int percentage);
    
protected:
    virtual QVariant execute() = 0;
    virtual void onProgress(int percentage);
    
private:
    QString task_id_;
};

/**
 * 加密任务
 */
class CryptoTask : public AsyncTask {
    Q_OBJECT
    
public:
    enum class Operation {
        Encrypt,
        Decrypt,
        Sign,
        Verify,
        KeyGeneration,
        KeyExchange
    };
    
    CryptoTask(const QString& taskId, 
              Operation operation,
              const QByteArray& data,
              const QVariantMap& parameters = QVariantMap(),
              QObject* parent = nullptr);
    
protected:
    QVariant execute() override;
    
private:
    Operation operation_;
    QByteArray data_;
    QVariantMap parameters_;
    
    QVariant performEncryption();
    QVariant performDecryption();
    QVariant performSigning();
    QVariant performVerification();
    QVariant performKeyGeneration();
    QVariant performKeyExchange();
};

/**
 * 文件I/O任务
 */
class FileIOTask : public AsyncTask {
    Q_OBJECT
    
public:
    enum class Operation {
        Read,
        Write,
        Compress,
        Decompress,
        Hash,
        Move,
        Copy,
        Delete
    };
    
    FileIOTask(const QString& taskId,
              Operation operation,
              const QString& filePath,
              const QByteArray& data = QByteArray(),
              const QVariantMap& parameters = QVariantMap(),
              QObject* parent = nullptr);
    
protected:
    QVariant execute() override;
    
private:
    Operation operation_;
    QString file_path_;
    QByteArray data_;
    QVariantMap parameters_;
    
    QVariant performFileRead();
    QVariant performFileWrite();
    QVariant performCompression();
    QVariant performDecompression();
    QVariant performHashing();
    QVariant performFileMove();
    QVariant performFileCopy();
    QVariant performFileDelete();
};

/**
 * 网络任务
 */
class NetworkTask : public AsyncTask {
    Q_OBJECT
    
public:
    enum class Operation {
        Download,
        Upload,
        DNS_Resolve,
        Ping,
        Connect_Test
    };
    
    NetworkTask(const QString& taskId,
               Operation operation,
               const QUrl& url,
               const QByteArray& data = QByteArray(),
               const QVariantMap& parameters = QVariantMap(),
               QObject* parent = nullptr);
    
protected:
    QVariant execute() override;
    
private:
    Operation operation_;
    QUrl url_;
    QByteArray data_;
    QVariantMap parameters_;
};

/**
 * 异步加密处理器
 */
class AsyncCryptoProcessor : public QObject {
    Q_OBJECT
    
public:
    explicit AsyncCryptoProcessor(QObject* parent = nullptr);
    ~AsyncCryptoProcessor();
    
    // 异步加密操作
    QString encryptAsync(const QByteArray& data, const QString& key);
    QString decryptAsync(const QByteArray& encryptedData, const QString& key);
    QString signAsync(const QByteArray& data, const QString& privateKey);
    QString verifyAsync(const QByteArray& data, const QByteArray& signature, const QString& publicKey);
    QString generateKeyPairAsync(const QString& algorithm, int keySize = 2048);
    QString performKeyExchangeAsync(const QString& myPrivateKey, const QString& peerPublicKey);
    
    // 批量处理
    QString encryptBatchAsync(const QList<QByteArray>& dataList, const QString& key);
    QString decryptBatchAsync(const QList<QByteArray>& encryptedDataList, const QString& key);
    
    // 任务管理
    void cancelTask(const QString& taskId);
    void cancelAllTasks();
    bool isTaskRunning(const QString& taskId) const;
    QStringList getRunningTasks() const;
    
    // 性能统计
    struct Statistics {
        int total_tasks;
        int completed_tasks;
        int failed_tasks;
        double average_processing_time; // 毫秒
        int pending_tasks;
    };
    Statistics getStatistics() const;
    
signals:
    void encryptionCompleted(const QString& taskId, const QByteArray& result);
    void decryptionCompleted(const QString& taskId, const QByteArray& result);
    void signingCompleted(const QString& taskId, const QByteArray& signature);
    void verificationCompleted(const QString& taskId, bool isValid);
    void keyGenerationCompleted(const QString& taskId, const QString& publicKey, const QString& privateKey);
    void keyExchangeCompleted(const QString& taskId, const QByteArray& sharedSecret);
    void batchProcessingCompleted(const QString& taskId, const QList<QByteArray>& results);
    void taskError(const QString& taskId, const QString& error);
    void taskProgress(const QString& taskId, int percentage);
    
private slots:
    void onTaskCompleted(const QString& taskId, const QVariant& result);
    void onTaskError(const QString& taskId, const QString& error);
    void onTaskProgress(const QString& taskId, int percentage);
    
private:
    QThreadPool* thread_pool_;
    QMutex tasks_mutex_;
    QMap<QString, CryptoTask*> running_tasks_;
    
    // 统计数据
    std::atomic<int> total_tasks_;
    std::atomic<int> completed_tasks_;
    std::atomic<int> failed_tasks_;
    std::atomic<double> total_processing_time_;
    
    QString generateTaskId();
    void recordTaskCompletion(double processingTime);
};

/**
 * 对象池模板类
 */
template<typename T>
class ObjectPool {
public:
    explicit ObjectPool(int initialSize = 10, int maxSize = 100)
        : max_size_(maxSize) {
        for (int i = 0; i < initialSize; ++i) {
            pool_.enqueue(std::make_unique<T>());
        }
    }
    
    std::unique_ptr<T> acquire() {
        QMutexLocker locker(&mutex_);
        if (!pool_.isEmpty()) {
            return pool_.dequeue();
        }
        return std::make_unique<T>();
    }
    
    void release(std::unique_ptr<T> obj) {
        if (!obj) return;
        
        QMutexLocker locker(&mutex_);
        if (pool_.size() < max_size_) {
            // 重置对象状态
            resetObject(obj.get());
            pool_.enqueue(std::move(obj));
        }
        // 超过最大大小时自动销毁
    }
    
    int size() const {
        QMutexLocker locker(&mutex_);
        return pool_.size();
    }
    
    void clear() {
        QMutexLocker locker(&mutex_);
        pool_.clear();
    }
    
private:
    QQueue<std::unique_ptr<T>> pool_;
    mutable QMutex mutex_;
    int max_size_;
    
    void resetObject(T* obj) {
        // 可以特化这个方法来重置特定类型的对象
        Q_UNUSED(obj)
    }
};

/**
 * 内存池管理器
 */
class MemoryPoolManager : public QObject {
    Q_OBJECT
    
public:
    static MemoryPoolManager& Instance();
    
    // 获取不同大小的内存池
    QByteArray* acquireByteArray(int size = 0);
    void releaseByteArray(QByteArray* array);
    
    QString* acquireString();
    void releaseString(QString* string);
    
    // 内存统计
    struct MemoryStats {
        qint64 total_allocated;
        qint64 total_in_use;
        qint64 pool_count;
        qint64 cache_hit_rate;
    };
    MemoryStats getMemoryStats() const;
    
    // 内存清理
    void cleanup();
    void setCleanupInterval(int seconds);
    
private slots:
    void performCleanup();
    
private:
    MemoryPoolManager();
    ~MemoryPoolManager();
    
    std::unique_ptr<ObjectPool<QByteArray>> small_arrays_pool_;   // < 1KB
    std::unique_ptr<ObjectPool<QByteArray>> medium_arrays_pool_;  // 1KB - 64KB
    std::unique_ptr<ObjectPool<QByteArray>> large_arrays_pool_;   // > 64KB
    std::unique_ptr<ObjectPool<QString>> strings_pool_;
    
    QTimer* cleanup_timer_;
    mutable QMutex stats_mutex_;
    
    // 统计数据
    std::atomic<qint64> total_allocations_;
    std::atomic<qint64> cache_hits_;
    std::atomic<qint64> total_allocated_bytes_;
    std::atomic<qint64> current_in_use_bytes_;
    
    ObjectPool<QByteArray>* selectArrayPool(int size);
};

/**
 * 数据库连接池
 */
class DatabaseConnectionPool : public QObject {
    Q_OBJECT
    
public:
    explicit DatabaseConnectionPool(const QString& databasePath, 
                                   int maxConnections = 10,
                                   QObject* parent = nullptr);
    ~DatabaseConnectionPool();
    
    // 获取和释放连接
    QString acquireConnection();
    void releaseConnection(const QString& connectionName);
    
    // 执行查询（自动管理连接）
    QSqlQuery executeQuery(const QString& sql, const QVariantList& parameters = QVariantList());
    bool executeNonQuery(const QString& sql, const QVariantList& parameters = QVariantList());
    
    // 事务支持
    QString beginTransaction();
    bool commitTransaction(const QString& connectionName);
    bool rollbackTransaction(const QString& connectionName);
    
    // 连接池统计
    struct PoolStats {
        int total_connections;
        int active_connections;
        int idle_connections;
        double average_query_time;
        int total_queries;
    };
    PoolStats getStats() const;
    
signals:
    void connectionCreated(const QString& connectionName);
    void connectionDestroyed(const QString& connectionName);
    void queryExecuted(const QString& sql, double executionTime);
    
private:
    QString database_path_;
    int max_connections_;
    QQueue<QString> available_connections_;
    QSet<QString> active_connections_;
    QMutex pool_mutex_;
    
    // 统计数据
    std::atomic<int> total_queries_;
    std::atomic<double> total_query_time_;
    
    QString createConnection();
    void destroyConnection(const QString& connectionName);
    QString generateConnectionName();
};

/**
 * 消息缓存系统
 */
class MessageCache : public QObject {
    Q_OBJECT
    
public:
    explicit MessageCache(int maxSize = 1000, QObject* parent = nullptr);
    
    // 缓存操作
    void insertMessage(const QString& messageId, const QVariant& message);
    QVariant getMessage(const QString& messageId) const;
    bool containsMessage(const QString& messageId) const;
    void removeMessage(const QString& messageId);
    void clear();
    
    // LRU策略支持
    void touchMessage(const QString& messageId); // 标记最近访问
    QStringList getLRUMessages(int count) const;
    
    // 预加载
    void preloadMessages(const QStringList& messageIds);
    
    // 缓存统计
    struct CacheStats {
        int total_size;
        int used_size;
        int hit_count;
        int miss_count;
        double hit_rate;
    };
    CacheStats getStats() const;
    
    // 配置
    void setMaxSize(int maxSize);
    void setPreloadEnabled(bool enabled);
    
signals:
    void messageEvicted(const QString& messageId);
    void cacheCleared();
    void preloadCompleted(const QStringList& messageIds);
    
private:
    QCache<QString, QVariant> cache_;
    QMutex cache_mutex_;
    
    // LRU支持
    QList<QString> access_order_;
    mutable QMutex lru_mutex_;
    
    // 统计数据
    mutable std::atomic<int> hit_count_;
    mutable std::atomic<int> miss_count_;
    bool preload_enabled_;
    
    void updateAccessOrder(const QString& messageId);
    void evictLRUItems();
};

/**
 * 性能监控器
 */
class PerformanceMonitor : public QObject {
    Q_OBJECT
    
public:
    static PerformanceMonitor& Instance();
    
    // 性能计时器
    class Timer {
    public:
        Timer(const QString& operation);
        ~Timer();
        
        void stop();
        qint64 elapsed() const;
        
    private:
        QString operation_;
        std::chrono::steady_clock::time_point start_time_;
        bool stopped_;
    };
    
    // 手动记录
    void recordOperation(const QString& operation, qint64 duration);
    void recordMemoryUsage(qint64 bytes);
    void recordNetworkTraffic(qint64 bytesIn, qint64 bytesOut);
    
    // 获取统计信息
    struct PerformanceStats {
        QMap<QString, double> average_times;      // 操作 -> 平均时间(ms)
        QMap<QString, int> operation_counts;      // 操作 -> 执行次数
        qint64 current_memory_usage;              // 当前内存使用量
        qint64 peak_memory_usage;                 // 峰值内存使用量
        qint64 total_network_in;                  // 总接收字节数
        qint64 total_network_out;                 // 总发送字节数
        double cpu_usage_percentage;              // CPU使用率
    };
    PerformanceStats getStats() const;
    
    // 报告生成
    QString generateReport() const;
    void saveReport(const QString& filePath) const;
    
    // 配置
    void setMonitoringEnabled(bool enabled);
    void setReportInterval(int seconds);
    void clearStats();
    
signals:
    void performanceReport(const PerformanceStats& stats);
    void performanceWarning(const QString& warning);
    
private slots:
    void generatePeriodicReport();
    void checkPerformanceThresholds();
    
private:
    PerformanceMonitor();
    ~PerformanceMonitor();
    
    mutable QMutex stats_mutex_;
    QMap<QString, QList<qint64>> operation_times_;
    std::atomic<qint64> current_memory_;
    std::atomic<qint64> peak_memory_;
    std::atomic<qint64> network_in_;
    std::atomic<qint64> network_out_;
    
    QTimer* report_timer_;
    QTimer* threshold_timer_;
    bool monitoring_enabled_;
    
    void updateMemoryUsage();
    double calculateCpuUsage() const;
};

/**
 * 性能优化管理器主类
 */
class PerformanceOptimizer : public QObject {
    Q_OBJECT
    
public:
    explicit PerformanceOptimizer(QObject* parent = nullptr);
    ~PerformanceOptimizer();
    
    // 初始化
    void initialize(const QString& databasePath);
    
    // 获取组件
    AsyncCryptoProcessor* getCryptoProcessor() const { return crypto_processor_; }
    MemoryPoolManager* getMemoryManager() const { return &MemoryPoolManager::Instance(); }
    DatabaseConnectionPool* getDatabasePool() const { return database_pool_; }
    MessageCache* getMessageCache() const { return message_cache_; }
    PerformanceMonitor* getPerformanceMonitor() const { return &PerformanceMonitor::Instance(); }
    
    // 性能配置
    void setCryptoThreadCount(int count);
    void setDatabaseMaxConnections(int count);
    void setMessageCacheSize(int size);
    void setMemoryCleanupInterval(int seconds);
    
    // 性能优化建议
    QStringList getOptimizationSuggestions() const;
    void applyOptimizationProfile(const QString& profile); // "low", "medium", "high", "maximum"
    
    // 资源清理
    void cleanup();
    void scheduleCleanup(int intervalSeconds);
    
signals:
    void optimizationApplied(const QString& profile);
    void cleanupCompleted();
    void performanceWarning(const QString& warning);
    
private slots:
    void performScheduledCleanup();
    void monitorResourceUsage();
    
private:
    AsyncCryptoProcessor* crypto_processor_;
    DatabaseConnectionPool* database_pool_;
    MessageCache* message_cache_;
    
    QTimer* cleanup_timer_;
    QTimer* monitoring_timer_;
    
    void setupOptimizationProfiles();
    void checkResourceLimits();
    QStringList analyzePerformanceBottlenecks() const;
};

// 便捷宏定义
#define PERF_TIMER(operation) PerformanceMonitor::Timer _timer(operation)
#define MEMORY_ACQUIRE(type) MemoryPoolManager::Instance().acquire##type()
#define MEMORY_RELEASE(obj) MemoryPoolManager::Instance().release##type(obj)
