// multimedia_manager.h - 多媒体消息管理器
#pragma once

#include <QtCore/QObject>
#include <QtGui/QPixmap>
#include <QtCore/QByteArray>
#include <QtCore/QUrl>
#include <QtCore/QTimer>
#include <QtMultimedia/QMediaPlayer>
#include <QtMultimedia/QAudioOutput>
#include <QtMultimedia/QCamera>
#include <QtMultimediaWidgets/QVideoWidget>
#include <QtMultimedia/QMediaRecorder>
#include <QtGui/QImageReader>
#include <QtGui/QMovie>
#include <QtCore/QThread>
#include <QtCore/QMutex>
#include <memory>

/**
 * 多媒体消息类型
 */
enum class MultimediaType {
    Text,
    Image,
    Audio,
    Video,
    File,
    Sticker,
    GIF,
    Voice,
    Location
};

/**
 * 多媒体消息数据
 */
struct MultimediaMessage {
    QString id;
    MultimediaType type;
    QString sender;
    QString recipient;
    QDateTime timestamp;
    QByteArray data;
    QString filename;
    QString mimeType;
    qint64 fileSize;
    QVariantMap metadata; // 额外元数据，如图片尺寸、音频时长等
    
    // 缩略图数据（用于快速预览）
    QByteArray thumbnailData;
    
    // 加密状态
    bool encrypted;
    QString encryptionKey;
    
    MultimediaMessage() : type(MultimediaType::Text), fileSize(0), encrypted(false) {}
};

/**
 * 图片处理器
 */
class ImageProcessor : public QObject {
    Q_OBJECT
    
public:
    explicit ImageProcessor(QObject* parent = nullptr);
    
    // 图片压缩和优化
    QByteArray compressImage(const QByteArray& imageData, 
                           int maxWidth = 1920, 
                           int maxHeight = 1080, 
                           int quality = 85);
    
    // 生成缩略图
    QByteArray generateThumbnail(const QByteArray& imageData, 
                               int size = 150);
    
    // 图片格式转换
    QByteArray convertFormat(const QByteArray& imageData, 
                           const QString& format = "JPEG");
    
    // 获取图片信息
    QSize getImageSize(const QByteArray& imageData);
    QString getImageFormat(const QByteArray& imageData);
    
    // 图片滤镜效果
    QByteArray applyFilter(const QByteArray& imageData, const QString& filterName);
    
signals:
    void imageProcessed(const QString& taskId, const QByteArray& result);
    void processingError(const QString& taskId, const QString& error);
    
public slots:
    void processImageAsync(const QString& taskId, const QByteArray& imageData, const QString& operation);
    
private:
    QPixmap applyBlurFilter(const QPixmap& pixmap, int radius);
    QPixmap applyGrayscaleFilter(const QPixmap& pixmap);
    QPixmap applySepiaFilter(const QPixmap& pixmap);
};

/**
 * 音频处理器
 */
class AudioProcessor : public QObject {
    Q_OBJECT
    
public:
    explicit AudioProcessor(QObject* parent = nullptr);
    
    // 音频格式转换
    QByteArray convertAudioFormat(const QByteArray& audioData, 
                                const QString& fromFormat,
                                const QString& toFormat = "MP3");
    
    // 音频压缩
    QByteArray compressAudio(const QByteArray& audioData, 
                           int bitrate = 128);
    
    // 获取音频信息
    int getAudioDuration(const QByteArray& audioData); // 毫秒
    QString getAudioFormat(const QByteArray& audioData);
    int getAudioBitrate(const QByteArray& audioData);
    
    // 音频波形生成
    QByteArray generateWaveform(const QByteArray& audioData, 
                              int width = 300, 
                              int height = 60);
    
    // 音频播放控制
    void playAudio(const QByteArray& audioData);
    void stopAudio();
    void pauseAudio();
    void resumeAudio();
    bool isPlaying() const;
    
signals:
    void audioProcessed(const QString& taskId, const QByteArray& result);
    void playbackFinished();
    void playbackError(const QString& error);
    void positionChanged(qint64 position);
    void durationChanged(qint64 duration);
    
private:
    QMediaPlayer* media_player_;
    QAudioOutput* audio_output_;
    QString temp_audio_file_;
    
    void setupMediaPlayer();
    QString createTempAudioFile(const QByteArray& audioData);
};

/**
 * 视频处理器
 */
class VideoProcessor : public QObject {
    Q_OBJECT
    
public:
    explicit VideoProcessor(QObject* parent = nullptr);
    
    // 视频缩略图生成
    QByteArray generateVideoThumbnail(const QByteArray& videoData, 
                                    qint64 timestamp = 0);
    
    // 视频压缩
    QByteArray compressVideo(const QByteArray& videoData, 
                           const QString& quality = "medium");
    
    // 获取视频信息
    QSize getVideoSize(const QByteArray& videoData);
    qint64 getVideoDuration(const QByteArray& videoData);
    QString getVideoFormat(const QByteArray& videoData);
    
    // 视频播放控制
    void playVideo(const QByteArray& videoData, QVideoWidget* videoWidget);
    void stopVideo();
    void pauseVideo();
    void resumeVideo();
    bool isPlaying() const;
    
signals:
    void videoProcessed(const QString& taskId, const QByteArray& result);
    void playbackFinished();
    void playbackError(const QString& error);
    void positionChanged(qint64 position);
    void durationChanged(qint64 duration);
    
private:
    QMediaPlayer* media_player_;
    QAudioOutput* audio_output_;
    QString temp_video_file_;
    
    void setupMediaPlayer();
    QString createTempVideoFile(const QByteArray& videoData);
};

/**
 * 文件处理器
 */
class FileProcessor : public QObject {
    Q_OBJECT
    
public:
    explicit FileProcessor(QObject* parent = nullptr);
    
    // 文件信息获取
    QString getFileIcon(const QString& filename);
    QString getFileMimeType(const QString& filename);
    QString getFileMimeType(const QByteArray& fileData);
    QString formatFileSize(qint64 size);
    
    // 文件预览
    QByteArray generateFilePreview(const QString& filename, const QByteArray& fileData);
    bool canPreview(const QString& mimeType);
    
    // 文件压缩
    QByteArray compressFile(const QByteArray& fileData, const QString& filename);
    QByteArray decompressFile(const QByteArray& compressedData);
    
    // 恶意软件检测
    bool isSafeFile(const QByteArray& fileData, const QString& filename);
    QStringList getSuspiciousPatterns(const QByteArray& fileData);
    
signals:
    void fileProcessed(const QString& taskId, const QByteArray& result);
    void scanCompleted(const QString& filename, bool safe);
    
private:
    QStringList malware_signatures_;
    QStringList dangerous_extensions_;
    
    void initializeSecurity();
    bool checkFileSignature(const QByteArray& fileData);
    bool checkFileExtension(const QString& filename);
};

/**
 * 表情贴纸管理器
 */
class StickerManager : public QObject {
    Q_OBJECT
    
public:
    explicit StickerManager(QObject* parent = nullptr);
    
    // 表情包管理
    void addStickerPack(const QString& packId, const QString& name, const QStringList& stickers);
    void removeStickerPack(const QString& packId);
    QStringList getStickerPacks() const;
    QStringList getStickers(const QString& packId) const;
    
    // 表情贴纸获取
    QPixmap getSticker(const QString& packId, const QString& stickerId);
    QByteArray getStickerData(const QString& packId, const QString& stickerId);
    
    // 最近使用的表情
    void addRecentSticker(const QString& packId, const QString& stickerId);
    QStringList getRecentStickers() const;
    
    // 表情包下载
    void downloadStickerPack(const QString& packId, const QUrl& url);
    
signals:
    void stickerPackAdded(const QString& packId);
    void stickerPackRemoved(const QString& packId);
    void stickerPackDownloaded(const QString& packId, bool success);
    
private:
    struct StickerPack {
        QString name;
        QStringList stickers;
        QString path;
    };
    
    QMap<QString, StickerPack> sticker_packs_;
    QStringList recent_stickers_;
    QString stickers_path_;
    
    void loadStickerPacks();
    void saveStickerPacks();
};

/**
 * 多媒体缓存管理器
 */
class MultimediaCacheManager : public QObject {
    Q_OBJECT
    
public:
    explicit MultimediaCacheManager(QObject* parent = nullptr);
    
    // 缓存管理
    void setCacheDirectory(const QString& path);
    void setMaxCacheSize(qint64 size); // 字节
    void setCacheExpiration(int days);
    
    // 缓存操作
    bool isCached(const QString& messageId);
    QByteArray getCachedData(const QString& messageId);
    void cacheData(const QString& messageId, const QByteArray& data, MultimediaType type);
    void removeCachedData(const QString& messageId);
    
    // 缓存统计
    qint64 getCacheSize() const;
    int getCachedItemCount() const;
    void clearCache();
    void clearExpiredCache();
    
    // 预加载
    void preloadMessage(const MultimediaMessage& message);
    void preloadMessages(const QList<MultimediaMessage>& messages);
    
signals:
    void cacheUpdated();
    void preloadCompleted(const QString& messageId);
    
private slots:
    void cleanupCache();
    
private:
    QString cache_directory_;
    qint64 max_cache_size_;
    int cache_expiration_days_;
    QTimer* cleanup_timer_;
    
    QString getCacheFilePath(const QString& messageId) const;
    QString getMetadataFilePath(const QString& messageId) const;
    void saveMetadata(const QString& messageId, MultimediaType type, qint64 size);
    QVariantMap loadMetadata(const QString& messageId) const;
    qint64 calculateCacheSize() const;
    void enforceMaxCacheSize();
};

/**
 * 多媒体消息管理器主类
 */
class MultimediaManager : public QObject {
    Q_OBJECT
    
public:
    explicit MultimediaManager(QObject* parent = nullptr);
    ~MultimediaManager();
    
    // 初始化
    void initialize(const QString& cacheDirectory);
    
    // 消息发送
    void sendImageMessage(const QString& recipient, const QString& imagePath);
    void sendImageMessage(const QString& recipient, const QByteArray& imageData, const QString& filename);
    void sendAudioMessage(const QString& recipient, const QByteArray& audioData, int duration);
    void sendVideoMessage(const QString& recipient, const QString& videoPath);
    void sendFileMessage(const QString& recipient, const QString& filePath);
    void sendStickerMessage(const QString& recipient, const QString& packId, const QString& stickerId);
    void sendVoiceMessage(const QString& recipient, const QByteArray& voiceData, int duration);
    
    // 消息接收处理
    void handleIncomingMessage(const MultimediaMessage& message);
    
    // 多媒体播放
    void playAudioMessage(const QString& messageId);
    void playVideoMessage(const QString& messageId, QVideoWidget* videoWidget);
    void stopPlayback();
    
    // 图片查看
    void viewImage(const QString& messageId);
    void viewImageFullscreen(const QString& messageId);
    
    // 文件操作
    void openFile(const QString& messageId);
    void saveFile(const QString& messageId, const QString& savePath);
    
    // 缓存管理
    void setCacheSettings(qint64 maxSize, int expirationDays);
    void clearCache();
    
    // 获取处理器
    ImageProcessor* getImageProcessor() const { return image_processor_; }
    AudioProcessor* getAudioProcessor() const { return audio_processor_; }
    VideoProcessor* getVideoProcessor() const { return video_processor_; }
    FileProcessor* getFileProcessor() const { return file_processor_; }
    StickerManager* getStickerManager() const { return sticker_manager_; }
    
signals:
    // 消息相关信号
    void multimediaMessageReady(const MultimediaMessage& message);
    void messageProcessingError(const QString& messageId, const QString& error);
    
    // 播放相关信号
    void playbackStarted(const QString& messageId);
    void playbackFinished(const QString& messageId);
    void playbackError(const QString& messageId, const QString& error);
    void playbackPositionChanged(const QString& messageId, qint64 position);
    
    // 下载/上传进度
    void downloadProgress(const QString& messageId, qint64 bytesReceived, qint64 bytesTotal);
    void uploadProgress(const QString& messageId, qint64 bytesSent, qint64 bytesTotal);
    
    // 缓存信号
    void cacheUpdated();
    
private slots:
    void onImageProcessed(const QString& taskId, const QByteArray& result);
    void onAudioProcessed(const QString& taskId, const QByteArray& result);
    void onVideoProcessed(const QString& taskId, const QByteArray& result);
    void onFileProcessed(const QString& taskId, const QByteArray& result);
    
private:
    // 处理器
    ImageProcessor* image_processor_;
    AudioProcessor* audio_processor_;
    VideoProcessor* video_processor_;
    FileProcessor* file_processor_;
    StickerManager* sticker_manager_;
    MultimediaCacheManager* cache_manager_;
    
    // 工作线程
    QThread* processing_thread_;
    
    // 消息存储
    QMap<QString, MultimediaMessage> messages_;
    QMutex messages_mutex_;
    
    // 任务管理
    QMap<QString, QString> processing_tasks_; // taskId -> messageId
    
    void setupProcessors();
    void setupConnections();
    QString generateMessageId();
    QString generateTaskId();
    
    // 消息预处理
    MultimediaMessage preprocessMessage(const MultimediaMessage& message);
    void encryptMessage(MultimediaMessage& message);
    void decryptMessage(MultimediaMessage& message);
    
    // 文件处理辅助函数
    MultimediaType detectFileType(const QString& filename, const QByteArray& data);
    QByteArray loadFileData(const QString& filePath);
    bool saveFileData(const QString& filePath, const QByteArray& data);
};
