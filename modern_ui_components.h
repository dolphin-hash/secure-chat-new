// modern_ui_components.h - 现代化UI组件
#pragma once

#include <QtWidgets/QWidget>
#include <QtWidgets/QLabel>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QTextEdit>
#include <QtWidgets/QScrollArea>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QHBoxLayout>
#include <QtCore/QPropertyAnimation>
#include <QtWidgets/QGraphicsDropShadowEffect>
#include <QtCore/QTimer>
#include <QtMultimedia/QMediaPlayer>
#include <QtMultimedia/QCamera>
#include <QtMultimediaWidgets/QVideoWidget>
#include <QtMultimedia/QMediaRecorder>
#include <QtGui/QImageReader>
#include <QtWidgets/QFileDialog>
#include <QtCore/QMimeData>
#include <QtGui/QDragEnterEvent>
#include <QtGui/QDropEvent>
#include <QtGui/QPainter>
#include <QtGui/QBrush>
#include <QtGui/QLinearGradient>

/**
 * 主题管理器
 */
class ThemeManager : public QObject {
    Q_OBJECT
    
public:
    enum class Theme {
        Light,
        Dark,
        Auto
    };
    
    static ThemeManager& Instance();
    
    void SetTheme(Theme theme);
    Theme GetCurrentTheme() const { return current_theme_; }
    
    // 获取主题颜色
    QColor GetPrimaryColor() const;
    QColor GetSecondaryColor() const;
    QColor GetBackgroundColor() const;
    QColor GetSurfaceColor() const;
    QColor GetTextColor() const;
    QColor GetTextSecondaryColor() const;
    QColor GetBorderColor() const;
    QColor GetAccentColor() const;
    
    // 获取主题样式表
    QString GetStyleSheet() const;
    QString GetButtonStyleSheet() const;
    QString GetTextEditStyleSheet() const;
    QString GetScrollBarStyleSheet() const;
    
signals:
    void themeChanged();
    
private:
    ThemeManager() = default;
    Theme current_theme_ = Theme::Light;
    void updateSystemTheme();
};

/**
 * 现代化消息气泡组件
 */
class MessageBubble : public QWidget {
    Q_OBJECT
    
public:
    enum class BubbleType {
        Sent,      // 发送的消息
        Received,  // 接收的消息
        System     // 系统消息
    };
    
    explicit MessageBubble(const QString& message, 
                          const QString& sender,
                          const QString& timestamp,
                          BubbleType type,
                          QWidget* parent = nullptr);
    
    void SetMessage(const QString& message);
    void SetDeliveryStatus(bool delivered, bool read = false);
    void SetAvatar(const QPixmap& avatar);
    
    // 动画效果
    void ShowWithAnimation();
    void HideWithAnimation();
    
protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void enterEvent(QEnterEvent* event) override;
    void leaveEvent(QEvent* event) override;
    
private:
    QString message_;
    QString sender_;
    QString timestamp_;
    BubbleType type_;
    QPixmap avatar_;
    bool delivered_;
    bool read_;
    bool hovered_;
    
    QPropertyAnimation* show_animation_;
    QPropertyAnimation* hover_animation_;
    
    void setupAnimations();
    QRect getBubbleRect() const;
    void drawBubble(QPainter& painter);
    void drawMessage(QPainter& painter);
    void drawStatus(QPainter& painter);
};

/**
 * 现代化聊天输入框
 */
class ModernChatInput : public QWidget {
    Q_OBJECT
    
public:
    explicit ModernChatInput(QWidget* parent = nullptr);
    
    QString getText() const;
    void clear();
    void setPlaceholderText(const QString& text);
    
    // 多媒体功能
    void enableFileAttachment(bool enable);
    void enableVoiceRecording(bool enable);
    void enableEmoji(bool enable);
    
signals:
    void sendMessage(const QString& message);
    void fileAttached(const QString& filePath);
    void voiceRecorded(const QByteArray& audioData);
    void typingStarted();
    void typingStopped();
    
protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    void paintEvent(QPaintEvent* event) override;
    
private slots:
    void onTextChanged();
    void onSendClicked();
    void onFileClicked();
    void onVoiceClicked();
    void onEmojiClicked();
    void onTypingTimer();
    
private:
    QTextEdit* text_edit_;
    QPushButton* send_button_;
    QPushButton* file_button_;
    QPushButton* voice_button_;
    QPushButton* emoji_button_;
    
    QTimer* typing_timer_;
    bool is_typing_;
    bool voice_recording_;
    
    void setupUI();
    void setupConnections();
    void updateSendButton();
    void handleFileDrop(const QMimeData* mimeData);
};

/**
 * 表情符号选择器
 */
class EmojiPicker : public QWidget {
    Q_OBJECT
    
public:
    explicit EmojiPicker(QWidget* parent = nullptr);
    
    void showAtPosition(const QPoint& position);
    
signals:
    void emojiSelected(const QString& emoji);
    
private:
    void setupEmojis();
    void createEmojiButton(const QString& emoji, const QString& description);
    
    QScrollArea* scroll_area_;
    QWidget* emoji_container_;
    QVBoxLayout* main_layout_;
};

/**
 * 语音录制器
 */
class VoiceRecorder : public QWidget {
    Q_OBJECT
    
public:
    explicit VoiceRecorder(QWidget* parent = nullptr);
    
    void startRecording();
    void stopRecording();
    bool isRecording() const;
    
signals:
    void recordingFinished(const QByteArray& audioData, int duration);
    void recordingCanceled();
    
protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    
private slots:
    void updateRecordingTime();
    void onRecordingFinished();
    
private:
    QMediaRecorder* audio_recorder_;
    QTimer* recording_timer_;
    int recording_duration_;
    bool is_recording_;
    
    void setupAudioRecorder();
    void drawRecordingIndicator(QPainter& painter);
};

/**
 * 图片预览器
 */
class ImageViewer : public QWidget {
    Q_OBJECT
    
public:
    explicit ImageViewer(QWidget* parent = nullptr);
    
    void showImage(const QPixmap& image, const QString& filename = "");
    void showImage(const QString& imagePath);
    
protected:
    void paintEvent(QPaintEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    
private:
    QPixmap current_image_;
    QString filename_;
    qreal scale_factor_;
    QPoint drag_start_position_;
    QPoint image_position_;
    bool dragging_;
    
    void resetView();
    void zoomIn();
    void zoomOut();
    void fitToWindow();
};

/**
 * 文件传输进度组件
 */
class FileTransferWidget : public QWidget {
    Q_OBJECT
    
public:
    enum class TransferType {
        Upload,
        Download
    };
    
    explicit FileTransferWidget(const QString& filename,
                               qint64 fileSize,
                               TransferType type,
                               QWidget* parent = nullptr);
    
    void updateProgress(qint64 bytesTransferred);
    void setCompleted(bool success, const QString& message = "");
    void setCanceled();
    
signals:
    void cancelRequested();
    void openFileRequested(const QString& filePath);
    
protected:
    void paintEvent(QPaintEvent* event) override;
    
private slots:
    void onCancelClicked();
    void onOpenClicked();
    
private:
    QString filename_;
    qint64 file_size_;
    qint64 bytes_transferred_;
    TransferType type_;
    bool completed_;
    bool success_;
    bool canceled_;
    QString status_message_;
    
    QPushButton* cancel_button_;
    QPushButton* open_button_;
    
    void setupUI();
    QString formatFileSize(qint64 bytes) const;
    QString formatTransferRate(qint64 bytes, int seconds) const;
    void drawProgressBar(QPainter& painter);
};

/**
 * 用户列表项组件
 */
class UserListItem : public QWidget {
    Q_OBJECT
    
public:
    explicit UserListItem(const QString& username,
                         const QString& status = "online",
                         const QPixmap& avatar = QPixmap(),
                         QWidget* parent = nullptr);
    
    void setOnlineStatus(bool online);
    void setTypingStatus(bool typing);
    void setUnreadCount(int count);
    void setLastMessage(const QString& message, const QDateTime& timestamp);
    
    QString getUsername() const { return username_; }
    
signals:
    void clicked();
    void contextMenuRequested(const QPoint& position);
    
protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
    void enterEvent(QEnterEvent* event) override;
    void leaveEvent(QEvent* event) override;
    
private:
    QString username_;
    QString status_;
    QPixmap avatar_;
    bool online_;
    bool typing_;
    int unread_count_;
    QString last_message_;
    QDateTime last_message_time_;
    bool hovered_;
    bool selected_;
    
    QPropertyAnimation* hover_animation_;
    
    void setupAnimations();
    void drawAvatar(QPainter& painter);
    void drawUserInfo(QPainter& painter);
    void drawStatusIndicator(QPainter& painter);
    void drawUnreadBadge(QPainter& painter);
};

/**
 * 现代化标签页组件
 */
class ModernTabWidget : public QWidget {
    Q_OBJECT
    
public:
    explicit ModernTabWidget(QWidget* parent = nullptr);
    
    int addTab(QWidget* widget, const QString& label, const QIcon& icon = QIcon());
    void removeTab(int index);
    void setCurrentIndex(int index);
    int currentIndex() const;
    
    void setTabClosable(int index, bool closable);
    void setTabIcon(int index, const QIcon& icon);
    void setTabText(int index, const QString& text);
    void setTabBadge(int index, int count);
    
signals:
    void currentChanged(int index);
    void tabCloseRequested(int index);
    
protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;
    
private:
    struct TabData {
        QString text;
        QIcon icon;
        QWidget* widget;
        bool closable;
        int badge_count;
        QRect rect;
    };
    
    std::vector<TabData> tabs_;
    int current_index_;
    int hovered_index_;
    QWidget* content_widget_;
    QVBoxLayout* main_layout_;
    
    void updateLayout();
    void drawTabs(QPainter& painter);
    void drawTab(QPainter& painter, const TabData& tab, int index, bool active, bool hovered);
    int getTabAtPosition(const QPoint& position) const;
};

/**
 * 加载动画组件
 */
class LoadingSpinner : public QWidget {
    Q_OBJECT
    
public:
    explicit LoadingSpinner(QWidget* parent = nullptr);
    
    void start();
    void stop();
    bool isRunning() const;
    
    void setSize(int size);
    void setColor(const QColor& color);
    
protected:
    void paintEvent(QPaintEvent* event) override;
    void timerEvent(QTimerEvent* event) override;
    
private:
    int timer_id_;
    int rotation_angle_;
    int size_;
    QColor color_;
    bool running_;
};

/**
 * 通知横幅组件
 */
class NotificationBanner : public QWidget {
    Q_OBJECT
    
public:
    enum class Type {
        Info,
        Success,
        Warning,
        Error
    };
    
    explicit NotificationBanner(const QString& message,
                               Type type = Type::Info,
                               int duration = 5000,
                               QWidget* parent = nullptr);
    
    void show();
    void hide();
    
protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    
private slots:
    void onHideTimer();
    void onShowAnimationFinished();
    void onHideAnimationFinished();
    
private:
    QString message_;
    Type type_;
    int duration_;
    
    QTimer* hide_timer_;
    QPropertyAnimation* show_animation_;
    QPropertyAnimation* hide_animation_;
    
    void setupAnimations();
    QColor getTypeColor() const;
    QIcon getTypeIcon() const;
};
