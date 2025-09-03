#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QtWidgets/QMainWindow>
#include <QtWidgets/QProgressDialog>
#include <QtCore/QMap>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QListWidget>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QMenu>
#include <QtWidgets/QMenuBar>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QLabel>
#include <QtCore/QTimer>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QDialog>
#include <QtWidgets/QFileDialog>
#include <QtCore/QTextStream>
#include <QtCore/QDateTime>
#include <QtWidgets/QSystemTrayIcon>
#include <memory>
#include "chat_client.h"
#include "performance_optimizer.h"
#include "protocol_manager.h"

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

class QListWidgetItem;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();
    
    // 设置性能优化器
    void setPerformanceOptimizer(PerformanceOptimizer* optimizer);

private slots:
    // --- UI控件触发的槽 ---
    void on_sendButton_clicked();
    void on_fileButton_clicked();
    void on_messageInput_returnPressed();
    void on_userListWidget_itemDoubleClicked(QListWidgetItem* item);
    void on_chatTabWidget_tabCloseRequested(int index);

    // --- 接收来自ChatClient信号的槽 ---
    void handleLoginSuccess();
    void handleLoginFailed(const QString& reason);
    void appendSystemMessage(const QString& message);
    void appendChatMessage(const QString& sender, const QString& message, const QString& messageId = "");
    void appendPrivateChatMessage(const QString& sender, const QString& message, const QString& messageId, const QString& targetUser);
    void updateUserList(const QStringList& users);
    void handleFileRequest(const QString& sender, const QString& filename, quint64 filesize, const QString& transferId);
    void handleFileTransferProgress(const QString& transferId, const QString& filename, double percentage);
    void handleFileTransferFinished(const QString& transferId, const QString& filename, bool success, const QString& message);
    void handleMessageDelivered(const QString& messageId, const QString& recipient);
    void handleMessageRead(const QString& messageId, const QString& recipient);
    void handleHistoryMessage(const QString& sender, const QString& message, const QString& messageId);
    void handlePrivateHistoryMessage(const QString& sender, const QString& message, const QString& messageId, const QString& targetUser);

    // --- 延迟显示登录对话框 ---
    void showLoginDialog();
    
    // --- 新增功能槽函数 ---
    void showSecurityAuditLog();
    void showPerformanceStatistics();
    void toggleTheme();
    void exportSecurityReport();

protected:
    // 重写窗口关闭事件
    void closeEvent(QCloseEvent *event) override;
    void showProtocolSettings();
    void onPerformanceWarning(const QString& warning);
    void updateStatusBar();
    
    // --- 双棘轮状态监控槽函数 ---
    void showRatchetStatusDialog();
    void onRatchetStatusChanged(const QString& session_id, bool is_healthy, const QString& error_message);
    void onRatchetErrorOccurred(const QString& session_id, const QString& error_details);
    void onRatchetStatisticsUpdated();
    void updateRatchetStatusIndicator();

private:
    void sendReadReceipt(const QString& recipient, const QString& messageId);
    void createPrivateChatTab(const QString& username);
    QWidget* getCurrentChatWidget();
    QListWidget* getCurrentChatDisplay();
    QLineEdit* getCurrentMessageInput();
    QPushButton* getCurrentSendButton();
    QPushButton* getCurrentFileButton();
    QString getCurrentChatTarget(); // 返回当前聊天对象，群聊返回空字符串
    
    Ui::MainWindow *ui;
    ChatClient *m_chatClient;
    QThread *m_clientThread;
    QString m_username;
    QMap<QString, QProgressDialog*> m_progressDialogs;
    QMap<QString, QListWidgetItem*> m_messageItems; // messageId -> QListWidgetItem
    QMap<QString, int> m_privateChatTabs; // username -> tab index
    
    // 新增功能组件
    PerformanceOptimizer* m_performanceOptimizer;
    std::unique_ptr<ProtocolManager> m_protocolManager;
    
    // UI增强组件
    QMenu* m_securityMenu;
    QMenu* m_toolsMenu;
    QMenu* m_viewMenu;
    QLabel* m_statusLabel;
    QLabel* m_securityStatusLabel;
    QLabel* m_performanceStatusLabel;
    QTimer* m_statusUpdateTimer;
    
    // 双棘轮状态监控UI组件
    QLabel* m_ratchetStatusLabel;
    QAction* m_ratchetStatusAction;
    bool m_ratchetHealthy;
    
    void setupMenuBar();
    void setupStatusBar();
    void initializeNewFeatures();
};
#endif // MAINWINDOW_H
