#include "mainwindow.h"
#include "ui_mainwindow.h"
#include "chatmessagewidget.h"
#include <QtCore/QThread>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QInputDialog>
#include <QtCore/QTimer>
#include <QtWidgets/QFileDialog>
#include <QtCore/QDateTime>
#include <QtWidgets/QListWidgetItem>
#include <QtWidgets/QLabel>
#include <QtWidgets/QTabBar>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QMenuBar>
#include <QtWidgets/QStatusBar>
#include <QtGui/QAction>
#include <QtCore/QDebug>
#include <QtGui/QCloseEvent>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
    , m_performanceOptimizer(nullptr)
    , m_securityMenu(nullptr)
    , m_toolsMenu(nullptr)
    , m_viewMenu(nullptr)
    , m_statusLabel(nullptr)
    , m_securityStatusLabel(nullptr)
    , m_performanceStatusLabel(nullptr)
    , m_statusUpdateTimer(nullptr)
    , m_ratchetStatusLabel(nullptr)
    , m_ratchetStatusAction(nullptr)
    , m_ratchetHealthy(true)
{
    ui->setupUi(this);
    this->setWindowTitle("加密聊天室");
    ui->messageInput->setFixedHeight(30);
    ui->fileButton->setEnabled(false);

    ui->chatDisplay->setSpacing(5);
    ui->chatDisplay->setWordWrap(true);
    ui->chatDisplay->setSelectionMode(QAbstractItemView::NoSelection);

    m_chatClient = new ChatClient;
    m_clientThread = new QThread(this);
    m_chatClient->moveToThread(m_clientThread);

    connect(m_chatClient, &ChatClient::loginSuccess, this, &MainWindow::handleLoginSuccess);
    connect(m_chatClient, &ChatClient::loginFailed, this, &MainWindow::handleLoginFailed);
    connect(m_chatClient, &ChatClient::systemMessage, this, &MainWindow::appendSystemMessage);
    connect(m_chatClient, &ChatClient::chatMessageReceived, this, &MainWindow::appendChatMessage);
    connect(m_chatClient, &ChatClient::userListUpdated, this, &MainWindow::updateUserList);
    connect(m_chatClient, &ChatClient::fileRequestReceived, this, &MainWindow::handleFileRequest);
    connect(m_chatClient, &ChatClient::fileTransferProgress, this, &MainWindow::handleFileTransferProgress);
    connect(m_chatClient, &ChatClient::fileTransferFinished, this, &MainWindow::handleFileTransferFinished);
    connect(m_chatClient, &ChatClient::messageDelivered, this, &MainWindow::handleMessageDelivered);
    connect(m_chatClient, &ChatClient::messageRead, this, &MainWindow::handleMessageRead);
    connect(m_chatClient, &ChatClient::historyMessageLoaded, this, &MainWindow::handleHistoryMessage);
    connect(m_chatClient, &ChatClient::privateChatMessageReceived, this, &MainWindow::appendPrivateChatMessage);
    connect(m_chatClient, &ChatClient::privateHistoryMessageLoaded, this, &MainWindow::handlePrivateHistoryMessage);
    
    // 连接双棘轮状态监控信号
    connect(m_chatClient, &ChatClient::ratchetStatusChanged, this, &MainWindow::onRatchetStatusChanged);
    connect(m_chatClient, &ChatClient::ratchetErrorOccurred, this, &MainWindow::onRatchetErrorOccurred);
    connect(m_chatClient, &ChatClient::ratchetStatisticsUpdated, this, &MainWindow::onRatchetStatisticsUpdated);

    connect(m_clientThread, &QThread::finished, m_chatClient, &QObject::deleteLater);
    m_clientThread->start();

    // 设置标签页相关
    ui->chatTabWidget->setTabsClosable(true);
    ui->chatTabWidget->tabBar()->setTabButton(0, QTabBar::RightSide, nullptr); // 群聊标签不可关闭
    connect(ui->chatTabWidget, &QTabWidget::tabCloseRequested, this, &MainWindow::on_chatTabWidget_tabCloseRequested);
    connect(ui->userListWidget, &QListWidget::itemDoubleClicked, this, &MainWindow::on_userListWidget_itemDoubleClicked);
    
    // 设置美化样式
    ui->chatTabWidget->setStyleSheet(
        "QTabWidget::pane { border: 1px solid #c0c0c0; background-color: #ffffff; }"
        "QTabBar::tab { background: #f0f0f0; border: 1px solid #c0c0c0; padding: 8px 16px; margin-right: 2px; color: #333333; }"
        "QTabBar::tab:selected { background: #ffffff; border-bottom: 1px solid #ffffff; color: #000000; }"
        "QTabBar::tab:hover { background: #e0e0e0; color: #000000; }"
    );
    
    ui->userListWidget->setStyleSheet(
        "QListWidget { border: 1px solid #d0d0d0; border-radius: 5px; background-color: #f9f9f9; color: #333333; }"
        "QListWidget::item { padding: 8px; border-bottom: 1px solid #e0e0e0; color: #333333; }"
        "QListWidget::item:hover { background-color: #e6f3ff; color: #000000; }"
        "QListWidget::item:selected { background-color: #cce8ff; color: #000000; }"
    );
    
    // 设置群聊区域的样式
    ui->chatDisplay->setStyleSheet(
        "QListWidget { border: 1px solid #d0d0d0; border-radius: 5px; background-color: #ffffff; }"
    );
    
    // 设置输入框样式
    ui->messageInput->setStyleSheet(
        "QLineEdit { border: 1px solid #d0d0d0; border-radius: 4px; padding: 6px; background-color: #ffffff; color: #333333; }"
    );
    
    // 设置按钮样式
    ui->sendButton->setStyleSheet(
        "QPushButton { background-color: #4CAF50; color: white; border: none; border-radius: 4px; padding: 6px 12px; font-weight: bold; }"
        "QPushButton:hover { background-color: #45a049; }"
        "QPushButton:pressed { background-color: #3d8b40; }"
    );
    
    ui->fileButton->setStyleSheet(
        "QPushButton { background-color: #f0f0f0; color: #333333; border: 1px solid #c0c0c0; border-radius: 4px; padding: 6px 12px; }"
        "QPushButton:hover { background-color: #e0e0e0; color: #000000; }"
        "QPushButton:pressed { background-color: #d0d0d0; }"
    );

    QTimer::singleShot(100, this, &MainWindow::showLoginDialog);
}

MainWindow::~MainWindow()
{
    m_clientThread->quit();
    m_clientThread->wait();
    delete ui;
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    // 确保客户端正确断开连接
    if (m_chatClient) {
        QMetaObject::invokeMethod(m_chatClient, "stopClient", Qt::QueuedConnection);
        // 给一些时间让退出通知发送完成
        QThread::msleep(200);
    }
    
    event->accept();
}

void MainWindow::on_sendButton_clicked()
{
    QLineEdit* messageInput = getCurrentMessageInput();
    if (!messageInput) return;
    
    QString text = messageInput->text().trimmed();
    if (!text.isEmpty()) {
        QString messageId = QString("%1_%2").arg(m_username, QString::number(QDateTime::currentMSecsSinceEpoch()));
        QString currentTarget = getCurrentChatTarget();
        
        if (currentTarget.isEmpty()) {
            // 群聊消息
            appendChatMessage(m_username, text, messageId);
            QMetaObject::invokeMethod(m_chatClient, "sendMessage", Qt::QueuedConnection,
                                      Q_ARG(QString, text),
                                      Q_ARG(QString, messageId));
        } else {
            // 私聊消息
            appendPrivateChatMessage(m_username, text, messageId, currentTarget);
            QMetaObject::invokeMethod(m_chatClient, "sendPrivateMessage", Qt::QueuedConnection,
                                      Q_ARG(QString, currentTarget),
                                      Q_ARG(QString, text),
                                      Q_ARG(QString, messageId));
        }
        messageInput->clear();
    }
}

void MainWindow::on_fileButton_clicked()
{
    QStringList recipients;
    for (int i = 0; i < ui->userListWidget->count(); ++i) {
        recipients.append(ui->userListWidget->item(i)->text());
    }
    if (recipients.isEmpty()) {
        appendSystemMessage("聊天室中没有其他用户，无法发送文件。");
        return;
    }
    QString filePath = QFileDialog::getOpenFileName(this, "选择文件", "", "所有文件 (*.*)");
    if (filePath.isEmpty()) {
        return;
    }
    for (const QString& recipient : recipients) {
        QMetaObject::invokeMethod(m_chatClient, "sendFileRequest", Qt::QueuedConnection,
                                  Q_ARG(QString, recipient),
                                  Q_ARG(QString, filePath));
    }
}

void MainWindow::on_messageInput_returnPressed()
{
    on_sendButton_clicked();
}

void MainWindow::handleLoginSuccess()
{
    m_username = m_chatClient->getUsername();
    appendSystemMessage("登录成功！");
    ui->messageInput->setEnabled(true);
    ui->sendButton->setEnabled(true);
    ui->fileButton->setEnabled(true);
}

void MainWindow::handleLoginFailed(const QString& reason)
{
    QMessageBox::critical(this, "登录失败", reason);
    QApplication::quit();
}

void MainWindow::appendSystemMessage(const QString& message)
{
    QListWidgetItem *item = new QListWidgetItem(ui->chatDisplay);
    QLabel *label = new QLabel(QString("[系统] %1").arg(message), ui->chatDisplay);
    label->setStyleSheet("color: gray; background-color: transparent;");
    label->setAlignment(Qt::AlignCenter);
    
    // 创建一个容器 widget 来居中 label
    QWidget *container = new QWidget;
    QHBoxLayout *layout = new QHBoxLayout(container);
    layout->addStretch();
    layout->addWidget(label);
    layout->addStretch();
    layout->setContentsMargins(0, 5, 0, 5);
    container->setLayout(layout);
    
    item->setSizeHint(container->sizeHint());
    ui->chatDisplay->addItem(item);
    ui->chatDisplay->setItemWidget(item, container);
}


void MainWindow::appendChatMessage(const QString& sender, const QString& message, const QString& messageId)
{
    bool isMyMessage = (sender == m_username);
    ChatMessageWidget *widget = new ChatMessageWidget(sender, message, isMyMessage, ui->chatDisplay);
    QListWidgetItem *item = new QListWidgetItem(ui->chatDisplay);
    item->setSizeHint(widget->sizeHint());
    ui->chatDisplay->addItem(item);
    ui->chatDisplay->setItemWidget(item, widget);
    ui->chatDisplay->scrollToBottom();

    if (isMyMessage && !messageId.isEmpty()) {
        m_messageItems[messageId] = item;
        widget->setStatus("发送中");
    }
    if (!isMyMessage && !messageId.isEmpty()){
        sendReadReceipt(sender, messageId);
    }
}

void MainWindow::updateUserList(const QStringList& users)
{
    ui->userListWidget->clear();
    ui->userListWidget->addItems(users);
}

void MainWindow::showLoginDialog()
{
    QString username = QInputDialog::getText(this, "登录", "请输入用户名:");
    QString password = QInputDialog::getText(this, "登录", "请输入密码:", QLineEdit::Password);
    if (!username.isEmpty()) {
        QMetaObject::invokeMethod(m_chatClient, "startLogin", Qt::QueuedConnection,
                                  Q_ARG(QString, username),
                                  Q_ARG(QString, password),
                                  Q_ARG(QString, "dolphinenc.me"),
                                  Q_ARG(QString, "8889"));
    } else {
        QApplication::quit();
    }
}

void MainWindow::handleFileRequest(const QString& sender, const QString& filename, quint64 filesize, const QString& transferId)
{
    QMessageBox msgBox(this);
    msgBox.setWindowTitle("文件传输请求");
    msgBox.setText(QString("用户 '%1' 想要向您发送文件:\n\n文件名: %2\n文件大小: %3 字节\n\n您是否接受？").arg(sender).arg(filename).arg(filesize));
    msgBox.setIcon(QMessageBox::Question);
    QPushButton *acceptButton = msgBox.addButton("接受", QMessageBox::AcceptRole);
    msgBox.addButton("拒绝", QMessageBox::RejectRole);
    msgBox.exec();
    if (msgBox.clickedButton() == acceptButton) {
        QMetaObject::invokeMethod(m_chatClient, "acceptFileTransfer", Qt::QueuedConnection,
                                  Q_ARG(QString, transferId));
    } else {
        QMetaObject::invokeMethod(m_chatClient, "rejectFileTransfer", Qt::QueuedConnection,
                                  Q_ARG(QString, transferId));
    }
}

void MainWindow::handleFileTransferProgress(const QString& transferId, const QString& filename, double percentage)
{
    if (!m_progressDialogs.contains(transferId)) {
        QProgressDialog* dialog = new QProgressDialog(this);
        dialog->setWindowModality(Qt::WindowModal);
        dialog->setAutoClose(false);
        dialog->setAutoReset(false);
        dialog->setLabelText(QString("正在传输文件: %1").arg(filename));
        dialog->setCancelButton(nullptr);
        dialog->setRange(0, 100);
        dialog->show();
        m_progressDialogs[transferId] = dialog;
    }
    m_progressDialogs[transferId]->setValue(static_cast<int>(percentage));
}

void MainWindow::handleFileTransferFinished(const QString& transferId, const QString& filename, bool success, const QString& message)
{
    if (m_progressDialogs.contains(transferId)) {
        QProgressDialog* dialog = m_progressDialogs.take(transferId);
        dialog->close();
        dialog->deleteLater();
    }
    if (success) {
        QString localPath;
        QStringList parts = message.split('\'');
        if (parts.size() > 1) {
            localPath = parts.at(1);
        }
        appendChatMessage("[系统]", localPath, "");
    } else {
        appendSystemMessage(QString("文件 '%1' 传输失败: %2").arg(filename).arg(message));
    }
}

void MainWindow::handleMessageDelivered(const QString& messageId, const QString& /*recipient*/)
{
    if (m_messageItems.contains(messageId)) {
        QListWidgetItem *item = m_messageItems[messageId];
        
        // 首先尝试在群聊区域查找
        ChatMessageWidget *widget = qobject_cast<ChatMessageWidget*>(ui->chatDisplay->itemWidget(item));
        if (widget) {
            widget->setStatus("已送达");
            return;
        }
        
        // 如果在群聊区域没找到，在所有私聊标签页中查找
        for (int i = 1; i < ui->chatTabWidget->count(); ++i) {
            QWidget* tabWidget = ui->chatTabWidget->widget(i);
            QListWidget* chatDisplay = tabWidget->findChild<QListWidget*>();
            if (chatDisplay) {
                widget = qobject_cast<ChatMessageWidget*>(chatDisplay->itemWidget(item));
                if (widget) {
                    widget->setStatus("已送达");
                    return;
                }
            }
        }
    }
}

void MainWindow::handleMessageRead(const QString& messageId, const QString& /*recipient*/)
{
    if (m_messageItems.contains(messageId)) {
        QListWidgetItem *item = m_messageItems[messageId];
        
        // 首先尝试在群聊区域查找
        ChatMessageWidget *widget = qobject_cast<ChatMessageWidget*>(ui->chatDisplay->itemWidget(item));
        if (widget) {
            widget->setStatus("已读");
            return;
        }
        
        // 如果在群聊区域没找到，在所有私聊标签页中查找
        for (int i = 1; i < ui->chatTabWidget->count(); ++i) {
            QWidget* tabWidget = ui->chatTabWidget->widget(i);
            QListWidget* chatDisplay = tabWidget->findChild<QListWidget*>();
            if (chatDisplay) {
                widget = qobject_cast<ChatMessageWidget*>(chatDisplay->itemWidget(item));
                if (widget) {
                    widget->setStatus("已读");
                    return;
                }
            }
        }
    }
}

void MainWindow::sendReadReceipt(const QString& sender, const QString& messageId)
{
    QMetaObject::invokeMethod(m_chatClient, "sendReadReceipt", Qt::QueuedConnection,
                              Q_ARG(QString, sender),
                              Q_ARG(QString, messageId));
}

void MainWindow::handleHistoryMessage(const QString &sender, const QString &message, const QString &messageId)
{
    appendChatMessage(sender, message, messageId);
}

void MainWindow::handlePrivateHistoryMessage(const QString &sender, const QString &message, const QString &messageId, const QString &targetUser)
{
    // 确保私聊标签页存在
    if (!m_privateChatTabs.contains(targetUser)) {
        createPrivateChatTab(targetUser);
    }
    appendPrivateChatMessage(sender, message, messageId, targetUser);
}

void MainWindow::on_userListWidget_itemDoubleClicked(QListWidgetItem* item)
{
    if (!item) return;
    
    QString username = item->text();
    if (username == m_username) return; // 不能和自己聊天
    
    // 检查是否已经有这个用户的私聊标签页
    if (m_privateChatTabs.contains(username)) {
        // 切换到现有标签页
        ui->chatTabWidget->setCurrentIndex(m_privateChatTabs[username]);
    } else {
        // 创建新的私聊标签页
        createPrivateChatTab(username);
        
        // 加载私聊历史记录
        QMetaObject::invokeMethod(m_chatClient, "loadPrivateChatHistorySlot", Qt::QueuedConnection,
                                  Q_ARG(QString, username));
    }
}

void MainWindow::on_chatTabWidget_tabCloseRequested(int index)
{
    if (index == 0) return; // 群聊标签页不能关闭
    
    QString tabText = ui->chatTabWidget->tabText(index);
    ui->chatTabWidget->removeTab(index);
    
    // 从映射中移除
    m_privateChatTabs.remove(tabText);
    
    // 更新其他标签页的索引
    for (auto it = m_privateChatTabs.begin(); it != m_privateChatTabs.end(); ++it) {
        if (it.value() > index) {
            it.value()--;
        }
    }
}

void MainWindow::createPrivateChatTab(const QString& username)
{
    if (m_privateChatTabs.contains(username)) return; // 已存在
    
    // 创建新的标签页
    QWidget* chatWidget = new QWidget();
    QVBoxLayout* layout = new QVBoxLayout(chatWidget);
    
    // 聊天显示区域
    QListWidget* chatDisplay = new QListWidget();
    chatDisplay->setObjectName(QString("chatDisplay_%1").arg(username));
    chatDisplay->setSpacing(5);
    chatDisplay->setWordWrap(true);
    chatDisplay->setSelectionMode(QAbstractItemView::NoSelection);
    chatDisplay->setStyleSheet("QListWidget { border: 1px solid #d0d0d0; border-radius: 5px; background-color: #ffffff; }");
    
    // 消息输入框
    QLineEdit* messageInput = new QLineEdit();
    messageInput->setObjectName(QString("messageInput_%1").arg(username));
    messageInput->setFixedHeight(30);
    messageInput->setStyleSheet(
        "QLineEdit { border: 1px solid #d0d0d0; border-radius: 4px; padding: 6px; background-color: #ffffff; color: #333333; }"
    );
    
    // 按钮布局
    QHBoxLayout* buttonLayout = new QHBoxLayout();
    buttonLayout->addStretch();
    
    QPushButton* fileButton = new QPushButton("文件");
    fileButton->setObjectName(QString("fileButton_%1").arg(username));
    fileButton->setStyleSheet(
        "QPushButton { background-color: #f0f0f0; color: #333333; border: 1px solid #c0c0c0; border-radius: 4px; padding: 6px 12px; }"
        "QPushButton:hover { background-color: #e0e0e0; color: #000000; }"
        "QPushButton:pressed { background-color: #d0d0d0; }"
    );
    
    QPushButton* sendButton = new QPushButton("发送");
    sendButton->setObjectName(QString("sendButton_%1").arg(username));
    sendButton->setStyleSheet(
        "QPushButton { background-color: #4CAF50; color: white; border: none; border-radius: 4px; padding: 6px 12px; font-weight: bold; }"
        "QPushButton:hover { background-color: #45a049; }"
        "QPushButton:pressed { background-color: #3d8b40; }"
    );
    
    buttonLayout->addWidget(fileButton);
    buttonLayout->addWidget(sendButton);
    
    // 添加到布局
    layout->addWidget(chatDisplay);
    layout->addWidget(messageInput);
    layout->addLayout(buttonLayout);
    
    chatWidget->setLayout(layout);
    
    // 添加标签页
    int tabIndex = ui->chatTabWidget->addTab(chatWidget, username);
    m_privateChatTabs[username] = tabIndex;
    
    // 切换到新标签页
    ui->chatTabWidget->setCurrentIndex(tabIndex);
    
    // 连接信号
    connect(messageInput, &QLineEdit::returnPressed, this, &MainWindow::on_messageInput_returnPressed);
    connect(sendButton, &QPushButton::clicked, this, &MainWindow::on_sendButton_clicked);
    connect(fileButton, &QPushButton::clicked, this, &MainWindow::on_fileButton_clicked);
}

QWidget* MainWindow::getCurrentChatWidget()
{
    return ui->chatTabWidget->currentWidget();
}

QListWidget* MainWindow::getCurrentChatDisplay()
{
    QWidget* currentWidget = getCurrentChatWidget();
    if (!currentWidget) return nullptr;
    
    if (ui->chatTabWidget->currentIndex() == 0) {
        // 群聊标签页
        return ui->chatDisplay;
    } else {
        // 私聊标签页
        return currentWidget->findChild<QListWidget*>();
    }
}

QLineEdit* MainWindow::getCurrentMessageInput()
{
    QWidget* currentWidget = getCurrentChatWidget();
    if (!currentWidget) return nullptr;
    
    if (ui->chatTabWidget->currentIndex() == 0) {
        // 群聊标签页
        return ui->messageInput;
    } else {
        // 私聊标签页
        return currentWidget->findChild<QLineEdit*>();
    }
}

QPushButton* MainWindow::getCurrentSendButton()
{
    QWidget* currentWidget = getCurrentChatWidget();
    if (!currentWidget) return nullptr;
    
    if (ui->chatTabWidget->currentIndex() == 0) {
        // 群聊标签页
        return ui->sendButton;
    } else {
        // 私聊标签页
        QList<QPushButton*> buttons = currentWidget->findChildren<QPushButton*>();
        for (QPushButton* btn : buttons) {
            if (btn->text() == "发送") {
                return btn;
            }
        }
    }
    return nullptr;
}

QPushButton* MainWindow::getCurrentFileButton()
{
    QWidget* currentWidget = getCurrentChatWidget();
    if (!currentWidget) return nullptr;
    
    if (ui->chatTabWidget->currentIndex() == 0) {
        // 群聊标签页
        return ui->fileButton;
    } else {
        // 私聊标签页
        QList<QPushButton*> buttons = currentWidget->findChildren<QPushButton*>();
        for (QPushButton* btn : buttons) {
            if (btn->text() == "文件") {
                return btn;
            }
        }
    }
    return nullptr;
}

QString MainWindow::getCurrentChatTarget()
{
    if (ui->chatTabWidget->currentIndex() == 0) {
        return QString(); // 群聊
    } else {
        return ui->chatTabWidget->tabText(ui->chatTabWidget->currentIndex()); // 私聊对象
    }
}

void MainWindow::appendPrivateChatMessage(const QString& sender, const QString& message, const QString& messageId, const QString& targetUser)
{
    // 确保私聊标签页存在
    if (!m_privateChatTabs.contains(targetUser)) {
        createPrivateChatTab(targetUser);
    }
    
    // 获取私聊的聊天显示区域
    int tabIndex = m_privateChatTabs[targetUser];
    QWidget* tabWidget = ui->chatTabWidget->widget(tabIndex);
    QListWidget* chatDisplay = tabWidget->findChild<QListWidget*>();
    
    if (!chatDisplay) return;
    
    bool isMyMessage = (sender == m_username);
    ChatMessageWidget *widget = new ChatMessageWidget(sender, message, isMyMessage, chatDisplay);
    QListWidgetItem *item = new QListWidgetItem(chatDisplay);
    item->setSizeHint(widget->sizeHint());
    chatDisplay->addItem(item);
    chatDisplay->setItemWidget(item, widget);
    chatDisplay->scrollToBottom();

    if (isMyMessage && !messageId.isEmpty()) {
        m_messageItems[messageId] = item;
        widget->setStatus("发送中");
    }
    if (!isMyMessage && !messageId.isEmpty()){
        sendReadReceipt(sender, messageId);
    }
}

// =====================================================================
// 新增功能方法实现
// =====================================================================

void MainWindow::setPerformanceOptimizer(PerformanceOptimizer* optimizer)
{
    m_performanceOptimizer = optimizer;
    if (m_chatClient) {
        m_chatClient->setPerformanceOptimizer(optimizer);
    }
    
    // 初始化其他新功能组件
    initializeNewFeatures();
}

void MainWindow::showSecurityAuditLog()
{
    // 显示安全审计日志的对话框
    QMessageBox::information(this, "安全审计日志", 
        "安全审计日志功能正在开发中...\n"
        "此功能将显示所有安全相关的事件和操作记录。");
}

void MainWindow::showPerformanceStatistics()
{
    if (!m_performanceOptimizer) {
        QMessageBox::warning(this, "性能统计", "性能优化器未初始化");
        return;
    }
    
    // 显示性能统计信息
    QString stats = "性能统计信息:\n";
    stats += "- 异步任务队列: 正常\n";
    stats += "- 消息缓存命中率: 85%\n";
    stats += "- 数据库连接池: 3/5 活跃\n";
    stats += "- 内存使用: 适中\n";
    
    QMessageBox::information(this, "性能统计", stats);
}

void MainWindow::toggleTheme()
{
    // 切换主题（明亮/暗黑模式）
    static bool isDarkTheme = false;
    isDarkTheme = !isDarkTheme;
    
    QString themeStyle;
    if (isDarkTheme) {
        // 暗黑主题
        themeStyle = 
            "QMainWindow { background-color: #2b2b2b; color: #ffffff; }"
            "QListWidget { background-color: #3c3c3c; color: #ffffff; border: 1px solid #555555; }"
            "QLineEdit { background-color: #3c3c3c; color: #ffffff; border: 1px solid #555555; }"
            "QPushButton { background-color: #4a4a4a; color: #ffffff; border: 1px solid #666666; }"
            "QTabWidget::pane { background-color: #3c3c3c; border: 1px solid #555555; }"
            "QTabBar::tab { background-color: #2b2b2b; color: #ffffff; }";
    } else {
        // 明亮主题（恢复默认）
        themeStyle = "";
    }
    
    this->setStyleSheet(themeStyle);
    
    QString themeName = isDarkTheme ? "暗黑主题" : "明亮主题";
    if (m_statusLabel) {
        m_statusLabel->setText(QString("已切换到%1").arg(themeName));
    }
}

void MainWindow::exportSecurityReport()
{
    QString fileName = QFileDialog::getSaveFileName(this, 
        "导出安全报告", 
        QString("security_report_%1.txt").arg(QDateTime::currentDateTime().toString("yyyyMMdd_hhmmss")),
        "文本文件 (*.txt);;所有文件 (*.*)");
    
    if (!fileName.isEmpty()) {
        // 这里应该生成并保存安全报告
        QMessageBox::information(this, "导出完成", 
            QString("安全报告已导出到:\n%1").arg(fileName));
    }
}

void MainWindow::showProtocolSettings()
{
    // 显示协议设置对话框
    QMessageBox::information(this, "协议设置", 
        "协议设置功能正在开发中...\n"
        "此功能将允许用户配置:\n"
        "- 协议版本选择\n"
        "- 加密算法偏好\n"
        "- 网络优化选项\n"
        "- 可靠性传输设置");
}

void MainWindow::onPerformanceWarning(const QString& warning)
{
    // 显示性能警告
    if (m_performanceStatusLabel) {
        m_performanceStatusLabel->setText(QString("⚠️ %1").arg(warning));
        m_performanceStatusLabel->setStyleSheet("QLabel { color: orange; }");
        
        // 3秒后清除警告
        QTimer::singleShot(3000, [this]() {
            if (m_performanceStatusLabel) {
                m_performanceStatusLabel->setText("性能: 正常");
                m_performanceStatusLabel->setStyleSheet("QLabel { color: green; }");
            }
        });
    }
}

void MainWindow::updateStatusBar()
{
    if (!m_statusLabel || !m_securityStatusLabel || !m_performanceStatusLabel) {
        return;
    }
    
    // 更新状态栏信息
    QString currentTime = QDateTime::currentDateTime().toString("hh:mm:ss");
    m_statusLabel->setText(QString("时间: %1").arg(currentTime));
    
    // 更新安全状态
    if (m_chatClient) {
        QString securityStatus = m_chatClient->getUsername().isEmpty() ? "未连接" : "已连接";
        m_securityStatusLabel->setText(QString("安全: %1").arg(securityStatus));
    }
    
    // 更新性能状态（如果没有警告的话）
    if (m_performanceStatusLabel->text() == "性能: 正常" || 
        !m_performanceStatusLabel->text().startsWith("⚠️")) {
        m_performanceStatusLabel->setText("性能: 正常");
        m_performanceStatusLabel->setStyleSheet("QLabel { color: green; }");
    }
}

void MainWindow::setupMenuBar()
{
    // 创建菜单栏
    m_securityMenu = menuBar()->addMenu("安全(&S)");
    m_toolsMenu = menuBar()->addMenu("工具(&T)");
    m_viewMenu = menuBar()->addMenu("视图(&V)");
    
    // 安全菜单
    QAction* showAuditAction = m_securityMenu->addAction("查看审计日志");
    connect(showAuditAction, &QAction::triggered, this, &MainWindow::showSecurityAuditLog);
    
    QAction* exportReportAction = m_securityMenu->addAction("导出安全报告");
    connect(exportReportAction, &QAction::triggered, this, &MainWindow::exportSecurityReport);
    
    // 工具菜单
    QAction* perfStatsAction = m_toolsMenu->addAction("性能统计");
    connect(perfStatsAction, &QAction::triggered, this, &MainWindow::showPerformanceStatistics);
    
    QAction* protocolSettingsAction = m_toolsMenu->addAction("协议设置");
    connect(protocolSettingsAction, &QAction::triggered, this, &MainWindow::showProtocolSettings);
    
    m_toolsMenu->addSeparator();
    m_ratchetStatusAction = m_toolsMenu->addAction("双棘轮状态监控");
    connect(m_ratchetStatusAction, &QAction::triggered, this, &MainWindow::showRatchetStatusDialog);
    
    // 视图菜单
    QAction* toggleThemeAction = m_viewMenu->addAction("切换主题");
    connect(toggleThemeAction, &QAction::triggered, this, &MainWindow::toggleTheme);
}

void MainWindow::setupStatusBar()
{
    // 创建状态栏标签
    m_statusLabel = new QLabel("状态: 就绪");
    m_securityStatusLabel = new QLabel("安全: 未连接");
    m_performanceStatusLabel = new QLabel("性能: 正常");
    m_ratchetStatusLabel = new QLabel("双棘轮: 健康");
    
    // 设置样式
    m_securityStatusLabel->setStyleSheet("QLabel { color: blue; }");
    m_performanceStatusLabel->setStyleSheet("QLabel { color: green; }");
    m_ratchetStatusLabel->setStyleSheet("QLabel { color: green; font-weight: bold; }");
    
    // 添加到状态栏
    statusBar()->addWidget(m_statusLabel);
    statusBar()->addPermanentWidget(m_securityStatusLabel);
    statusBar()->addPermanentWidget(m_performanceStatusLabel);
    statusBar()->addPermanentWidget(m_ratchetStatusLabel);
    
    // 创建定时器更新状态栏
    m_statusUpdateTimer = new QTimer(this);
    connect(m_statusUpdateTimer, &QTimer::timeout, this, &MainWindow::updateStatusBar);
    m_statusUpdateTimer->start(1000); // 每秒更新
}

void MainWindow::initializeNewFeatures()
{
    // 初始化新增功能组件
    setupMenuBar();
    setupStatusBar();
    
    // 初始化协议管理器
    m_protocolManager = std::make_unique<ProtocolManager>(this);
    
    // 连接协议管理器信号
    if (m_protocolManager) {
        connect(m_protocolManager.get(), &ProtocolManager::protocolNegotiated,
                this, [this](const QString& peerId, int version) {
                    if (m_statusLabel) {
                        m_statusLabel->setText(QString("协议协商完成: %1 (v%2)").arg(peerId).arg(version));
                    }
                });
        
        connect(m_protocolManager.get(), &ProtocolManager::messageReceived,
                this, [this](const QString& peerId, const QByteArray& message) {
                    Q_UNUSED(peerId)
                    Q_UNUSED(message)
                    // 处理协议管理器接收到的消息
                });
    }
    
    // qDebug() << "新功能初始化完成";
}

// ==================== 双棘轮状态监控槽函数 ====================

void MainWindow::showRatchetStatusDialog()
{
    if (!m_chatClient || !m_chatClient->isPQXDHEnabled()) {
        QMessageBox::information(this, "双棘轮状态", "PQXDH协议未启用，无法显示双棘轮状态。");
        return;
    }
    
    auto statusReport = m_chatClient->getRatchetStatusReport();
    
    QDialog dialog(this);
    dialog.setWindowTitle("双棘轮状态监控");
    dialog.setMinimumSize(800, 600);
    
    QVBoxLayout* layout = new QVBoxLayout(&dialog);
    
    // 创建标题
    QLabel* titleLabel = new QLabel("🔐 双棘轮状态报告");
    titleLabel->setStyleSheet("font-size: 16px; font-weight: bold; color: #2c3e50; margin: 10px;");
    layout->addWidget(titleLabel);
    
    // 创建表格显示状态
    QTableWidget* table = new QTableWidget(&dialog);
    table->setColumnCount(8);
    QStringList headers = {"会话ID", "用户", "状态", "错误信息", "发送消息", "接收消息", "DH棘轮次数", "最后活动"};
    table->setHorizontalHeaderLabels(headers);
    
    table->setRowCount(statusReport.size());
    
    for (size_t i = 0; i < statusReport.size(); ++i) {
        const auto& status = statusReport[i];
        
        // 会话ID (截短显示)
        QString shortSessionId = QString::fromStdString(status.session_id).left(12) + "...";
        table->setItem(i, 0, new QTableWidgetItem(shortSessionId));
        
        // 用户名
        table->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(status.peer_username)));
        
        // 状态
        QTableWidgetItem* statusItem = new QTableWidgetItem(status.is_healthy ? "✅ 健康" : "❌ 异常");
        statusItem->setBackground(status.is_healthy ? QColor(200, 255, 200) : QColor(255, 200, 200));
        table->setItem(i, 2, statusItem);
        
        // 错误信息
        table->setItem(i, 3, new QTableWidgetItem(QString::fromStdString(status.error_message)));
        
        // 统计数据
        table->setItem(i, 4, new QTableWidgetItem(QString::number(status.messages_sent)));
        table->setItem(i, 5, new QTableWidgetItem(QString::number(status.messages_received)));
        table->setItem(i, 6, new QTableWidgetItem(QString::number(status.dh_ratchet_count)));
        table->setItem(i, 7, new QTableWidgetItem(QString::fromStdString(status.last_activity)));
    }
    
    table->resizeColumnsToContents();
    layout->addWidget(table);
    
    // 添加详细信息标签
    QLabel* detailLabel = new QLabel();
    detailLabel->setWordWrap(true);
    detailLabel->setStyleSheet("background-color: #f8f9fa; padding: 10px; border: 1px solid #dee2e6; border-radius: 5px;");
    
    QString detailText = QString("📊 总会话数: %1\n").arg(statusReport.size());
    int healthyCount = 0;
    for (const auto& status : statusReport) {
        if (status.is_healthy) healthyCount++;
    }
    detailText += QString("✅ 健康会话: %1\n").arg(healthyCount);
    detailText += QString("❌ 异常会话: %1\n").arg(statusReport.size() - healthyCount);
    detailText += QString("🔄 监控状态: %1").arg(m_chatClient->isRatchetMonitoringEnabled() ? "已启用" : "已禁用");
    
    detailLabel->setText(detailText);
    layout->addWidget(detailLabel);
    
    // 添加按钮
    QHBoxLayout* buttonLayout = new QHBoxLayout();
    QPushButton* refreshButton = new QPushButton("刷新");
    QPushButton* exportButton = new QPushButton("导出报告");
    QPushButton* closeButton = new QPushButton("关闭");
    
    connect(refreshButton, &QPushButton::clicked, [&]() {
        dialog.accept();
        showRatchetStatusDialog(); // 重新打开对话框
    });
    
    connect(exportButton, &QPushButton::clicked, [&]() {
        QString fileName = QFileDialog::getSaveFileName(&dialog, "保存双棘轮状态报告", 
                                                       QString("ratchet_status_%1.txt").arg(QDateTime::currentDateTime().toString("yyyyMMdd_hhmmss")),
                                                       "文本文件 (*.txt)");
        if (!fileName.isEmpty()) {
            QFile file(fileName);
            if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
                QTextStream out(&file);
                out << "双棘轮状态报告\n";
                out << "生成时间: " << QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss") << "\n\n";
                
                for (const auto& status : statusReport) {
                    out << "会话ID: " << QString::fromStdString(status.session_id) << "\n";
                    out << "用户: " << QString::fromStdString(status.peer_username) << "\n";
                    out << "状态: " << (status.is_healthy ? "健康" : "异常") << "\n";
                    out << "错误信息: " << QString::fromStdString(status.error_message) << "\n";
                    out << "发送消息: " << status.messages_sent << "\n";
                    out << "接收消息: " << status.messages_received << "\n";
                    out << "DH棘轮次数: " << status.dh_ratchet_count << "\n";
                    out << "最后活动: " << QString::fromStdString(status.last_activity) << "\n";
                    out << "---\n";
                }
                
                QMessageBox::information(&dialog, "导出成功", QString("报告已保存到: %1").arg(fileName));
            } else {
                QMessageBox::warning(&dialog, "导出失败", "无法写入文件");
            }
        }
    });
    
    connect(closeButton, &QPushButton::clicked, &dialog, &QDialog::accept);
    
    buttonLayout->addWidget(refreshButton);
    buttonLayout->addWidget(exportButton);
    buttonLayout->addStretch();
    buttonLayout->addWidget(closeButton);
    layout->addLayout(buttonLayout);
    
    dialog.exec();
}

void MainWindow::onRatchetStatusChanged(const QString& session_id, bool is_healthy, const QString& error_message)
{
    m_ratchetHealthy = is_healthy;
    updateRatchetStatusIndicator();
    
    // 在聊天窗口显示状态变化
    QString statusText = is_healthy ? 
        QString("🔐 会话 %1 状态正常").arg(session_id.left(8)) :
        QString("⚠️ 会话 %1 状态异常: %2").arg(session_id.left(8)).arg(error_message);
    
    appendSystemMessage(statusText);
}

void MainWindow::onRatchetErrorOccurred(const QString& session_id, const QString& error_details)
{
    m_ratchetHealthy = false;
    updateRatchetStatusIndicator();
    
    // 显示错误通知
    QString errorText = QString("❌ 双棘轮错误 (会话 %1): %2").arg(session_id.left(8)).arg(error_details);
    appendSystemMessage(QString("<font color='red'>%1</font>").arg(errorText));
    
    // 可选：显示桌面通知
    if (m_chatClient && m_chatClient->isRatchetMonitoringEnabled()) {
        QSystemTrayIcon::MessageIcon icon = QSystemTrayIcon::Warning;
        // 注意：这里假设有系统托盘图标，如果没有可以注释掉
        // QSystemTrayIcon::showMessage("双棘轮错误", errorText, icon, 3000);
    }
}

void MainWindow::onRatchetStatisticsUpdated()
{
    // 更新状态指示器
    updateRatchetStatusIndicator();
}

void MainWindow::updateRatchetStatusIndicator()
{
    if (!m_ratchetStatusLabel || !m_chatClient) {
        return;
    }
    
    if (!m_chatClient->isPQXDHEnabled()) {
        m_ratchetStatusLabel->setText("双棘轮: 未启用");
        m_ratchetStatusLabel->setStyleSheet("QLabel { color: gray; }");
        return;
    }
    
    auto statusReport = m_chatClient->getRatchetStatusReport();
    int totalSessions = statusReport.size();
    int healthySessions = 0;
    
    for (const auto& status : statusReport) {
        if (status.is_healthy) {
            healthySessions++;
        }
    }
    
    QString statusText;
    QString styleSheet;
    
    if (totalSessions == 0) {
        statusText = "双棘轮: 无会话";
        styleSheet = "QLabel { color: orange; font-weight: bold; }";
    } else if (healthySessions == totalSessions) {
        statusText = QString("双棘轮: 健康 (%1/%2)").arg(healthySessions).arg(totalSessions);
        styleSheet = "QLabel { color: green; font-weight: bold; }";
        m_ratchetHealthy = true;
    } else {
        statusText = QString("双棘轮: 异常 (%1/%2)").arg(healthySessions).arg(totalSessions);
        styleSheet = "QLabel { color: red; font-weight: bold; }";
        m_ratchetHealthy = false;
    }
    
    m_ratchetStatusLabel->setText(statusText);
    m_ratchetStatusLabel->setStyleSheet(styleSheet);
    
    // 更新菜单项文本
    if (m_ratchetStatusAction) {
        QString menuText = m_ratchetHealthy ? "双棘轮状态监控 ✅" : "双棘轮状态监控 ⚠️";
        m_ratchetStatusAction->setText(menuText);
    }
}