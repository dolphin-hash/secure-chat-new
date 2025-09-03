#include "chatmessagewidget.h"
#include <QtWidgets/QLabel>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QHBoxLayout>
#include <QtCore/QFileInfo>
#include <QtGui/QPixmap>

ChatMessageWidget::ChatMessageWidget(const QString &sender, const QString &message, bool isMyMessage, QWidget *parent)
    : QWidget(parent)
{
    // 内部布局，用于放置消息内容
    QVBoxLayout *bubbleLayout = new QVBoxLayout();
    bubbleLayout->setContentsMargins(8, 8, 8, 8); // 内边距

    m_senderLabel = new QLabel(sender, this);
    m_statusLabel = new QLabel(this);
    m_messageLabel = new QLabel(this);

    // 设置固定颜色，避免受主题影响
    m_senderLabel->setStyleSheet("color: #005500; font-weight: bold;");
    m_statusLabel->setStyleSheet("color: gray;");
    m_messageLabel->setStyleSheet("color: black;");


    QFileInfo fileInfo(message);
    if (fileInfo.exists() && (fileInfo.suffix().toLower() == "jpg" || fileInfo.suffix().toLower() == "png" || fileInfo.suffix().toLower() == "gif")) {
        QPixmap pixmap(message);
        m_messageLabel->setPixmap(pixmap.scaledToWidth(200, Qt::SmoothTransformation));
    } else {
        m_messageLabel->setText(message);
        m_messageLabel->setWordWrap(true);
    }
    
    QHBoxLayout* topLayout = new QHBoxLayout();
    topLayout->addWidget(m_senderLabel);
    topLayout->addStretch();
    topLayout->addWidget(m_statusLabel);

    bubbleLayout->addLayout(topLayout);
    bubbleLayout->addWidget(m_messageLabel);

    // 创建一个“气泡”控件来承载内容
    QWidget *bubbleWidget = new QWidget(this);
    bubbleWidget->setLayout(bubbleLayout);
    if (isMyMessage) {
        bubbleWidget->setStyleSheet("background-color: #dcf8c6; border-radius: 8px;");
    } else {
        bubbleWidget->setStyleSheet("background-color: #ffffff; border-radius: 8px;");
    }

    // 主布局，用于左右对齐气泡
    QHBoxLayout *mainLayout = new QHBoxLayout(this);
    mainLayout->setContentsMargins(5, 5, 5, 5);
    if (isMyMessage) {
        mainLayout->addStretch();
        mainLayout->addWidget(bubbleWidget);
    } else {
        mainLayout->addWidget(bubbleWidget);
        mainLayout->addStretch();
    }
    
    setLayout(mainLayout);
}

void ChatMessageWidget::setStatus(const QString &status)
{
    m_statusLabel->setText(QString("(%1)").arg(status));
}
