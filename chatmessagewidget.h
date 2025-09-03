#ifndef CHATMESSAGEWIDGET_H
#define CHATMESSAGEWIDGET_H

#include <QtWidgets/QWidget>
#include <QtCore/QString>

class QLabel;

class ChatMessageWidget : public QWidget
{
    Q_OBJECT

public:
    explicit ChatMessageWidget(const QString &sender, const QString &message, bool isMyMessage, QWidget *parent = nullptr);
    void setStatus(const QString &status);

private:
    QLabel *m_senderLabel;
    QLabel *m_messageLabel;
    QLabel *m_statusLabel;
};

#endif // CHATMESSAGEWIDGET_H

