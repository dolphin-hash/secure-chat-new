/********************************************************************************
** Form generated from reading UI file 'mainwindow.ui'
**
** Created by: Qt User Interface Compiler version 6.9.0
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_MAINWINDOW_H
#define UI_MAINWINDOW_H

#include <QtCore/QVariant>
#include <QtWidgets/QApplication>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QListWidget>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QSpacerItem>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_MainWindow
{
public:
    QWidget *centralwidget;
    QHBoxLayout *horizontalLayout_2;
    QListWidget *userListWidget;
    QTabWidget *chatTabWidget;
    QWidget *groupChatTab;
    QVBoxLayout *groupChatLayout;
    QListWidget *chatDisplay;
    QLineEdit *messageInput;
    QHBoxLayout *horizontalLayout;
    QSpacerItem *horizontalSpacer;
    QPushButton *fileButton;
    QPushButton *sendButton;
    QStatusBar *statusbar;

    void setupUi(QMainWindow *MainWindow)
    {
        if (MainWindow->objectName().isEmpty())
            MainWindow->setObjectName("MainWindow");
        MainWindow->resize(800, 600);
        centralwidget = new QWidget(MainWindow);
        centralwidget->setObjectName("centralwidget");
        horizontalLayout_2 = new QHBoxLayout(centralwidget);
        horizontalLayout_2->setObjectName("horizontalLayout_2");
        userListWidget = new QListWidget(centralwidget);
        userListWidget->setObjectName("userListWidget");

        horizontalLayout_2->addWidget(userListWidget);

        chatTabWidget = new QTabWidget(centralwidget);
        chatTabWidget->setObjectName("chatTabWidget");
        chatTabWidget->setTabsClosable(true);
        chatTabWidget->setMovable(true);
        groupChatTab = new QWidget();
        groupChatTab->setObjectName("groupChatTab");
        groupChatLayout = new QVBoxLayout(groupChatTab);
        groupChatLayout->setObjectName("groupChatLayout");
        chatDisplay = new QListWidget(groupChatTab);
        chatDisplay->setObjectName("chatDisplay");

        groupChatLayout->addWidget(chatDisplay);

        messageInput = new QLineEdit(groupChatTab);
        messageInput->setObjectName("messageInput");

        groupChatLayout->addWidget(messageInput);

        horizontalLayout = new QHBoxLayout();
        horizontalLayout->setObjectName("horizontalLayout");
        horizontalSpacer = new QSpacerItem(40, 20, QSizePolicy::Policy::Expanding, QSizePolicy::Policy::Minimum);

        horizontalLayout->addItem(horizontalSpacer);

        fileButton = new QPushButton(groupChatTab);
        fileButton->setObjectName("fileButton");

        horizontalLayout->addWidget(fileButton);

        sendButton = new QPushButton(groupChatTab);
        sendButton->setObjectName("sendButton");

        horizontalLayout->addWidget(sendButton);


        groupChatLayout->addLayout(horizontalLayout);

        chatTabWidget->addTab(groupChatTab, QString());

        horizontalLayout_2->addWidget(chatTabWidget);

        horizontalLayout_2->setStretch(0, 1);
        horizontalLayout_2->setStretch(1, 4);
        MainWindow->setCentralWidget(centralwidget);
        statusbar = new QStatusBar(MainWindow);
        statusbar->setObjectName("statusbar");
        MainWindow->setStatusBar(statusbar);

        retranslateUi(MainWindow);

        QMetaObject::connectSlotsByName(MainWindow);
    } // setupUi

    void retranslateUi(QMainWindow *MainWindow)
    {
        MainWindow->setWindowTitle(QCoreApplication::translate("MainWindow", "MainWindow", nullptr));
#if QT_CONFIG(tooltip)
        userListWidget->setToolTip(QCoreApplication::translate("MainWindow", "\345\217\214\345\207\273\347\224\250\346\210\267\345\220\215\345\274\200\345\247\213\347\247\201\350\201\212", nullptr));
#endif // QT_CONFIG(tooltip)
        fileButton->setText(QCoreApplication::translate("MainWindow", "\346\226\207\344\273\266", nullptr));
        sendButton->setText(QCoreApplication::translate("MainWindow", "\345\217\221\351\200\201", nullptr));
        chatTabWidget->setTabText(chatTabWidget->indexOf(groupChatTab), QCoreApplication::translate("MainWindow", "\347\276\244\350\201\212", nullptr));
    } // retranslateUi

};

namespace Ui {
    class MainWindow: public Ui_MainWindow {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_MAINWINDOW_H
