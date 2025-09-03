#include "mainwindow.h"
#include <QtWidgets/QApplication>
#include "crypto.h"
#include "security_audit_logger.h"
#include "performance_optimizer.h"
#include <QtCore/QDir>
#include <QtCore/QStandardPaths>
#include <memory>

int main(int argc, char *argv[])
{
    QApplication a(argc, argv);

    // 1. 全局初始化OpenSSL
    InitializeOpenSSL();

    // 2. 初始化安全审计日志系统
    QString configPath = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QDir().mkpath(configPath);
    
    // 创建复合日志器 - 同时输出到文件和内存
    auto composite_logger = std::make_unique<CompositeSecurityAuditLogger>();
    
    // 添加文件日志器
    auto file_logger = std::make_unique<FileSecurityAuditLogger>((configPath + "/security_audit.log").toStdString());
    file_logger->SetLogLevel(SecurityLevel::INFO);
    composite_logger->AddLogger(std::move(file_logger));
    
    // 添加内存日志器（用于UI显示）
    auto memory_logger = std::make_unique<MemorySecurityAuditLogger>(1000);
    memory_logger->SetLogLevel(SecurityLevel::WARNING);
    composite_logger->AddLogger(std::move(memory_logger));
    
    // 初始化全局安全审计
    SecurityAudit::Initialize(std::move(composite_logger));
    
    // 3. 初始化性能优化器
    auto performance_optimizer = std::make_unique<PerformanceOptimizer>();
    QString dbPath = configPath + "/securechat.db";
    performance_optimizer->initialize(dbPath);
    
    // 应用高性能配置
    performance_optimizer->applyOptimizationProfile("high");
    
    // 记录应用启动
    SecurityAudit::LogLogin("system", "127.0.0.1", true, "应用启动");
    
    MainWindow w;
    // 将性能优化器传递给主窗口
    w.setPerformanceOptimizer(performance_optimizer.get());
    w.show();

    int result = a.exec();

    // 记录应用关闭
    SecurityAudit::LogLogin("system", "127.0.0.1", false, "应用关闭");
    
    // 性能优化器清理
    performance_optimizer->cleanup();
    
    // 全局清理
    SecurityAudit::Shutdown();
    CleanupOpenSSL();

    return result;
}
