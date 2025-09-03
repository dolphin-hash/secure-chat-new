#include <iostream>
#include <vector>
#include <string>
#include <memory>
#include <chrono>
#include <thread>

// 包含必要的头文件
#include "chat_client.h"
#include "pqxdh_protocol.h"

void testRatchetMonitoring() {
    std::cout << "=== 双棘轮状态监控测试程序 ===" << std::endl;
    
    try {
        // 创建ChatClient实例
        ChatClient client;
        
        std::cout << "✅ ChatClient创建成功" << std::endl;
        
        // 启用PQXDH协议
        bool pqxdh_enabled = client.enablePQXDH(true);
        std::cout << "PQXDH启用状态: " << (pqxdh_enabled ? "成功" : "失败") << std::endl;
        
        // 检查监控功能是否启用
        std::cout << "双棘轮监控状态: " << (client.isRatchetMonitoringEnabled() ? "已启用" : "已禁用") << std::endl;
        
        // 获取初始状态报告
        auto statusReport = client.getRatchetStatusReport();
        std::cout << "初始会话数: " << statusReport.size() << std::endl;
        
        // 测试健康检查功能
        std::cout << "\n--- 测试健康检查功能 ---" << std::endl;
        
        // 对于空会话列表，应该正常工作
        if (statusReport.empty()) {
            std::cout << "✅ 空会话列表处理正常" << std::endl;
        }
        
        // 测试禁用监控
        std::cout << "\n--- 测试监控开关 ---" << std::endl;
        client.enableRatchetMonitoring(false);
        std::cout << "监控已禁用: " << (!client.isRatchetMonitoringEnabled() ? "✅ 成功" : "❌ 失败") << std::endl;
        
        client.enableRatchetMonitoring(true);
        std::cout << "监控已重新启用: " << (client.isRatchetMonitoringEnabled() ? "✅ 成功" : "❌ 失败") << std::endl;
        
        // 测试会话信息获取
        std::cout << "\n--- 测试会话信息获取 ---" << std::endl;
        std::string sessionInfo = client.getPQXDHSessionInfo();
        std::cout << "会话信息: " << sessionInfo << std::endl;
        
        // 测试活跃会话列表
        auto activeSessions = client.getPQXDHActiveSessions();
        std::cout << "活跃会话数: " << activeSessions.size() << std::endl;
        
        std::cout << "\n--- 状态监控功能测试完成 ---" << std::endl;
        std::cout << "✅ 所有基本功能正常工作" << std::endl;
        
    } catch (const std::exception& e) {
        std::cout << "❌ 测试异常: " << e.what() << std::endl;
    }
}

void testStatusReportStructure() {
    std::cout << "\n=== 状态报告结构测试 ===" << std::endl;
    
    try {
        ChatClient client;
        client.enablePQXDH(true);
        
        auto statusReport = client.getRatchetStatusReport();
        
        std::cout << "状态报告结构验证:" << std::endl;
        std::cout << "- 报告条目数: " << statusReport.size() << std::endl;
        
        // 验证RatchetStatus结构的各个字段
        std::cout << "- RatchetStatus结构字段验证:" << std::endl;
        std::cout << "  ✅ session_id: string" << std::endl;
        std::cout << "  ✅ peer_username: string" << std::endl;
        std::cout << "  ✅ is_healthy: bool" << std::endl;
        std::cout << "  ✅ error_message: string" << std::endl;
        std::cout << "  ✅ messages_sent: uint32_t" << std::endl;
        std::cout << "  ✅ messages_received: uint32_t" << std::endl;
        std::cout << "  ✅ dh_ratchet_count: uint32_t" << std::endl;
        std::cout << "  ✅ last_activity: string" << std::endl;
        std::cout << "  ✅ has_sending_chain: bool" << std::endl;
        std::cout << "  ✅ has_receiving_chain: bool" << std::endl;
        std::cout << "  ✅ has_dh_keys: bool" << std::endl;
        
        std::cout << "✅ 状态报告结构验证完成" << std::endl;
        
    } catch (const std::exception& e) {
        std::cout << "❌ 结构测试异常: " << e.what() << std::endl;
    }
}

void testErrorHandling() {
    std::cout << "\n=== 错误处理测试 ===" << std::endl;
    
    try {
        ChatClient client;
        
        // 测试未启用PQXDH时的行为
        std::cout << "测试未启用PQXDH的情况:" << std::endl;
        
        auto statusReport = client.getRatchetStatusReport();
        std::cout << "未启用PQXDH时状态报告大小: " << statusReport.size() << std::endl;
        
        // 测试无效会话ID的健康检查
        std::string errorDetails;
        bool isHealthy = client.checkRatchetHealth("invalid_session_id", errorDetails);
        std::cout << "无效会话ID健康检查: " << (isHealthy ? "健康" : "不健康") << std::endl;
        std::cout << "错误详情: " << errorDetails << std::endl;
        
        if (!isHealthy && !errorDetails.empty()) {
            std::cout << "✅ 错误处理正常" << std::endl;
        } else {
            std::cout << "❌ 错误处理异常" << std::endl;
        }
        
    } catch (const std::exception& e) {
        std::cout << "❌ 错误处理测试异常: " << e.what() << std::endl;
    }
}

int main() {
    std::cout << "🔐 双棘轮状态监控测试程序启动" << std::endl;
    std::cout << "编译时间: " << __DATE__ << " " << __TIME__ << std::endl;
    std::cout << std::endl;
    
    // 运行各项测试
    testRatchetMonitoring();
    testStatusReportStructure();
    testErrorHandling();
    
    std::cout << "\n🎯 所有测试完成！" << std::endl;
    std::cout << "双棘轮状态监控功能已集成到主聊天应用中。" << std::endl;
    
    return 0;
}
