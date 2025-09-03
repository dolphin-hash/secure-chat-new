// test_dh_sync.cpp - 专门测试DH棘轮同步的最小化测试程序
#include "pqxdh_protocol.h"
#include <iostream>
#include <cassert>
#include <string>
#include <vector>
#include <windows.h>

using namespace PQXDH;

void SetupConsole() {
#ifdef _WIN32
    try {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
    } catch (...) {
        // 忽略控制台设置错误
    }
#endif
}

bool TestDHRatchetSync() {
    std::cout << "=== DH棘轮同步测试 ===" << std::endl;
    
    try {
        PQXDHManager alice, bob;
        
        // 初始化
        if (!alice.Initialize() || !bob.Initialize()) {
            std::cout << "❌ 管理器初始化失败" << std::endl;
            return false;
        }
        
        // 生成密钥
        alice.GenerateIdentityKeys();
        alice.GeneratePreKeys(5);
        bob.GenerateIdentityKeys();
        bob.GeneratePreKeys(5);
        
        // 交换公钥包
        PublicKeyBundle alice_bundle, bob_bundle;
        alice.GetPublicKeyBundle(alice_bundle);
        bob.GetPublicKeyBundle(bob_bundle);
        
        alice.SetPeerPublicKeyBundle("Bob", bob_bundle);
        bob.SetPeerPublicKeyBundle("Alice", alice_bundle);
        
        // 建立会话
        std::string alice_session_id, bob_session_id;
        std::vector<unsigned char> init_message;
        
        if (!alice.InitiateSession("Bob", bob_bundle, alice_session_id, init_message)) {
            std::cout << "❌ Alice会话发起失败" << std::endl;
            return false;
        }
        
        if (!bob.ProcessSessionInit("Alice", init_message, bob_session_id)) {
            std::cout << "❌ Bob会话处理失败" << std::endl;
            return false;
        }
        
        std::cout << "✅ PQXDH握手成功" << std::endl;
        
        // 测试第一条消息（Bob -> Alice）
        // 这条消息应该让Alice首次设置Bob的DH公钥
        std::cout << "\n--- 测试Bob的第一条消息 ---" << std::endl;
        {
            std::string message = "Bob的第一条消息";
            std::vector<unsigned char> plaintext(message.begin(), message.end());
            std::vector<unsigned char> encrypted, decrypted;
            
            // Bob加密
            if (!bob.EncryptMessage(bob_session_id, plaintext, encrypted)) {
                std::cout << "❌ Bob加密失败: " << bob.GetLastError() << std::endl;
                return false;
            }
            
            // Alice解密
            if (!alice.DecryptMessage(alice_session_id, encrypted, decrypted)) {
                std::cout << "❌ Alice解密失败: " << alice.GetLastError() << std::endl;
                return false;
            }
            
            std::string decrypted_text(decrypted.begin(), decrypted.end());
            if (decrypted_text != message) {
                std::cout << "❌ 消息内容不匹配" << std::endl;
                return false;
            }
            
            std::cout << "✅ Bob的第一条消息成功" << std::endl;
        }
        
        // 测试Alice回复（Alice -> Bob）
        std::cout << "\n--- 测试Alice的回复消息 ---" << std::endl;
        {
            std::string message = "Alice的回复消息";
            std::vector<unsigned char> plaintext(message.begin(), message.end());
            std::vector<unsigned char> encrypted, decrypted;
            
            // Alice加密
            if (!alice.EncryptMessage(alice_session_id, plaintext, encrypted)) {
                std::cout << "❌ Alice加密失败: " << alice.GetLastError() << std::endl;
                return false;
            }
            
            // Bob解密
            if (!bob.DecryptMessage(bob_session_id, encrypted, decrypted)) {
                std::cout << "❌ Bob解密失败: " << bob.GetLastError() << std::endl;
                return false;
            }
            
            std::string decrypted_text(decrypted.begin(), decrypted.end());
            if (decrypted_text != message) {
                std::cout << "❌ 消息内容不匹配" << std::endl;
                return false;
            }
            
            std::cout << "✅ Alice的回复消息成功" << std::endl;
        }
        
        // 测试连续消息交换
        std::cout << "\n--- 测试连续消息交换 ---" << std::endl;
        for (int i = 0; i < 5; ++i) {
            // Bob -> Alice
            {
                std::string message = "Bob消息 #" + std::to_string(i);
                std::vector<unsigned char> plaintext(message.begin(), message.end());
                std::vector<unsigned char> encrypted, decrypted;
                
                if (!bob.EncryptMessage(bob_session_id, plaintext, encrypted)) {
                    std::cout << "❌ Bob消息 " << i << " 加密失败" << std::endl;
                    return false;
                }
                
                if (!alice.DecryptMessage(alice_session_id, encrypted, decrypted)) {
                    std::cout << "❌ Bob消息 " << i << " 解密失败" << std::endl;
                    return false;
                }
                
                std::string decrypted_text(decrypted.begin(), decrypted.end());
                if (decrypted_text != message) {
                    std::cout << "❌ Bob消息 " << i << " 内容不匹配" << std::endl;
                    return false;
                }
            }
            
            // Alice -> Bob
            {
                std::string message = "Alice消息 #" + std::to_string(i);
                std::vector<unsigned char> plaintext(message.begin(), message.end());
                std::vector<unsigned char> encrypted, decrypted;
                
                if (!alice.EncryptMessage(alice_session_id, plaintext, encrypted)) {
                    std::cout << "❌ Alice消息 " << i << " 加密失败" << std::endl;
                    return false;
                }
                
                if (!bob.DecryptMessage(bob_session_id, encrypted, decrypted)) {
                    std::cout << "❌ Alice消息 " << i << " 解密失败" << std::endl;
                    return false;
                }
                
                std::string decrypted_text(decrypted.begin(), decrypted.end());
                if (decrypted_text != message) {
                    std::cout << "❌ Alice消息 " << i << " 内容不匹配" << std::endl;
                    return false;
                }
            }
            
            if (i % 2 == 0) {
                std::cout << "✅ 消息对 " << i << " 处理成功" << std::endl;
            }
        }
        
        // 显示会话统计
        std::cout << "\n--- 会话统计 ---" << std::endl;
        auto alice_stats = alice.GetSessionStats(alice_session_id);
        auto bob_stats = bob.GetSessionStats(bob_session_id);
        
        std::cout << "Alice: 发送=" << alice_stats.total_messages_sent 
                  << ", 接收=" << alice_stats.total_messages_received 
                  << ", DH棘轮=" << alice_stats.dh_ratchet_count << std::endl;
        std::cout << "Bob: 发送=" << bob_stats.total_messages_sent 
                  << ", 接收=" << bob_stats.total_messages_received 
                  << ", DH棘轮=" << bob_stats.dh_ratchet_count << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cout << "❌ 测试异常: " << e.what() << std::endl;
        return false;
    }
}

int main() {
    try {
        std::cout << "DH Ratchet Sync Test Program" << std::endl;
        std::cout << "================================" << std::endl;
        
        SetupConsole();
        
        bool test_passed = TestDHRatchetSync();
        
        std::cout << "\n================================" << std::endl;
        if (test_passed) {
            std::cout << "✅ DH棘轮同步测试通过!" << std::endl;
            std::cout << "\n验证的功能:" << std::endl;
            std::cout << "- 首次DH公钥设置" << std::endl;
            std::cout << "- 双向消息加密/解密" << std::endl;
            std::cout << "- 连续消息处理" << std::endl;
            std::cout << "- DH棘轮状态同步" << std::endl;
        } else {
            std::cout << "❌ 测试失败，请检查输出" << std::endl;
        }
        
        return test_passed ? 0 : 1;
        
    } catch (const std::exception& e) {
        std::cerr << "程序异常: " << e.what() << std::endl;
        return 1;
    } catch (...) {
        std::cerr << "未知异常" << std::endl;
        return 1;
    }
}
