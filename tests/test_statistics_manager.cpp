#include <gtest/gtest.h>
#include "StatisticsManager.hpp"
#include <fstream>
#include <cstdio>

class StatisticsManagerTest : public ::testing::Test {
protected:
    void SetUp() override {
        testFile = "/front/statistics.txt";
        std::cout << "=== Test Setup ===" << std::endl;
        std::cout << "Test file path: " << testFile << std::endl;
        
        stats = new StatisticsManager(testFile);
        
        std::string dir = testFile.substr(0, testFile.find_last_of('/'));
        std::cout << "Target directory: " << dir << std::endl;
        
    }
    
    void TearDown() override {
        delete stats;
    }
    
    StatisticsManager* stats;
    std::string testFile;
};

// Обновление протокольной статистики
TEST_F(StatisticsManagerTest, UpdateProtocolStats) {
    stats->updateProtocolStats(6, 100);  // TCP
    stats->updateProtocolStats(6, 200);  // TCP
    stats->updateProtocolStats(17, 50);  // UDP
    
    std::string json = stats->getStatsJSON();
    
    EXPECT_NE(json.find("TCP"), std::string::npos);
    EXPECT_NE(json.find("UDP"), std::string::npos);
}

// Обновление IP-статистики
TEST_F(StatisticsManagerTest, UpdateIpStats) {
    stats->updateIpStats("192.168.1.1", "192.168.1.2", 150);
    stats->updateIpStats("192.168.1.1", "192.168.1.3", 200);

    stats->saveToFile();

    std::string json = stats->getStatsJSON();
    
    EXPECT_NE(json.find("192.168.1.1"), std::string::npos);
    EXPECT_NE(json.find("192.168.1.2"), std::string::npos);
}

// Обновление портовой статистики
TEST_F(StatisticsManagerTest, DirectPortStats) {
    stats->updatePortStats("172.19.0.20", "80", 100);
    stats->updatePortStats("172.19.0.30", "443", 150);

    stats->saveToFile();

    std::string json = stats->getStatsJSON();
    
    EXPECT_NE(json.find("80"), std::string::npos);
    EXPECT_NE(json.find("443"), std::string::npos);
}


// Тест 3: Обновление портовой статистики (с заданием портов)
TEST_F(StatisticsManagerTest, UpdatePortStats) {
    stats->updatePortStatsWithPorts("172.19.0.20", "172.19.0.30", 80, 443, 6, 100);
    stats->updatePortStatsWithPorts("172.19.0.20", "172.19.0.30", 80, 443, 6, 150);
    
    stats->saveToFile();
    
    std::string json = stats->getStatsJSON();

    bool hasIp1 = json.find("172.19.0.20") != std::string::npos;
    bool hasIp2 = json.find("172.19.0.30") != std::string::npos;
    
    std::cout << "Has 192.168.1.1: " << hasIp1 << std::endl;
    std::cout << "Has 192.168.1.2: " << hasIp2 << std::endl;
    
    bool has80 = json.find("80") != std::string::npos;
    bool has443 = json.find("443") != std::string::npos;
    
    std::cout << "Has port 80: " << has80 << std::endl;
    std::cout << "Has port 443: " << has443 << std::endl;

    bool has80TCP = json.find("80") != std::string::npos;
    bool has443TCP = json.find("443") != std::string::npos;
    
    std::cout << "Has 80_TCP: " << has80TCP << std::endl;
    std::cout << "Has 443_TCP: " << has443TCP << std::endl;
    
    EXPECT_TRUE(hasIp1 || hasIp2) << "No IP addresses found";
    EXPECT_TRUE(has80 || has443) << "No ports found";
}

// Сохранение в файл
TEST_F(StatisticsManagerTest, SaveToFile) {
    stats->updateProtocolStats(6, 100);
    stats->saveToFile();
    
    std::ifstream file(testFile);
    std::string content;
    std::getline(file, content);
    
    EXPECT_TRUE(file.good());
    EXPECT_FALSE(content.empty());
}

// Получение имени протокола
TEST_F(StatisticsManagerTest, GetProtocolName) {
    EXPECT_EQ(stats->getProtocolName(1), "ICMP");
    EXPECT_EQ(stats->getProtocolName(6), "TCP");
    EXPECT_EQ(stats->getProtocolName(17), "UDP");
    EXPECT_EQ(stats->getProtocolName(255), "OTHER");
}