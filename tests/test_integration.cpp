#include <gtest/gtest.h>
#include "StatisticsManager.hpp"
#include "PacketAnalyzer.hpp"
#include <vector>

class IntegrationTest : public ::testing::Test {
protected:
    void SetUp() override {
        stats = new StatisticsManager("/front/statistics.txt");
    }
    
    void TearDown() override {
        delete stats;
    }
    
    StatisticsManager* stats;
};

// Обработка последовательности пакетов
TEST_F(IntegrationTest, PacketSequence) {
    PacketAnalyzer analyzer(*stats);

    for (int i = 0; i < 100; i++) {
        u_char packet[60] = {0};
        packet[14] = 0x45;
        
        struct pcap_pkthdr header;
        header.caplen = 60;
        header.len = 60;
        
        analyzer.analyzePacket(&header, packet);
    }
    
    stats->saveToFile();
    std::string json = stats->getStatsJSON();
    
    EXPECT_NE(json.find("total_packets"), std::string::npos);
}

// Сохранение и восстановление статистики
TEST_F(IntegrationTest, SaveAndLoadStats) {
    stats->updateProtocolStats(6, 1000);
    stats->updateProtocolStats(17, 500);
    stats->updateIpStats("10.0.0.1", "10.0.0.2", 100);
    stats->saveToFile();
    
    std::ifstream file("/front/statistics.txt");
    std::string content;
    std::string line;
    while (std::getline(file, line)) {
        content += line + "\n";
    }
    file.close();
    
    std::cout << "=== Full file content ===" << std::endl;
    std::cout << content << std::endl;
    
    bool hasIp = content.find("10.0.0.1") != std::string::npos;
    bool hasTcp = content.find("TCP") != std::string::npos;
    bool hasUdp = content.find("UDP") != std::string::npos;
    
    std::cout << "Has 10.0.0.1: " << hasIp << std::endl;
    std::cout << "Has TCP: " << hasTcp << std::endl;
    std::cout << "Has UDP: " << hasUdp << std::endl;
    
    EXPECT_TRUE(hasIp) << "IP 10.0.0.1 not found";
    EXPECT_TRUE(hasTcp) << "TCP not found";
    EXPECT_TRUE(hasUdp) << "UDP not found";
}

// Нагрузочное тестирование
TEST_F(IntegrationTest, HighLoadTest) {
    PacketAnalyzer analyzer(*stats);
    
    for (int i = 0; i < 10000; i++) {
        u_char packet[1500] = {0};
        packet[14] = 0x45;
        
        struct pcap_pkthdr header;
        header.caplen = 1500;
        header.len = 1500;
        
        analyzer.analyzePacket(&header, packet);
        
        if (i % 1000 == 0) {
            stats->saveToFile();
        }
    }
    
    std::string json = stats->getStatsJSON();
    EXPECT_NE(json.find("total_packets"), std::string::npos);
}

// Различные протоколы
TEST_F(IntegrationTest, MultipleProtocols) {
    stats->updateProtocolStats(6, 100);   // TCP
    stats->updateProtocolStats(6, 200);   // TCP
    stats->updateProtocolStats(17, 50);   // UDP
    stats->updateProtocolStats(1, 30);    // ICMP
    
    stats->saveToFile();
    
    std::string json = stats->getStatsJSON();
    std::cout << "JSON with protocols:\n" << json << std::endl;

    EXPECT_NE(json.find("TCP"), std::string::npos) << "TCP not found";
    EXPECT_NE(json.find("UDP"), std::string::npos) << "UDP not found";
    EXPECT_NE(json.find("ICMP"), std::string::npos) << "ICMP not found";
    
    EXPECT_NE(json.find("packets"), std::string::npos) << "No packets field";
    
    EXPECT_NE(json.find("\"total_packets\": 4"), std::string::npos) 
        << "Total packets should be 4";
}

// Различные IP адреса
TEST_F(IntegrationTest, MultipleIPs) {
    PacketAnalyzer analyzer(*stats);
    
    std::vector<std::pair<std::string, std::string>> ips = {
        {"10.0.0.1", "10.0.0.2"},
        {"192.168.1.1", "192.168.1.2"},
        {"172.16.0.1", "172.16.0.2"},
        {"8.8.8.8", "8.8.4.4"},
        {"1.1.1.1", "1.0.0.1"}
    };
    
    for (const auto& [src, dst] : ips) {
        stats->updateIpStats(src, dst, 100);
    }
    
    std::string json = stats->getStatsJSON();
    
    for (const auto& [src, dst] : ips) {
        EXPECT_NE(json.find(src), std::string::npos);
        EXPECT_NE(json.find(dst), std::string::npos);
    }
}