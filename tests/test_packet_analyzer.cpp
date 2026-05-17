#include <gtest/gtest.h>
#include "PacketAnalyzer.hpp"
#include "StatisticsManager.hpp"

class PacketAnalyzerTest : public ::testing::Test {
protected:
    void SetUp() override {
        stats = new StatisticsManager("/tmp/test_stats.txt");
        analyzer = new PacketAnalyzer(*stats);
    }
    
    void TearDown() override {
        delete analyzer;
        delete stats;
    }
    
    StatisticsManager* stats;
    PacketAnalyzer* analyzer;
};

// Анализ Ethernet пакета с IP заголовком
TEST_F(PacketAnalyzerTest, AnalyzeEthernetPacket) {
    u_char packet[100] = {0};
    packet[14] = 0x45;
    
    struct pcap_pkthdr header;
    header.caplen = 100;
    header.len = 100;
    
    EXPECT_NO_THROW(analyzer->analyzePacket(&header, packet));
}

// Анализ SLL пакета
TEST_F(PacketAnalyzerTest, AnalyzeSLLPacket) {
    u_char packet[100] = {0};
    packet[16] = 0x45;
    
    struct pcap_pkthdr header;
    header.caplen = 100;
    header.len = 100;
    
    EXPECT_NO_THROW(analyzer->analyzePacket(&header, packet));
}

// Анализ некорректного пакета
TEST_F(PacketAnalyzerTest, AnalyzeInvalidPacket) {
    u_char packet[30] = {0};
    
    struct pcap_pkthdr header;
    header.caplen = 30;
    header.len = 30;
    
    EXPECT_NO_THROW(analyzer->analyzePacket(&header, packet));
}

// Поиск IP заголовка в различных типах пакетов
TEST_F(PacketAnalyzerTest, FindIPHeaderOffset) {
    u_char ethPacket[100] = {0};
    ethPacket[14] = 0x45;
    
    u_char sllPacket[100] = {0};
    sllPacket[16] = 0x45;
    
    struct pcap_pkthdr header;
    header.caplen = 100;
    header.len = 100;
    
    EXPECT_NO_THROW(analyzer->analyzePacket(&header, ethPacket));
    EXPECT_NO_THROW(analyzer->analyzePacket(&header, sllPacket));
}

// Обработка пустого пакета
TEST_F(PacketAnalyzerTest, AnalyzeEmptyPacket) {
    u_char packet[1] = {0};
    struct pcap_pkthdr header;
    header.caplen = 1;
    header.len = 1;
    
    EXPECT_NO_THROW(analyzer->analyzePacket(&header, packet));
}