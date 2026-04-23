#ifndef PACKET_ANALYZER_HPP
#define PACKET_ANALYZER_HPP

#include <pcap.h>
#include "StatisticsManager.hpp"

class PacketAnalyzer {
private:
    StatisticsManager& stats;
    int packetCounter;
    static const int MAX_WELL_KNOWN_PORT = 10240;

    int findIPHeaderOffset(const u_char* packet);
    void extractPorts(int protocol, const u_char* packet, int offset, 
                     int ipHeaderLen, int& srcPort, int& dstPort);
    void updatePortStatistics(const std::string& srcIp, const std::string& dstIp, 
                             int srcPort, int dstPort, const std::string& protoSuffix, 
                             int packetSize);

public:
    explicit PacketAnalyzer(StatisticsManager& statsManager);
    void analyzePacket(const struct pcap_pkthdr* pkthdr, const u_char* packet);
};

#endif