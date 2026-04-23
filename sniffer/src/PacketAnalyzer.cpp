#include "PacketAnalyzer.hpp"
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <cstring>

int PacketAnalyzer::findIPHeaderOffset(const u_char* packet) {
    if (packet[14] == 0x45)      return 14; // Ethernet
    else if (packet[16] == 0x45) return 16; // SLL (any)
    else if (packet[20] == 0x45) return 20; // SLL2 (any в новом Docker)
    return -1;
}

void PacketAnalyzer::extractPorts(int protocol, const u_char* packet, int offset, 
                                 int ipHeaderLen, int& srcPort, int& dstPort) {
    if (protocol == IPPROTO_TCP) {
        struct tcphdr* tcp = (struct tcphdr*)(packet + offset + ipHeaderLen);
        srcPort = ntohs(tcp->source);
        dstPort = ntohs(tcp->dest);
    } else if (protocol == IPPROTO_UDP) {
        struct udphdr* udp = (struct udphdr*)(packet + offset + ipHeaderLen);
        srcPort = ntohs(udp->source);
        dstPort = ntohs(udp->dest);
    }
}

void PacketAnalyzer::updatePortStatistics(const std::string& srcIp, const std::string& dstIp, 
                                         int srcPort, int dstPort, 
                                         const std::string& protoSuffix, int packetSize) {
    if (dstPort > 0 && dstPort < MAX_WELL_KNOWN_PORT) {
        std::string portKey = std::to_string(dstPort) + protoSuffix;
        stats.updatePortStats(dstIp, portKey, packetSize);
    }
    
    if (srcPort > 0 && srcPort < MAX_WELL_KNOWN_PORT) {
        std::string portKey = std::to_string(srcPort) + protoSuffix;
        stats.updatePortStats(srcIp, portKey, packetSize);
    }
}

PacketAnalyzer::PacketAnalyzer(StatisticsManager& statsManager) 
    : stats(statsManager), packetCounter(0) {}

void PacketAnalyzer::analyzePacket(const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    int offset = findIPHeaderOffset(packet);
    if (offset == -1) return;

    struct iphdr* ip = (struct iphdr*)(packet + offset);
    
    char srcIp[INET_ADDRSTRLEN];
    char dstIp[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip->saddr), srcIp, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip->daddr), dstIp, INET_ADDRSTRLEN);

    int protocol = ip->protocol;
    int packetSize = ntohs(ip->tot_len);

    stats.updateProtocolStats(protocol, packetSize);
    stats.updateIpStats(srcIp, dstIp, packetSize);

    int srcPort = 0, dstPort = 0;
    if (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) {
        int ipHeaderLen = ip->ihl * 4;
        extractPorts(protocol, packet, offset, ipHeaderLen, srcPort, dstPort);
        
        std::string protoSuffix = (protocol == IPPROTO_TCP) ? "_TCP" : "_UDP";
        updatePortStatistics(srcIp, dstIp, srcPort, dstPort, protoSuffix, packetSize);
    }

    packetCounter++;
    if (packetCounter % 5 == 0) {
        stats.saveToFile();
    }
}