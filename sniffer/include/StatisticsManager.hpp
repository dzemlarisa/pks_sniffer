#ifndef STATISTICS_MANAGER_HPP
#define STATISTICS_MANAGER_HPP

#include <map>
#include <string>
#include <ctime>
#include <fstream>
#include <algorithm>
#include <vector>
#include <iostream>
#include "json.hpp"

using json = nlohmann::json;

struct PortStats {
    long packets = 0;
    long bytes = 0;
};

class StatisticsManager {
private:
    time_t startTime;
    std::map<int, long> protocolPackets;
    std::map<int, long> protocolBytes;
    std::map<std::string, long> ipPackets;
    std::map<std::string, long> ipBytes;
    std::map<std::string, std::map<std::string, PortStats>> ipPortDetails;
    std::string outputFile;

public:
    StatisticsManager(const std::string& outFile = "/front/statistics.txt");
    
    std::string getProtocolName(int protocol);
    void updateProtocolStats(int protocol, int packetSize);
    void updateIpStats(const std::string& srcIp, const std::string& dstIp, int packetSize);
    void updatePortStats(const std::string& ip, const std::string& portKey, int packetSize);
    void updatePortStatsWithPorts(const std::string& srcIp, const std::string& dstIp, 
                                 int srcPort, int dstPort, int protocol, int packetSize);
    std::string getStatsJSON();
    void saveToFile();
    time_t getStartTime() const;
};

#endif