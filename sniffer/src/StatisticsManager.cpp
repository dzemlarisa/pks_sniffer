#include "StatisticsManager.hpp"

StatisticsManager::StatisticsManager(const std::string& outFile) : startTime(time(nullptr)), outputFile(outFile) {
}

std::string StatisticsManager::getProtocolName(int protocol) {
    switch(protocol) {
        case 1: return "ICMP";
        case 6: return "TCP";
        case 17: return "UDP";
        default: return "OTHER";
    }
}

void StatisticsManager::updateProtocolStats(int protocol, int packetSize) {
    protocolPackets[protocol]++;
    protocolBytes[protocol] += packetSize;
}

void StatisticsManager::updateIpStats(const std::string& srcIp, const std::string& dstIp, int packetSize) {
    ipPackets[srcIp]++;
    ipBytes[srcIp] += packetSize;
    ipPackets[dstIp]++;
    ipBytes[dstIp] += packetSize;
}

void StatisticsManager::updatePortStats(const std::string& ip, const std::string& portKey, int packetSize) {
    ipPortDetails[ip][portKey].packets++;
    ipPortDetails[ip][portKey].bytes += packetSize;

    ipPackets[ip]++;
    ipBytes[ip] += packetSize;

}

void StatisticsManager::updatePortStatsWithPorts(const std::string& srcIp, const std::string& dstIp, 
                                                 int srcPort, int dstPort, int protocol, int packetSize) {
    std::string protoSuffix = (protocol == 6) ? "_TCP" : (protocol == 17) ? "_UDP" : "";
    
    if (srcPort > 0 && srcPort < 10240) {
        updatePortStats(srcIp, std::to_string(srcPort) + protoSuffix, packetSize);
    }
    if (dstPort > 0 && dstPort < 10240) {
        updatePortStats(dstIp, std::to_string(dstPort) + protoSuffix, packetSize);
    }
}

std::string StatisticsManager::getStatsJSON() {
    json root;
    long totalP = 0, totalB = 0;
    
    root["timestamp"] = time(nullptr);
    root["start_time"] = startTime;
    
    std::map<std::string, long> packetsByName;
    std::map<std::string, long> bytesByName;
    
    for (auto const& p : protocolPackets) {
        std::string name = getProtocolName(p.first);
        packetsByName[name] += p.second;
        bytesByName[name] += protocolBytes[p.first];
        totalP += p.second;
        totalB += protocolBytes[p.first];
    }
    
    root["total_packets"] = totalP;
    root["total_bytes"] = totalB;
    
    root["protocols"] = json::object();
    for (auto const& p : packetsByName) {
        root["protocols"][p.first] = {
            {"packets", p.second},
            {"bytes", bytesByName[p.first]}
        };
    }
    
    std::vector<std::pair<std::string, long>> sortedIps(ipPackets.begin(), ipPackets.end());
    std::sort(sortedIps.begin(), sortedIps.end(), 
              [](const std::pair<std::string, long>& a, const std::pair<std::string, long>& b) {
                  return a.second > b.second;
              });
    
    root["top_ips"] = json::object();
    for (int i = 0; i < std::min((int)sortedIps.size(), 10); ++i) {
        std::string ip = sortedIps[i].first;
        root["top_ips"][ip]["packets"] = sortedIps[i].second;
        root["top_ips"][ip]["bytes"] = ipBytes[ip];
        
        root["top_ips"][ip]["ports"] = json::object();
        for (auto const& portItem : ipPortDetails[ip]) {
            root["top_ips"][ip]["ports"][portItem.first] = {
                {"packets", portItem.second.packets},
                {"bytes", portItem.second.bytes}
            };
        }
    }
    
    return root.dump(4);
}

void StatisticsManager::saveToFile() {
    std::ofstream file(outputFile);
    if (file.is_open()) {
        file << getStatsJSON();
    } else {
        std::cerr << "Warning: Could not open file " << outputFile << std::endl;
    }
}

time_t StatisticsManager::getStartTime() const { 
    return startTime; 
}