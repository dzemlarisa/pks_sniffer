#include <iostream>
#include "../../sniffer/include/StatisticsManager.hpp"

int main() {
    std::cout << "=== Scenario 3: Check statistics ===\n";
    
    StatisticsManager stats("/front/scenario3_stats.txt");
    
    stats.updateProtocolStats(6, 1500);   // TCP
    stats.updateProtocolStats(6, 800);    // TCP
    stats.updateProtocolStats(17, 400);   // UDP
    stats.updateProtocolStats(1, 100);    // ICMP
    
    stats.updateIpStats("192.168.1.1", "192.168.1.2", 1500);
    stats.updateIpStats("192.168.1.1", "192.168.1.3", 800);
    stats.updateIpStats("10.0.0.1", "10.0.0.2", 400);
    
    stats.updatePortStatsWithPorts("192.168.1.1", "192.168.1.2", 80, 443, 6, 1500);
    stats.updatePortStatsWithPorts("192.168.1.1", "192.168.1.3", 53, 53, 17, 400);
    
    std::string json = stats.getStatsJSON();
    stats.saveToFile();
    
    std::cout << "JSON result:\n";
    std::cout << json.substr(0, 500) << "...\n";
    
    bool protoOk = (json.find("TCP") != std::string::npos &&
                    json.find("UDP") != std::string::npos);
    bool ipOk = (json.find("192.168.1.1") != std::string::npos);
    bool portOk = (json.find("80") != std::string::npos);
    
    std::cout << "Check protocols: " << (protoOk ? "OK" : "FAIL") << "\n";
    std::cout << "Check IP adresses: " << (ipOk ? "OK" : "FAIL") << "\n";
    std::cout << "Check ports: " << (portOk ? "OK" : "FAIL") << "\n";
    
    if (protoOk && ipOk && portOk) {
        std::cout << "Scenario 3: SUCCESS\n";
    } else {
        std::cout << "Scenario 3: FAIL\n";
    }
    
    return 0;
}