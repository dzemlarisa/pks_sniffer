#include <iostream>
#include <thread>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include "../../sniffer/include/TrafficCapturer.hpp"
#include "../../sniffer/include/StatisticsManager.hpp"

int main() {
    std::cout << "=== Scenario 2: TCP Traffic Capture ===\n";
    
    std::atomic<bool> running(true);
    StatisticsManager stats("/front/scenario2_stats.txt");
    TrafficCapturer capturer("any", running, stats);
    
    std::cout << "Starting sniffer...\n";
    std::thread capture([&]() { 
        capturer.startCapture(); 
    });
    
    std::this_thread::sleep_for(std::chrono::seconds(2));
    
    std::this_thread::sleep_for(std::chrono::seconds(2));
    
    std::cout << "Stopping capture...\n";
    capturer.stopCapture();
    
    if (capture.joinable()) {
        capture.join();
    }
    
    std::cout << "Saving statistics...\n";
    stats.saveToFile();
    
    std::cout << "\n=== Content of statistics file ===\n";
    std::ifstream file("/front/scenario2_stats.txt");
    std::string line;
    while (std::getline(file, line)) {
        std::cout << line << "\n";
    }
    file.close();
    std::cout << "================================\n\n";
    
    std::string json = stats.getStatsJSON();
    std::cout << "JSON from getStatsJSON():\n" << json << "\n\n";
    
    if (json.find("TCP") != std::string::npos) {
        std::cout << "TCP packets detected: SUCCESS\n";
        return 0;
    } else {
        std::cout << "TCP packets NOT detected: FAILURE\n";
        std::cout << "Checking for TCP in JSON: " << (json.find("TCP") != std::string::npos) << "\n";
        return 1;
    }
}