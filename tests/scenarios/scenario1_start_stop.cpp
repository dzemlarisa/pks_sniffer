#include <iostream>
#include <thread>
#include <chrono>
#include <atomic>
#include "../../sniffer/include/TrafficCapturer.hpp"
#include "../../sniffer/include/StatisticsManager.hpp"

int main() {
    std::cout << "=== Scenario 1: Start and stop ===\n";
    
    std::atomic<bool> running(true);
    
    try {
        StatisticsManager stats("/front/scenario1_stats.txt");
        TrafficCapturer capturer("lo", running, stats);
        
        std::cout << "Start capture on lo interface...\n";
        std::cout << "Working 5 seconds...\n";
        
        std::thread capture([&]() { 
            capturer.startCapture(); 
        });
        
        std::this_thread::sleep_for(std::chrono::seconds(5));
        
        
        std::cout << "Stopping capture...\n";
        capturer.stopCapture();  
        
        
        if (capture.joinable()) {
            capture.join();
        }
        
        stats.saveToFile();
        std::cout << "Stats saved in /front/scenario1_stats.txt\n";
        std::cout << "Scenario 1: Success\n";
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    
    return 0;
}