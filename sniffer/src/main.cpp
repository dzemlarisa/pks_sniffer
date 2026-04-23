#include "TrafficCapturer.hpp"
#include "StatisticsManager.hpp"
#include <csignal>
#include <atomic>
#include <iostream>

std::atomic<bool> globalKeepRunning(true);

int main(int argc, char* argv[]) {
    signal(SIGINT, [](int){ globalKeepRunning = false; });
    
    const char* dev = (argc > 1) ? argv[1] : "any";
    
    try {
        StatisticsManager statsManager("/front/statistics.txt");
        TrafficCapturer capturer(dev, globalKeepRunning, statsManager);
        capturer.startCapture();
        statsManager.saveToFile();
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
    
    return 0;
}