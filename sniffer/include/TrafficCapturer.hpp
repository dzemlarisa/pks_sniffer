#ifndef TRAFFIC_CAPTURER_HPP
#define TRAFFIC_CAPTURER_HPP

#include <atomic>
#include <pcap.h>
#include "PacketAnalyzer.hpp"
#include "StatisticsManager.hpp"

class TrafficCapturer {
private:
    pcap_t* handle;
    std::atomic<bool>& keepRunning;
    PacketAnalyzer analyzer;

public:
    TrafficCapturer(const char* device, std::atomic<bool>& running, StatisticsManager& stats);
    ~TrafficCapturer();
    
    void startCapture();
    void stopCapture();

private:
    static void packetHandlerWrapper(u_char* userData, const struct pcap_pkthdr* pkthdr, 
                                     const u_char* packet);
};

#endif