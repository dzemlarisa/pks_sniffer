cmake_minimum_required(VERSION 3.10)
project(NetworkAnalyzer)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Находим pcap
find_library(PCAP_LIB pcap)

# Создаём исполняемый файл
add_executable(network_analyzer
    src/main.cpp
    src/StatisticsManager.cpp
    src/PacketAnalyzer.cpp
    src/TrafficCapturer.cpp
)

# Указываем где искать заголовки
target_include_directories(network_analyzer PRIVATE 
    include
)

# Линкуем библиотеки
target_link_libraries(network_analyzer ${PCAP_LIB})