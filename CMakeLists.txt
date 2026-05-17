cmake_minimum_required(VERSION 3.10)
project(NetworkAnalyzer VERSION 1.0.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_library(PCAP_LIB pcap)
find_path(PCAP_INCLUDE_DIR pcap.h)

add_library(sniffer_core STATIC
    sniffer/src/StatisticsManager.cpp
    sniffer/src/PacketAnalyzer.cpp
    sniffer/src/TrafficCapturer.cpp
)

target_include_directories(sniffer_core PUBLIC 
    ${CMAKE_CURRENT_SOURCE_DIR}/sniffer/include
    ${PCAP_INCLUDE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/sniffer
)

target_link_libraries(sniffer_core ${PCAP_LIB})

add_executable(network_analyzer sniffer/src/main.cpp)
target_link_libraries(network_analyzer sniffer_core)

target_include_directories(network_analyzer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/sniffer/include
)

add_executable(scenario1_start_stop
    tests/scenarios/scenario1_start_stop.cpp
)
target_link_libraries(scenario1_start_stop sniffer_core)
target_include_directories(scenario1_start_stop PRIVATE sniffer/include)
    
add_executable(scenario2_capture_traffic
    tests/scenarios/scenario2_capture_traffic.cpp
)
target_link_libraries(scenario2_capture_traffic sniffer_core)
target_include_directories(scenario2_capture_traffic PRIVATE sniffer/include)
    
add_executable(scenario3_statistics
    tests/scenarios/scenario3_statistics.cpp
)
target_link_libraries(scenario3_statistics sniffer_core)
target_include_directories(scenario3_statistics PRIVATE sniffer/include)

option(BUILD_TESTS "Build unit tests" OFF)

if(BUILD_TESTS)
    enable_testing()
    find_package(GTest REQUIRED)
    
    add_executable(test_statistics_manager
        tests/test_statistics_manager.cpp
    )
    target_link_libraries(test_statistics_manager sniffer_core GTest::gtest_main)
    target_include_directories(test_statistics_manager PRIVATE 
        ${CMAKE_CURRENT_SOURCE_DIR}/sniffer/include
    )

    add_executable(test_packet_analyzer
        tests/test_packet_analyzer.cpp
    )
    target_link_libraries(test_packet_analyzer sniffer_core GTest::gtest_main)
    target_include_directories(test_packet_analyzer PRIVATE 
        ${CMAKE_CURRENT_SOURCE_DIR}/sniffer/include
    )
    
    add_executable(test_integration
        tests/test_integration.cpp
    )
    target_link_libraries(test_integration sniffer_core GTest::gtest_main)
    target_include_directories(test_integration PRIVATE 
        ${CMAKE_CURRENT_SOURCE_DIR}/sniffer/include
    )
    
    add_test(NAME StatisticsManagerTests COMMAND test_statistics_manager)
    add_test(NAME PacketAnalyzerTests COMMAND test_packet_analyzer)
    add_test(NAME IntegrationTests COMMAND test_integration)

endif()