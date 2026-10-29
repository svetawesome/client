#include <string>
#include <cstdint>
#include <vector>
#pragma once

struct transferInfo {
    std::string serverIp;
    int port;
    std::string clientName;
    std::vector<std::string> filesToTransfer;
};

struct meInfo {
    std::string userName;
    std::array<uint8_t,16> userId;
    std::string privateKey;
};

struct fileDetails {
    std::array<char, 255> fileName;
    uint32_t crc;
    uint32_t origFileSize;
    uint32_t encFileSize;
    std::vector<char> binarFile;
    
};