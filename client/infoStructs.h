#include <string>
#include <cstdint>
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