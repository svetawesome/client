#pragma once
#include <cstdint>

#pragma pack(push,1)
struct clientMessageHeader {
    uint8_t clientID[16];
    uint8_t version;
    uint16_t code;
    uint32_t payload_size;
};
#pragma pack(pop)

#pragma pack(push,1)
struct serverMessageHeader {
    uint8_t version;
    uint16_t code;
    uint32_t payload_size;
};
#pragma pack(pop)