#pragma once
#include <cstdint>
#include <array>

constexpr uint16_t PACKET_SIZE = 1024;
constexpr uint8_t CLIENT_VERSION = 3;
/*client request codes*/
constexpr uint16_t SIGN_REQUEST = 825;
constexpr uint16_t SEND_PUBLIC_KEY = 826;
constexpr uint16_t RECONNECT_REQUEST = 827;
constexpr uint16_t FILE_SEND = 828;
constexpr uint16_t CRC_OK = 900;
constexpr uint16_t CRC_NOT_OK_RESEND = 901;
constexpr uint16_t CRC_NOT_OK_BAIL = 902;
/*server respond codes*/
constexpr uint16_t SIGN_SUCCESS = 1600;
constexpr uint16_t SIGN_FAILED = 1601;
constexpr uint16_t RCVD_PUBKEY_SENT_AES = 1602;
constexpr uint16_t FILE_RECEIVED = 1603;
constexpr uint16_t MSG_RECEIVED = 1604;
constexpr uint16_t RECONNECT_APPROVE = 1605;
constexpr uint16_t RECONNECT_NOT_APPROVE = 1606;
constexpr uint16_t SRVR_ERROR = 1607;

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

#pragma pack(push,1)
struct namePayload {
    std::array<char, 255> name;
};
#pragma pack(pop)

#pragma pack(push,1)
struct RSAKeyPayload {
    std::array<char, 255> name;
    std::array<char, 160> publicKey;
};
#pragma pack(pop)

#pragma pack(push,1)
struct filePayload {
    uint32_t contentSize;
    uint32_t originFileSize;
    uint16_t currentPacket;
    uint16_t totalPacket;
    std::array<char, 255> fileName;
};
#pragma pack(pop)

#pragma pack(push,1)
struct crcPayload {
    std::array<char, 255> fileName;
};
#pragma pack(pop)

#pragma pack(push,1)
struct srvrAnswerForFileSend {
    uint8_t clientID[16];
    uint32_t contentSize;
    std::array<char, 255> fileName;
    uint32_t crc;
};
#pragma pack(pop)