
#include <cstdint>
#include <iostream>
#include <boost/asio.hpp>

using boost::asio::ip::tcp; 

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

int main()
{
    char address[] = "127.0.0.1";
    char port[] = "1369";
    
    boost::asio::io_context io_context;
    tcp::socket s(io_context);
    tcp::resolver resolver(io_context);
    boost::asio::connect(s, resolver.resolve(address, port));


}
