
#include <cstdint>
#include <iostream>
#include <boost/asio.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/json_parser.hpp>

using boost::asio::ip::tcp; 

struct transferInfo {
    std::string serverIp;
    int port;
    std::string clientName;
    std::vector<std::string> filesToTransfer;
};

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

transferInfo readJfile(const std::string& fileName) {
    transferInfo transferInfo1;
    boost::property_tree::ptree newTree;
    try {
        boost::property_tree::read_json(fileName, newTree);
        transferInfo1.serverIp = newTree.get<std::string>("server.ip");
        transferInfo1.port = newTree.get<int>("server.port");
        transferInfo1.clientName = newTree.get<std::string>("server.client");
        for (auto& item : newTree.get_child("files")) {
            transferInfo1.filesToTransfer.push_back(item.second.data());
        }
        return transferInfo1;
    }
    catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        exit(1);
    }
}

int main()
{
    transferInfo tInfo1 = readJfile("transfer.json");
    std::cout << "Server IP: " << tInfo1.serverIp << std::endl;
    std::cout << "Port: " << tInfo1.port << std::endl;
    std::cout << "Client Name: " << tInfo1.clientName << std::endl;

    for (const auto& file : tInfo1.filesToTransfer) {
        std::cout << "File: " << file << std::endl;
    }

    char address[] = "127.0.0.1";
    char port[] = "1369";
    
    boost::asio::io_context io_context;
    tcp::socket s(io_context);
    tcp::resolver resolver(io_context);
    boost::asio::connect(s, resolver.resolve(address, port));
    

}
