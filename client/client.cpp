
#include <cstdint>
#include <iostream>
#include <boost/asio.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <filesystem>
#include <fstream>
#include<stdexcept>
#include "protocol.h"
#include "infoStructs.h"
using boost::asio::ip::tcp; 




/*reading JASON file to get transfer info, returns a struct called transferInfo*/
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

/*check if the me.info file exsits*/
bool isMeInfoExists() {
    return std::filesystem::exists("me.info");
}

void cleanString(std::string& str) {
    if (!str.empty() && str.back() == '\r') {
        str.pop_back();
    }
}

meInfo extractMeInfo() {
    meInfo meInfo1;
    std::string tempUUID;
    std::ifstream file("me.info");
    if (!file.is_open()) {
        throw std::runtime_error("Error, couldn't open file me.info");
    }
    std::getline(file, meInfo1.userName);
    cleanString(meInfo1.userName);
    std::getline(file, tempUUID);
    cleanString(tempUUID);
    std::getline(file, meInfo1.privateKey);
    cleanString(meInfo1.privateKey);
    file.close();
    for (size_t i = 0; i < 16; i++) {
        std::string hexPair = tempUUID.substr(i * 2, 2);
        meInfo1.userId[i] = static_cast<uint8_t>(std::stoul(hexPair, nullptr, 16));
    }
    return meInfo1;
}

int main()
{
    transferInfo tInfo1 = readJfile("transfer.json");
   /* std::cout << "Server IP: " << tInfo1.serverIp << std::endl;
    std::cout << "Port: " << tInfo1.port << std::endl;
    std::cout << "Client Name: " << tInfo1.clientName << std::endl;

    for (const auto& file : tInfo1.filesToTransfer) {
        std::cout << "File: " << file << std::endl;
    }*/
    
    std::string address = tInfo1.serverIp ;
    std::string port = std::to_string(tInfo1.port);
    try {
        boost::asio::io_context io_context;
        tcp::socket s(io_context);
        tcp::resolver resolver(io_context);
        boost::asio::connect(s, resolver.resolve(address, port));
        std::cout << "conection succesful on port" << tInfo1.port << std::endl;
    }
    catch (const boost::system::system_error& e) {
        std::cerr << "Error: " << e.code().message() << std::endl;
 
    }

}
