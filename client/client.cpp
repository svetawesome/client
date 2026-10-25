
#include <cstdint>
#include <iostream>
#include <boost/asio.hpp>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <filesystem>
#include <fstream>
#include<stdexcept>
#include<cstring>
#include<sstream>
#include "RSAWrapper.h"
#include "Base64Wrapper.h"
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
/*set the name payload with ascii characters and null terminated, first parameter is the name from meInfo second parameter is the name payload*/
void setNamePayload(const std::string& userName, std::array<char, 255>& name) {
    name.fill('\0');
    strncpy_s(name.data(), name.size(), userName.c_str(),name.size() - 1);
}

void buildSignRequest(clientMessageHeader& hm, namePayload& msg, const transferInfo& tI){
    std::memset(hm.clientID, 0, sizeof(hm.clientID));
    hm.version = CLIENT_VERSION;
    hm.code = SIGN_REQUEST;
    hm.payload_size = sizeof(msg);
    setNamePayload(tI.clientName, msg.name);

}

std::string convertUUID(const std::array<uint8_t, 16>& UserID) {
    std::stringstream ss;
    for (uint8_t byte : UserID) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)byte;

    }
    return ss.str();
}

std::string createRsaKeys(meInfo& myInfo) {
    RSAPrivateWrapper newKey;
    myInfo.privateKey = Base64Wrapper::encode(newKey.getPrivateKey());
    return newKey.getPublicKey();
}

void createMeInfoFile(const meInfo& mi) {
    std::string userID = convertUUID(mi.userId);
    std::ofstream file("me.info");
    if (!file.is_open()) {
        throw std::runtime_error("Error, couldn't create file me.info");
    }
    file << mi.userName << std::endl;
    file << userID << std::endl;
    file << mi.privateKey << std::endl;
    file.close();
}

void createPrivKeyFile(const meInfo& mi) {
    std::ofstream file("priv.key");
    if (!file.is_open()) {
        throw std::runtime_error("Error, couldn't create file priv.key");
    }
    file << mi.privateKey << std::endl;
    file.close();
}
void updateClientId(clientMessageHeader& msg, const meInfo& mi) {
    std::memcpy(msg.clientID, mi.userId.data(), sizeof(msg.clientID));
}

void createMessageHeader(clientMessageHeader& msg, uint16_t code) {
    msg.code = code;
    switch (code) {
    case SIGN_REQUEST:
        msg.payload_size = sizeof(namePayload);
        break;
    case SEND_PUBLIC_KEY:
        msg.payload_size = sizeof(RSAKeyPayload);
        break;
    case CRC_OK:
    case CRC_NOT_OK_RESEND:
    case CRC_NOT_OK_BAIL:
        msg.payload_size = sizeof(namePayload);
        break;
    default:
        throw std::invalid_argument("Unknown request code");
    
    }

}

serverMessageHeader registerNewClient(tcp::socket& s, const transferInfo& tI) {
    clientMessageHeader hdrMsg1;
    namePayload msg1;
    buildSignRequest(hdrMsg1, msg1, tI);
    boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
    boost::asio::write(s, boost::asio::buffer(&msg1, sizeof(msg1)));
    serverMessageHeader srvrMsg;
    meInfo myInfo;
    boost::asio::read(s, boost::asio::buffer(&srvrMsg, sizeof(srvrMsg)));
    if (srvrMsg.code != SIGN_SUCCESS) {
        return srvrMsg;
    }
    std::array<uint8_t, 16> clientID;
    boost::asio::read(s, boost::asio::buffer(clientID));
    myInfo.userId = clientID;
    myInfo.userName = tI.clientName;
    std::cout << "sign success" << std::endl;
    std::string publicKey = createRsaKeys(myInfo);
    createMeInfoFile(myInfo);
    createPrivKeyFile(myInfo);
    updateClientId(hdrMsg1, myInfo);
    createMessageHeader(hdrMsg1, SEND_PUBLIC_KEY);
    RSAKeyPayload keyMsg;
    setNamePayload(myInfo.userName, keyMsg.name);
    std::memcpy(keyMsg.publicKey.data(), publicKey.c_str(), keyMsg.publicKey.size());
    boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
    boost::asio::write(s, boost::asio::buffer(&keyMsg, sizeof(keyMsg)));
    boost::asio::read(s, boost::asio::buffer(&srvrMsg, sizeof(srvrMsg)));
    return srvrMsg;
}

int main()
{
    transferInfo tInfo1 = readJfile("transfer.json");
 
    std::string address = tInfo1.serverIp ;
    std::string port = std::to_string(tInfo1.port);
    
    clientMessageHeader hdrMsg1;
    namePayload msg1;
    if (!isMeInfoExists()) {
        buildSignRequest(hdrMsg1, msg1, tInfo1);
        /* }
          else {
              std::cout << "already signed" << std::endl;
          }*/

        try {
            boost::asio::io_context io_context;
            tcp::socket s(io_context);
            tcp::resolver resolver(io_context);
            boost::asio::connect(s, resolver.resolve(address, port));
            std::cout << "conection succesful on port" << tInfo1.port << std::endl;
            boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
            boost::asio::write(s, boost::asio::buffer(&msg1, sizeof(msg1)));
            serverMessageHeader srvrMsg;
            meInfo myInfo;
            boost::asio::read(s, boost::asio::buffer(&srvrMsg, sizeof(srvrMsg)));
            if (srvrMsg.code == SIGN_SUCCESS) {
                std::array<uint8_t, 16> clientID;
                boost::asio::read(s, boost::asio::buffer(clientID));
                myInfo.userId = clientID;
                myInfo.userName = tInfo1.clientName;
                std::cout << "sign success" << std::endl;
                std::string publicKey = createRsaKeys(myInfo);
                createMeInfoFile(myInfo);
                createPrivKeyFile(myInfo);
                updateClientId(hdrMsg1, myInfo);
                createMessageHeader(hdrMsg1, SEND_PUBLIC_KEY);
                RSAKeyPayload keyMsg;
                setNamePayload(myInfo.userName, keyMsg.name);
                std::memcpy(keyMsg.publicKey.data(), publicKey.c_str(), keyMsg.publicKey.size());
                boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
                boost::asio::write(s, boost::asio::buffer(&keyMsg, sizeof(keyMsg)));
                boost::asio::read(s, boost::asio::buffer(&srvrMsg, sizeof(srvrMsg)));
            }
            else {
                std::cout << "couldnt sign succesfuly" << std::endl;
            }

        }
        catch (const boost::system::system_error& e) {
            std::cerr << "Error: " << e.code().message() << std::endl;

        }
    }
}
