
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
#include<cstdio>
#include "RSAWrapper.h"
#include "Base64Wrapper.h"
#include "AESWrapper.h"
#include "protocol.h"
#include "infoStructs.h"
#include "crcTable.h"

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
	file.close();
	std::ifstream f("priv.key");
	if (!f.is_open()) {
		throw std::runtime_error("Error, couldn't open file priv.key");
	}
	std::string stringFromFile((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
	stringFromFile.erase(stringFromFile.find_last_not_of(" \n\r\t") + 1);
	stringFromFile.erase(0, stringFromFile.find_first_not_of(" \n\r\t"));
	f.close();
	meInfo1.privateKey = Base64Wrapper::decode(stringFromFile);
	for (size_t i = 0; i < 16; i++) {
		std::string hexPair = tempUUID.substr(i * 2, 2);
		meInfo1.userId[i] = static_cast<uint8_t>(std::stoul(hexPair, nullptr, 16));
	}
	return meInfo1;
}


/*set the name payload with ascii characters and null terminated, 
first parameter is the name from meInfo second parameter is the name payload*/
void setNamePayload(const std::string& userName, std::array<char, 255>& name) {
	name.fill('\0');
	strncpy_s(name.data(), name.size(), userName.c_str(), name.size() - 1);
}

void buildSignRequest(clientMessageHeader& hm, namePayload& msg, const transferInfo& tI) {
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
	myInfo.privateKey = newKey.getPrivateKey();
	return newKey.getPublicKey();
}

void createMeInfoFile(const meInfo& mi) {
	std::string userID = convertUUID(mi.userId);
	std::string encodedKey = Base64Wrapper::encode(mi.privateKey);
	std::ofstream file("me.info");
	if (!file.is_open()) {
		throw std::runtime_error("Error, couldn't create file me.info");
	}
	file << mi.userName << std::endl;
	file << userID << std::endl;
	file << encodedKey << std::endl;
	file.close();
}

void createPrivKeyFile(const meInfo& mi) {
	std::string encodedKey = Base64Wrapper::encode(mi.privateKey);
	std::ofstream file("priv.key");
	if (!file.is_open()) {
		throw std::runtime_error("Error, couldn't create file priv.key");
	}
	file << encodedKey << std::endl;
	file.close();
}
void updateClientId(clientMessageHeader& msg, const meInfo& mi) {
	std::memcpy(msg.clientID, mi.userId.data(), sizeof(msg.clientID));
}

void createMessageHeader(clientMessageHeader& msg, uint16_t code) {
	msg.version = CLIENT_VERSION;
	msg.code = code;
	switch (code) {
	case RECONNECT_REQUEST:
		msg.payload_size = sizeof(namePayload);
		break;
	case SEND_PUBLIC_KEY:
		msg.payload_size = sizeof(RSAKeyPayload);
		break;
	case CRC_OK:
	case CRC_NOT_OK_RESEND:
	case CRC_NOT_OK_BAIL:
		msg.payload_size = sizeof(crcPayload);
		break;
	default:
		throw std::invalid_argument("Unknown request code");

	}

}

serverMessageHeader registerNewClient(tcp::socket& s, const transferInfo& tI,meInfo& myInfo) {
	clientMessageHeader hdrMsg1;
	namePayload msg1;
	buildSignRequest(hdrMsg1, msg1, tI);
	boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
	boost::asio::write(s, boost::asio::buffer(&msg1, sizeof(msg1)));
	serverMessageHeader srvrMsg;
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

serverMessageHeader reconnectClient(tcp::socket& s, const transferInfo& tI,const meInfo& myInfo) {
	clientMessageHeader hdrMsg1;
	namePayload msg1;
	createMessageHeader(hdrMsg1, RECONNECT_REQUEST);
	updateClientId(hdrMsg1, myInfo);
	setNamePayload(tI.clientName, msg1.name);
	boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
	boost::asio::write(s, boost::asio::buffer(&msg1, sizeof(msg1)));
	serverMessageHeader srvrMsg;
	boost::asio::read(s, boost::asio::buffer(&srvrMsg, sizeof(srvrMsg)));
	return srvrMsg;

}

unsigned long memcrc(char* b, size_t n) {
	unsigned int v = 0, c = 0;
	unsigned long s = 0;
	unsigned int tabidx;

	for (int i = 0; i < n; i++) {
		tabidx = (s >> 24) ^ (unsigned char)b[i];
		s = UNSIGNED((s << 8)) ^ crctab[0][tabidx];
	}

	while (n) {
		c = n & 0377;
		n = n >> 8;
		s = UNSIGNED(s << 8) ^ crctab[0][(s >> 24) ^ c];
	}
	return (unsigned long)UNSIGNED(~s);

}

fileDetails getFileDetails(std::string fname) {
	fileDetails fD{};
	if (std::filesystem::exists(fname)) {
		std::filesystem::path fpath = fname;
		std::string fileNameStr = fpath.filename().string();
		fD.fileName.fill('\0');
		std::memcpy(fD.fileName.data(), fileNameStr.c_str(), std::min(fileNameStr.size(), fD.fileName.size() - 1));
		std::ifstream f1(fname.c_str(), std::ios::binary);
		size_t size = std::filesystem::file_size(fpath);
		fD.origFileSize = static_cast<uint32_t>(size);
		fD.binarFile.resize(size);
		f1.seekg(0, std::ios::beg);
		f1.read(fD.binarFile.data(), size);
		fD.crc = memcrc(fD.binarFile.data(), size);
		return fD;
	}
	else {
		std::cerr << "Cannot open input file " << fname << std::endl;
		return fD;
	}
}

std::vector<char> buildFilePayload(const fileDetails& fD,const std::string& chunkData, uint16_t totPack, uint16_t curPack) {
	filePayload fp;
	fp.contentSize = fD.encFileSize;
	fp.originFileSize = fD.origFileSize;
	fp.currentPacket = curPack;
	fp.totalPacket = totPack;
	fp.fileName = fD.fileName;
	std::vector<char> fullPayload;
	fullPayload.resize(sizeof(fp) + chunkData.size());
	std::memcpy(fullPayload.data(), &fp,sizeof(fp));
	std::memcpy(fullPayload.data() + sizeof(fp), chunkData.data(), chunkData.size());
	return fullPayload;

}

void createFileSendHeader(clientMessageHeader& hd,meInfo& mI, uint32_t contentSize) {
	hd.version = CLIENT_VERSION;
	updateClientId(hd, mI);
	hd.code = FILE_SEND;
	hd.payload_size = contentSize;
}

serverMessageHeader sendFile(tcp::socket& s,meInfo& mI,std::string& encData, const fileDetails& fD)
{
	clientMessageHeader hdrMsg1;
	uint16_t totPack = (fD.encFileSize + PACKET_SIZE - 1) / PACKET_SIZE;
	for (uint16_t curPack = 1; curPack <= totPack; curPack++) {
		size_t offset = (curPack - 1) * PACKET_SIZE;
		std::string chunk = encData.substr(offset, PACKET_SIZE);
		std::vector<char> fullPayload = buildFilePayload(fD, chunk,totPack, curPack);
		createFileSendHeader(hdrMsg1, mI, fullPayload.size());
		boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
		boost::asio::write(s, boost::asio::buffer(fullPayload));
	}
	serverMessageHeader srvrMsg;
	boost::asio::read(s, boost::asio::buffer(&srvrMsg, sizeof(srvrMsg)));
	return srvrMsg;
}

serverMessageHeader sendCrcAnswer(tcp::socket& s, meInfo& mI,uint16_t code, const std::array<char,255>& fileName)
{
	clientMessageHeader hdrMsg1;
	crcPayload cp;
	createMessageHeader(hdrMsg1, code);
	updateClientId(hdrMsg1, mI);
	cp.fileName = fileName;
	boost::asio::write(s, boost::asio::buffer(&hdrMsg1, sizeof(hdrMsg1)));
	boost::asio::write(s, boost::asio::buffer(&cp, sizeof(cp)));
	serverMessageHeader srvrMsg{};
	if (code == CRC_NOT_OK_RESEND) {
		return srvrMsg;
	}
	boost::asio::read(s, boost::asio::buffer(&srvrMsg, sizeof(srvrMsg)));
	return srvrMsg;
}

int main()
{
	transferInfo tInfo1 = readJfile("transfer.json");

	std::string address = tInfo1.serverIp;
	std::string port = std::to_string(tInfo1.port);

	try {
		boost::asio::io_context io_context;
		tcp::socket s(io_context);
		tcp::resolver resolver(io_context);
		boost::asio::connect(s, resolver.resolve(address, port));
		std::cout << "conection succesful on port" << tInfo1.port << std::endl;
		serverMessageHeader srvrMsg;
		meInfo myInfo;
		if (!isMeInfoExists()) {
			std::cout << "[SIGN_UP] me.info not found. Sending Registration Request (Code 825)..." << std::endl;
			srvrMsg = registerNewClient(s, tInfo1,myInfo);
		}
		else {
			std::cout << "file Me.info exists sending request to reconnect" << std::endl;
			myInfo = extractMeInfo();
			srvrMsg = reconnectClient(s, tInfo1, myInfo);
			if (srvrMsg.code == RECONNECT_NOT_APPROVE)
			{ 
				std::cout << "[RECONNECT] Reconnect DENIED (Code 1606). Switching to Registration mode..." << std::endl;
				std::remove("me.info");
				std::remove("priv.key");
				std::vector<uint8_t> trashBuffer(srvrMsg.payload_size);
				boost::asio::read(s, boost::asio::buffer(trashBuffer));
				srvrMsg = registerNewClient(s, tInfo1, myInfo); 
			}
		}
		std::string aesKey;
		if (srvrMsg.code == RCVD_PUBKEY_SENT_AES || srvrMsg.code == RECONNECT_APPROVE) {
			std::cout << "[SUCCESS] Approved! Received encrypted AES key. Decrypting..." << std::endl;
			std::vector<uint8_t> payloadBuffer;
			payloadBuffer.resize(srvrMsg.payload_size);
			boost::asio::read(s, boost::asio::buffer(payloadBuffer));
			try {
				std::string encryptedAes(payloadBuffer.begin() + 16, payloadBuffer.end());
				RSAPrivateWrapper rsaDecryptor(myInfo.privateKey);
				aesKey = rsaDecryptor.decrypt(encryptedAes);
				std::cout << "[SUCCESS] AES Key decrypted successfully!" << std::endl;
			}
			catch (const std::exception& e) {
				std::cout << "\n[CRYPTO++ ERROR] Decryption failed: " << e.what() << "\n" << std::endl;
			}
			catch (...) {
				std::cout << "\n[GENERAL ERROR] Unknown exception caught during decryption.\n" << std::endl;
			}
		}
		else if (srvrMsg.code != RCVD_PUBKEY_SENT_AES && srvrMsg.code != RECONNECT_APPROVE) {
			std::cout << "server responded with an error" << std::endl;
			s.close();
			return 1;
		}
		AESWrapper aes((unsigned char*)aesKey.data(), AESWrapper::DEFAULT_KEYLENGTH);
		for (const auto& filePath : tInfo1.filesToTransfer) {
			fileDetails fileData = getFileDetails(filePath);
			std::string encryptedData = aes.encrypt(fileData.binarFile.data(), fileData.origFileSize);
			fileData.encFileSize = encryptedData.size();
			srvrMsg = sendFile(s, myInfo, encryptedData, fileData);
			std::cout << "[FILE_SEND] sent: " << filePath << std::endl;
			if (srvrMsg.code != FILE_RECEIVED) {
				std::cerr << "Error: Server failed to acknowledge file send." << std::endl;
				break;
			}
				srvrAnswerForFileSend sAns;
				boost::asio::read(s, boost::asio::buffer(&sAns, sizeof(sAns)));
				if (sAns.crc == fileData.crc) {
					srvrMsg = sendCrcAnswer(s, myInfo, CRC_OK, fileData.fileName);
					std::vector<uint8_t> trashBuffer(srvrMsg.payload_size);
					boost::asio::read(s, boost::asio::buffer(trashBuffer));
				}
				else {
					int sendCount = 1;
					while (sendCount < 4) {
						srvrMsg = sendCrcAnswer(s, myInfo, CRC_NOT_OK_RESEND , fileData.fileName);
						srvrMsg = sendFile(s, myInfo, encryptedData, fileData);
						if (srvrMsg.code == FILE_RECEIVED)
						{
							boost::asio::read(s, boost::asio::buffer(&sAns, sizeof(sAns)));
							if (sAns.crc == fileData.crc) {
								srvrMsg = sendCrcAnswer(s, myInfo, CRC_OK, fileData.fileName);
								std::vector<uint8_t> trashBuffer(srvrMsg.payload_size);
								boost::asio::read(s, boost::asio::buffer(trashBuffer));
								break;
							}
						}
						sendCount++;

					}
					if (sendCount == 4)
					{
						srvrMsg = sendCrcAnswer(s, myInfo, CRC_NOT_OK_BAIL, fileData.fileName);
						std::vector<uint8_t> trashBuffer(srvrMsg.payload_size);
						boost::asio::read(s, boost::asio::buffer(trashBuffer));
						std::cout << "fatal:: server couldn't recieve file succesfully after 4 attempts." << std::endl;
						break;
					}

				}
		}

	}
	catch (const boost::system::system_error& e) {
		std::cerr << "Error: " << e.code().message() << std::endl;

	}
	return 0;
}
