#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <iostream>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

constexpr int PORT = 8080;

std::mutex g_logMutex;

template <typename... Args>
void log_fmt(std::format_string<Args...> fmt_str, Args&&... args) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    std::cout << std::format(fmt_str, std::forward<Args>(args)...) << std::flush;
}

struct UserRecord {
    std::string username;
    std::string salt;
    std::string passwordHash;
};

std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char hexChars[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(hexChars[(data[i] >> 4) & 0x0F]);
        out.push_back(hexChars[data[i] & 0x0F]);
    }
    return out;
}

std::string generate_salt(size_t byteLen = 16) {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<uint8_t> bytes(byteLen);
    for (size_t i = 0; i < byteLen; ++i) {
        bytes[i] = static_cast<uint8_t>(dist(gen));
    }
    return to_hex(bytes.data(), bytes.size());
}

std::string sha256_hex(const std::string& input) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    DWORD hashObjectSize = 0;
    DWORD dataLen = 0;
    DWORD hashLen = 0;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return "";
    }
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjectSize),
        sizeof(hashObjectSize), &dataLen, 0) != 0 ||
        BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen),
            sizeof(hashLen), &dataLen, 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return "";
    }

    std::vector<uint8_t> hashObject(hashObjectSize);
    std::vector<uint8_t> digest(hashLen);

    if (BCryptCreateHash(hAlg, &hHash, hashObject.data(), hashObjectSize, nullptr, 0, 0) == 0) {
        BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
            static_cast<ULONG>(input.size()), 0);
        BCryptFinishHash(hHash, digest.data(), hashLen, 0);
        BCryptDestroyHash(hHash);
    }

    BCryptCloseAlgorithmProvider(hAlg, 0);
    return to_hex(digest.data(), digest.size());
}

bool send_line(SOCKET sock, const std::string& line) {
    std::string payload = line + "\n";
    size_t totalSent = 0;
    while (totalSent < payload.size()) {
        int sent = send(sock, payload.data() + totalSent,
            static_cast<int>(payload.size() - totalSent), 0);
        if (sent == SOCKET_ERROR) {
            return false;
        }
        totalSent += static_cast<size_t>(sent);
    }
    return true;
}

bool recv_line(SOCKET sock, std::string& outLine) {
    outLine.clear();
    char ch = '\0';
    while (true) {
        int r = recv(sock, &ch, 1, 0);
        if (r <= 0) {
            return false;
        }
        if (ch == '\n') {
            break;
        }
        if (ch != '\r') {
            outLine.push_back(ch);
        }
    }
    return true;
}

void handle_client(SOCKET clientSocket, std::unordered_map<std::string, UserRecord>& users, std::mutex& usersMutex) {
    std::string authedUser;

    while (authedUser.empty()) {
        std::string line;
        if (!recv_line(clientSocket, line)) {
            log_fmt("[SERVER] Клиент отключился до авторизации.\n");
            closesocket(clientSocket);
            return;
        }

        auto sep = line.find(':');
        if (sep == std::string::npos) {
            send_line(clientSocket, "ERR:FORMAT");
            continue;
        }

        std::string username = line.substr(0, sep);
        std::string password = line.substr(sep + 1);

        UserRecord record;
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(usersMutex);
            auto it = users.find(username);
            if (it != users.end()) {
                record = it->second;
                found = true;
            }
        }

        if (!found) {
            log_fmt("[SERVER] Неизвестный логин: {}\n", username);
            send_line(clientSocket, "ERR:USER_NOT_FOUND");
        }
        else {
            std::string candidateHash = sha256_hex(record.salt + password);
            if (candidateHash != record.passwordHash) {
                log_fmt("[SERVER] Неверный пароль для пользователя '{}'. Отправляем редирект.\n", username);
                // Верный логин, но неверный пароль -> редирект на повторный ввод пароля
                send_line(clientSocket, "REDIRECT:PASSWORD");
            }
            else {
                authedUser = username;
                log_fmt("[SERVER] Пользователь '{}' успешно вошёл.\n", authedUser);
                send_line(clientSocket, std::format("OK:WELCOME {}", authedUser));
            }
        }
    }

    std::string msg;
    while (recv_line(clientSocket, msg)) {
        if (msg == "/exit") {
            send_line(clientSocket, "BYE");
            break;
        }
        log_fmt("[CHAT {}]: {}\n", authedUser, msg);
        send_line(clientSocket, std::format("[{}]: {}", authedUser, msg));
    }

    log_fmt("[SERVER] Пользователь '{}' отключился.\n", authedUser);
    closesocket(clientSocket);
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        log_fmt("[ERR] WSAStartup не удался\n");
        return 1;
    }

    std::unordered_map<std::string, UserRecord> users;
    std::mutex usersMutex;

    auto add_test_user = [&](const std::string& name, const std::string& plainPass) {
        std::string salt = generate_salt(16);
        std::string hash = sha256_hex(salt + plainPass);
        users[name] = UserRecord{ name, salt, hash };
        log_fmt("[INIT] Пользователь '{}' | salt={} | hash={}\n", name, salt, hash);
        };

    add_test_user("admin", "1234");
    add_test_user("student", "qwerty");

    SOCKET listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock == INVALID_SOCKET) {
        log_fmt("[ERR] Не удалось создать сокет сервера: {}\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        log_fmt("[ERR] bind() не удался: {}\n", WSAGetLastError());
        closesocket(listenSock);
        WSACleanup();
        return 1;
    }

    if (listen(listenSock, SOMAXCONN) == SOCKET_ERROR) {
        log_fmt("[ERR] listen() не удался: {}\n", WSAGetLastError());
        closesocket(listenSock);
        WSACleanup();
        return 1;
    }

    log_fmt("[SERVER] Сервер запущен на порту {} (тестовые логины: admin/1234, student/qwerty)\n", PORT);

    while (true) {
        SOCKET clientSock = accept(listenSock, nullptr, nullptr);
        if (clientSock == INVALID_SOCKET) {
            continue;
        }
        std::thread(handle_client, clientSock, std::ref(users), std::ref(usersMutex)).detach();
    }

    closesocket(listenSock);
    WSACleanup();
    return 0;
}