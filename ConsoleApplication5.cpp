#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>

#pragma comment(lib, "ws2_32.lib")

constexpr int PORT = 8080;

std::mutex g_ioMutex;
std::mutex g_authMutex;
std::condition_variable g_authCv;

enum class AuthState {
    Waiting,
    NeedPasswordRedirect,
    NeedLoginRetry,
    Success,
    Failed
};

AuthState g_authState = AuthState::Waiting;
std::string g_authMessage;
std::atomic<bool> g_running{ true };

template <typename... Args>
void print_fmt(std::format_string<Args...> fmt_str, Args&&... args) {
    std::lock_guard<std::mutex> lock(g_ioMutex);
    std::cout << std::format(fmt_str, std::forward<Args>(args)...) << std::flush;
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

void receive_loop(SOCKET sock) {
    std::string line;
    while (g_running && recv_line(sock, line)) {
        bool isAuthPhase = false;
        {
            std::lock_guard<std::mutex> lock(g_authMutex);
            isAuthPhase = (g_authState != AuthState::Success);
        }

        if (isAuthPhase) {
            std::lock_guard<std::mutex> lock(g_authMutex);
            if (line.rfind("OK:", 0) == 0) {
                g_authState = AuthState::Success;
                g_authMessage = line.substr(3);
            }
            else if (line == "REDIRECT:PASSWORD") {
                g_authState = AuthState::NeedPasswordRedirect;
                g_authMessage = "Wrong password for this login. Redirecting to password prompt.";
            }
            else if (line == "ERR:USER_NOT_FOUND") {
                g_authState = AuthState::NeedLoginRetry;
                g_authMessage = "User not found. Enter login again.";
            }
            else {
                g_authState = AuthState::NeedLoginRetry;
                g_authMessage = line;
            }
            g_authCv.notify_one();
        }
        else {
            print_fmt("\n{}\n> ", line);
        }
    }

    g_running = false;
    {
        std::lock_guard<std::mutex> lock(g_authMutex);
        if (g_authState != AuthState::Success) {
            g_authState = AuthState::Failed;
            g_authCv.notify_one();
        }
    }
    print_fmt("\n[INFO] Connection closed.\n");
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    std::string ipInput;
    print_fmt("Enter server IP [Enter = 127.0.0.1]: ");
    std::getline(std::cin, ipInput);
    std::string serverIp = ipInput.empty() ? "127.0.0.1" : ipInput;

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        print_fmt("[ERR] WSAStartup failed\n");
        return 1;
    }

    SOCKET clientSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (clientSock == INVALID_SOCKET) {
        print_fmt("[ERR] socket() failed: {}\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }

    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(PORT);
    if (inet_pton(AF_INET, serverIp.c_str(), &serverAddr.sin_addr) <= 0) {
        print_fmt("[ERR] Invalid IP address: {}\n", serverIp);
        closesocket(clientSock);
        WSACleanup();
        return 1;
    }

    if (connect(clientSock, reinterpret_cast<sockaddr*>(&serverAddr), sizeof(serverAddr)) != 0) {
        print_fmt("[ERR] connect() failed ({}:{}), error: {}\n",
            serverIp, PORT, WSAGetLastError());
        closesocket(clientSock);
        WSACleanup();
        return 1;
    }

    print_fmt("[OK] Connected to {}:{}!\n", serverIp, PORT);

    std::thread rxThread(receive_loop, clientSock);

    std::string username;
    std::string password;
    bool askLogin = true;

    while (g_running) {
        if (askLogin) {
            print_fmt("Name: ");
            if (!std::getline(std::cin, username)) {
                g_running = false;
                break;
            }
        }

        print_fmt("Password: ");
        if (!std::getline(std::cin, password)) {
            g_running = false;
            break;
        }

        {
            std::lock_guard<std::mutex> lock(g_authMutex);
            g_authState = AuthState::Waiting;
            g_authMessage.clear();
        }

        if (!send_line(clientSock, username + ":" + password)) {
            print_fmt("[ERR] Failed to send auth data.\n");
            g_running = false;
            break;
        }

        AuthState resultState = AuthState::Waiting;
        std::string statusText;
        {
            std::unique_lock<std::mutex> lock(g_authMutex);
            g_authCv.wait(lock, [] { return g_authState != AuthState::Waiting || !g_running; });
            resultState = g_authState;
            statusText = g_authMessage;
        }

        if (!g_running || resultState == AuthState::Failed) {
            break;
        }

        if (resultState == AuthState::Success) {
            print_fmt("[AUTH] {}\n", statusText);
            break;
        }

        if (resultState == AuthState::NeedPasswordRedirect) {
            print_fmt("[REDIRECT] {}\n", statusText);
            askLogin = false;
        }
        else {
            print_fmt("[AUTH] {}\n", statusText);
            askLogin = true;
        }
    }

    while (g_running) {
        print_fmt("> ");
        std::string message;
        if (!std::getline(std::cin, message)) {
            break;
        }
        if (!g_running) {
            break;
        }
        if (!send_line(clientSock, message)) {
            print_fmt("[ERR] send() failed: {}\n", WSAGetLastError());
            break;
        }
        if (message == "/exit") {
            break;
        }
    }

    g_running = false;
    shutdown(clientSock, SD_BOTH);
    closesocket(clientSock);
    if (rxThread.joinable()) {
        rxThread.join();
    }
    WSACleanup();
    return 0;
}