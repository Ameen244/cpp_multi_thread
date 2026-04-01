#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace std;

#define PORT 5555
#define BACKLOG 10

const unsigned char SHARED_KEY[] = "0123456789abcdef0123456789abcdef";
const uint32_t KEY_SIZE = 32;
const uint32_t IV_SIZE = 16;

mutex coutMutex;
int clientCounter = 0;

bool recvAll(int socketFd, void *buffer, size_t length)
{
    char *ptr = (char *)buffer;
    size_t total = 0;

    while (total < length)
    {
        ssize_t bytes = recv(socketFd, ptr + total, length - total, 0);
        if (bytes <= 0)
        {
            return false;
        }
        total += bytes;
    }

    return true;
}

string decryptMessage(const vector<unsigned char> &cipherText,
                      const unsigned char iv[IV_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
    {
        return "";
    }

    vector<unsigned char> output(cipherText.size() + EVP_MAX_BLOCK_LENGTH);
    int len = 0;
    int totalLen = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, SHARED_KEY, iv) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return "";
    }

    if (EVP_DecryptUpdate(ctx, output.data(), &len,
                          cipherText.data(), cipherText.size()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return "";
    }
    totalLen = len;

    if (EVP_DecryptFinal_ex(ctx, output.data() + totalLen, &len) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return "";
    }
    totalLen += len;

    EVP_CIPHER_CTX_free(ctx);
    return string((char *)output.data(), totalLen);
}

void handleClient(int clientSocket, sockaddr_in clientAddr)
{
    int clientId;

    {
        lock_guard<mutex> lock(coutMutex);
        clientCounter++;
        clientId = clientCounter;
    }

    char ipBuffer[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &clientAddr.sin_addr, ipBuffer, sizeof(ipBuffer));

    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] connected from "
             << ipBuffer << ":" << ntohs(clientAddr.sin_port) << endl;
    }

    uint32_t keyLengthNetwork = 0;
    if (!recvAll(clientSocket, &keyLengthNetwork, sizeof(keyLengthNetwork)))
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] failed to receive auth length" << endl;
        close(clientSocket);
        return;
    }

    uint32_t keyLength = ntohl(keyLengthNetwork);
    if (keyLength != KEY_SIZE)
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] invalid auth key length" << endl;
        close(clientSocket);
        return;
    }

    vector<unsigned char> keyBuffer(keyLength);
    if (!recvAll(clientSocket, keyBuffer.data(), keyBuffer.size()))
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] failed to receive auth key" << endl;
        close(clientSocket);
        return;
    }

    if (memcmp(keyBuffer.data(), SHARED_KEY, KEY_SIZE) != 0)
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] auth failed" << endl;
        close(clientSocket);
        return;
    }

    uint32_t cipherLengthNetwork = 0;
    if (!recvAll(clientSocket, &cipherLengthNetwork, sizeof(cipherLengthNetwork)))
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] failed to receive message length" << endl;
        close(clientSocket);
        return;
    }

    uint32_t cipherLength = ntohl(cipherLengthNetwork);
    if (cipherLength == 0)
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] empty message" << endl;
        close(clientSocket);
        return;
    }

    unsigned char iv[IV_SIZE] = {0};
    if (!recvAll(clientSocket, iv, IV_SIZE))
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] failed to receive IV" << endl;
        close(clientSocket);
        return;
    }

    vector<unsigned char> cipherText(cipherLength);
    if (!recvAll(clientSocket, cipherText.data(), cipherText.size()))
    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] failed to receive encrypted message" << endl;
        close(clientSocket);
        return;
    }

    string message = decryptMessage(cipherText, iv);
    {
        lock_guard<mutex> lock(coutMutex);
        if (message.empty())
        {
            cout << "[client " << clientId << "] decryption failed" << endl;
        }
        else
        {
            cout << "[client " << clientId << "] auth successful" << endl;
            cout << "[client " << clientId << "] received: " << message << endl;
        }
    }

    close(clientSocket);

    {
        lock_guard<mutex> lock(coutMutex);
        cout << "[client " << clientId << "] disconnected" << endl;
    }
}

int main()
{
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0)
    {
        cerr << "socket creation failed\n";
        return 1;
    }

    int opt = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in serverAddr;
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(PORT);
    serverAddr.sin_addr.s_addr = INADDR_ANY;

    if (bind(serverSocket, (sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
    {
        cerr << "bind failed: " << strerror(errno) << endl;
        close(serverSocket);
        return 1;
    }

    if (listen(serverSocket, BACKLOG) < 0)
    {
        cerr << "listen failed: " << strerror(errno) << endl;
        close(serverSocket);
        return 1;
    }

    cout << "listening on port " << PORT << " for multiple clients..." << endl;

    while (true)
    {
        sockaddr_in clientAddr;
        socklen_t addrSize = sizeof(clientAddr);
        memset(&clientAddr, 0, sizeof(clientAddr));

        int clientSocket = accept(serverSocket, (sockaddr *)&clientAddr, &addrSize);

        if (clientSocket < 0)
        {
            cerr << "accept failed: " << strerror(errno) << endl;
            continue;
        }

        thread clientThread(handleClient, clientSocket, clientAddr);
        clientThread.detach();
    }

    close(serverSocket);
    return 0;
}
