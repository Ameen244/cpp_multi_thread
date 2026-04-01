#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace std;

#define PORT 5555

const unsigned char SHARED_KEY[] = "0123456789abcdef0123456789abcdef";
const uint32_t KEY_SIZE = 32;
const uint32_t IV_SIZE = 16;

bool sendAll(int socketFd, const void *buffer, size_t length)
{
    const char *ptr = (const char *)buffer;
    size_t total = 0;

    while (total < length)
    {
        ssize_t bytes = send(socketFd, ptr + total, length - total, 0);
        if (bytes <= 0)
        {
            return false;
        }
        total += bytes;
    }

    return true;
}

vector<unsigned char> encryptMessage(const string &text, unsigned char iv[IV_SIZE])
{
    vector<unsigned char> output(text.size() + EVP_MAX_BLOCK_LENGTH);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
    {
        return {};
    }

    if (RAND_bytes(iv, IV_SIZE) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    int len = 0;
    int totalLen = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, SHARED_KEY, iv) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    if (EVP_EncryptUpdate(ctx, output.data(), &len,
                          (unsigned char *)text.c_str(), text.size()) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }
    totalLen = len;

    if (EVP_EncryptFinal_ex(ctx, output.data() + totalLen, &len) != 1)
    {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }
    totalLen += len;

    EVP_CIPHER_CTX_free(ctx);
    output.resize(totalLen);
    return output;
}

int main()
{
    string serverIp = "127.0.0.1";
    string message;

    cout << "Enter message: ";
    getline(cin, message);

    int clientSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (clientSocket < 0)
    {
        cerr << "socket creation failed\n";
        return 1;
    }

    sockaddr_in serverAddr;
    memset(&serverAddr, 0, sizeof(serverAddr));
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(PORT);

    if (inet_pton(AF_INET, serverIp.c_str(), &serverAddr.sin_addr) <= 0)
    {
        cerr << "invalid server address\n";
        close(clientSocket);
        return 1;
    }

    if (connect(clientSocket, (sockaddr *)&serverAddr, sizeof(serverAddr)) < 0)
    {
        cerr << "server not running: " << strerror(errno) << endl;
        close(clientSocket);
        return 1;
    }

    cout << "server connected\n";

    uint32_t keyLengthNetwork = htonl(KEY_SIZE);
    if (!sendAll(clientSocket, &keyLengthNetwork, sizeof(keyLengthNetwork)) ||
        !sendAll(clientSocket, SHARED_KEY, KEY_SIZE))
    {
        cerr << "failed to send auth key\n";
        close(clientSocket);
        return 1;
    }

    unsigned char iv[IV_SIZE] = {0};
    vector<unsigned char> encrypted = encryptMessage(message, iv);
    if (encrypted.empty())
    {
        cerr << "encryption failed\n";
        close(clientSocket);
        return 1;
    }

    uint32_t cipherLengthNetwork = htonl((uint32_t)encrypted.size());
    if (!sendAll(clientSocket, &cipherLengthNetwork, sizeof(cipherLengthNetwork)) ||
        !sendAll(clientSocket, iv, IV_SIZE) ||
        !sendAll(clientSocket, encrypted.data(), encrypted.size()))
    {
        cerr << "failed to send encrypted message\n";
        close(clientSocket);
        return 1;
    }

    cout << "message sent\n";
    close(clientSocket);
    return 0;
}
