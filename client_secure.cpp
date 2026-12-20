#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <iostream>
#include <string>
#include <cstring>
#include <termios.h> // Hide password input
#include <openssl/ssl.h> // TLS encryption
#include <openssl/err.h>
#include <openssl/crypto.h>

constexpr int PORT = 8080;
constexpr int BUFFER_SIZE = 1024;
constexpr size_t MAX_LINE = 65536;
const char* SERVER_IP = "127.0.0.1";
const char* TRUSTED_CERT = "./server.crt"; // Copy the server's public certificate here.

std::string readPassword(const std::string& prompt) {
    std::cout << prompt << std::flush;
    termios original{};
    bool hidden = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &original) == 0;
    if (hidden) { termios settings = original; settings.c_lflag &= ~ECHO; tcsetattr(STDIN_FILENO, TCSANOW, &settings); }
    std::string password;
    bool ok = static_cast<bool>(std::getline(std::cin, password));
    if (hidden) { tcsetattr(STDIN_FILENO, TCSANOW, &original); std::cout << '\n'; }
    if (!ok) throw std::runtime_error("Password input failed");
    return password;
}

bool writeAll(SSL* ssl, const std::string& message) {
    size_t offset = 0;
    while (offset < message.size()) {
        int n = SSL_write(ssl, message.data() + offset, static_cast<int>(message.size() - offset));
        if (n <= 0) return false;
        offset += static_cast<size_t>(n);
    }
    return true;
}

bool readLine(SSL* ssl, std::string& line) {
    line.clear();
    char ch;
    while (line.size() < MAX_LINE) {
        int n = SSL_read(ssl, &ch, 1);
        if (n <= 0) return false;
        if (ch == '\n') return true;
        if (ch != '\r') line += ch;
    }
    return false;
}

int main() {
    SSL_CTX* context = SSL_CTX_new(TLS_client_method());
    if (!context) { std::cerr << "Cannot initialize TLS\n"; return 1; }
    SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION);
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER, nullptr);
    if (SSL_CTX_load_verify_locations(context, TRUSTED_CERT, nullptr) != 1) {
        std::cerr << "Cannot load trusted server certificate: " << TRUSTED_CERT << '\n';
        SSL_CTX_free(context);
        return 1;
    }
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); SSL_CTX_free(context); return 1; }
    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(PORT);
    if (inet_pton(AF_INET, SERVER_IP, &serverAddr.sin_addr) != 1 ||
        connect(sock, reinterpret_cast<sockaddr*>(&serverAddr), sizeof(serverAddr)) < 0) {
        perror("connect"); close(sock); SSL_CTX_free(context); return 1;
    }
    SSL* ssl = SSL_new(context);
    if (!ssl) { close(sock); SSL_CTX_free(context); return 1; }
    SSL_set_fd(ssl, sock);
    // Verify both the certificate chain and the server IP address in the certificate's SAN.
    X509_VERIFY_PARAM* verify = SSL_get0_param(ssl);
    if (X509_VERIFY_PARAM_set1_ip_asc(verify, SERVER_IP) != 1) {
        std::cerr << "Could not configure server IP verification\n";
        SSL_free(ssl); close(sock); SSL_CTX_free(context); return 1;
    }
    if (SSL_connect(ssl) != 1 || SSL_get_verify_result(ssl) != X509_V_OK) {
        std::cerr << "TLS handshake or certificate verification failed\n";
        ERR_print_errors_fp(stderr);
        SSL_free(ssl); close(sock); SSL_CTX_free(context); return 1;
    }
    std::cout << "Encrypted TLS connection established\n";
    std::string username;
    std::cout << "Username: " << std::flush;
    if (!std::getline(std::cin, username) || username.empty() || username.size() > 128 || username.find_first_of(" \t\r\n") != std::string::npos) {
        std::cerr << "Invalid username\n";
        SSL_shutdown(ssl); SSL_free(ssl); close(sock); SSL_CTX_free(context); return 1;
    }
    std::string password;
    try { password = readPassword("Password: "); }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; SSL_free(ssl); close(sock); SSL_CTX_free(context); return 1; }
    bool sent = password.find_first_of("\r\n") == std::string::npos &&
                writeAll(ssl, "AUTH " + username + "\n" + password + "\n");
    OPENSSL_cleanse(password.data(), password.size());
    password.clear();
    std::string response;
    if (!sent || !readLine(ssl, response) || response != "AUTH_OK") {
        std::cerr << "Authentication failed or connection closed\n";
        SSL_shutdown(ssl); SSL_free(ssl); close(sock); SSL_CTX_free(context); return 1;
    }
    std::cout << "Authenticated\nCommands:\nSET key value\nGET key\nDELETE key\nQUIT\n\n";
    std::string command;
    while (true) {
        std::cout << "> " << std::flush;
        if (!std::getline(std::cin, command)) break;
        if (command.size() >= MAX_LINE) { std::cout << "Command too long\n"; continue; }
        if (!writeAll(ssl, command + "\n") || !readLine(ssl, response)) break;
        std::cout << response << '\n';
        if (command == "QUIT") break;
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(context);
    return 0;
}
