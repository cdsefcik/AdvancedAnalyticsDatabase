#include <arpa/inet.h> // IP address and byte-order conversion functions such as htons()
#include <netinet/in.h> // IPv4 networking structures such as sockaddr_in
#include <sys/socket.h> // Socket operations such as socket(), bind(), listen(), accept(), recv(), and send()
#include <unistd.h> // POSIX functions such as close()

#include <iostream> // Input/output streams
#include <sstream> // Parsing commands into individual components
#include <string> // Working with C++ strings
#include <thread> // Creating threads to handle clients
#include <mutex> // Synchronizing access to shared data
#include <unordered_map> // Storing key-value pairs
#include <cstring> // Memory functions such as memset()
#include <filesystem> // Used for operating system file/directory functions
#include <vector>
#include <array>
#include <stdexcept>
#include <termios.h> // Disable terminal echo when reading passwords
#include <sys/stat.h> // Restrictive file permissions
#include <sqlite3.h> // Persistent access table
#include <openssl/ssl.h> // TLS encrypted connections
#include <openssl/err.h>
#include <openssl/rand.h> // Cryptographically secure salts
#include <openssl/evp.h> // scrypt password hashing
#include <openssl/crypto.h> // Constant-time comparison

constexpr int PORT = 8080; // constexpr defines compile-time constants. PORT = 8080 specifies the TCP port the server listens on.
constexpr int BUFFER_SIZE = 1024; // BUFFER_SIZE = 1024 defines the size of the array used to receive data from clients.
constexpr size_t MAX_LINE = 65536;
constexpr size_t SALT_SIZE = 16;
constexpr size_t HASH_SIZE = 32;
constexpr uint64_t SCRYPT_N = 1 << 15, SCRYPT_R = 8, SCRYPT_P = 1;
const std::string DATA_DIRECTORY = "/var/lib/database";
const std::string ACCESS_FILE = DATA_DIRECTORY + "/access.db";
const std::string CERT_FILE = "/etc/database-server/server.crt";
const std::string KEY_FILE = "/etc/database-server/server.key";

std::unordered_map<std::string, std::string> database; // std::unordered_map is a hash-table-based container that stores key-value pairs.
std::mutex db_mutex; // A mutex ensures that only one thread at a time executes a protected critical section.

std::string readPassword(const std::string& prompt) {
    std::cout << prompt << std::flush;
    termios oldSettings{};
    bool hidden = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &oldSettings) == 0;
    if (hidden) {
        termios settings = oldSettings;
        settings.c_lflag &= ~ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &settings);
    }
    std::string password;
    bool ok = static_cast<bool>(std::getline(std::cin, password));
    if (hidden) { tcsetattr(STDIN_FILENO, TCSANOW, &oldSettings); std::cout << '\n'; }
    if (!ok) throw std::runtime_error("Password input failed");
    return password;
}

std::string hexEncode(const unsigned char* data, size_t size) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) { out += digits[data[i] >> 4]; out += digits[data[i] & 15]; }
    return out;
}

std::vector<unsigned char> hexDecode(const std::string& hex) {
    if (hex.size() % 2) throw std::runtime_error("Invalid stored hash");
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::runtime_error("Invalid stored hash");
    };
    std::vector<unsigned char> out;
    for (size_t i = 0; i < hex.size(); i += 2) out.push_back(static_cast<unsigned char>((nibble(hex[i]) << 4) | nibble(hex[i+1])));
    return out;
}

std::string deriveHash(const std::string& password, const unsigned char* salt, size_t saltSize) {
    std::array<unsigned char, HASH_SIZE> hash{};
    if (EVP_PBE_scrypt(password.c_str(), password.size(), salt, saltSize,
                       SCRYPT_N, SCRYPT_R, SCRYPT_P, 64 * 1024 * 1024, hash.data(), hash.size()) != 1)
        throw std::runtime_error("Password hashing failed");
    return hexEncode(hash.data(), hash.size());
}

void sqlCheck(int code, sqlite3* db) {
    if (code != SQLITE_OK) throw std::runtime_error(sqlite3_errmsg(db));
}

// This table is extensible: additional users, roles and disabled accounts are supported.
void initializeAccessTable() {
    if (!std::filesystem::is_directory(DATA_DIRECTORY))
        throw std::runtime_error("Missing " + DATA_DIRECTORY + ". Run the deployment script first.");
    bool firstRun = !std::filesystem::exists(ACCESS_FILE);
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(ACCESS_FILE.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        std::string error = db ? sqlite3_errmsg(db) : "SQLite open failed";
        if (db) sqlite3_close(db);
        throw std::runtime_error(error);
    }
    try {
        chmod(ACCESS_FILE.c_str(), 0600);
        sqlCheck(sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "username TEXT NOT NULL UNIQUE,"
            "salt TEXT NOT NULL,"
            "password_hash TEXT NOT NULL,"
            "role TEXT NOT NULL DEFAULT 'user',"
            "enabled INTEGER NOT NULL DEFAULT 1,"
            "created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);", nullptr, nullptr, nullptr), db);
        sqlite3_stmt* stmt = nullptr;
        sqlCheck(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM users", -1, &stmt, nullptr), db);
        int result = sqlite3_step(stmt);
        int count = result == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : -1;
        sqlite3_finalize(stmt);
        if (count < 0) throw std::runtime_error("Could not inspect users table");
        if (count == 0) {
            std::cout << (firstRun ? "No access table found. Create the first administrator.\n" : "Access table has no users. Create the first administrator.\n");
            std::string username;
            std::cout << "New admin username: " << std::flush;
            if (!std::getline(std::cin, username) || username.empty() || username.find_first_of(" \t\r\n") != std::string::npos || username.size() > 128)
                throw std::runtime_error("Invalid username (1-128 characters, no whitespace)");
            std::string password = readPassword("New admin password: ");
            std::string confirm = readPassword("Confirm password: ");
            if (password.size() < 12 || password != confirm) throw std::runtime_error("Passwords must match and contain at least 12 characters");
            std::array<unsigned char, SALT_SIZE> salt{};
            if (RAND_bytes(salt.data(), salt.size()) != 1) throw std::runtime_error("Could not generate salt");
            std::string hash = deriveHash(password, salt.data(), salt.size());
            OPENSSL_cleanse(password.data(), password.size());
            OPENSSL_cleanse(confirm.data(), confirm.size());
            stmt = nullptr;
            sqlCheck(sqlite3_prepare_v2(db, "INSERT INTO users(username,salt,password_hash,role) VALUES(?,?,?,'admin')", -1, &stmt, nullptr), db);
            std::string saltHex = hexEncode(salt.data(), salt.size());
            sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, saltHex.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, hash.c_str(), -1, SQLITE_TRANSIENT);
            result = sqlite3_step(stmt);
            sqlite3_finalize(stmt);
            if (result != SQLITE_DONE) throw std::runtime_error("Could not create administrator");
            std::cout << "Administrator created.\n";
        } else {
            std::cout << "Existing access table loaded (" << count << " user(s)).\n";
        }
    } catch (...) { sqlite3_close(db); throw; }
    sqlite3_close(db);
}

bool verifyCredentials(const std::string& username, const std::string& password) {
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(ACCESS_FILE.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_stmt* stmt = nullptr;
    bool valid = false;
    if (sqlite3_prepare_v2(db, "SELECT salt,password_hash FROM users WHERE username=? AND enabled=1", -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, username.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            try {
                std::string saltHex = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
                std::string storedHex = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
                auto salt = hexDecode(saltHex);
                auto stored = hexDecode(storedHex);
                auto actual = hexDecode(deriveHash(password, salt.data(), salt.size()));
                valid = salt.size() == SALT_SIZE && stored.size() == HASH_SIZE &&
                        CRYPTO_memcmp(stored.data(), actual.data(), HASH_SIZE) == 0;
            } catch (const std::exception&) { valid = false; }
        }
    }
    if (stmt) sqlite3_finalize(stmt);
    sqlite3_close(db);
    return valid;
}

// Read one complete newline-delimited command from TLS, not just one arbitrary TCP packet.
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

bool writeAll(SSL* ssl, const std::string& message) {
    size_t offset = 0;
    while (offset < message.size()) {
        int n = SSL_write(ssl, message.data() + offset, static_cast<int>(message.size() - offset));
        if (n <= 0) return false;
        offset += static_cast<size_t>(n);
    }
    return true;
}

std::string processCommand(const std::string& cmd) { // This function receives a command from a client, executes the requested database operation, and returns a response.
    std::stringstream ss(cmd); // This creates a string stream that allows the command to be parsed similarly to reading input from std::cin.
    std::string operation;
    ss >> operation; // The extraction operator >> reads the first whitespace-delimited token. EXE: operation = "SET"
    if (operation == "SET") { // The program checks whether the requested operation is SET.
        std::string key;
        if (!(ss >> key)) return "ERROR missing key\n"; // It then reads the next token as the key.
        std::string value;
        std::getline(ss, value); // Get the rest of the values.
        if (!value.empty() && value[0] == ' ') // The following code removes one leading space: !value.empty() ensures the string contains at least one character.
            value.erase(0, 1); // value.erase(0, 1) removes one character starting at position zero.
        {
            std::lock_guard<std::mutex> lock(db_mutex); // This is your critical section. The lock automatically releases at the closing brace (RAII).
            database[key] = value; // Insert a new key-value pair or update an existing one.
        }
        return "OK\n"; // The function returns an acknowledgment to the client.
    } else if (operation == "GET") {
        std::string key;
        if (!(ss >> key)) return "ERROR missing key\n";
        std::lock_guard<std::mutex> lock(db_mutex);
        auto it = database.find(key);
        if (it == database.end()) return "NOT_FOUND\n";
        return it->second + "\n";
    } else if (operation == "DELETE") {
        std::string key;
        if (!(ss >> key)) return "ERROR missing key\n";
        std::lock_guard<std::mutex> lock(db_mutex);
        database.erase(key);
        return "OK\n";
    }
    return "ERROR\n";
}

void handleClient(int clientSocket, SSL_CTX* context) {
    // Each client has its own SSL object and authenticated session.
    SSL* ssl = SSL_new(context);
    if (!ssl) { close(clientSocket); return; }
    SSL_set_fd(ssl, clientSocket);
    if (SSL_accept(ssl) != 1) {
        std::cerr << "TLS handshake failed\n";
        SSL_free(ssl);
        close(clientSocket);
        return;
    }
    std::string line;
    bool authenticated = false;
    // Protocol: AUTH username, followed by one password line over verified TLS.
    if (readLine(ssl, line) && line.rfind("AUTH ", 0) == 0) {
        std::string username = line.substr(5);
        std::string password;
        if (username.size() <= 128 && readLine(ssl, password)) {
            authenticated = verifyCredentials(username, password);
            OPENSSL_cleanse(password.data(), password.size());
        }
    }
    if (!authenticated) {
        writeAll(ssl, "AUTH_FAILED\n");
    } else if (writeAll(ssl, "AUTH_OK\n")) {
        while (readLine(ssl, line)) {
            if (line == "QUIT") { writeAll(ssl, "BYE\n"); break; }
            if (!writeAll(ssl, processCommand(line))) break;
        }
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(clientSocket);
    std::cout << "Client disconnected\n";
}

int main() {
    try {
        initializeAccessTable(); // Check for an access table and create the first admin if necessary.
        SSL_CTX* context = SSL_CTX_new(TLS_server_method());
        if (!context) throw std::runtime_error("Cannot create TLS context");
        if (SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) != 1 ||
            SSL_CTX_use_certificate_file(context, CERT_FILE.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_use_PrivateKey_file(context, KEY_FILE.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(context) != 1) {
            SSL_CTX_free(context);
            throw std::runtime_error("TLS certificate/key setup failed. Check /etc/database-server");
        }
        int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
        if (serverSocket < 0) { SSL_CTX_free(context); throw std::runtime_error("socket() failed"); }
        int opt = 1;
        setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in serverAddr{};
        serverAddr.sin_family = AF_INET;
        serverAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // Local-only default; change deliberately for remote deployment.
        serverAddr.sin_port = htons(PORT);
        if (bind(serverSocket, reinterpret_cast<sockaddr*>(&serverAddr), sizeof(serverAddr)) < 0 ||
            listen(serverSocket, 32) < 0) {
            close(serverSocket);
            SSL_CTX_free(context);
            throw std::runtime_error("bind()/listen() failed");
        }
        std::cout << "TLS database server listening on 127.0.0.1:" << PORT << '\n';
        while (true) {
            sockaddr_in clientAddr{};
            socklen_t len = sizeof(clientAddr);
            int clientSocket = accept(serverSocket, reinterpret_cast<sockaddr*>(&clientAddr), &len);
            if (clientSocket < 0) continue;
            std::cout << "Client connected\n";
            std::thread(handleClient, clientSocket, context).detach(); // Concurrent clients share the mutex-protected map.
        }
        close(serverSocket);
        SSL_CTX_free(context);
    } catch (const std::exception& e) {
        std::cerr << "Server error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
