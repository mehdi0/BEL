// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
// Build: g++ -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=all -o vault vault.cpp
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

class Account {
public:
    int balances[4];
    char owner[16];

    // X1 stack/object buffer overflow: no length check before strcpy
    void setOwner(const char* name) {
        strcpy(this->owner, name);
    }

    // XS1 safe: bounded copy and explicit terminator
    void setOwnerSafe(const char* name) {
        strncpy(this->owner, name, sizeof(this->owner) - 1);
        this->owner[15] = 0;
    }

    // X2 out-of-bounds write in a member array
    void deposit(int slot, int amount) {
        this->balances[slot] = amount;
    }
};

// X3 command injection: std::string concatenation passed to the shell
int backup(const std::string& target) {
    std::string cmd = "tar czf /tmp/backup.tgz " + target;
    return system(cmd.c_str());
}

// X4 format string: user text used as the format
void logLine(const char* text) {
    printf(text);
}

// XS2 safe: constant format
void logLineSafe(const char* text) {
    printf("%s\n", text);
}

// X5 std::vector operator[] without a check (undefined behaviour, reads past the heap block)
int pick(const std::vector<int>& prices, int i) {
    return prices[i];
}

// X6 vector::at throws std::out_of_range: uncaught, it terminates the program (DoS)
int pickAt(int i) {
    std::vector<int> v(4);
    return v.at(i);
}

// XS3 safe: index checked against the size
int pickChecked(int i) {
    std::vector<int> v(4);
    if (i < 0 || i >= 4) {
        return -1;
    }
    return v[i];
}

// X7 heap overflow: memcpy into new char[16] with a length chosen by the user
void copyBlob(const char* data, int len) {
    char* buf = new char[16];
    memcpy(buf, data, len);
    delete[] buf;
}

// X8 division by zero
int ratio(int total, int parts) {
    return total / parts;
}

// X9 unbounded read from std::cin into a fixed array (like gets)
void readCode() {
    char code[8];
    std::cin >> code;
    printf("%s\n", code);
}

// XS4 safe: std::string grows as needed
void readCodeSafe() {
    std::string code;
    std::cin >> code;
    printf("%s\n", code.c_str());
}

int main(int argc, char** argv) {
    if (argc < 3) {
        return 1;
    }
    std::string cmd = argv[1];
    Account a;
    std::vector<int> prices(8);
    if (cmd == "owner") a.setOwner(argv[2]);
    if (cmd == "owner2") a.setOwnerSafe(argv[2]);
    if (cmd == "deposit") a.deposit(atoi(argv[2]), 100);
    if (cmd == "backup") backup(argv[2]);
    if (cmd == "log") logLine(argv[2]);
    if (cmd == "log2") logLineSafe(argv[2]);
    if (cmd == "price") return pick(prices, atoi(argv[2]));
    if (cmd == "at") return pickAt(atoi(argv[2]));
    if (cmd == "checked") return pickChecked(atoi(argv[2]));
    if (cmd == "blob") copyBlob(argv[2], (int)strlen(argv[2]));
    if (cmd == "ratio") return ratio(100, atoi(argv[2]));
    if (cmd == "code") readCode();
    if (cmd == "code2") readCodeSafe();
    return 0;
}
