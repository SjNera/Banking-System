#include <iostream>
#include <vector>
#include <regex>
#include <string>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <utility>
#include <stdexcept>
#include <sodium.h> // For password hashing
#include <limits>   // For input clearing

// Your custom password hasher
#include "Password.h"

// OTP library headers
#include "otp.h"
#include "otpauthuri.h"

using namespace std;

// ================================================================
// MERGED USER CLASS
// (Now includes BankAccount properties)
// ================================================================
class User {
protected:
    string Username;
    string PasswordHash; // Stores the derived key (hex encoded)
    string PasswordSalt; // Stores the salt (hex encoded)
    string Gmail;
    string Number;
    string Key;          // Stores Base32 secret key for 2FA

    // --- Properties from BankAccount ---
    int AccountID;
    double Balance;

public:
    User() = default;
    User(string username, string passwordHash, string passwordSalt,
         string gmail, string number, string key, int accountID, double balance)
        : Username(std::move(username)),
          PasswordHash(std::move(passwordHash)),
          PasswordSalt(std::move(passwordSalt)),
          Gmail(std::move(gmail)),
          Number(std::move(number)),
          Key(std::move(key)),
          AccountID(accountID),
          Balance(balance) {}

    // --- Accessors ---
    string getUsername() { return Username; }
    string getPasswordHash() { return PasswordHash; }
    string getPasswordSalt() { return PasswordSalt; }
    string getGmail()    { return Gmail; }
    string getNumber()   { return Number; }
    string getKey()      { return Key; }
    int getAccountID()   { return AccountID; }
    double getBalance()  { return Balance; }

    // --- Mutators ---
    void setPasswordHash(const string& newHash) { PasswordHash = newHash; }
    void setPasswordSalt(const string& newSalt) { PasswordSalt = newSalt; }
    void setBalance(double newBalance) { Balance = newBalance; }
};


// ================================================================
// BANK SYSTEM CLASS
// (Manages all users and operations)
// ================================================================
class BankSystem {
private:
    vector<User> users;

    // Helper function to convert binary to hex string
    static string toHexString(const unsigned char* data, size_t length) {
        stringstream ss;
        ss << hex << setfill('0');
        for (size_t i = 0; i < length; i++) {
            ss << setw(2) << (int)data[i];
        }
        return ss.str();
    }

    // Helper function to convert hex string back to binary
    static void fromHexString(const string& hex, unsigned char* output, size_t output_size) {
        if (hex.length() != output_size * 2) {
            throw runtime_error("Invalid hex string length");
        }
        for (size_t i = 0; i < output_size; i++) {
            string byte = hex.substr(i * 2, 2);
            output[i] = (unsigned char)strtol(byte.c_str(), nullptr, 16);
        }
    }

    static string generateOTP(const string &b32_secret) {
        uint32_t code_int = generate_TOTP(b32_secret.c_str(), 6, 30, 0, HMAC::SHA256);
        std::stringstream ss;
        ss << std::setw(6) << std::setfill('0') << code_int;
        return ss.str();
    }

    static bool verifyOTP(const string &b32_secret, const string &userCode) {
        // Verify current, previous, and next codes for time drift tolerance
        string current_code = generateOTP(b32_secret);

        uint32_t prev_code_int = generate_TOTP(b32_secret.c_str(), 6, 30, 0, HMAC::SHA256, time(nullptr) - 30);
        std::stringstream ss;
        ss << std::setw(6) << std::setfill('0') << prev_code_int;
        string prev_code = ss.str();

        uint32_t next_code_int = generate_TOTP(b32_secret.c_str(), 6, 30, 0, HMAC::SHA256, time(nullptr) + 30);
        std::stringstream ss2;
        ss2 << std::setw(6) << std::setfill('0') << next_code_int;
        string next_code = ss2.str();

        return (userCode == current_code || userCode == prev_code || userCode == next_code);
    }

    // --- Finders ---
    User* findUser(const string& username) {
        for (auto &user : users) {
            if (user.getUsername() == username) {
                return &user;
            }
        }
        return nullptr;
    }

    User* findUser(int accountID) {
        for (auto &user : users) {
            if (user.getAccountID() == accountID) {
                return &user;
            }
        }
        return nullptr;
    }

    static bool isPasswordValid(const string& password) {
        regex pass_pattern("^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d).{8,20}$");
        return regex_match(password, pass_pattern);
    }

    // Hash password using your passwordHasher class
    static pair<string, string> hashPassword(const string& password) {
        passwordHasher hasher;
        hasher.generateKeyFromPassword(password);
        string hash_hex = toHexString(hasher.getKey(), crypto_secretbox_KEYBYTES);
        string salt_hex = toHexString(hasher.getSalt(), crypto_pwhash_SALTBYTES);
        return make_pair(hash_hex, salt_hex);
    }

    // Verify password using your passwordHasher class
    static bool verifyPassword(const string& password, const string& stored_hash_hex,
                              const string& stored_salt_hex) {
        try {
            unsigned char salt_binary[crypto_pwhash_SALTBYTES];
            fromHexString(stored_salt_hex, salt_binary, crypto_pwhash_SALTBYTES);
            passwordHasher hasher;
            hasher.regenerateKeyFromPassword(password, salt_binary);
            string new_hash_hex = toHexString(hasher.getKey(), crypto_secretbox_KEYBYTES);
            return (new_hash_hex == stored_hash_hex);
        } catch (const exception& e) {
            cerr << "Password verification error: " << e.what() << endl;
            return false;
        }
    }

    // --- Helper for input ---
    void static clearInput() {
        cin.clear();
        cin.ignore(numeric_limits<streamsize>::max(), '\n');
    }

public:
    // ================================================================
    // MODIFIED registerUser (AUTOMATIC KEY GENERATION)
    // ================================================================
    void registerUser(string &username, string &password, string &gmail, string &number, int accountID, double initialBalance)
    {
        // Check for existing users
        if (findUser(username) != nullptr) {
            cout << "Username already exists." << endl;
            return;
        }
        if (findUser(accountID) != nullptr) {
            cout << "Account ID already exists." << endl;
            return;
        }
        for (auto &user : users) {
            if (user.getGmail() == gmail) {
                cout << "Gmail already exists." << endl;
                return;
            }
            if (user.getNumber() == number) {
                cout << "Number already exists." << endl;
                return;
            }
        }

        // Validate input formats
        regex gmail_pattern("^[a-zA-Z0-9._]+@gmail\\.com$", regex_constants::icase);
        regex num_pattern("^09[0-9]{9}$");

        bool pass_ok  = isPasswordValid(password);
        bool gmail_ok = regex_match(gmail, gmail_pattern);
        bool num_ok   = regex_match(number, num_pattern);

        if (!pass_ok || !gmail_ok || !num_ok) {
            if (!pass_ok) cout << "Password must contain at least 1 uppercase, 1 lowercase, 1 number, and 8–20 characters long.\n";
            if (!gmail_ok) cout << "Invalid Gmail. It should end with '@gmail.com' and contain valid characters.\n";
            if (!num_ok) cout << "Invalid phone number. It should start with 09 and have 11 digits.\n";
            return;
        }

        if (pass_ok && gmail_ok && num_ok)
        {
            try {
                // --- AUTOMATIC KEY GENERATION ---
                // Generate a new Base32 secret key for 2FA (52 chars for SHA256)
                const unsigned int SECRET_LEN = 53; // 52 chars + null terminator
                char key_buffer[SECRET_LEN];
                generate_b32_secret(key_buffer, SECRET_LEN);
                key_buffer[SECRET_LEN - 1] = '\0';
                string user_key = key_buffer;
                // --- END OF KEY GENERATION ---

                // Hash the password
                auto [password_hash, password_salt] = hashPassword(password);

                // Store the new user
                users.emplace_back(username, password_hash, password_salt, gmail, number, user_key, accountID, initialBalance);

                // Generate QR Code URI for convenience
                OTPAuthURI uri(gmail, user_key, HMAC::SHA256, "Bonifacio Bank", 6, std::chrono::seconds(30));
                string uri_string = uri.ToString();

                // --- MODIFIED CONFIRMATION MESSAGE ---
                cout << "\n========================================\n";
                cout << "   REGISTRATION SUCCESSFUL!\n";
                cout << "========================================\n\n";
                cout << "IMPORTANT: Set up 2FA on your authenticator app NOW\n";
                cout << "----------------------------------------\n";
                cout << "1. Open your authenticator app (Google Authenticator, Authy, etc.)\n";
                cout << "2. Select 'Add Account' or '+'\n";
                cout << "3. Choose 'Enter a setup key' or 'Manual entry'\n\n";
                cout << "Account Name: " << gmail << "\n";
                cout << "Your Key: " << user_key << "\n\n"; // <-- Display the generated key
                cout << "OR scan this QR code URI:\n";
                cout << uri_string << "\n\n";
                cout << "========================================\n";
                cout << "You can now log in with 2FA enabled.\n";
                cout << "========================================\n\n";

            } catch (const std::exception& e) {
                cout << "Error during registration: " << e.what() << endl;
            }
        }
    }

    // ================================================================
    // MODIFIED loginUser (returns User* on success)
    // ================================================================
    User* loginUser(const string &username, const string &password) {
        User* user = findUser(username);

        if (user == nullptr) {
            cout << "Invalid username or password." << endl;
            return nullptr;
        }

        // Step 1: Verify password
        if (!verifyPassword(password, user->getPasswordHash(), user->getPasswordSalt())) {
            cout << "Invalid username or password." << endl;
            return nullptr;
        }
        cout << "\nPassword verified!" << endl;

        // Step 2: Request 2FA code
        cout << "\n--- Two-Factor Authentication ---" << endl;
        cout << "Open your authenticator app and enter the 6-digit code:\n";

        string code;
        int attempts = 0;
        const int MAX_ATTEMPTS = 3;

        while (attempts < MAX_ATTEMPTS) {
            cout << "Enter 2FA code: ";
            cin >> code;
            clearInput();

            if (code.length() != 6 || !all_of(code.begin(), code.end(), ::isdigit)) {
                cout << "Invalid format. Code must be 6 digits.\n";
                attempts++;
                continue;
            }

            if (verifyOTP(user->getKey(), code)) {
                cout << "\n========================================\n";
                cout << "   LOGIN SUCCESSFUL!\n";
                cout << "========================================\n";
                cout << "Welcome back, " << user->getUsername() << "!\n";
                cout << "========================================\n\n";
                return user; // Return pointer to the logged-in user
            } else {
                attempts++;
                if (attempts < MAX_ATTEMPTS) {
                    cout << "Invalid or expired 2FA code. "
                         << (MAX_ATTEMPTS - attempts) << " attempt(s) remaining.\n";
                }
            }
        }
        cout << "\nToo many failed attempts. Login denied.\n";
        return nullptr; // Login failed
    }

    // ================================================================
    // MODIFIED forgotPassword (NO EMAIL)
    // ================================================================
    void forgotPassword() {
        string username, gmail;
        cout << "\n========================================\n";
        cout << "   FORGOT PASSWORD\n";
        cout << "========================================\n";
        cout << "Enter your username: ";
        cin >> username;
        clearInput();
        cout << "Enter your registered Gmail: ";
        cin >> gmail;
        clearInput();

        User* user = findUser(username);
        if (user == nullptr || user->getGmail() != gmail) {
            cout << "Account not found. Please check your Username and Gmail.\n";
            return;
        }

        string user_key = user->getKey();
        if (user_key.empty()) {
            cout << "Error: No security key found. Cannot reset password.\n";
            return;
        }

        // Verify identity using 2FA app
        string enteredOTP;
        cout << "\nTo verify your identity, please open your authenticator app.\n";
        cout << "Enter the 6-digit OTP: ";
        cin >> enteredOTP;
        clearInput();

        if (!verifyOTP(user_key, enteredOTP)) {
            cout << "Invalid or expired OTP. Password reset failed.\n";
            return;
        }

        cout << "Identity verified!\n\n";

        // Get new password
        string newPassword1, newPassword2;
        cout << "Enter your new password: ";
        cin >> newPassword1;
        clearInput();
        cout << "Confirm your new password: ";
        cin >> newPassword2;
        clearInput();

        if (newPassword1 != newPassword2) {
            cout << "Passwords do not match. Password reset failed.\n";
            return;
        }
        if (!isPasswordValid(newPassword1)) {
            cout << "New password does not meet requirements.\n";
            return;
        }

        // Hash and set new password
        try {
            auto [new_hash, new_salt] = hashPassword(newPassword1);
            user->setPasswordHash(new_hash);
            user->setPasswordSalt(new_salt);
            cout << "\n========================================\n";
            cout << "Password successfully reset!\n";
            cout << "========================================\n\n";
        } catch (const std::exception& e) {
            cout << "Error: Failed to set new password: " << e.what() << endl;
        }
    }

    // ================================================================
    // NEW Banking Functions
    // ================================================================

    void showAccountSummary(User* loggedInUser) {
        if (loggedInUser == nullptr) return;

        cout << "\n========================================\n";
        cout << "   ACCOUNT SUMMARY\n";
        cout << "========================================\n";
        cout << "Username:    " << loggedInUser->getUsername() << "\n";
        cout << "Account ID:  " << loggedInUser->getAccountID() << "\n";
        cout << "Gmail:       " << loggedInUser->getGmail() << "\n";
        cout << "Phone:       " << loggedInUser->getNumber() << "\n";
        cout << "----------------------------------------\n";
        cout << "Balance:     $" << fixed << setprecision(2) << loggedInUser->getBalance() << "\n";
        cout << "========================================\n\n";
    }

    void transferFunds(User* loggedInUser) {
        if (loggedInUser == nullptr) return;

        cout << "\n========================================\n";
        cout << "   TRANSFER FUNDS\n";
        cout << "========================================\n";

        int recipientID;
        double amount;

        cout << "Enter Recipient Account ID: ";
        cin >> recipientID;
        if (cin.fail()) { clearInput(); cout << "Invalid ID.\n"; return; }

        cout << "Enter Amount to Transfer: $";
        cin >> amount;
        if (cin.fail() || amount <= 0) { clearInput(); cout << "Invalid amount.\n"; return; }

        clearInput(); // Clear trailing newline

        // --- Find Recipient ---
        User* recipientUser = findUser(recipientID);
        if (recipientUser == nullptr) {
            cout << "Error: Recipient account not found.\n";
            return;
        }
        if (recipientUser->getAccountID() == loggedInUser->getAccountID()) {
            cout << "Error: Cannot transfer to yourself.\n";
            return;
        }
        // --- Check Balance ---
        if (loggedInUser->getBalance() < amount) {
            cout << "Error: Insufficient funds.\n";
            return;
        }

        // --- 2FA Check for Transaction ---
        cout << "\n--- TRANSACTION SECURITY CHECK ---\n";
        cout << "Enter your 6-digit 2FA code to confirm the transfer:\n";
        string code;
        cout << "Enter 2FA code: ";
        cin >> code;
        clearInput();

        if (verifyOTP(loggedInUser->getKey(), code)) {
            // --- SUCCESS ---
            loggedInUser->setBalance(loggedInUser->getBalance() - amount);
            recipientUser->setBalance(recipientUser->getBalance() + amount);

            cout << "\n========================================\n";
            cout << "   TRANSFER SUCCESSFUL!\n";
            cout << "========================================\n";
            cout << "$" << fixed << setprecision(2) << amount << " sent to " << recipientUser->getUsername() << ".\n";
            cout << "Your new balance: $" << loggedInUser->getBalance() << "\n";
            cout << "========================================\n\n";
        } else {
            cout << "Error: Invalid 2FA code. Transaction CANCELED.\n";
        }
    }
};

// ================================================================
// NEW MAIN FUNCTION
// (With nested login menu)
// ================================================================
int main() {
    if (sodium_init() < 0) {
        cerr << "Critical Error: Could not initialize libsodium!" << endl;
        return 1;
    }

    BankSystem bank;
    User* loggedInUser = nullptr; // Pointer to store session

    while (true) {
        // --- Logged-Out Menu ---
        cout << "\n========================================\n";
        cout << "   BONIFACIO BANK CORPORATION\n";
        cout << "========================================\n";
        cout << "1. Register New Account\n";
        cout << "2. Login\n";
        cout << "3. Forgot Password\n";
        cout << "4. Exit\n";
        cout << "========================================\n";
        cout << "Enter your choice: ";

        int choice;
        cin >> choice;
        if (cin.fail()) {
            cin.clear();
            cin.ignore(numeric_limits<streamsize>::max(), '\n');
            cout << "Invalid choice.\n";
            continue;
        }
        cin.ignore(numeric_limits<streamsize>::max(), '\n'); // Clear newline

        switch (choice) {
            case 1: { // --- Register ---
                string username, password, gmail, number;
                int accountID;
                double balance;
                cout << "\n--- Registration ---\n";
                cout << "Enter username: "; cin >> username;
                cout << "Enter password: "; cin >> password;
                cout << "Enter Gmail: "; cin >> gmail;
                cout << "Enter phone number: "; cin >> number;
                cout << "Enter new Account ID (e.g., 101): "; cin >> accountID;
                cout << "Enter initial deposit: $"; cin >> balance;
                cin.ignore(numeric_limits<streamsize>::max(), '\n'); // Clear

                if (cin.fail() || balance < 0 || accountID <= 0) {
                    cout << "Invalid account ID or balance.\n";
                    cin.clear();
                    cin.ignore(numeric_limits<streamsize>::max(), '\n');
                    break;
                }
                bank.registerUser(username, password, gmail, number, accountID, balance);
                break;
            }
            case 2: { // --- Login ---
                string username, password;
                cout << "\n--- Login ---\n";
                cout << "Enter username: "; cin >> username;
                cout << "Enter password: "; cin >> password;
                cin.ignore(numeric_limits<streamsize>::max(), '\n'); // Clear

                loggedInUser = bank.loginUser(username, password);

                // --- Logged-In Menu ---
                while (loggedInUser != nullptr) {
                    cout << "\n--- Main Menu (Logged in as " << loggedInUser->getUsername() << ") ---\n";
                    cout << "1. Transfer Funds\n";
                    cout << "2. Account Summary\n";
                    cout << "3. Logout\n";
                    cout << "----------------------------------------\n";
                    cout << "Enter your choice: ";

                    int loggedInChoice;
                    cin >> loggedInChoice;
                    if (cin.fail()) {
                        cin.clear();
                        cin.ignore(numeric_limits<streamsize>::max(), '\n');
                        cout << "Invalid choice.\n";
                        continue;
                    }
                    cin.ignore(numeric_limits<streamsize>::max(), '\n'); // Clear

                    switch (loggedInChoice) {
                        case 1:
                            bank.transferFunds(loggedInUser);
                            break;
                        case 2:
                            bank.showAccountSummary(loggedInUser);
                            break;
                        case 3:
                            loggedInUser = nullptr; // This logs the user out
                            cout << "\nLogging out...\n";
                            break;
                        default:
                            cout << "Invalid choice. Please try again.\n";
                            break;
                    }
                }
                break;
            }
            case 3: // --- Forgot Password ---
                bank.forgotPassword();
                break;
            case 4: // --- Exit ---
                cout << "\nThank you for banking with Bonifacio Bank Corporation.\n";
                cout << "Goodbye!\n";
                return 0;
            default:
                cout << "Invalid choice. Please try again.\n";
                break;
        }
    }
}