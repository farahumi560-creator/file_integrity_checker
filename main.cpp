#include <iostream>
#include <fstream>
#include <string>
#include <iomanip>
#include <sstream>
#include <openssl/evp.h>

using namespace std;

// Function to calculate the SHA-256 hash of a file
bool calculateHash(const string& filename, string& result) {

    // Open the file in binary mode
    ifstream file(filename, ios::binary);

    // Check if the file opened successfully
    if (!file.is_open()) {
        cerr << "Error: Cannot open file." << endl;
        return false;
    }

    // Create an OpenSSL hashing context
    EVP_MD_CTX* context = EVP_MD_CTX_new();

    if (context == nullptr) {
        cerr << "Error: Could not create hash context." << endl;
        return false;
    }

    // Initialize the context with SHA-256
    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1) {
        cerr << "Error: Hash initialization failed." << endl;
        EVP_MD_CTX_free(context);
        return false;
    }

    // Buffer used to read the file in chunks
    char buffer[4096];

    // Read the file until there is no more data
    while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {

        // Add the file data to the hash calculation
        if (EVP_DigestUpdate(context, buffer, file.gcount()) != 1) {
            cerr << "Error: Could not update hash." << endl;
            EVP_MD_CTX_free(context);
            return false;
        }
    }

    // Check whether a reading error occurred
    if (file.bad()) {
        cerr << "Error: Failed while reading the file." << endl;
        EVP_MD_CTX_free(context);
        return false;
    }

    // Store the final hash
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hashLength = 0;

    if (EVP_DigestFinal_ex(context, hash, &hashLength) != 1) {
        cerr << "Error: Could not finish hash calculation." << endl;
        EVP_MD_CTX_free(context);
        return false;
    }

    // Release the OpenSSL context
    EVP_MD_CTX_free(context);

    // Convert the hash into a hexadecimal string
    stringstream hexHash;

    for (unsigned int i = 0; i < hashLength; i++) {
        hexHash << hex << setw(2) << setfill('0')
                << static_cast<int>(hash[i]);
    }

    result = hexHash.str();

    return true;
}

// Function to save the original hash
bool saveBaseline(const string& hash) {

    ofstream baseline("baseline.sha256");

    if (!baseline.is_open()) {
        cerr << "Error: Could not save baseline." << endl;
        return false;
    }

    baseline << hash;

    baseline.close();

    return true;
}

// Function to read the saved hash
bool loadBaseline(string& savedHash) {

    ifstream baseline("baseline.sha256");

    if (!baseline.is_open()) {
        cerr << "Error: No baseline found. Generate one first." << endl;
        return false;
    }

    getline(baseline, savedHash);

    return !savedHash.empty();
}

// Function to generate a baseline
void generateBaseline() {

    string filename;
    string hash;

    cout << "Enter the filename: ";
    getline(cin, filename);

    if (filename.empty()) {
        cout << "Filename cannot be empty." << endl;
        return;
    }

    if (calculateHash(filename, hash)) {

        if (saveBaseline(hash)) {
            cout << "\nBaseline generated successfully!" << endl;
            cout << "SHA-256: " << hash << endl;
        }
    }
}

// Function to verify file integrity
void verifyFile() {

    string filename;
    string currentHash;
    string savedHash;

    cout << "Enter the filename: ";
    getline(cin, filename);

    if (filename.empty()) {
        cout << "Filename cannot be empty." << endl;
        return;
    }

    // Calculate the current file hash
    if (!calculateHash(filename, currentHash)) {
        return;
    }

    // Load the previously saved hash
    if (!loadBaseline(savedHash)) {
        return;
    }

    cout << "\nOriginal hash: " << savedHash << endl;
    cout << "Current hash:  " << currentHash << endl;

    // Compare the two hashes
    if (currentHash == savedHash) {

        cout << "\n[OK] File integrity verified!" << endl;
        cout << "No modifications detected." << endl;

    } else {

        cout << "\n[WARNING] File has been modified!" << endl;
        cout << "Integrity check failed." << endl;
    }
}

// Main function
int main() {

    string choice;

    cout << "====================================" << endl;
    cout << "       FILE INTEGRITY CHECKER" << endl;
    cout << "====================================" << endl;

    // Display the program menu
    while (true) {

        cout << "\n1. Generate File Baseline" << endl;
        cout << "2. Verify File Integrity" << endl;
        cout << "3. Exit" << endl;

        cout << "\nEnter your choice: ";
        getline(cin, choice);

        if (choice == "1") {

            generateBaseline();

        } else if (choice == "2") {

            verifyFile();

        } else if (choice == "3") {

            cout << "\nThank you for using File Integrity Checker!"
                 << endl;
            break;

        } else {

            cout << "\nInvalid choice. Please try again." << endl;
        }
    }

    return 0;
}