#ifndef SCANNER_HPP
#define SCANNER_HPP

#include <string>
#include <vector>
#include <unordered_map>
#include <filesystem>
#include <fstream>
#include <chrono>

struct ScanResult {
    size_t total_files = 0;
    size_t malicious_files = 0;
    size_t error_count = 0;
    std::chrono::milliseconds duration{0};
};

class FileScanner {
public:
    FileScanner();
    
    bool loadMaliciousBase(const std::string& base_path);
    ScanResult scanDirectory(const std::string& directory_path, const std::string& log_path);
    
private:
    std::unordered_map<std::string, std::string> malicious_hashes_;
    int scan_count;

    std::string calculateMD5(const std::string& file_path);
    void processFile(const std::filesystem::path& file_path, std::ofstream& log_file, ScanResult& result);
    void logResult(std::ofstream& log_file, const std::string& file_path, 
                  const std::string& hash, const std::string& verdict);
};

#endif