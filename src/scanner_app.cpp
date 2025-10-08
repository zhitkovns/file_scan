#include "scanner.hpp"
#include <iostream>
#include <string>
#include <vector>

void printUsage(const char* program_name) {
    std::cout << "Usage: " << program_name << " --base <base_csv> --log <log_file> --path <directory_path>\n";
    std::cout << "Options:\n";
    std::cout << "  --base    Path to CSV file with malicious hashes\n";
    std::cout << "  --log     Path to output log file\n";
    std::cout << "  --path    Path to directory to scan\n";
    std::cout << "  --help    Show this help message\n";
}

bool parseArguments(int argc, char* argv[], std::string& base_path, 
                   std::string& log_path, std::string& scan_path) {
    if (argc < 2) {
        return false;
    }
    
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        
        if (arg == "--help") {
            return false;
        }
        else if (arg == "--base" && i + 1 < argc) {
            base_path = argv[++i];
        }
        else if (arg == "--log" && i + 1 < argc) {
            log_path = argv[++i];
        }
        else if (arg == "--path" && i + 1 < argc) {
            scan_path = argv[++i];
        }
    }
    
    return !base_path.empty() && !log_path.empty() && !scan_path.empty();
}

int main(int argc, char* argv[]) {
    std::string base_path, log_path, scan_path;
    
    if (!parseArguments(argc, argv, base_path, log_path, scan_path)) {
        printUsage(argv[0]);
        return 1;
    }
    
    FileScanner scanner;
    
    if (!scanner.loadMaliciousBase(base_path)) {
        std::cerr << "Failed to load malicious base file\n";
        return 1;
    }
    
    std::cout << "Starting scan of directory: " << scan_path << std::endl;
    std::cout << "Malicious base: " << base_path << std::endl;
    std::cout << "Log file: " << log_path << std::endl;
    std::cout << "Scanning..." << std::endl;
    
    scanner.scanDirectory(scan_path, log_path);
    
    return 0;
}