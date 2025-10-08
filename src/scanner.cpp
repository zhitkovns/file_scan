#include "scanner.hpp"
#include "md5.hpp"
#include <iostream>
#include <fstream>
#include <filesystem>

namespace fs = std::filesystem;

FileScanner::FileScanner() : scan_count(0) {
    // Читаем последний номер сканирования из log-файла
    std::ifstream log_file("report.log");
    if (log_file.is_open()) {
        std::string line, last_scan_line;
        
        // Ищем последнюю строку с "Scan #"
        while (std::getline(log_file, line)) {
            if (line.find("Scan #") != std::string::npos) {
                last_scan_line = line;
            }
        }
        
        if (!last_scan_line.empty()) {
            size_t pos = last_scan_line.find("Scan #");
            if (pos != std::string::npos) {
                try {
                    // Извлекаем номер после "Scan #"
                    std::string number_str;
                    for (size_t i = pos + 6; i < last_scan_line.size(); ++i) {
                        if (std::isdigit(static_cast<unsigned char>(last_scan_line[i]))) {
                            number_str += last_scan_line[i];
                        } else {
                            break;
                        }
                    }
                    if (!number_str.empty()) {
                        scan_count = std::stoi(number_str);
                    }
                }
                catch (const std::exception& e) {
                    std::cerr << "Warning: Failed to parse scan number: " << e.what() << std::endl;
                    scan_count = 0;
                }
            }
        }
        log_file.close();
    }
}

bool FileScanner::loadMaliciousBase(const std::string& base_path) {
    std::ifstream base_file(base_path);
    if (!base_file.is_open()) {
        std::cerr << "Error: Cannot open base file: " << base_path << std::endl;
        return false;
    }
    
    std::string line;
    size_t line_number = 0;
    size_t valid_lines = 0;
    
    while (std::getline(base_file, line)) {
        line_number++;
        
        // Пропускаем пустые строки и комментарии
        if (line.empty() || line[0] == '#') {
            continue;
        }
        
        // Проверяем корректный формат: должен быть ровно один символ ';'
        size_t delimiter_pos = line.find(';');
        if (delimiter_pos == std::string::npos || delimiter_pos == 0) {
            std::cerr << "Warning: Invalid format at line " << line_number 
                      << " (missing or misplaced semicolon): " << line << std::endl;
            continue;
        }
        
        // Проверяем что после ';' есть текст
        if (delimiter_pos + 1 >= line.size()) {
            std::cerr << "Warning: Invalid format at line " << line_number 
                      << " (missing verdict after semicolon): " << line << std::endl;
            continue;
        }
        
        // Проверяем что нет дополнительных ';'
        if (line.find(';', delimiter_pos + 1) != std::string::npos) {
            std::cerr << "Warning: Invalid format at line " << line_number 
                      << " (multiple semicolons): " << line << std::endl;
            continue;
        }
        
        std::string hash = line.substr(0, delimiter_pos);
        std::string verdict = line.substr(delimiter_pos + 1);
        
        // Убираем пробелы и проверяем валидность
        hash.erase(hash.find_last_not_of(" \t\r\n") + 1);
        verdict.erase(verdict.find_last_not_of(" \t\r\n") + 1);
        
        if (hash.empty() || verdict.empty()) {
            std::cerr << "Warning: Empty hash or verdict at line " << line_number 
                      << ": " << line << std::endl;
            continue;
        }
        
        malicious_hashes_[hash] = verdict;
        valid_lines++;
    }
    
    base_file.close();
    
    if (valid_lines == 0) {
        std::cerr << "Error: No valid entries found in base file" << std::endl;
        return false;
    }
    
    std::cout << "Loaded " << valid_lines << " malicious hashes" << std::endl;
    return true;
}

std::string FileScanner::calculateMD5(const std::string& file_path) {
    try {
        return md5_from_file(file_path);
    }
    catch (const std::exception& e) {
        std::cerr << "Error calculating MD5 for " << file_path << ": " << e.what() << std::endl;
        return "";
    }
}

void FileScanner::logResult(std::ofstream& log_file, const std::string& file_path, 
                          const std::string& hash, const std::string& verdict) {
    log_file << "File: " << file_path 
             << " | Hash: " << hash 
             << " | Verdict: " << verdict 
             << std::endl;
}

void FileScanner::processFile(const fs::path& file_path, std::ofstream& log_file, ScanResult& result) {
    if (!fs::is_regular_file(file_path)) {
        return;
    }
    
    result.total_files++;
    
    try {
        std::string hash = calculateMD5(file_path.string());
        
        if (hash.empty()) {
            result.error_count++;
            std::cerr << "Error: Failed to calculate hash for " << file_path << std::endl;
            return;
        }
        
        auto it = malicious_hashes_.find(hash);
        if (it != malicious_hashes_.end()) {
            result.malicious_files++;
            logResult(log_file, file_path.string(), hash, it->second);
            std::cout << "Found malicious file: " << file_path << " (" << it->second << ")" << std::endl;
        }
    }
    catch (const fs::filesystem_error& e) {
        result.error_count++;
        std::cerr << "Filesystem error for " << file_path << ": " << e.what() << std::endl;
    }
    catch (const std::exception& e) {
        result.error_count++;
        std::cerr << "Error processing " << file_path << ": " << e.what() << std::endl;
    }
}

ScanResult FileScanner::scanDirectory(const std::string& directory_path, const std::string& log_path) {
    ScanResult result;
    auto start_time = std::chrono::high_resolution_clock::now();
    
    // Открываем файл для дописывания
    std::ofstream log_file(log_path, std::ios::app);
    if (!log_file.is_open()) {
        std::cerr << "Error: Cannot open log file: " << log_path << std::endl;
        return result;
    }
    
    // Добавляем разделитель между запусками
    log_file << "\n" << std::string(60, '=') << "\n";
    
    // Форматирование времени начала
    auto now = std::chrono::system_clock::now();
    std::time_t start_time_t = std::chrono::system_clock::to_time_t(now);
    std::tm start_tm = *std::localtime(&start_time_t);
    
    scan_count++;
    log_file << "Scan #" << scan_count << " started at: " 
             << std::put_time(&start_tm, "%Y-%m-%d %H:%M:%S") << "\n";
    log_file << "Directory: " << directory_path << "\n";
    log_file << "Malicious hashes loaded: " << malicious_hashes_.size() << "\n\n";
    
    try {
        std::cout << "Starting scan #" << scan_count << " of: " << directory_path << std::endl;
        std::cout << "Files will be logged to: " << log_path << std::endl;
        
        size_t files_processed = 0;
        for (const auto& entry : fs::recursive_directory_iterator(directory_path)) {
            try {
                processFile(entry.path(), log_file, result);
                files_processed++;
                
                // Вывод прогресса каждые 100 файлов
                if (files_processed % 100 == 0) {
                    std::cout << "Processed " << files_processed << " files... (" 
                              << result.malicious_files << " malicious found)" << std::endl;
                }
            }
            catch (const fs::filesystem_error& e) {
                result.error_count++;
                std::cerr << "Directory access error: " << e.what() << std::endl;
            }
        }
    }
    catch (const fs::filesystem_error& e) {
        std::cerr << "Error accessing directory: " << e.what() << std::endl;
        result.error_count++;
    }
    
    auto end_time = std::chrono::high_resolution_clock::now();
    result.duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);
    
    // Записываем итоги в лог
    log_file << "\n=== Scan Results ===\n";
    log_file << "Total files processed: " << result.total_files << "\n";
    log_file << "Malicious files found: " << result.malicious_files << "\n";
    log_file << "Errors encountered: " << result.error_count << "\n";
    log_file << "Time taken: " << result.duration.count() << " ms\n";
    
    // Форматированное время завершения
    auto end_now = std::chrono::system_clock::now();
    std::time_t end_time_t = std::chrono::system_clock::to_time_t(end_now);
    std::tm end_tm = *std::localtime(&end_time_t);
    log_file << "Scan completed at: " 
             << std::put_time(&end_tm, "%Y-%m-%d %H:%M:%S") << "\n";
    
    log_file.close();
    
    // Вывод итогов в консоль
    std::cout << "\n=== Scan Completed ===\n";
    std::cout << "Scan #" << scan_count << " results:\n";
    std::cout << "Total files processed: " << result.total_files << std::endl;
    std::cout << "Malicious files found: " << result.malicious_files << std::endl;
    std::cout << "Errors encountered: " << result.error_count << std::endl;
    std::cout << "Time taken: " << result.duration.count() << " ms" << std::endl;
    std::cout << "Log file: " << log_path << std::endl;
    
    return result;
}