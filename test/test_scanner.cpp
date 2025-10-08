#include "scanner.hpp"
#include "md5.hpp"
#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>

namespace fs = std::filesystem;

class FileScannerTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Создаем тестовые файлы
        fs::create_directories("test_data");
        
        std::ofstream base("test_base.csv");
        base << "5d41402abc4b2a76b9719d911017c592;TestVirus\n";
        base << "9f86d081884c7d659a2feaa0c55ad015;AnotherVirus\n";
        base.close();
        
        std::ofstream file1("test_data/clean_file.txt");
        file1 << "This is a clean file";
        file1.close();
        
        std::ofstream file2("test_data/malicious_file.txt");
        file2 << "hello";
        file2.close();
        
        // Перенаправляем вывод для тихих тестов
        if (!verbose_output) {
            original_cout_buf = std::cout.rdbuf();
            original_cerr_buf = std::cerr.rdbuf();
            std::cout.rdbuf(null_stream.rdbuf());
            std::cerr.rdbuf(null_stream.rdbuf());
        }
    }
    
    void TearDown() override {
        // Восстанавливаем вывод
        if (!verbose_output) {
            std::cout.rdbuf(original_cout_buf);
            std::cerr.rdbuf(original_cerr_buf);
        }
        
        // Очищаем тестовые файлы
        if (fs::exists("test_base.csv")) fs::remove("test_base.csv");
        if (fs::exists("test_data")) fs::remove_all("test_data");
        if (fs::exists("test_log.log")) fs::remove("test_log.log");
        if (fs::exists(".last_scan")) fs::remove(".last_scan");
    }
    
    static void SetUpTestSuite() {
        // Можно установить verbose_output = true для отладки
        verbose_output = false;
    }
    
private:
    std::streambuf* original_cout_buf;
    std::streambuf* original_cerr_buf;
    std::stringstream null_stream;
    static bool verbose_output;
};

bool FileScannerTest::verbose_output = false;

// Тест загрузки базы вредоносных хэшей
TEST_F(FileScannerTest, LoadMaliciousBase) {
    FileScanner scanner;
    EXPECT_TRUE(scanner.loadMaliciousBase("test_base.csv"));
}

// Тест загрузки несуществующей базы
TEST_F(FileScannerTest, LoadNonExistentBase) {
    FileScanner scanner;
    EXPECT_FALSE(scanner.loadMaliciousBase("non_existent.csv"));
}

// Тест сканирования директории
TEST_F(FileScannerTest, ScanDirectory) {
    FileScanner scanner;
    ASSERT_TRUE(scanner.loadMaliciousBase("test_base.csv"));
    
    ScanResult result = scanner.scanDirectory("test_data", "test_log.log");
    
    EXPECT_GT(result.total_files, 0);
    EXPECT_GE(result.malicious_files, 0);
    EXPECT_GE(result.error_count, 0);
}

// Тест обнаружения вредоносного файла
TEST_F(FileScannerTest, DetectMaliciousFile) {
    FileScanner scanner;
    ASSERT_TRUE(scanner.loadMaliciousBase("test_base.csv"));
    
    ScanResult result = scanner.scanDirectory("test_data", "test_log.log");
    
    // Должен найти хотя бы один вредоносный файл
    EXPECT_GE(result.malicious_files, 1);
}

// Тест работы с несуществующей директорией
TEST_F(FileScannerTest, ScanNonExistentDirectory) {
    FileScanner scanner;
    ScanResult result = scanner.scanDirectory("non_existent_dir", "test_log.log");
    
    EXPECT_EQ(result.total_files, 0);
    EXPECT_GT(result.error_count, 0);
}

// Тест вычисления MD5
TEST_F(FileScannerTest, CalculateMD5) {
    // Создаем тестовый файл
    std::ofstream test_file("test_file.txt");
    test_file << "test";
    test_file.close();
    
    std::string hash = md5_from_file("test_file.txt");
    EXPECT_EQ(hash, "098f6bcd4621d373cade4e832627b4f6");
    
    fs::remove("test_file.txt");
}

// Тест MD5 от строки
TEST_F(FileScannerTest, CalculateMD5FromString) {
    std::string hash = md5_from_string("hello");
    EXPECT_EQ(hash, "5d41402abc4b2a76b9719d911017c592");
}

// Тест пустого файла
TEST_F(FileScannerTest, EmptyFileMD5) {
    std::ofstream empty_file("empty.txt");
    empty_file.close();
    
    std::string hash = md5_from_file("empty.txt");
    EXPECT_EQ(hash, "d41d8cd98f00b204e9800998ecf8427e");
    
    fs::remove("empty.txt");
}

// Тест несуществующего файла
TEST_F(FileScannerTest, NonExistentFileMD5) {
    std::string hash = md5_from_file("non_existent_file.txt");
    EXPECT_TRUE(hash.empty());
}

// Тест большого файла
TEST_F(FileScannerTest, LargeFileMD5) {
    // Создаем файл размером 1MB
    std::ofstream large_file("large_file.bin", std::ios::binary);
    std::vector<char> buffer(1024 * 1024, 'A');
    large_file.write(buffer.data(), buffer.size());
    large_file.close();
    
    std::string hash = md5_from_file("large_file.bin");
    EXPECT_FALSE(hash.empty());
    
    fs::remove("large_file.bin");
}

// Тест повторного сканирования
TEST_F(FileScannerTest, MultipleScans) {
    FileScanner scanner;
    ASSERT_TRUE(scanner.loadMaliciousBase("test_base.csv"));
    
    // Первое сканирование
    ScanResult result1 = scanner.scanDirectory("test_data", "test_log.log");
    
    // Второе сканирование
    ScanResult result2 = scanner.scanDirectory("test_data", "test_log.log");
    
    // Результаты должны быть одинаковыми
    EXPECT_EQ(result1.total_files, result2.total_files);
    EXPECT_EQ(result1.malicious_files, result2.malicious_files);
}

// Тест обработки ошибок доступа
TEST_F(FileScannerTest, AccessErrorHandling) {
    FileScanner scanner;
    
    // Пытаемся сканировать системную директорию (скорее всего будет ошибка доступа)
    ScanResult result = scanner.scanDirectory("/root", "test_log.log");
    
    // Должны быть ошибки, но программа не должна падать
    EXPECT_GE(result.error_count, 0);
}

// Тест формата CSV файла
TEST_F(FileScannerTest, InvalidCSVFormat) {
    // Создаем некорректный CSV
    std::ofstream bad_csv("bad_csv.csv");
    bad_csv << "invalid_line_without_semicolon\n";
    bad_csv << "hash;too;many;columns\n";
    bad_csv.close();
    
    FileScanner scanner;
    EXPECT_FALSE(scanner.loadMaliciousBase("bad_csv.csv"));
    
    fs::remove("bad_csv.csv");
}

// Тест очистки лог файла
TEST_F(FileScannerTest, LogFileAppendMode) {
    FileScanner scanner;
    ASSERT_TRUE(scanner.loadMaliciousBase("test_base.csv"));
    
    // Первое сканирование
    scanner.scanDirectory("test_data", "test_log.log");
    
    // Второе сканирование - должно дописаться в конец
    scanner.scanDirectory("test_data", "test_log.log");
    
    // Проверяем что файл содержит несколько записей
    std::ifstream log_file("test_log.log");
    std::string content((std::istreambuf_iterator<char>(log_file)), 
                       std::istreambuf_iterator<char>());
    
    // Должно быть несколько разделителей "======"
    size_t separator_count = 0;
    size_t pos = 0;
    while ((pos = content.find("======", pos)) != std::string::npos) {
        ++separator_count;
        pos += 6;
    }
    
    EXPECT_GE(separator_count, 2);
}

int main(int argc, char **argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}