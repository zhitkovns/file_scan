## Задача
Разработка утилиты для рекурсивного сканирования файловых директорий с целью обнаружения вредоносных файлов путем сравнения их MD5-хэшей с заданной базой вредоносных сигнатур.

## Техническое задание
- Рекурсивное сканирование заданной директории
- Определение "вредоносности" по MD5-хэшам
- Формирование детального отчета о сканировании
- Логирование результатов в файл
- Обработка больших файлов (более объема RAM)
- *Кроссплатформенность
(*) - В проект добавлено

## Структура проекта
```
file_scan/
├── CMakeLists.txt          # Конфигурация сборки
├── include/
│   ├── scanner.hpp         # Основная библиотека сканера
│   └── md5.hpp             # Библиотека MD5
├── src/
│   ├── scanner_app.cpp     # Главная функция
│   ├── scanner.cpp         # Реализация библиотеки сканера
│   └── md5.cpp             # Реализация библиотеки MD5
├── test/
│   └── test_scanner.cpp    # Тесты
├── googletest/             # Google Test фреймворк
├── test_folder/            # Набор файлов для проверки сканирования
├── base.csv                # База вредоносных хешей
└── report.log              # Файл логирования
```

## Форматы данных

### Входные данные:
1. **База вредоносных хэшей** (CSV формат):
   ```csv
   a9963513d093ffb2bc7ceb9807771ad4;Exploit
   ac6204ffeb36d2320e52f1d551cfa370;Dropper
   8ee70903f43b227eeb971262268af5a8;Downloader
   ```

2. **Директория для сканирования**: Любой путь к существующей папке

### Выходные данные:
1. **Лог-файл**:
   ```
   ============================================================
   Scan #1 started at: 2024-09-18 15:30:25
   Directory: /path/to/scan
   Malicious hashes loaded: 3
   
   File: /path/to/file.exe | Hash: a9963513d093ffb2bc7ceb9807771ad4 | Verdict: Exploit
   
   === Scan Results ===
   Total files processed: 150
   Malicious files found: 1
   Errors encountered: 2
   Time taken: 1250 ms
   Scan completed at: 2024-09-18 15:30:26
   ```

2. **Консольный вывод**: Краткая статистика сканирования

## Сборка проекта

### Требования:
- CMake 3.10+
- Компилятор C++17 (GCC, Clang, MSVC)

### Сборка:
```bash
# Создание папки сборки
mkdir build && cd build

# Генерация проекта
cmake .. && make

# Возвращение обратно в директорию проекта
cd ../
```

## Запуск утилиты

### Базовый запуск: 
(!): scanner_app находится в папке build

```bash
./build/scanner_app --base /path/to/malware_base.csv --log path/to/report_file.log --path /path/to/scan
```

### Параметры командной строки:
- `--base` : Путь к CSV файлу с вредоносными хэшами
- `--log`  : Путь к выходному лог-файлу  
- `--path` : Путь к сканируемой директории
- `--help` : Справка по использованию

### Пример:
```bash
./build/scanner_app --base base.csv --log report.log --path test_folder
```

## Запуск тестов

### Полный запуск тестов:
```bash
cd build && make test_scanner
./test_scanner
```

### Отдельные тесты:
```bash
./test_scanner --gtest_filter="*LoadMaliciousBase*"
```

### Кроссплатформенность:
- Windows (MinGW/MSVC)
- Linux (GCC/Clang) 
- macOS (Clang)