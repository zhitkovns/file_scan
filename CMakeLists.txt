cmake_minimum_required(VERSION 3.10)
project(file_scan)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Автоматическое определение компилятора
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    set(IS_MSVC TRUE)
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    set(IS_GCC TRUE)
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    set(IS_CLANG TRUE)
endif()

include_directories(include)

add_executable(scanner_app
    src/scanner_app.cpp
    src/scanner.cpp
    src/md5.cpp
)

# Кроссплатформенные настройки линковки
if(WIN32)
    # Windows
    target_link_libraries(scanner_app ws2_32 crypt32)
else()
    # Unix/Linux
    find_package(Threads REQUIRED)
    target_link_libraries(scanner_app Threads::Threads)
    
    # Дополнительные библиотеки для Unix
    if(IS_GCC OR IS_CLANG)
        target_link_libraries(scanner_app dl)
    endif()
endif()

# Общие флаги компиляции
if(IS_MSVC)
    # Отключаем предупреждения для MSVC
    target_compile_options(scanner_app PRIVATE /W0)
else()
    # Флаги для GCC/Clang
    target_compile_options(scanner_app PRIVATE -Wall -Wextra -pedantic)
endif()

# Тесты
if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/googletest/CMakeLists.txt)
    add_subdirectory(googletest)
    
    add_executable(test_scanner
        test/test_scanner.cpp
        src/scanner.cpp
        src/md5.cpp
    )
    
    target_link_libraries(test_scanner gtest_main)
    
    if(WIN32)
        target_link_libraries(test_scanner ws2_32 crypt32)
    else()
        find_package(Threads REQUIRED)
        target_link_libraries(test_scanner Threads::Threads)
        if(IS_GCC OR IS_CLANG)
            target_link_libraries(test_scanner dl)
        endif()
    endif()
    
    include_directories(${gtest_SOURCE_DIR}/include)

    if(WIN32)
        add_custom_target(run_tests
            COMMAND test_scanner.exe
            DEPENDS test_scanner
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
        )
    else()
        add_custom_target(run_tests
            COMMAND ./test_scanner
            DEPENDS test_scanner
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
        )
    endif()
endif()

# Установочные цели
install(TARGETS scanner_app
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)

install(FILES include/scanner.hpp include/md5.hpp
    DESTINATION include
)

# Настройки сборки
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    # Отладочные флаги
    if(IS_MSVC)
        target_compile_options(scanner_app PRIVATE /Zi /Od)
    else()
        target_compile_options(scanner_app PRIVATE -g -O0)
    endif()
else()
    # Релизные флаги
    if(IS_MSVC)
        target_compile_options(scanner_app PRIVATE /O2)
    else()
        target_compile_options(scanner_app PRIVATE -O3)
    endif()
endif()

# Информация о сборке
message(STATUS "Compiler: ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "Platform: ${CMAKE_SYSTEM_NAME}")