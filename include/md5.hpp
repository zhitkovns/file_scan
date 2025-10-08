#ifndef MD5_HPP
#define MD5_HPP

#include <string>

std::string md5_from_file(const std::string& filename);
std::string md5_from_string(const std::string& content);

#endif