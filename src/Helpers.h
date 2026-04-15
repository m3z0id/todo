#pragma once
#include <algorithm>
#include <string>
#include <sstream>
#include <cstdlib>
#include <filesystem>
#include <vector>
#include <fstream>
#include <format>

#include <openssl/evp.h>

#include "crypt/EncryptionFactory.h"

namespace Helpers {
    namespace fs = std::filesystem;

    inline std::string readEnviron(const std::string& name, const std::string& defaultValue) {
        char* val = std::getenv(name.c_str());

        if (val == nullptr) return defaultValue;
        return {val};
    }

    inline std::vector<std::string> readPathEnv() {
        std::vector<std::string> paths;
        std::string pathStr = readEnviron("PATH", "");
        if (pathStr.empty()) return {};

        std::stringstream ss(pathStr);
        std::string item;

        while (std::getline(ss, item, ':')) {
            paths.emplace_back(item);
        }

        return paths;
    }

    inline std::string expandWithPath(const std::string& program) {
        static std::vector<std::string> paths = readPathEnv();

        for (const auto& path : paths) {
            fs::path current = fs::path(path) / program;
            if (!fs::exists(current) || !fs::is_regular_file(current)) continue;

            fs::perms perms = fs::status(current).permissions();
            if ((perms & (fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec)) == fs::perms::none) continue;

            return current.string();
        }

        return "";
    }

    inline std::vector<uint8_t> sha256Of(const std::string& str) {
        std::vector<uint8_t> result;
        result.resize(32);
        uint32_t hashLen;

        EVP_MD_CTX* ctx = EVP_MD_CTX_create();
        EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
        EVP_DigestUpdate(ctx, str.data(), str.size());
        EVP_DigestFinal(ctx, result.data(), &hashLen);
        EVP_MD_CTX_free(ctx);

        return result;
    }

    inline std::vector<uint8_t> readFile(const fs::path& path) {
        std::ifstream file(path, std::ios::binary);
        if (!file) return {};

        file.seekg(0, std::ios::end);
        std::streamsize size = file.tellg();
        file.seekg(0, std::ios::beg);
        if (size == 0) return {};

        std::vector<uint8_t> buffer;
        buffer.reserve(static_cast<size_t>(size));
        buffer.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());

        return buffer;
    }

    inline std::string getDecryptedFileContent(const fs::path& path, const EncryptionFactory& factory) {
        std::vector<uint8_t> out = factory.AESDecrypt(readFile(path), {});
        return {out.begin(), out.end()};
    }

    inline void writeFile(const fs::path& path, const std::vector<uint8_t>& data) {
        std::ofstream f(path, std::ios::out | std::ios::binary);
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<long>(data.size()));
        f.close();
    }

    inline void encryptedWriteFile(const fs::path& path, const std::string& data, const EncryptionFactory& factory) {
        writeFile(path, factory.AESEncrypt({data.begin(), data.end()}, {}));
    }

    inline fs::path dirOf(const fs::path& path) {
        if (!fs::is_directory(path)) return path.parent_path();
        return path;
    }

    inline fs::path getNotesDir() {
        fs::path userHome = readEnviron("HOME", "");
        if (userHome.empty()) return {};

        fs::path notesDir = userHome / "Notes";
        if (!fs::is_directory(notesDir)) fs::create_directory(notesDir);
        return notesDir;
    }

    inline fs::path getNoteOf(const fs::path& path, const EncryptionFactory& factory) {
        static fs::path notesDir = getNotesDir();

        std::string name = dirOf(path).filename();

        fs::path notePath = notesDir / std::format("{}.md", name);
        if (!fs::is_regular_file(notePath)) {
            std::string newData = std::format("# {} To-Do List\n", name);
            std::vector<uint8_t> data(newData.begin(), newData.end());
            data = factory.AESEncrypt(data, {});

            writeFile(notePath, data);
        }

        return notePath;
    }

    inline fs::path getPathOnRamdisk(const fs::path& path) {
        static const auto RAMDISK = fs::path("/dev/shm");
        return RAMDISK / std::format("{}.md", dirOf(path).filename().string());
    }
}
