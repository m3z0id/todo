#include <format>
#include <iostream>
#include <string>
#include <unistd.h>
#include <sys/wait.h>

#include "Helpers.h"
#include "crypt/EncryptionFactory.h"

namespace fs = std::filesystem;

int main(int argc, char** argv) {
    std::string textEditor = Helpers::readEnviron("EDITOR", "nvim");
    std::string textEditorExec = Helpers::expandWithPath(textEditor);
    if (textEditorExec.empty()) {
        std::cerr << std::format("ERR: Program '{}' was not found! Specify a custom one with the EDITOR environment variable.\n", textEditor);
        return 1;
    }

    const char* pw = getpass("Enter password: ");
    std::string password(pw);
    std::vector<uint8_t> key = Helpers::sha256Of(password);

    EncryptionFactory factory(key);
    fs::path targetNote = Helpers::getNoteOf(fs::current_path(), factory);
    std::string data;
    try {
        data = Helpers::getDecryptedFileContent(targetNote, factory);
    } catch (std::runtime_error& e) {
        std::cerr << "ERR: Invalid password!\n";
        return 1;
    }

    fs::path ramdiskPath = Helpers::getPathOnRamdisk(fs::current_path());
    Helpers::writeFile(ramdiskPath, {data.begin(), data.end()});

    pid_t pid = fork();
    if (pid == -1) {
        std::cerr << std::format("ERR: fork() failed. Errno: {}\n", errno);
        return 1;
    }
    if (pid == 0) {  // child
        const char* av[] = {textEditorExec.c_str(), ramdiskPath.c_str(), nullptr};
        execvp(textEditorExec.c_str(), const_cast<char**>(av));

        std::cerr << std::format("ERR: Failed to execute program '{}'!\n", textEditorExec);
        return 1;
    }
    // parent

    int status = 0;
    waitpid(pid, &status, 0);

    std::vector<uint8_t> newContentsVec = Helpers::readFile(ramdiskPath);
    fs::remove_all(ramdiskPath);
    Helpers::encryptedWriteFile(targetNote, {newContentsVec.begin(), newContentsVec.end()}, factory);
}