cmake_minimum_required(VERSION 4.2)
project(todo)

set(CMAKE_CXX_STANDARD 20)

add_executable(todo src/main.cpp
        src/Helpers.h
        src/crypt/EncryptionFactory.cpp)

target_link_options(todo PRIVATE -lssl -lcrypto)