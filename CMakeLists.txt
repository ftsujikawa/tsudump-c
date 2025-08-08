cmake_minimum_required(VERSION 3.10)
project(tsudump_c C)

set(CMAKE_C_STANDARD 23)

# デバッグ情報付きコンパイルの設定
set(CMAKE_BUILD_TYPE Debug)
set(CMAKE_C_FLAGS_DEBUG "-g -O0 -Wall -Wextra")

# リリース版の設定（オプション）
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")

add_executable(tsudump_c main.c)

# デバッグシンボルを含める
target_compile_options(tsudump_c PRIVATE -g)
