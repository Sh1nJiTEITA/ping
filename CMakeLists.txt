

cmake_minimum_required(VERSION 4.0.0)

project(pinger)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD 23)


add_executable(pinger ${CMAKE_CURRENT_SOURCE_DIR}/main.cpp)





# add_executable(pinger2 ${CMAKE_CURRENT_SOURCE_DIR}/ping.cpp)


