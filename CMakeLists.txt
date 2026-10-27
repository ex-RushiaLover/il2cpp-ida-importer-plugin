cmake_minimum_required(VERSION 3.20)
project(il2cpp_importer LANGUAGES CXX VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(IL2CPP_BUILD_TOOLS "Build the idalib-based headless importer/benchmark CLI" ON)

# --- IDA SDK ---------------------------------------------------------------
# Point IDASDK at the SDK's src/ directory (the one containing include/ and lib/).
set(IDASDK "$ENV{IDASDK}" CACHE PATH "Path to IDA SDK (directory containing include/ and lib/)")
if(NOT IDASDK OR NOT EXISTS "${IDASDK}/include/pro.h")
  message(FATAL_ERROR "IDA SDK not found. Configure with -DIDASDK=/path/to/ida-sdk/src or set the IDASDK env var.")
endif()

# IDA installation, used as the runtime library path for the headless CLI.
set(IDADIR "$ENV{IDADIR}" CACHE PATH "IDA installation directory (for the headless CLI)")

# Where `cmake --install` / the `deploy` target copies the plugin.
if(WIN32)
  set(_default_plugin_dir "$ENV{APPDATA}/Hex-Rays/IDA Pro/plugins")
else()
  set(_default_plugin_dir "$ENV{HOME}/.idapro/plugins")
endif()
set(IDA_PLUGIN_DIR "${_default_plugin_dir}" CACHE PATH "Directory IDA loads user plugins from")

if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64|ARM64")
  set(_ida_arch arm64)
else()
  set(_ida_arch x64)
endif()

if(WIN32)
  set(_ida_libdir "${IDASDK}/lib/x64_win_64")
  set(_ida_lib    "${_ida_libdir}/ida.lib")
  set(_idalib_lib "${_ida_libdir}/idalib.lib")
  set(_ida_defs   __NT__)
elseif(APPLE)
  set(_ida_libdir "${IDASDK}/lib/${_ida_arch}_mac_64")
  set(_ida_lib    "${_ida_libdir}/libida.dylib")
  set(_idalib_lib "${_ida_libdir}/libidalib.dylib")
  set(_ida_defs   __MAC__)
else()
  set(_ida_libdir "${IDASDK}/lib/${_ida_arch}_linux_64")
  set(_ida_lib    "${_ida_libdir}/libida.so")
  set(_idalib_lib "${_ida_libdir}/libidalib.so")
  set(_ida_defs   __LINUX__)
endif()

if(NOT EXISTS "${_ida_lib}")
  message(FATAL_ERROR "IDA library not found: ${_ida_lib}")
endif()

add_library(idasdk INTERFACE)
target_include_directories(idasdk SYSTEM INTERFACE "${IDASDK}/include")
target_compile_definitions(idasdk INTERFACE ${_ida_defs} __EA64__ NO_OBSOLETE_FUNCS)
target_link_libraries(idasdk INTERFACE "${_ida_lib}")

# --- Third party -----------------------------------------------------------
add_library(simdjson STATIC third_party/simdjson/simdjson.cpp)
target_include_directories(simdjson SYSTEM PUBLIC third_party/simdjson)
target_compile_definitions(simdjson PUBLIC SIMDJSON_EXCEPTIONS=0)
set_target_properties(simdjson PROPERTIES CXX_VISIBILITY_PRESET hidden)
if(NOT MSVC)
  # Always optimize the JSON parser, even in Debug builds.
  target_compile_options(simdjson PRIVATE -O3)
endif()

find_package(Threads REQUIRED)

# --- Importer core (shared by the plugin and the CLI) -----------------------
add_library(il2cpp_core STATIC
  src/core/metadata.cpp
  src/core/signature.cpp
  src/core/type_builder.cpp
  src/core/importer.cpp
)
target_include_directories(il2cpp_core PUBLIC src)
target_link_libraries(il2cpp_core PUBLIC idasdk simdjson Threads::Threads)
set_target_properties(il2cpp_core PROPERTIES
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)

if(MSVC)
  set(_warn /W4 /permissive- /utf-8)
else()
  set(_warn -Wall -Wextra -Wno-unused-parameter)
endif()
target_compile_options(il2cpp_core PRIVATE ${_warn})

# --- Plugin ----------------------------------------------------------------
add_library(${PROJECT_NAME} SHARED
  src/plugin.cpp
)
target_link_libraries(${PROJECT_NAME} PRIVATE il2cpp_core)
target_compile_options(${PROJECT_NAME} PRIVATE ${_warn})

# IDA plugins have no "lib" prefix. Only PLUGIN is exported (via idaman).
set_target_properties(${PROJECT_NAME} PROPERTIES
  PREFIX ""
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
)
if(NOT MSVC AND NOT APPLE)
  target_link_options(${PROJECT_NAME} PRIVATE -Wl,--no-undefined)
endif()

install(TARGETS ${PROJECT_NAME}
  LIBRARY DESTINATION "${IDA_PLUGIN_DIR}"
  RUNTIME DESTINATION "${IDA_PLUGIN_DIR}")

# `cmake --build build --target deploy` builds and copies into IDA's plugin dir.
add_custom_target(deploy
  COMMAND ${CMAKE_COMMAND} -E make_directory "${IDA_PLUGIN_DIR}"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_FILE:${PROJECT_NAME}> "${IDA_PLUGIN_DIR}/"
  DEPENDS ${PROJECT_NAME}
  COMMENT "Deploying ${PROJECT_NAME} to ${IDA_PLUGIN_DIR}")

# --- Headless CLI (idalib) -------------------------------------------------
if(IL2CPP_BUILD_TOOLS AND EXISTS "${_idalib_lib}")
  add_executable(il2cpp_import_cli tools/cli.cpp)
  target_link_libraries(il2cpp_import_cli PRIVATE il2cpp_core "${_idalib_lib}")
  target_compile_options(il2cpp_import_cli PRIVATE ${_warn})
  if(IDADIR AND NOT WIN32)
    # Resolve libida/libidalib from the IDA installation at runtime.
    set_target_properties(il2cpp_import_cli PROPERTIES BUILD_RPATH "${IDADIR}")
  endif()
endif()

# --- Tests -----------------------------------------------------------------
# The parsers have no IDA dependency, so they are tested standalone.
include(CTest)
if(BUILD_TESTING)
  add_executable(il2cpp_tests
    tests/signature_test.cpp
    src/core/signature.cpp
    src/core/metadata.cpp
  )
  target_include_directories(il2cpp_tests PRIVATE src)
  target_link_libraries(il2cpp_tests PRIVATE simdjson)
  target_compile_options(il2cpp_tests PRIVATE ${_warn})
  add_test(NAME il2cpp_tests COMMAND il2cpp_tests)
endif()
