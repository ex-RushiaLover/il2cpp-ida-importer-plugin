#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// Compact in-memory view of the "addressMap" section of an Il2CppInspector(Redux)-style
// il2cpp.json. All string_views point into storage owned by metadata_t, so the
// metadata object must outlive every view taken from it.

namespace il2cpp
{

using addr_t = uint64_t;

struct method_t // methodDefinitions, constructedGenericMethods
{
  addr_t ea;
  std::string_view name;
  std::string_view signature;
  std::string_view comment; // dotNetSignature
  std::string_view group;
};

struct cpp_function_t // customAttributesGenerators, methodInvokers, functionMetadata, apis
{
  addr_t ea;
  std::string_view name;
  std::string_view signature;
};

struct string_literal_t
{
  addr_t ea; // 0 when the JSON has no virtualAddress (metadata < v19)
  std::string_view name;
  std::string_view value;
};

struct typed_data_t // typeInfoPointers, typeRefPointers, typeMetadata
{
  addr_t ea;
  std::string_view name;
  std::string_view type;
  std::string_view comment; // dotNetType, may be empty
  bool has_comment;
};

struct method_info_t // methodInfoPointers
{
  addr_t ea;
  addr_t method_ea; // 0 when absent
  std::string_view name;
  std::string_view comment; // dotNetSignature
  bool has_method;
};

struct field_value_t // fields, fieldRvas
{
  addr_t ea;
  std::string_view name;
  std::string_view value;
};

struct array_t // arrayMetadata
{
  addr_t ea;
  std::string_view name;
  std::string_view type;
  uint64_t count;
};

struct metadata_t
{
  std::vector<addr_t> function_addresses;
  std::vector<method_t> method_definitions;
  std::vector<method_t> constructed_generic_methods;
  std::vector<cpp_function_t> custom_attributes_generators;
  std::vector<cpp_function_t> method_invokers;
  std::vector<string_literal_t> string_literals;
  bool string_literals_have_addresses = false;
  std::vector<typed_data_t> type_info_pointers;
  std::vector<typed_data_t> type_ref_pointers;
  std::vector<method_info_t> method_info_pointers;
  std::vector<field_value_t> fields;
  std::vector<field_value_t> field_rvas;
  std::vector<typed_data_t> type_metadata;
  std::vector<cpp_function_t> function_metadata;
  std::vector<array_t> array_metadata;
  std::vector<cpp_function_t> apis;

  // Opaque storage backing the string_views above (JSON buffer + parser string arena).
  std::shared_ptr<void> storage;
};

/// Load and parse il2cpp.json. Returns false and fills `error` on failure.
bool load_metadata(const char *path, metadata_t *out, std::string *error);

/// Parse "0x..." (or decimal) into an address, like Python's int(s, 0).
bool parse_address(std::string_view s, addr_t *out);

} // namespace il2cpp
