#include "core/metadata.hpp"

#include <simdjson.h>

namespace il2cpp
{

namespace od = simdjson::ondemand;

namespace
{

struct json_storage_t
{
  simdjson::padded_string json;
  od::parser parser;
};

// Field-by-field object visitor. Unknown keys are skipped, so extra fields emitted by
// other dumpers do not break loading.
class loader_t
{
public:
  explicit loader_t(std::string *error) : error_(error) {}

  bool fail(std::string_view what, simdjson::error_code ec)
  {
    if ( error_->empty() )
    {
      *error_ = std::string(what);
      if ( ec != simdjson::SUCCESS )
      {
        *error_ += ": ";
        *error_ += simdjson::error_message(ec);
      }
    }
    return false;
  }

  bool get_str(od::value v, std::string_view *out, std::string_view ctx)
  {
    auto ec = v.get_string().get(*out);
    return ec == simdjson::SUCCESS || fail(ctx, ec);
  }

  bool get_addr(od::value v, addr_t *out, std::string_view ctx)
  {
    std::string_view s;
    if ( !get_str(v, &s, ctx) )
      return false;
    if ( !parse_address(s, out) )
      return fail(std::string(ctx) + ": bad address '" + std::string(s) + "'", simdjson::SUCCESS);
    return true;
  }

  // Calls fn(key, value) for each field of every object in the array.
  template <typename Fn>
  bool for_each_object(od::value arr, std::string_view ctx, Fn &&fn)
  {
    od::array a;
    if ( auto ec = arr.get_array().get(a) )
      return fail(ctx, ec);
    for ( auto elem : a )
    {
      od::object obj;
      if ( auto ec = elem.get_object().get(obj) )
        return fail(ctx, ec);
      if ( !fn.begin() )
        return false;
      for ( auto field : obj )
      {
        std::string_view key;
        if ( auto ec = field.unescaped_key().get(key) )
          return fail(ctx, ec);
        od::value val;
        if ( auto ec = field.value().get(val) )
          return fail(ctx, ec);
        if ( !fn.field(key, val) )
          return false;
      }
      if ( !fn.end() )
        return false;
    }
    return true;
  }

  // --- per-section visitors ----------------------------------------------

  bool methods(od::value v, std::vector<method_t> *out, std::string_view ctx)
  {
    struct V
    {
      loader_t &l; std::vector<method_t> &out; std::string_view ctx;
      method_t cur{};
      bool begin() { cur = {}; return true; }
      bool field(std::string_view k, od::value val)
      {
        if ( k == "virtualAddress" ) return l.get_addr(val, &cur.ea, ctx);
        if ( k == "name" ) return l.get_str(val, &cur.name, ctx);
        if ( k == "signature" ) return l.get_str(val, &cur.signature, ctx);
        if ( k == "dotNetSignature" ) return l.get_str(val, &cur.comment, ctx);
        if ( k == "group" ) return l.get_str(val, &cur.group, ctx);
        return true;
      }
      bool end() { out.push_back(cur); return true; }
    } vis{*this, *out, ctx};
    return for_each_object(v, ctx, vis);
  }

  bool cpp_functions(od::value v, std::vector<cpp_function_t> *out, std::string_view ctx)
  {
    struct V
    {
      loader_t &l; std::vector<cpp_function_t> &out; std::string_view ctx;
      cpp_function_t cur{};
      bool begin() { cur = {}; return true; }
      bool field(std::string_view k, od::value val)
      {
        if ( k == "virtualAddress" ) return l.get_addr(val, &cur.ea, ctx);
        if ( k == "name" ) return l.get_str(val, &cur.name, ctx);
        if ( k == "signature" ) return l.get_str(val, &cur.signature, ctx);
        return true;
      }
      bool end() { out.push_back(cur); return true; }
    } vis{*this, *out, ctx};
    return for_each_object(v, ctx, vis);
  }

  bool string_literals(od::value v, metadata_t *md, std::string_view ctx)
  {
    struct V
    {
      loader_t &l; metadata_t &md; std::string_view ctx;
      string_literal_t cur{};
      bool has_addr = false;
      bool first = true;
      bool begin() { cur = {}; has_addr = false; return true; }
      bool field(std::string_view k, od::value val)
      {
        if ( k == "virtualAddress" ) { has_addr = true; return l.get_addr(val, &cur.ea, ctx); }
        if ( k == "name" ) return l.get_str(val, &cur.name, ctx);
        if ( k == "string" ) return l.get_str(val, &cur.value, ctx);
        return true;
      }
      bool end()
      {
        // Like the Python script, the first entry decides the format.
        if ( first )
          md.string_literals_have_addresses = has_addr;
        first = false;
        md.string_literals.push_back(cur);
        return true;
      }
    } vis{*this, *md, ctx};
    return for_each_object(v, ctx, vis);
  }

  bool typed_data(od::value v, std::vector<typed_data_t> *out, std::string_view ctx)
  {
    struct V
    {
      loader_t &l; std::vector<typed_data_t> &out; std::string_view ctx;
      typed_data_t cur{};
      bool begin() { cur = {}; return true; }
      bool field(std::string_view k, od::value val)
      {
        if ( k == "virtualAddress" ) return l.get_addr(val, &cur.ea, ctx);
        if ( k == "name" ) return l.get_str(val, &cur.name, ctx);
        if ( k == "type" ) return l.get_str(val, &cur.type, ctx);
        if ( k == "dotNetType" ) { cur.has_comment = true; return l.get_str(val, &cur.comment, ctx); }
        return true;
      }
      bool end() { out.push_back(cur); return true; }
    } vis{*this, *out, ctx};
    return for_each_object(v, ctx, vis);
  }

  bool method_infos(od::value v, std::vector<method_info_t> *out, std::string_view ctx)
  {
    struct V
    {
      loader_t &l; std::vector<method_info_t> &out; std::string_view ctx;
      method_info_t cur{};
      bool begin() { cur = {}; return true; }
      bool field(std::string_view k, od::value val)
      {
        if ( k == "virtualAddress" ) return l.get_addr(val, &cur.ea, ctx);
        if ( k == "name" ) return l.get_str(val, &cur.name, ctx);
        if ( k == "dotNetSignature" ) return l.get_str(val, &cur.comment, ctx);
        if ( k == "methodAddress" ) { cur.has_method = true; return l.get_addr(val, &cur.method_ea, ctx); }
        return true;
      }
      bool end() { out.push_back(cur); return true; }
    } vis{*this, *out, ctx};
    return for_each_object(v, ctx, vis);
  }

  bool field_values(od::value v, std::vector<field_value_t> *out, std::string_view ctx)
  {
    struct V
    {
      loader_t &l; std::vector<field_value_t> &out; std::string_view ctx;
      field_value_t cur{};
      bool begin() { cur = {}; return true; }
      bool field(std::string_view k, od::value val)
      {
        if ( k == "virtualAddress" ) return l.get_addr(val, &cur.ea, ctx);
        if ( k == "name" ) return l.get_str(val, &cur.name, ctx);
        if ( k == "value" ) return l.get_str(val, &cur.value, ctx);
        return true;
      }
      bool end() { out.push_back(cur); return true; }
    } vis{*this, *out, ctx};
    return for_each_object(v, ctx, vis);
  }

  bool arrays(od::value v, std::vector<array_t> *out, std::string_view ctx)
  {
    struct V
    {
      loader_t &l; std::vector<array_t> &out; std::string_view ctx;
      array_t cur{};
      bool begin() { cur = {}; return true; }
      bool field(std::string_view k, od::value val)
      {
        if ( k == "virtualAddress" ) return l.get_addr(val, &cur.ea, ctx);
        if ( k == "name" ) return l.get_str(val, &cur.name, ctx);
        if ( k == "type" ) return l.get_str(val, &cur.type, ctx);
        if ( k == "count" )
        {
          // Accept both a JSON number and a numeric string (Python does int(...)).
          od::json_type t;
          if ( auto ec = val.type().get(t) )
            return l.fail(ctx, ec);
          if ( t == od::json_type::number )
            return val.get_uint64().get(cur.count) == simdjson::SUCCESS || l.fail(ctx, simdjson::INCORRECT_TYPE);
          std::string_view s;
          if ( !l.get_str(val, &s, ctx) )
            return false;
          addr_t n;
          if ( !parse_address(s, &n) )
            return l.fail(std::string(ctx) + ": bad count", simdjson::SUCCESS);
          cur.count = n;
          return true;
        }
        return true;
      }
      bool end() { out.push_back(cur); return true; }
    } vis{*this, *out, ctx};
    return for_each_object(v, ctx, vis);
  }

  bool addresses(od::value v, std::vector<addr_t> *out, std::string_view ctx)
  {
    od::array a;
    if ( auto ec = v.get_array().get(a) )
      return fail(ctx, ec);
    for ( auto elem : a )
    {
      od::value val;
      if ( auto ec = elem.get(val) )
        return fail(ctx, ec);
      addr_t ea;
      if ( !get_addr(val, &ea, ctx) )
        return false;
      out->push_back(ea);
    }
    return true;
  }

private:
  std::string *error_;
};

} // namespace

//--------------------------------------------------------------------------
bool parse_address(std::string_view s, addr_t *out)
{
  if ( s.empty() )
    return false;
  addr_t v = 0;
  if ( s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') )
  {
    s.remove_prefix(2);
    if ( s.empty() || s.size() > 16 + 8 )
      return false;
    for ( char c : s )
    {
      unsigned d;
      if ( c >= '0' && c <= '9' )      d = c - '0';
      else if ( c >= 'a' && c <= 'f' ) d = c - 'a' + 10;
      else if ( c >= 'A' && c <= 'F' ) d = c - 'A' + 10;
      else if ( c == '_' )             continue;
      else                             return false;
      v = (v << 4) | d;
    }
  }
  else
  {
    for ( char c : s )
    {
      if ( c < '0' || c > '9' )
        return false;
      v = v * 10 + (c - '0');
    }
  }
  *out = v;
  return true;
}

//--------------------------------------------------------------------------
bool load_metadata(const char *path, metadata_t *out, std::string *error)
{
  auto storage = std::make_shared<json_storage_t>();
  loader_t l(error);

  if ( auto ec = simdjson::padded_string::load(path).get(storage->json) )
    return l.fail(std::string("cannot read ") + path, ec);

  od::document doc;
  if ( auto ec = storage->parser.iterate(storage->json).get(doc) )
    return l.fail("invalid JSON", ec);

  od::object root;
  if ( auto ec = doc.get_object().get(root) )
    return l.fail("JSON root is not an object", ec);

  od::object map;
  if ( auto ec = root.find_field_unordered("addressMap").get_object().get(map) )
    return l.fail("missing addressMap", ec);

  metadata_t &md = *out;
  for ( auto field : map )
  {
    std::string_view key;
    if ( auto ec = field.unescaped_key().get(key) )
      return l.fail("addressMap", ec);
    od::value v;
    if ( auto ec = field.value().get(v) )
      return l.fail(key, ec);

    bool ok = true;
    if ( key == "functionAddresses" )               ok = l.addresses(v, &md.function_addresses, key);
    else if ( key == "methodDefinitions" )          ok = l.methods(v, &md.method_definitions, key);
    else if ( key == "constructedGenericMethods" )  ok = l.methods(v, &md.constructed_generic_methods, key);
    else if ( key == "customAttributesGenerators" ) ok = l.cpp_functions(v, &md.custom_attributes_generators, key);
    else if ( key == "methodInvokers" )             ok = l.cpp_functions(v, &md.method_invokers, key);
    else if ( key == "stringLiterals" )             ok = l.string_literals(v, &md, key);
    else if ( key == "typeInfoPointers" )           ok = l.typed_data(v, &md.type_info_pointers, key);
    else if ( key == "typeRefPointers" )            ok = l.typed_data(v, &md.type_ref_pointers, key);
    else if ( key == "methodInfoPointers" )         ok = l.method_infos(v, &md.method_info_pointers, key);
    else if ( key == "fields" )                     ok = l.field_values(v, &md.fields, key);
    else if ( key == "fieldRvas" )                  ok = l.field_values(v, &md.field_rvas, key);
    else if ( key == "typeMetadata" )               ok = l.typed_data(v, &md.type_metadata, key);
    else if ( key == "functionMetadata" )           ok = l.cpp_functions(v, &md.function_metadata, key);
    else if ( key == "arrayMetadata" )              ok = l.arrays(v, &md.array_metadata, key);
    else if ( key == "apis" )                       ok = l.cpp_functions(v, &md.apis, key);
    // exports, symbols: not used by the reference script.
    if ( !ok )
      return false;
  }

  md.storage = std::move(storage);
  return true;
}

} // namespace il2cpp
