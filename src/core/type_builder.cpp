#include "core/type_builder.hpp"

#include <kernwin.hpp>

namespace il2cpp
{

type_builder_t::type_builder_t(til_t *til) : til_(til)
{
}

//--------------------------------------------------------------------------
void type_builder_t::calibrate()
{
  // Prototypes without an explicit calling convention get the database default from
  // IDA's parser. Copy whatever it picks so fast-path types are byte-identical.
  tinfo_t tif;
  func_type_data_t ftd;
  if ( parse_with_ida("void __il2cpp_calibrate(int a)", &tif) && tif.get_func_details(&ftd, GTD_NO_ARGLOCS) )
  {
    cc_ = ftd.get_explicit_cc(); // not get_cc(): that resolves "unknown" to the effective one
    func_flags_ = ftd.flags;
  }
  calibrated_ = true;
}

//--------------------------------------------------------------------------
bool type_builder_t::parse_with_ida(std::string_view decl, tinfo_t *out)
{
  buf_.qclear();
  buf_.append(decl.data(), decl.size());
  buf_.append(';');
  qstring name;
  return parse_decl(out, &name, til_, buf_.c_str(), PT_SIL | PT_RAWARGS);
}

//--------------------------------------------------------------------------
bool type_builder_t::resolve_base(type_tag_t tag, std::string_view name, tinfo_t *out)
{
  cache_t &cache = base_cache_[size_t(tag)];
  if ( auto p = cache.find(name); p != cache.end() )
  {
    *out = p->second;
    return true;
  }

  tinfo_t tif;
  bool ok = false;
  if ( name == "void" && tag == type_tag_t::none )
  {
    ok = tif.create_simple_type(BTF_VOID);
  }
  else
  {
    type_t decl_type = BTF_TYPEDEF;
    switch ( tag )
    {
      case type_tag_t::struct_: decl_type = BTF_STRUCT; break;
      case type_tag_t::union_:  decl_type = BTF_UNION;  break;
      case type_tag_t::enum_:   decl_type = BTF_ENUM;   break;
      case type_tag_t::none:    break;
    }
    qstring qname(name.data(), name.size());
    ok = tif.get_named_type(til_, qname.c_str(), decl_type, true, true);
    if ( !ok )
    {
      // Keywords (int, char, ...), types IDA knows implicitly, and tagged references to
      // undefined types (forward references) are shaped by IDA's parser, once per name.
      qstring decl;
      switch ( tag )
      {
        case type_tag_t::struct_: decl = "struct "; break;
        case type_tag_t::union_:  decl = "union ";  break;
        case type_tag_t::enum_:   decl = "enum ";   break;
        case type_tag_t::none:    break;
      }
      decl.append(qname);
      decl.append(" __il2cpp_v");
      ok = parse_with_ida(std::string_view(decl.c_str(), decl.length()), &tif);
    }
  }
  if ( !ok )
    return false;
  cache.emplace(std::string(name), tif);
  *out = tif;
  return true;
}

//--------------------------------------------------------------------------
bool type_builder_t::resolve(const type_ref_t &ref, tinfo_t *out)
{
  tinfo_t tif;
  if ( !resolve_base(ref.tag, ref.base, &tif) )
    return false;
  if ( ref.is_const )
    tif.set_const();
  for ( uint8_t i = 0; i < ref.ptr_depth; ++i )
  {
    tinfo_t ptr;
    if ( !ptr.create_ptr(tif) )
      return false;
    tif.swap(ptr);
  }
  out->swap(tif);
  return true;
}

//--------------------------------------------------------------------------
bool type_builder_t::fast_function(std::string_view decl, tinfo_t *out)
{
  if ( !parse_signature(decl, &sig_) )
    return false;

  func_type_data_t ftd;
  ftd.set_cc(cc_);
  ftd.flags = func_flags_;
  if ( !resolve(sig_.ret, &ftd.rettype) )
    return false;
  ftd.reserve(sig_.params.size());
  for ( const param_t &p : sig_.params )
  {
    funcarg_t &arg = ftd.push_back();
    arg.name.append(p.name.data(), p.name.size());
    if ( !resolve(p.type, &arg.type) )
      return false;
  }
  return out->create_func(ftd);
}

//--------------------------------------------------------------------------
bool type_builder_t::build_function(std::string_view decl, tinfo_t *out)
{
  if ( !calibrated_ )
    calibrate();

  if ( fast_function(decl, out) )
  {
    ++stats_.fast;
    if ( validate_every_ != 0 && (counter_++ % validate_every_) == 0 )
      validate(decl, *out, true);
    return true;
  }
  if ( parse_with_ida(decl, out) )
  {
    ++stats_.fallback;
    return true;
  }
  ++stats_.failed;
  return false;
}

//--------------------------------------------------------------------------
bool type_builder_t::build_data_type(std::string_view decl, tinfo_t *out)
{
  if ( auto p = data_cache_.find(decl); p != data_cache_.end() )
  {
    *out = p->second;
    return !out->empty();
  }

  tinfo_t tif;
  type_ref_t ref;
  bool ok = false;
  if ( parse_type(decl, &ref) && resolve(ref, &tif) )
  {
    ok = true;
    ++stats_.fast;
    if ( validate_every_ != 0 )
      validate(decl, tif, false);
  }
  else
  {
    // The reference script parses e.g. "struct Foo *;" -- a declaration without a name.
    ok = parse_with_ida(decl, &tif);
    ok ? ++stats_.fallback : ++stats_.failed;
  }
  data_cache_.emplace(std::string(decl), ok ? tif : tinfo_t());
  if ( ok )
    *out = tif;
  return ok;
}

//--------------------------------------------------------------------------
void type_builder_t::validate(std::string_view decl, const tinfo_t &fast, bool is_func)
{
  tinfo_t ref;
  ++stats_.validated;
  if ( !parse_with_ida(decl, &ref) )
    return; // the reference script would have failed here; nothing to compare
  qtype t1, f1, t2, f2;
  fast.serialize(&t1, &f1);
  ref.serialize(&t2, &f2);
  if ( t1 == t2 && f1 == f2 )
    return;
  if ( stats_.mismatches++ < 20 )
  {
    qstring a, b;
    fast.print(&a);
    ref.print(&b);
    msg("[il2cpp] type mismatch for '%.*s'\n  fast: %s\n  ida:  %s\n",
        int(decl.size()), decl.data(), a.c_str(), b.c_str());
  }
}

} // namespace il2cpp
