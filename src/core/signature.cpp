#include "core/signature.hpp"

namespace il2cpp
{

namespace
{

constexpr bool is_ident_start(char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

constexpr bool is_ident_char(char c)
{
  return is_ident_start(c) || (c >= '0' && c <= '9');
}

// Words that would make the declaration more than a single type name. Anything in this
// list is left to IDA's parser.
bool is_unsupported_keyword(std::string_view w)
{
  return w == "unsigned" || w == "signed" || w == "long" || w == "short"
      || w == "volatile" || w == "class" || w == "typename";
}

// Type names starting with "__" are compiler keywords to IDA (__int64, __cdecl, ...).
// Declarator names like "__this" are fine.
bool is_unsupported_type_name(std::string_view w)
{
  return is_unsupported_keyword(w) || w.starts_with("__");
}

struct token_t
{
  enum kind_t : uint8_t { ident, star } kind;
  std::string_view text;
};

// Tokenizes a single declaration (no commas/parentheses). At most 16 tokens.
struct decl_tokens_t
{
  token_t tok[16];
  int n = 0;

  bool tokenize(std::string_view s)
  {
    size_t i = 0;
    while ( i < s.size() )
    {
      char c = s[i];
      if ( c == ' ' || c == '\t' )
      {
        ++i;
      }
      else if ( c == '*' )
      {
        if ( n == 16 ) return false;
        tok[n++] = {token_t::star, s.substr(i, 1)};
        ++i;
      }
      else if ( is_ident_start(c) )
      {
        size_t j = i + 1;
        while ( j < s.size() && is_ident_char(s[j]) )
          ++j;
        if ( n == 16 ) return false;
        tok[n++] = {token_t::ident, s.substr(i, j - i)};
        i = j;
      }
      else
      {
        return false; // '&', '[', ':', '<', ...
      }
    }
    return true;
  }
};

// Parses "[const] [tag] Base [*...] [name]". `want_name`: 0 = no name allowed,
// 1 = name required, 2 = name optional.
bool parse_decl_tokens(const decl_tokens_t &t, int want_name, type_ref_t *type, std::string_view *name)
{
  int i = 0;
  *type = {};
  if ( i < t.n && t.tok[i].kind == token_t::ident && t.tok[i].text == "const" )
  {
    type->is_const = true;
    ++i;
  }
  if ( i < t.n && t.tok[i].kind == token_t::ident )
  {
    std::string_view w = t.tok[i].text;
    if ( w == "struct" )     { type->tag = type_tag_t::struct_; ++i; }
    else if ( w == "enum" )  { type->tag = type_tag_t::enum_;   ++i; }
    else if ( w == "union" ) { type->tag = type_tag_t::union_;  ++i; }
  }
  if ( i >= t.n || t.tok[i].kind != token_t::ident )
    return false;
  type->base = t.tok[i].text;
  if ( type->base == "const" || is_unsupported_type_name(type->base) )
    return false;
  ++i;
  while ( i < t.n && t.tok[i].kind == token_t::star )
  {
    if ( type->ptr_depth == 255 )
      return false;
    ++type->ptr_depth;
    ++i;
  }
  if ( name != nullptr )
    *name = {};
  if ( i < t.n )
  {
    if ( want_name == 0 || t.tok[i].kind != token_t::ident || i + 1 != t.n )
      return false;
    std::string_view w = t.tok[i].text;
    if ( w == "const" || is_unsupported_keyword(w) )
      return false;
    *name = w;
    return true;
  }
  return want_name != 1;
}

} // namespace

//--------------------------------------------------------------------------
bool parse_type(std::string_view text, type_ref_t *out)
{
  decl_tokens_t t;
  return t.tokenize(text) && parse_decl_tokens(t, 0, out, nullptr);
}

//--------------------------------------------------------------------------
bool parse_signature(std::string_view text, signature_t *out)
{
  out->params.clear();

  size_t lp = text.find('(');
  if ( lp == std::string_view::npos )
    return false;
  size_t rp = text.rfind(')');
  if ( rp == std::string_view::npos || rp < lp )
    return false;
  for ( size_t i = rp + 1; i < text.size(); ++i )
    if ( text[i] != ' ' && text[i] != ';' )
      return false;

  decl_tokens_t t;
  if ( !t.tokenize(text.substr(0, lp)) || !parse_decl_tokens(t, 1, &out->ret, &out->name) )
    return false;

  std::string_view params = text.substr(lp + 1, rp - lp - 1);
  if ( params.find_first_of("()") != std::string_view::npos )
    return false; // function pointer parameters

  size_t pos = 0;
  while ( true )
  {
    size_t comma = params.find(',', pos);
    std::string_view p = params.substr(pos, comma == std::string_view::npos ? std::string_view::npos : comma - pos);

    decl_tokens_t pt;
    if ( !pt.tokenize(p) )
      return false;
    if ( pt.n == 0 )
    {
      // "f()" is fine; an empty slot between commas is not.
      if ( comma != std::string_view::npos || !out->params.empty() )
        return false;
      break;
    }
    param_t param;
    if ( !parse_decl_tokens(pt, 2, &param.type, &param.name) )
      return false;
    if ( pt.n == 1 && param.type.base == "void" && param.type.tag == type_tag_t::none )
    {
      // "f(void)"
      if ( comma != std::string_view::npos || !out->params.empty() )
        return false;
      break;
    }
    if ( param.type.base == "void" && param.type.ptr_depth == 0 )
      return false;
    if ( param.type.base == "..." )
      return false;
    out->params.push_back(param);
    if ( comma == std::string_view::npos )
      break;
    pos = comma + 1;
  }
  return true;
}

} // namespace il2cpp
