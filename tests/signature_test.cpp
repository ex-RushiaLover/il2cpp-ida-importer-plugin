// Unit tests for the declaration parser (no IDA dependency).

#include <cstdio>
#include <string_view>

#include "core/metadata.hpp"
#include "core/signature.hpp"

using namespace il2cpp;

static int failures = 0;

#define CHECK(cond)                                                       \
  do                                                                      \
  {                                                                       \
    if ( !(cond) )                                                        \
    {                                                                     \
      std::printf("%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
      ++failures;                                                         \
    }                                                                     \
  } while ( 0 )

static void test_method_signature()
{
  signature_t sig;
  CHECK(parse_signature("struct String * Locale_GetText_1(void * __this, struct String * fmt, "
                        "struct Object__Array * args, MethodInfo * method)", &sig));
  CHECK(sig.name == "Locale_GetText_1");
  CHECK(sig.ret.base == "String" && sig.ret.tag == type_tag_t::struct_ && sig.ret.ptr_depth == 1);
  CHECK(sig.params.size() == 4);
  CHECK(sig.params[0].name == "__this" && sig.params[0].type.base == "void" && sig.params[0].type.ptr_depth == 1);
  CHECK(sig.params[2].type.base == "Object__Array");
  CHECK(sig.params[3].name == "method" && sig.params[3].type.tag == type_tag_t::none);
}

static void test_shapes()
{
  signature_t sig;
  CHECK(parse_signature("void * RuntimeInvoker_TrueVoid_(Il2CppMethodPointer pointer, const MethodInfo * methodMetadata, "
                        "void * obj, void ** args)", &sig));
  CHECK(sig.params.size() == 4);
  CHECK(sig.params[1].type.is_const && sig.params[1].type.base == "MethodInfo");
  CHECK(sig.params[3].type.ptr_depth == 2);

  CHECK(parse_signature("Il2CppDomain * il2cpp_domain_get()", &sig));
  CHECK(sig.params.empty() && sig.ret.ptr_depth == 1);

  CHECK(parse_signature("void f(void)", &sig));
  CHECK(sig.params.empty());

  CHECK(parse_signature("void f(enum BindingFlags__Enum bindingAttr, struct Contraction__Array * * a)", &sig));
  CHECK(sig.params[0].type.tag == type_tag_t::enum_);
  CHECK(sig.params[1].type.ptr_depth == 2);

  CHECK(parse_signature("struct RuntimeTypeHandle f(int32_t x)", &sig));
  CHECK(sig.ret.ptr_depth == 0 && sig.ret.tag == type_tag_t::struct_);
}

static void test_rejects()
{
  // Everything here must go to IDA's parser instead.
  signature_t sig;
  CHECK(!parse_signature("unsigned int f(int a)", &sig));
  CHECK(!parse_signature("void f(void (*cb)(int))", &sig));
  CHECK(!parse_signature("void __cdecl f(int a)", &sig));
  CHECK(!parse_signature("__int64 f(int a)", &sig));
  CHECK(!parse_signature("void f(int a[4])", &sig));
  CHECK(!parse_signature("void f(int a, )", &sig));
  CHECK(!parse_signature("void f(int &a)", &sig));
  CHECK(!parse_signature("void f(std::string a)", &sig));
  CHECK(!parse_signature("void f(int a, ...)", &sig));
  CHECK(!parse_signature("void f(void a)", &sig));
  CHECK(!parse_signature("f(int a)", &sig));

  type_ref_t t;
  CHECK(parse_type("struct Regex__Class *", &t) && t.ptr_depth == 1 && t.tag == type_tag_t::struct_);
  CHECK(!parse_type("const char* const", &t));
  CHECK(!parse_type("struct Foo * name", &t));
}

static void test_addresses()
{
  addr_t a;
  CHECK(parse_address("0x0000000159547980", &a) && a == 0x159547980ull);
  CHECK(parse_address("0X1aF", &a) && a == 0x1AF);
  CHECK(parse_address("4096", &a) && a == 4096);
  CHECK(!parse_address("", &a));
  CHECK(!parse_address("0x", &a));
  CHECK(!parse_address("0xZZ", &a));
}

int main()
{
  test_method_signature();
  test_shapes();
  test_rejects();
  test_addresses();
  if ( failures == 0 )
    std::printf("all tests passed\n");
  return failures == 0 ? 0 : 1;
}
