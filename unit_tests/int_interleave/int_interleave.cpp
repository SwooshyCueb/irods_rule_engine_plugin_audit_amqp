#define CATCH_CONFIG_MAIN
#define CATCH_CONFIG_DISABLE_MATCHERS
#include <catch2/catch_all.hpp>

#include "irods/private/int_interleave.hpp"

#include <cstdint>
#include <initializer_list>
#include <limits>
#include <tuple>

static constexpr const std::uint32_t EQUIVALENCE_RANDINT_QTY = 64;

static constexpr const auto interleave_generic = irods::plugin::rule_engine::audit_amqp::interleave_generic;
static constexpr const auto interleave_pdep = irods::plugin::rule_engine::audit_amqp::interleave_pdep;

static constexpr const std::initializer_list<std::tuple<std::uint64_t, std::uint32_t, std::uint32_t>> test_values{
	{0x0000000000000000, 0x00000000, 0x00000000}, {0xaaaaaaaaaaaaaaaa, 0x00000000, 0xffffffff},
	{0xaaaaaaaa00000000, 0x00000000, 0xffff0000}, {0xaaaa0000aaaa0000, 0x00000000, 0xff00ff00},
	{0x0000aaaa0000aaaa, 0x00000000, 0x00ff00ff}, {0x00000000aaaaaaaa, 0x00000000, 0x0000ffff},
	{0x8888888888888888, 0x00000000, 0xaaaaaaaa}, {0x2222222222222222, 0x00000000, 0x55555555},
	{0x2200aaaaa0000002, 0x00000000, 0x50ffc001}, {0xa2888a8a88a20000, 0x00000000, 0xdabbad00},
	{0x020a0a2aa000a20a, 0x00000000, 0x1337c0d3}, {0x5555555555555555, 0xffffffff, 0x00000000},
	{0xffffffffffffffff, 0xffffffff, 0xffffffff}, {0xffffffff55555555, 0xffffffff, 0xffff0000},
	{0xffff5555ffff5555, 0xffffffff, 0xff00ff00}, {0x5555ffff5555ffff, 0xffffffff, 0x00ff00ff},
	{0x55555555ffffffff, 0xffffffff, 0x0000ffff}, {0xdddddddddddddddd, 0xffffffff, 0xaaaaaaaa},
	{0x7777777777777777, 0xffffffff, 0x55555555}, {0x7755fffff5555557, 0xffffffff, 0x50ffc001},
	{0xf7dddfdfddf75555, 0xffffffff, 0xdabbad00}, {0x575f5f7ff555f75f, 0xffffffff, 0x1337c0d3},
	{0x5555555500000000, 0xffff0000, 0x00000000}, {0xffffffffaaaaaaaa, 0xffff0000, 0xffffffff},
	{0xffffffff00000000, 0xffff0000, 0xffff0000}, {0xffff5555aaaa0000, 0xffff0000, 0xff00ff00},
	{0x5555ffff0000aaaa, 0xffff0000, 0x00ff00ff}, {0x55555555aaaaaaaa, 0xffff0000, 0x0000ffff},
	{0xdddddddd88888888, 0xffff0000, 0xaaaaaaaa}, {0x7777777722222222, 0xffff0000, 0x55555555},
	{0x7755ffffa0000002, 0xffff0000, 0x50ffc001}, {0xf7dddfdf88a20000, 0xffff0000, 0xdabbad00},
	{0x575f5f7fa000a20a, 0xffff0000, 0x1337c0d3}, {0x5555000055550000, 0xff00ff00, 0x00000000},
	{0xffffaaaaffffaaaa, 0xff00ff00, 0xffffffff}, {0xffffaaaa55550000, 0xff00ff00, 0xffff0000},
	{0xffff0000ffff0000, 0xff00ff00, 0xff00ff00}, {0x5555aaaa5555aaaa, 0xff00ff00, 0x00ff00ff},
	{0x55550000ffffaaaa, 0xff00ff00, 0x0000ffff}, {0xdddd8888dddd8888, 0xff00ff00, 0xaaaaaaaa},
	{0x7777222277772222, 0xff00ff00, 0x55555555}, {0x7755aaaaf5550002, 0xff00ff00, 0x50ffc001},
	{0xf7dd8a8addf70000, 0xff00ff00, 0xdabbad00}, {0x575f0a2af555a20a, 0xff00ff00, 0x1337c0d3},
	{0x0000555500005555, 0x00ff00ff, 0x00000000}, {0xaaaaffffaaaaffff, 0x00ff00ff, 0xffffffff},
	{0xaaaaffff00005555, 0x00ff00ff, 0xffff0000}, {0xaaaa5555aaaa5555, 0x00ff00ff, 0xff00ff00},
	{0x0000ffff0000ffff, 0x00ff00ff, 0x00ff00ff}, {0x00005555aaaaffff, 0x00ff00ff, 0x0000ffff},
	{0x8888dddd8888dddd, 0x00ff00ff, 0xaaaaaaaa}, {0x2222777722227777, 0x00ff00ff, 0x55555555},
	{0x2200ffffa0005557, 0x00ff00ff, 0x50ffc001}, {0xa288dfdf88a25555, 0x00ff00ff, 0xdabbad00},
	{0x020a5f7fa000f75f, 0x00ff00ff, 0x1337c0d3}, {0x0000000055555555, 0x0000ffff, 0x00000000},
	{0xaaaaaaaaffffffff, 0x0000ffff, 0xffffffff}, {0xaaaaaaaa55555555, 0x0000ffff, 0xffff0000},
	{0xaaaa0000ffff5555, 0x0000ffff, 0xff00ff00}, {0x0000aaaa5555ffff, 0x0000ffff, 0x00ff00ff},
	{0x00000000ffffffff, 0x0000ffff, 0x0000ffff}, {0x88888888dddddddd, 0x0000ffff, 0xaaaaaaaa},
	{0x2222222277777777, 0x0000ffff, 0x55555555}, {0x2200aaaaf5555557, 0x0000ffff, 0x50ffc001},
	{0xa2888a8addf75555, 0x0000ffff, 0xdabbad00}, {0x020a0a2af555f75f, 0x0000ffff, 0x1337c0d3},
	{0x4444444444444444, 0xaaaaaaaa, 0x00000000}, {0xeeeeeeeeeeeeeeee, 0xaaaaaaaa, 0xffffffff},
	{0xeeeeeeee44444444, 0xaaaaaaaa, 0xffff0000}, {0xeeee4444eeee4444, 0xaaaaaaaa, 0xff00ff00},
	{0x4444eeee4444eeee, 0xaaaaaaaa, 0x00ff00ff}, {0x44444444eeeeeeee, 0xaaaaaaaa, 0x0000ffff},
	{0xcccccccccccccccc, 0xaaaaaaaa, 0xaaaaaaaa}, {0x6666666666666666, 0xaaaaaaaa, 0x55555555},
	{0x6644eeeee4444446, 0xaaaaaaaa, 0x50ffc001}, {0xe6cccececce64444, 0xaaaaaaaa, 0xdabbad00},
	{0x464e4e6ee444e64e, 0xaaaaaaaa, 0x1337c0d3}, {0x1111111111111111, 0x55555555, 0x00000000},
	{0xbbbbbbbbbbbbbbbb, 0x55555555, 0xffffffff}, {0xbbbbbbbb11111111, 0x55555555, 0xffff0000},
	{0xbbbb1111bbbb1111, 0x55555555, 0xff00ff00}, {0x1111bbbb1111bbbb, 0x55555555, 0x00ff00ff},
	{0x11111111bbbbbbbb, 0x55555555, 0x0000ffff}, {0x9999999999999999, 0x55555555, 0xaaaaaaaa},
	{0x3333333333333333, 0x55555555, 0x55555555}, {0x3311bbbbb1111113, 0x55555555, 0x50ffc001},
	{0xb3999b9b99b31111, 0x55555555, 0xdabbad00}, {0x131b1b3bb111b31b, 0x55555555, 0x1337c0d3},
	{0x1100555550000001, 0x50ffc001, 0x00000000}, {0xbbaafffffaaaaaab, 0x50ffc001, 0xffffffff},
	{0xbbaaffff50000001, 0x50ffc001, 0xffff0000}, {0xbbaa5555faaa0001, 0x50ffc001, 0xff00ff00},
	{0x1100ffff5000aaab, 0x50ffc001, 0x00ff00ff}, {0x11005555faaaaaab, 0x50ffc001, 0x0000ffff},
	{0x9988ddddd8888889, 0x50ffc001, 0xaaaaaaaa}, {0x3322777772222223, 0x50ffc001, 0x55555555},
	{0x3300fffff0000003, 0x50ffc001, 0x50ffc001}, {0xb388dfdfd8a20001, 0x50ffc001, 0xdabbad00},
	{0x130a5f7ff000a20b, 0x50ffc001, 0x1337c0d3}, {0x5144454544510000, 0xdabbad00, 0x00000000},
	{0xfbeeefefeefbaaaa, 0xdabbad00, 0xffffffff}, {0xfbeeefef44510000, 0xdabbad00, 0xffff0000},
	{0xfbee4545eefb0000, 0xdabbad00, 0xff00ff00}, {0x5144efef4451aaaa, 0xdabbad00, 0x00ff00ff},
	{0x51444545eefbaaaa, 0xdabbad00, 0x0000ffff}, {0xd9cccdcdccd98888, 0xdabbad00, 0xaaaaaaaa},
	{0x7366676766732222, 0xdabbad00, 0x55555555}, {0x7344efefe4510002, 0xdabbad00, 0x50ffc001},
	{0xf3cccfcfccf30000, 0xdabbad00, 0xdabbad00}, {0x534e4f6fe451a20a, 0xdabbad00, 0x1337c0d3},
	{0x0105051550005105, 0x1337c0d3, 0x00000000}, {0xabafafbffaaafbaf, 0x1337c0d3, 0xffffffff},
	{0xabafafbf50005105, 0x1337c0d3, 0xffff0000}, {0xabaf0515faaa5105, 0x1337c0d3, 0xff00ff00},
	{0x0105afbf5000fbaf, 0x1337c0d3, 0x00ff00ff}, {0x01050515faaafbaf, 0x1337c0d3, 0x0000ffff},
	{0x898d8d9dd888d98d, 0x1337c0d3, 0xaaaaaaaa}, {0x2327273772227327, 0x1337c0d3, 0x55555555},
	{0x2305afbff0005107, 0x1337c0d3, 0x50ffc001}, {0xa38d8f9fd8a25105, 0x1337c0d3, 0xdabbad00},
	{0x030f0f3ff000f30f, 0x1337c0d3, 0x1337c0d3},
};

// NOLINTBEGIN(cppcoreguidelines-macro-usage)
// clang-format off
#ifndef SKIP
#define SKIP(msg) do { WARN(msg); return; } while(false)
#endif

#define REQUIRE_CPU_SUPPORT(feature) \
	do { \
		__builtin_cpu_init(); \
		if (!__builtin_cpu_supports(feature)) \
			SKIP("Skipped test due to lack of " feature " CPU instruction set"); \
	} while(false)
// clang-format on
// NOLINTEND(cppcoreguidelines-macro-usage)

TEST_CASE("integer interleaving - implementation equivalence") // NOLINT(clazy-non-pod-global-static)
{
	REQUIRE_CPU_SUPPORT("bmi2");

	SECTION("random values")
	{
		using u32_limits = std::numeric_limits<std::uint32_t>;

		const std::uint32_t int1 =
			GENERATE(take(EQUIVALENCE_RANDINT_QTY, random(u32_limits::min(), u32_limits::max())));
		const std::uint32_t int2 =
			GENERATE(take(EQUIVALENCE_RANDINT_QTY, random(u32_limits::min(), u32_limits::max())));

		CAPTURE(int1, int2);
		REQUIRE(interleave_generic(int1, int2) == interleave_pdep(int1, int2));
	}

	SECTION("predetermined values")
	{
		const auto values = GENERATE(table<std::uint64_t, std::uint32_t, std::uint32_t>(test_values));
		const std::uint32_t int1 = std::get<1>(values);
		const std::uint32_t int2 = std::get<2>(values);

		CAPTURE(int1, int2);
		REQUIRE(interleave_generic(int1, int2) == interleave_pdep(int1, int2));
	}
}

TEST_CASE("integer interleaving - results as expected") // NOLINT(clazy-non-pod-global-static)
{
	SECTION("generic implementation")
	{
		const auto values = GENERATE(table<std::uint64_t, std::uint32_t, std::uint32_t>(test_values));
		const std::uint32_t int1 = std::get<1>(values);
		const std::uint32_t int2 = std::get<2>(values);
		const std::uint64_t expected_result = std::get<0>(values);

		CAPTURE(int1, int2, expected_result);
		REQUIRE(interleave_generic(int1, int2) == expected_result);
	}

	SECTION("pdep implementation")
	{
		REQUIRE_CPU_SUPPORT("bmi2");

		const auto values = GENERATE(table<std::uint64_t, std::uint32_t, std::uint32_t>(test_values));
		const std::uint32_t int1 = std::get<1>(values);
		const std::uint32_t int2 = std::get<2>(values);
		const std::uint64_t expected_result = std::get<0>(values);

		CAPTURE(int1, int2, expected_result);
		REQUIRE(interleave_pdep(int1, int2) == expected_result);
	}
}
