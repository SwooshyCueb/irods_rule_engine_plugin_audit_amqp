#ifndef IRODS_AUDIT_AMQP_INT_INTERLEAVE_HPP
#define IRODS_AUDIT_AMQP_INT_INTERLEAVE_HPP

#if __has_include(<immintrin.h>)
#  include <immintrin.h>
#endif

#include <cstdint>

namespace irods::plugin::rule_engine::audit_amqp
{
	using interleave_uint32s = std::uint64_t(const std::uint32_t, const std::uint32_t);

	static inline std::uint64_t expand_uint32_generic(const std::uint32_t _input)
	{
		std::uint64_t result = _input;
		// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers)
		// clang-format off
		result = (result ^ (result << 16u)) & 0x0000ffff0000ffffu;
		result = (result ^ (result <<  8u)) & 0x00ff00ff00ff00ffu;
		result = (result ^ (result <<  4u)) & 0x0f0f0f0f0f0f0f0fu;
		result = (result ^ (result <<  2u)) & 0x3333333333333333u;
		result = (result ^ (result <<  1u)) & 0x5555555555555555u;
		// clang-format on
		// NOLINTEND(cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers)
		return result;
	}

	static std::uint64_t interleave_generic(const std::uint32_t _v1, const std::uint32_t _v2)
	{
		return expand_uint32_generic(_v1) | (expand_uint32_generic(_v2) << 1u);
	}

	static std::uint64_t __attribute__((__target__("bmi2"))) interleave_pdep(const std::uint32_t _v1,
	                                                                         const std::uint32_t _v2)
	{
		// NOLINTNEXTLINE(cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers)
		return _pdep_u64(_v1, 0x5555555555555555) | _pdep_u64(_v2, 0xaaaaaaaaaaaaaaaa);
	}

	static inline interleave_uint32s* get_interleave_uint32s()
	{
		__builtin_cpu_init();
		if (__builtin_cpu_supports("bmi2")) {
			return interleave_pdep;
		}
		return interleave_generic;
	}
} //namespace irods::plugin::rule_engine::audit_amqp

#endif
