#ifndef IRODS_AUDIT_AMQP_PROTON_ERROR_EVENT_HPP
#define IRODS_AUDIT_AMQP_PROTON_ERROR_EVENT_HPP

#include <proton/connection.hpp>
#include <proton/container.hpp>
#include <proton/error_condition.hpp>
#include <proton/sender.hpp>
#include <proton/session.hpp>
#include <proton/tracker.hpp>
#include <proton/transport.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>
#include <utility>
#include <variant>

namespace irods::plugin::rule_engine::audit_amqp
{
	class proton_event
	{
	  public:
		using clock = std::chrono::steady_clock;
		using duration = std::chrono::milliseconds;
		using time_point = std::chrono::time_point<clock, duration>;

		using event_source_variant = std::variant<std::nullptr_t,
		                                          std::exception_ptr,
		                                          proton::error_condition,
		                                          proton::tracker,
		                                          std::string, // container ID
		                                          std::pair<std::exception_ptr, std::string>, // exception, container ID
		                                          proton::transport,
		                                          proton::connection,
		                                          proton::session,
		                                          proton::sender>;

		// MUST match order of variant types above
		enum class source : std::size_t // NOLINT(performance-enum-size)
		{
			NONE,
			EXCEPTION,
			PROTON_ERROR_CONDITION,
			PROTON_TRACKER,
			PROTON_CONTAINER,
			PROTON_CONTAINER_EXCEPTION,
			PROTON_TRANSPORT,
			PROTON_CONNECTION,
			PROTON_SESSION,
			PROTON_SENDER,
		};

		enum class event : std::uint_fast16_t // NOLINT(performance-enum-size, readability-enum-initial-value)
		{
			UNKNOWN,
			ERROR,
			OPEN,
			CLOSE,
			START = OPEN,
			STOP = CLOSE,
			DETACH,
			SENDABLE,
			ACCEPT,
			RELEASE,
			REJECT,
			SETTLE,
			DRAIN_START,
			WAKE,
			TIMEOUT,
			RUN,
		};

		template <class Duration>
		static constexpr time_point time_point_cast(const std::chrono::time_point<clock, Duration>& _tp)
		{
			return std::chrono::time_point_cast<duration>(_tp);
		}

		template <class Rep, class Period>
		static constexpr duration duration_cast(const std::chrono::duration<Rep, Period>& _dur)
		{
			return std::chrono::duration_cast<duration>(_dur);
		}

		static time_point clock_now() { return time_point_cast(clock::now()); }

		proton_event(const time_point& _event_time_point,
		             const source _event_source_type,
		             const event _event_type,
		             event_source_variant _event_source)
			: event_time_point_(_event_time_point)
			, event_source_type_(_event_source_type)
			, event_type_(_event_type)
			, event_source_(std::move(_event_source))
		{}

		proton_event(const source _event_source_type,
		             const event _event_type,
		             const event_source_variant& _event_source)
			: proton_event(clock_now(), _event_source_type, _event_type, _event_source)
		{}

		proton_event(const time_point& _event_time_point,
		             const event _event_type,
		             const std::exception_ptr& _event_source)
			: proton_event(_event_time_point, source::EXCEPTION, _event_type, _event_source)
		{}

		explicit proton_event(const event _event_type, const std::exception_ptr& _event_source)
			: proton_event(source::EXCEPTION, _event_type, _event_source)
		{}

		proton_event(const time_point& _event_time_point,
		             const event _event_type,
		             const proton::error_condition& _event_source)
			: proton_event(_event_time_point, source::PROTON_ERROR_CONDITION, _event_type, _event_source)
		{}

		explicit proton_event(const event _event_type, const proton::error_condition& _event_source)
			: proton_event(source::PROTON_ERROR_CONDITION, _event_type, _event_source)
		{}

		proton_event(const time_point& _event_time_point, const event _event_type, const proton::tracker& _event_source)
			: proton_event(_event_time_point, source::PROTON_TRACKER, _event_type, _event_source)
		{}

		explicit proton_event(const event _event_type, const proton::tracker& _event_source)
			: proton_event(source::PROTON_TRACKER, _event_type, _event_source)
		{}

		proton_event(const time_point& _event_time_point,
		             const event _event_type,
		             const proton::container& _event_source)
			: proton_event(_event_time_point, source::PROTON_CONTAINER, _event_type, _event_source.id())
		{}

		explicit proton_event(const event _event_type, const proton::container& _event_source)
			: proton_event(source::PROTON_CONTAINER, _event_type, _event_source.id())
		{}

		proton_event(const time_point& _event_time_point,
		             const event _event_type,
		             const std::exception_ptr& _exception,
		             const std::string& _container_id)
			: proton_event(_event_time_point,
			               source::PROTON_CONTAINER_EXCEPTION,
			               _event_type,
			               std::make_pair(_exception, _container_id))
		{}

		explicit proton_event(const event _event_type,
		                      const std::exception_ptr& _exception,
		                      const std::string& _container_id)
			: proton_event(source::PROTON_CONTAINER_EXCEPTION, _event_type, std::make_pair(_exception, _container_id))
		{}

		proton_event(const time_point& _event_time_point,
		             const event _event_type,
		             const proton::transport& _event_source)
			: proton_event(_event_time_point, source::PROTON_TRANSPORT, _event_type, _event_source)
		{}

		explicit proton_event(const event _event_type, const proton::transport& _event_source)
			: proton_event(source::PROTON_TRANSPORT, _event_type, _event_source)
		{}

		proton_event(const time_point& _event_time_point,
		             const event _event_type,
		             const proton::connection& _event_source)
			: proton_event(_event_time_point, source::PROTON_CONNECTION, _event_type, _event_source)
		{}

		explicit proton_event(const event _event_type, const proton::connection& _event_source)
			: proton_event(source::PROTON_CONNECTION, _event_type, _event_source)
		{}

		proton_event(const time_point& _event_time_point, const event _event_type, const proton::session& _event_source)
			: proton_event(_event_time_point, source::PROTON_SESSION, _event_type, _event_source)
		{}

		explicit proton_event(const event _event_type, const proton::session& _event_source)
			: proton_event(source::PROTON_SESSION, _event_type, _event_source)
		{}

		proton_event(const time_point& _event_time_point, const event _event_type, const proton::sender& _event_source)
			: proton_event(_event_time_point, source::PROTON_SENDER, _event_type, _event_source)
		{}

		explicit proton_event(const event _event_type, const proton::sender& _event_source)
			: proton_event(source::PROTON_SENDER, _event_type, _event_source)
		{}

		[[nodiscard]] const constexpr time_point& event_time_point() const { return event_time_point_; }
		[[nodiscard]] const constexpr source& event_source_type() const { return event_source_type_; }
		[[nodiscard]] const constexpr event& event_type() const { return event_type_; }
		[[nodiscard]] const constexpr event_source_variant& event_source() const { return event_source_; }

	  private:
		time_point event_time_point_;
		source event_source_type_;
		event event_type_;
		event_source_variant event_source_;
	};
} //namespace irods::plugin::rule_engine::audit_amqp

#endif // IRODS_AUDIT_AMQP_PROTON_ERROR_EVENT_HPP
