#ifndef IRODS_AUDIT_AMQP_SENDER_HPP
#define IRODS_AUDIT_AMQP_SENDER_HPP

#include "irods/private/audit_amqp.hpp"
#include "irods/private/amqp_config.hpp"
#include "irods/private/int_interleave.hpp"
#include "irods/private/proton_event.hpp"

#include <irods/irods_error.hpp>

#include <boost/chrono/duration.hpp>
#include <boost/ratio/ratio.hpp>
#include <boost/thread/thread.hpp>

#include <nlohmann/json.hpp>

#include <proton/connection.hpp>
#include <proton/connection_options.hpp>
#include <proton/container.hpp>
#include <proton/error.hpp>
#include <proton/error_condition.hpp>
#include <proton/messaging_handler.hpp>
#include <proton/sender.hpp>
#include <proton/sender_options.hpp>
#include <proton/session.hpp>
#include <proton/tracker.hpp>
#include <proton/transport.hpp>

#include <sys/types.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace irods::plugin::rule_engine::audit_amqp
{
	class amqp_sender : public proton::messaging_handler
	{
	  public:
		amqp_sender();
		~amqp_sender() override;

		[[nodiscard]] irods::error configure(const std::string& _re_instance_name, const amqp_config& _amqp_config);
		[[nodiscard]] irods::error unconfigure();

		[[nodiscard]] irods::error open();
		void close();

		[[nodiscard]] constexpr bool is_configured() const { return amqp_config_.is_initialized(); }
		[[nodiscard]] constexpr const std::string& re_instance_name() const { return re_instance_name_; }
		[[nodiscard]] constexpr bool is_open() const { return is_sender_open_; }
		[[nodiscard]] constexpr bool is_partially_open() const
		{
			return is_container_running_ || is_connection_open_ || is_session_open_ || is_sender_open_;
		}

		[[nodiscard]] irods::error send_message(nlohmann::json& _message_body,
		                                        const std::uint64_t _timestamp_ms,
		                                        const pid_t _pid,
		                                        std::ofstream& _test_log_ofstream);

		void on_container_start(proton::container& _container) override;
		void on_container_stop(proton::container& _container) override;
		void on_transport_close(proton::transport& _transport) override;
		void on_transport_error(proton::transport& _transport) override;
		void on_connection_open(proton::connection& _connection) override;
		void on_connection_close(proton::connection& _connection) override;
		void on_connection_error(proton::connection& _connection) override;
		void on_session_open(proton::session& _session) override;
		void on_session_close(proton::session& _session) override;
		void on_session_error(proton::session& _session) override;
		void on_sender_open(proton::sender& _sender) override;
		void on_sender_close(proton::sender& _sender) override;
		void on_sender_detach(proton::sender& _sender) override;
		void on_sender_error(proton::sender& _sender) override;
		void on_tracker_accept(proton::tracker& _tracker) override;
		void on_tracker_release(proton::tracker& _tracker) override;
		void on_tracker_reject(proton::tracker& _tracker) override;
		void on_error(const proton::error_condition& _err_cond) override;

#ifdef IRODS_AUDIT_EXTRA_TRACE
		void on_transport_open(proton::transport& _transport) override;
		void on_sendable(proton::sender& _sender) override;
		void on_tracker_settle(proton::tracker& _tracker) override;
		void on_sender_drain_start(proton::sender& _sender) override;
		void on_connection_wake(proton::connection& _connection) override;
#endif

	  private:
		using timeout_clock = proton_event::clock;
		using timeout_duration = proton_event::duration;
		using timeout_point = proton_event::time_point;

		using timeout_duration_boost =
			boost::chrono::duration<timeout_duration::rep,
			                        boost::ratio<timeout_duration::period::num, timeout_duration::period::den>>;

		template <class Lock, typename Predicate>
		[[nodiscard]] bool wait_on_condition_variable(Lock& _lock,
		                                              std::condition_variable_any& _condition_variable,
		                                              const timeout_point& _start_tp,
		                                              const timeout_duration& _timeout,
		                                              const Predicate& _pred)
		{
			timeout_point next_tp = _start_tp + amqp_config_.timeout_wake_interval();
			if (_timeout > timeout_duration::zero()) {
				const timeout_point end_tp = _start_tp + _timeout;
				if (amqp_config_.timeout_wake_interval() > timeout_duration::zero()) {
					while (next_tp < end_tp) {
						if (_condition_variable.wait_until(_lock, next_tp, _pred)) {
							return true;
						}
						next_tp += amqp_config_.timeout_wake_interval();
					}
					return _condition_variable.wait_until(_lock, end_tp, _pred);
				}
				return _condition_variable.wait_until(_lock, end_tp, _pred);
			}
			if (amqp_config_.timeout_wake_interval() > timeout_duration::zero()) {
				while (!_condition_variable.wait_until(_lock, next_tp, _pred)) {
					next_tp += amqp_config_.timeout_wake_interval();
				}
				return true;
			}
			_condition_variable.wait(_lock, _pred);
			return true;
		}

		[[nodiscard]] static bool try_join_thread(boost::thread& _thread, const timeout_duration& _timeout)
		{
			if (_timeout > timeout_duration::zero()) {
				const timeout_duration_boost boost_timeout(_timeout.count());
				return _thread.try_join_for(boost_timeout);
			}
			_thread.join();
			return true;
		}

		void notify_message_cvs(const std::string& _container_id)
		{
			const auto& msg_cv_itr = message_cvs_.equal_range(_container_id);
			if (msg_cv_itr.first != message_cvs_.end()) {
				for (auto cv_itr = msg_cv_itr.first; cv_itr != msg_cv_itr.second; ++cv_itr) {
					(*cv_itr).second.second->notify_all();
				}
			}
		}

		void notify_message_cvs(const proton::connection& _connection)
		{
			try {
				notify_message_cvs(_connection.container().id());
			}
			catch (const proton::error& e) {
				// cannot get container from connection. poke all message cvs.
				for (const auto& cv_node : message_cvs_) {
					cv_node.second.second->notify_all();
				}
			}
		}

		template <typename Func>
		bool event_queue_foreach(const proton_event::time_point& _start_tp, const Func& _func)
		{
			const timeout_point end_tp = proton_event::clock_now();
			for (const proton_event& event : event_queue_) {
				const proton_event::time_point& event_tp = event.event_time_point();
				if (end_tp <= event_tp) {
					// we've gone past our window. break loop
					break;
				}
				if (_start_tp < event_tp) {
					// we're inside the window
					if (!_func(event)) {
						// _func returned false, so we stop
						return true;
					}
				}
			}
			return false;
		}

		void run_container_impl(irods::error& err);
		void open_connection_impl(irods::error& err);
		void open_session_impl(irods::error& err);
		void open_sender_impl(irods::error& err);

		std::string re_instance_name_;

		amqp_config amqp_config_;

		std::optional<boost::thread> proton_thread_;
		std::mutex amqp_send_mutex_;

		std::optional<proton::container> container_;
		std::mutex container_mtx_;
		std::condition_variable_any container_cv_;
		bool is_container_running_;

		proton::connection_options connection_options_;
		std::optional<proton::connection> connection_;
		std::mutex connection_mtx_;
		std::condition_variable_any connection_cv_;
		bool is_connection_open_;

		std::optional<proton::session> session_;
		std::mutex session_mtx_;
		std::condition_variable_any session_cv_;
		bool is_session_open_;

		proton::sender_options sender_options_;
		std::optional<proton::sender> sender_;
		std::mutex sender_mtx_;
		std::condition_variable_any sender_cv_;
		bool is_sender_open_;

		std::unordered_multimap<std::string,
		                        std::pair<std::shared_ptr<std::mutex>, std::shared_ptr<std::condition_variable_any>>>
			message_cvs_;

		// when we move to async sender, this will need to live somewhere else
		std::string message_group_;
		std::int32_t last_message_group_sequence_;

		interleave_uint32s* interleave_uint32s_;
		std::mt19937_64 message_id_generator_;

		std::recursive_mutex event_queue_mutex_;
		std::vector<proton_event> event_queue_;
	};
} //namespace irods::plugin::rule_engine::audit_amqp

#endif // IRODS_AUDIT_AMQP_SENDER_HPP
