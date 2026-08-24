#include "irods/private/audit_amqp.hpp"
#include "irods/private/amqp_config.hpp"
#include "irods/private/amqp_sender.hpp"
#include "irods/private/int_interleave.hpp"
#include "irods/private/proton_event.hpp"
#include "irods/private/proton_formatters.hpp"

#include <irods/irods_configuration_keywords.hpp>
#include <irods/irods_error.hpp>
#include <irods/irods_exception.hpp>
#include <irods/irods_logger.hpp>
#include <irods/irods_server_properties.hpp>
#include <irods/rodsErrorTable.h>

#include <boost/thread/thread.hpp>

#include <fmt/format.h>
#include <fmt/chrono.h>
#include <fmt/compile.h>
#if FMT_VERSION >= 90000
#  include <fmt/std.h>
#endif

#include <nlohmann/json.hpp>

#include <proton/connection.hpp>
#include <proton/connection_options.hpp>
#include <proton/container.hpp>
#include <proton/error.hpp>
#include <proton/error_condition.hpp>
#include <proton/message.hpp>
#include <proton/message_id.hpp>
#include <proton/sender.hpp>
#include <proton/sender_options.hpp>
#include <proton/session.hpp>
#include <proton/session_options.hpp>
#include <proton/timestamp.hpp>
#include <proton/tracker.hpp>
#include <proton/transfer.hpp>
#include <proton/transport.hpp>
#include <proton/work_queue.hpp>
#include <proton/uuid.hpp>
#include <proton/value.hpp>

#include <sys/types.h>

#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <random>
#include <string>
#include <vector>

namespace irods::plugin::rule_engine::audit_amqp
{
	amqp_sender::amqp_sender()
		: is_container_running_(false)
		, is_connection_open_(false)
		, is_session_open_(false)
		, is_sender_open_(false)
		, last_message_group_sequence_(0)
		, interleave_uint32s_(get_interleave_uint32s())
	{}

	amqp_sender::~amqp_sender()
	{
		close();
	}

	irods::error amqp_sender::configure(const std::string& _re_instance_name, const amqp_config& _amqp_config)
	{
		if (is_partially_open()) {
			return ERROR(SYS_ALREADY_INITIALIZED, "amqp_sender::configure called on open amqp_sender");
		}
		if (!_amqp_config.is_initialized()) {
			return ERROR(SYS_UNINITIALIZED, "amqp_sender::configure called with uninitialized amqp_config argument");
		}

#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, _re_instance_name},
			{"call", __PRETTY_FUNCTION__},
			{"primary_endpoint", _amqp_config.primary_endpoint()},
		});
		// clang-format on
		std::uint32_t ep_ctr = 0;
		for (const std::string& endpoint : _amqp_config.failover_endpoints()) {
			log_kvs.emplace_back(fmt::format(FMT_COMPILE("failover_endpoint_{0:02d}"), ep_ctr++), endpoint);
		}
		log_kvs.emplace_back("path", _amqp_config.path());
		log_re::trace(log_kvs);
#endif

		re_instance_name_ = _re_instance_name;
		message_group_ = proton::uuid::random().str();
		last_message_group_sequence_ = 0;

		std::random_device msg_id_seeder{};
		// NOLINTNEXTLINE(readability-static-accessed-through-instance)
		message_id_generator_.seed((msg_id_seeder.max() > message_id_generator_.max())
			? interleave_uint32s_(msg_id_seeder(), msg_id_seeder())
			: msg_id_seeder());

		amqp_config_ = _amqp_config;

		connection_options_ = proton::connection_options();
		connection_options_.handler(*this);
		amqp_config_.configure_connection(connection_options_, re_instance_name_);

		sender_options_ = proton::sender_options();
		sender_options_.handler(*this);
		amqp_config_.configure_sender(sender_options_);

		return SUCCESS();
	}

	irods::error amqp_sender::unconfigure()
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif

		if (is_partially_open()) {
			return ERROR(RE_RUNTIME_ERROR, "amqp_sender::unconfigure called on open amqp_sender");
		}

		amqp_config_.deinitialize();
		message_group_.clear();

		return SUCCESS();
	}

	void amqp_sender::run_container_impl(irods::error& err)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif

		const std::string container_id = proton::uuid::random().str();
		container_.emplace(*this, container_id);

		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "Container constructed."},
			{"proton_container::id", container_id},
		});
		// clang-format on

		container_->client_connection_options(connection_options_);
		container_->sender_options(sender_options_);

		if (proton_thread_.has_value() && proton_thread_->joinable()) {
			// clang-format off
			log_re::warn({
				{"rule_engine_plugin", rule_engine_name},
				{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
				{"log_message", "amqp_sender::open call encountered exisitng proton thread"},
			});
			// clang-format on
			// We already have a running thread.
			// This is most likely left over from close() timing out.
			// Detach it so we can start a new one.
			proton_thread_->detach();
		}
		bool did_timeout = false;

		const auto run_e = std::make_shared<std::exception_ptr>();
		const std::weak_ptr<std::exception_ptr> run_e_wk = run_e;
		const timeout_point start_tp = proton_event::clock_now();
		proton_thread_.emplace([this, run_e_wk] {
			try {
				container_->run();
			}
			catch (const std::exception& e) {
				const std::string container_id = container_->id();
				if (const auto run_e = run_e_wk.lock(); run_e) {
					*run_e = std::current_exception();
				}
				// clang-format off
				log_re::error({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "container.run() threw an exception."},
					{"exception", e.what()},
				});
				// clang-format on

				{
					const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
					event_queue_.emplace_back(proton_event::event::RUN, std::current_exception(), container_id);
				}

				is_container_running_ = false;
				container_cv_.notify_all();
				connection_cv_.notify_all();
				session_cv_.notify_all();
				sender_cv_.notify_all();
				notify_message_cvs(container_id);
			}
			// container.run() doesn't return as long as the container is running.
			is_container_running_ = false;
		});

		bool found_stop_event = false;
		const auto find_event = [this, &run_e, &container_id, &start_tp, &found_stop_event] {
			if (is_container_running_ || *run_e) {
				return true;
			}

			found_stop_event = event_queue_foreach(start_tp, [&container_id](const proton_event& _event) {
				if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER) &&
				    (_event.event_type() == proton_event::event::STOP) &&
				    (std::get<std::string>(_event.event_source()) == container_id))
				{
					return false; // we're done searching
				}
				return true;
			});
			return found_stop_event;
		};

		{
			std::unique_lock lock{container_mtx_};
			did_timeout = !wait_on_condition_variable(
				lock, container_cv_, start_tp, amqp_config_.container_start_timeout(), find_event);
		}

		if (*run_e) {
			try {
				std::rethrow_exception(*run_e);
			}
			catch (const std::exception& e) {
				err = ERROR(RE_RUNTIME_ERROR,
				            fmt::format("Unhandled exception while starting Qpid Proton container: {}", e.what()));
			}
		}
		else if (found_stop_event) {
			err = ERROR(RE_RUNTIME_ERROR, "Qpid Proton container stopped.");
		}
		else if (did_timeout) {
			err = ERROR(RE_RUNTIME_ERROR, "Reached timeout while starting Qpid Proton container.");
		}
		else if (!is_container_running_) {
			// look for stop event one more time
			find_event();
			if (found_stop_event) {
				err = ERROR(RE_RUNTIME_ERROR, "Qpid Proton container stopped.");
			}
			else {
				err = ERROR(RE_RUNTIME_ERROR, "Unknown error running AMQP container.");
			}
		}
		else if (!container_.has_value()) {
			err = ERROR(RE_RUNTIME_ERROR, "Qpid Proton container started, but container object not populated.");
		}
	}

	void amqp_sender::open_connection_impl(irods::error& err)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif
		bool did_timeout = false;
		bool cv_set_err = false;
		const timeout_point start_tp = proton_event::clock_now();
		container_->connect(amqp_config_.primary_endpoint(), connection_options_);
		const auto find_event = [this, &err, &start_tp, &cv_set_err] {
			if (is_connection_open_) {
				return true;
			}

			const std::string container_id = container_->id();
			event_queue_foreach(start_tp, [&container_id, &err, &cv_set_err](const proton_event& _event) {
				if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER_EXCEPTION) &&
				    (_event.event_type() == proton_event::event::RUN) &&
				    (std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source()).second ==
				     container_id))
				{
					try {
						std::rethrow_exception(
							std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source()).first);
					}
					catch (const std::exception& e) {
						err = ERROR(RE_RUNTIME_ERROR,
						            fmt::format("Unhandled exception on Proton container thread while "
						                        "establishing AMQP connection: {}",
						                        e.what()));
						cv_set_err = true;
					}
					return false; // we're done searching
				}

				if ((_event.event_source_type() == proton_event::source::PROTON_TRANSPORT) &&
				    (_event.event_type() == proton_event::event::CLOSE) &&
				    (std::get<proton::transport>(_event.event_source()).connection().container().id() == container_id))
				{
					err = ERROR(RE_RUNTIME_ERROR, "Proton transport closed while establishing AMQP connection.");
					cv_set_err = true;
					return false; // we're done searching
				}

				if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER) &&
				    (_event.event_type() == proton_event::event::STOP) &&
				    (std::get<std::string>(_event.event_source()) == container_id))
				{
					err = ERROR(RE_RUNTIME_ERROR, "Proton container stopped while establishing AMQP connection.");
					cv_set_err = true;
					return false; // we're done searching
				}
				return true;
			});

			if (!is_container_running_) {
				err =
					ERROR(RE_RUNTIME_ERROR, "Proton container stopped while establishing AMQP connection [no event].");
				cv_set_err = true;
				return true;
			}

			return false;
		};
		{
			std::unique_lock lock{connection_mtx_};
			did_timeout = !wait_on_condition_variable(
				lock, connection_cv_, start_tp, amqp_config_.connection_open_timeout(), find_event);
		}
		if (!cv_set_err) {
			if (did_timeout) {
				err = ERROR(RE_RUNTIME_ERROR, "Reached timeout while establishing AMQP connection.");
			}
			else if (!is_connection_open_) {
				// look for events one more time
				find_event();
				if (!cv_set_err) {
					err = ERROR(RE_RUNTIME_ERROR, "Unknown error establishing AMQP connection.");
				}
			}
			else if (!connection_.has_value()) {
				err = ERROR(RE_RUNTIME_ERROR, "AMQP connection established, but connection object not populated.");
			}
		}
	}

	void amqp_sender::open_session_impl(irods::error& err)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif
		bool did_timeout = false;
		bool cv_set_err = false;
		const proton::session_options sess_opts = proton::session_options().handler(*this);
		const timeout_point start_tp = proton_event::clock_now();
		const bool wq_res = connection_->work_queue().add([this, &sess_opts] { connection_->open_session(sess_opts); });
		if (wq_res) {
			const auto find_event = [this, &err, &start_tp, &cv_set_err] {
				if (is_session_open_) {
					return true;
				}

				const std::string container_id = container_->id();
				event_queue_foreach(start_tp, [&container_id, &err, &cv_set_err](const proton_event& _event) {
					if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER_EXCEPTION) &&
					    (_event.event_type() == proton_event::event::RUN) &&
					    (std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source()).second ==
					     container_id))
					{
						try {
							std::rethrow_exception(
								std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source()).first);
						}
						catch (const std::exception& e) {
							err = ERROR(RE_RUNTIME_ERROR,
							            fmt::format("Unhandled exception on Proton container thread while "
							                        "opening AMQP session: {}",
							                        e.what()));
							cv_set_err = true;
						}
						return false; // we're done searching
					}

					if ((_event.event_source_type() == proton_event::source::PROTON_TRANSPORT) &&
					    (_event.event_type() == proton_event::event::CLOSE) &&
					    (std::get<proton::transport>(_event.event_source()).connection().container().id() ==
					     container_id))
					{
						err = ERROR(RE_RUNTIME_ERROR, "Proton transport closed while opening AMQP session.");
						cv_set_err = true;
						return false; // we're done searching
					}

					if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER) &&
					    (_event.event_type() == proton_event::event::STOP) &&
					    (std::get<std::string>(_event.event_source()) == container_id))
					{
						err = ERROR(RE_RUNTIME_ERROR, "Proton container stopped while opening AMQP session.");
						cv_set_err = true;
						return false; // we're done searching
					}
					return true;
				});

				if (!is_container_running_) {
					err = ERROR(RE_RUNTIME_ERROR, "Proton container stopped while opening AMQP session [no event].");
					cv_set_err = true;
					return true;
				}
				return false;
			};
			{
				std::unique_lock lock{session_mtx_};
				did_timeout = !wait_on_condition_variable(
					lock, session_cv_, start_tp, amqp_config_.session_open_timeout(), find_event);
			}
			if (!cv_set_err) {
				if (did_timeout) {
					if (!is_connection_open_) {
						// we don't check for connection openness in the cv function, as it could be mid-reconnect
						err = ERROR(RE_RUNTIME_ERROR, "AMQP connection closed while opening AMQP session.");
					}
					else {
						err = ERROR(RE_RUNTIME_ERROR, "Reached timeout while opening AMQP session.");
					}
				}
				else if (!is_session_open_) {
					// look for events one more time
					find_event();
					if (!cv_set_err) {
						err = ERROR(RE_RUNTIME_ERROR, "Unknown error opening AMQP session.");
					}
				}
				else if (!session_.has_value()) {
					err = ERROR(RE_RUNTIME_ERROR, "AMQP session opened, but session object not populated.");
				}
			}
		}
		else {
			err = ERROR(RE_RUNTIME_ERROR, "Could not enqueue AMQP session open call.");
		}
	}

	void amqp_sender::open_sender_impl(irods::error& err)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif
		bool did_timeout = false;
		bool cv_set_err = false;
		const timeout_point start_tp = proton_event::clock_now();
		const bool wq_res =
			connection_->work_queue().add([this] { session_->open_sender(amqp_config_.path(), sender_options_); });
		if (wq_res) {
			const auto find_event = [this, &err, &start_tp, &cv_set_err] {
				if (is_sender_open_) {
					return true;
				}

				const std::string container_id = container_->id();
				event_queue_foreach(start_tp, [&container_id, &err, &cv_set_err](const proton_event& _event) {
					if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER_EXCEPTION) &&
					    (_event.event_type() == proton_event::event::RUN) &&
					    (std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source()).second ==
					     container_id))
					{
						try {
							std::rethrow_exception(
								std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source()).first);
						}
						catch (const std::exception& e) {
							err = ERROR(RE_RUNTIME_ERROR,
							            fmt::format("Unhandled exception on Proton container thread while "
							                        "opening AMQP sender: {}",
							                        e.what()));
							cv_set_err = true;
						}
						return false; // we're done searching
					}

					if ((_event.event_source_type() == proton_event::source::PROTON_SESSION) &&
					    (_event.event_type() == proton_event::event::CLOSE) &&
					    (std::get<proton::session>(_event.event_source()).container().id() == container_id))
					{
						err = ERROR(RE_RUNTIME_ERROR, "AMQP session closed while opening AMQP sender.");
						cv_set_err = true;
						return false; // we're done searching
					}

					if ((_event.event_source_type() == proton_event::source::PROTON_TRANSPORT) &&
					    (_event.event_type() == proton_event::event::CLOSE) &&
					    (std::get<proton::transport>(_event.event_source()).connection().container().id() ==
					     container_id))
					{
						err = ERROR(RE_RUNTIME_ERROR, "Proton transport closed while opening AMQP sender.");
						cv_set_err = true;
						return false; // we're done searching
					}

					if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER) &&
					    (_event.event_type() == proton_event::event::STOP) &&
					    (std::get<std::string>(_event.event_source()) == container_id))
					{
						err = ERROR(RE_RUNTIME_ERROR, "Proton container stopped while opening AMQP sender.");
						cv_set_err = true;
						return false; // we're done searching
					}
					return true;
				});

				if (!is_container_running_) {
					err = ERROR(RE_RUNTIME_ERROR, "Proton container stopped while opening AMQP sender [no event].");
					cv_set_err = true;
					return true;
				}
				if (!is_session_open_) {
					err = ERROR(RE_RUNTIME_ERROR, "AMQP session closed while opening AMQP sender [no event].");
					cv_set_err = true;
					return true;
				}
				return false;
			};
			{
				std::unique_lock lock{sender_mtx_};
				did_timeout = !wait_on_condition_variable(
					lock, sender_cv_, start_tp, amqp_config_.sender_open_timeout(), find_event);
			}
			if (!cv_set_err) {
				if (did_timeout) {
					if (!is_connection_open_) {
						// we don't check for connection openness in the cv function, as it could be mid-reconnect
						err = ERROR(RE_RUNTIME_ERROR, "AMQP connection closed while opening AMQP sender.");
					}
					else {
						err = ERROR(RE_RUNTIME_ERROR, "Reached timeout while opening AMQP sender.");
					}
				}
				else if (!is_sender_open_) {
					// look for events one more time
					find_event();
					if (!cv_set_err) {
						err = ERROR(RE_RUNTIME_ERROR, "Unknown error opening AMQP sender.");
					}
				}
				else if (!sender_.has_value()) {
					err = ERROR(RE_RUNTIME_ERROR, "AMQP sender opened, but sender object not populated.");
				}
			}
		}
		else {
			err = ERROR(RE_RUNTIME_ERROR, "Could not enqueue AMQP sender open call.");
		}
	}

	irods::error amqp_sender::open()
	{
		if (!amqp_config_.is_initialized()) {
			return ERROR(SYS_UNINITIALIZED, "amqp_sender::open called on unconfigured amqp_sender");
		}

#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif

		irods::error ret = SUCCESS();

		// start with checking for sender and work backwards
		// (an alternate approach would be to work forwards and handle unexpected open objects up the chain)
		if (is_sender_open_) {
			return ret;
		}
		else if (is_session_open_) {
			open_sender_impl(ret);
		}
		else if (is_connection_open_) {
			open_session_impl(ret);
			if (!ret.ok()) {
				return ret;
			}

			open_sender_impl(ret);
		}
		else if (is_container_running_) {
			open_connection_impl(ret);
			if (!ret.ok()) {
				return ret;
			}

			open_session_impl(ret);
			if (!ret.ok()) {
				return ret;
			}

			open_sender_impl(ret);
		}
		else {
			run_container_impl(ret);
			if (!ret.ok()) {
				return ret;
			}

			open_connection_impl(ret);
			if (!ret.ok()) {
				return ret;
			}

			open_session_impl(ret);
			if (!ret.ok()) {
				return ret;
			}

			open_sender_impl(ret);
		}

		return ret;
	}

	void amqp_sender::close()
	{
		const std::scoped_lock<std::mutex> send_lock(amqp_send_mutex_);

#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif

		if (sender_.has_value()) {
			if (!session_.has_value()) {
				// clang-format off
				log_re::warn({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Populating AMQP session object from sender."},
				});
				// clang-format on
				session_ = sender_->session();
			}

			bool did_timeout = false;
			const timeout_point start_tp = proton_event::clock_now();
			const bool wq_res = sender_->work_queue().add([this] {
				if (sender_->closed() || sender_->uninitialized()) {
					is_sender_open_ = false;
					sender_cv_.notify_all();
				}
				else {
					sender_->close();
				}
			});
			if (wq_res) {
				{
					std::unique_lock lock{sender_mtx_};
					did_timeout = !wait_on_condition_variable(
						lock, sender_cv_, start_tp, amqp_config_.sender_close_timeout(), [this] {
							if (!is_sender_open_ || sender_->closed() || sender_->uninitialized()) {
								is_sender_open_ = false;
								return true;
							}
							return false;
						});
				}
				if (did_timeout) {
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Reached timeout while closing AMQP sender."},
					});
					// clang-format on
				}
			}
			else {
				// clang-format off
				log_re::warn({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Could not queue AMQP sender close call"},
				});
				// clang-format on
			}
			if (!is_sender_open_ || sender_->closed() || sender_->uninitialized()) {
				is_sender_open_ = false;
				//sender_.reset();
			}
		}
		else {
#ifdef IRODS_AUDIT_EXTRA_TRACE
			if (is_sender_open_) {
				// clang-format off
				log_re::trace({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "is_sender_open_ true but AMQP sender object not populated"},
				});
				// clang-format on
			}
#endif
			is_sender_open_ = false;
		}

		if (session_.has_value()) {
			if (!connection_.has_value()) {
				// clang-format off
				log_re::warn({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Populating AMQP connection object from session."},
				});
				// clang-format on
				connection_ = session_->connection();
			}

			bool did_timeout = false;
			const timeout_point start_tp = proton_event::clock_now();
			const bool wq_res = session_->work_queue().add([this] {
				if (session_->closed() || session_->uninitialized()) {
					is_session_open_ = false;
					session_cv_.notify_all();
				}
				else {
					session_->close();
				}
			});
			if (wq_res) {
				{
					std::unique_lock lock{session_mtx_};
					did_timeout = !wait_on_condition_variable(
						lock, session_cv_, start_tp, amqp_config_.session_close_timeout(), [this] {
							if (!is_session_open_ || session_->closed() || session_->uninitialized()) {
								is_session_open_ = false;
								return true;
							}
							return false;
						});
				}
				if (did_timeout) {
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Reached timeout while closing AMQP session."},
					});
					// clang-format on
				}
			}
			else {
				// clang-format off
				log_re::warn({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Could not queue AMQP session close call"},
				});
				// clang-format on
			}
			if (!is_session_open_ || session_->closed() || session_->uninitialized()) {
				is_session_open_ = false;
				//session_.reset();
			}
		}
		else {
#ifdef IRODS_AUDIT_EXTRA_TRACE
			if (is_session_open_) {
				// clang-format off
				log_re::trace({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "is_session_open_ true but AMQP session object not populated"},
				});
				// clang-format on
			}
#endif
			is_session_open_ = false;
		}

		// this jank is because proton::container lacks move/copy constructors
		proton::container* container = nullptr;
		if (container_.has_value()) {
			container = &container_.value();
		}

		if (connection_.has_value()) {
			if (container == nullptr) {
				// clang-format off
				log_re::warn({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Populating AMQP container object from connection."},
				});
				// clang-format on
				try {
					container = &connection_->container();
				}
				catch (const std::exception& e) {
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "connection.container() threw an exception."},
						{"exception", e.what()},
					});
					// clang-format on
				}
			}

			bool did_timeout = false;
			const timeout_point start_tp = proton_event::clock_now();
			const bool wq_res = connection_->work_queue().add([this] {
				if (connection_->closed() || connection_->uninitialized()) {
					is_connection_open_ = false;
					connection_cv_.notify_all();
				}
				else {
					connection_->close();
				}
			});
			if (wq_res) {
				{
					std::unique_lock lock{connection_mtx_};
					did_timeout = !wait_on_condition_variable(
						lock, connection_cv_, start_tp, amqp_config_.connection_close_timeout(), [this] {
							if (!is_connection_open_ || connection_->closed() || connection_->uninitialized()) {
								is_connection_open_ = false;
								return true;
							}
							return false;
						});
				}
				if (did_timeout) {
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Reached timeout while closing AMQP connection."},
					});
					// clang-format on
				}
			}
			else {
				// clang-format off
				log_re::warn({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Could not queue AMQP connection close call"},
				});
				// clang-format on
			}
			if (!is_connection_open_ || connection_->closed() || connection_->uninitialized()) {
				is_connection_open_ = false;
				//connection_.reset();
			}
		}

		if (container != nullptr && is_container_running_ && is_connection_open_ &&
		    (!connection_.has_value() ||
		     (connection_.has_value() &&
		      (connection_->closed() || connection_->uninitialized() || !connection_->active()))))
		{
			const auto stop_e = std::make_shared<std::exception_ptr>();
			const std::weak_ptr<std::exception_ptr> stop_e_wk = stop_e;
			const auto stop_cv = std::make_shared<std::condition_variable_any>();
			const std::weak_ptr<std::condition_variable_any> stop_cv_wk = stop_cv;
			std::mutex stop_mtx;
			bool did_timeout = false;
			const timeout_point start_tp = proton_event::clock_now();
			boost::thread container_stop_thread([this, &container, stop_e_wk, stop_cv_wk] {
				try {
					container->stop();
				}
				catch (const std::exception& e) {
					if (const auto stop_e = stop_e_wk.lock(); stop_e) {
						*stop_e = std::current_exception();
					}
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "container.stop() threw an exception."},
						{"exception", e.what()},
					});
					// clang-format on
					if (const auto stop_cv = stop_cv_wk.lock(); stop_cv) {
						stop_cv->notify_all();
					}
				}
			});
			{
				std::unique_lock lock{stop_mtx};
				did_timeout = !wait_on_condition_variable(
					lock, *stop_cv, start_tp, amqp_config_.container_stop_timeout(), [this, &stop_e] {
						return !is_container_running_ || *stop_e;
					});
			}
			// we don't check stop_e, as this function logs errors without acting on them, and stop_e is already logged

			if (did_timeout) {
				// clang-format off
				log_re::error({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Reached timeout while stopping AMQP container."},
				});
				// clang-format on
			}

			if (container_stop_thread.joinable()) {
				if (!try_join_thread(container_stop_thread, amqp_config_.container_thread_join_timeout())) {
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Reached timeout while waiting for container stop thread join."},
					});
					// clang-format on
					container_stop_thread.detach();
				}
#ifdef IRODS_AUDIT_EXTRA_TRACE
				else {
					// clang-format off
					log_re::trace({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Container stop thread joined"},
					});
					// clang-format on
				}
#endif
			}
			else {
				// clang-format off
				log_re::debug({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Container stop thread not joinable"},
				});
				// clang-format on
			}
		}

		if (proton_thread_.has_value()) {
			if (proton_thread_->joinable()) {
				if (!try_join_thread(proton_thread_.value(), amqp_config_.container_thread_join_timeout())) {
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Reached timeout while waiting for proton worker thread join."}
					});
					// clang-format on
					proton_thread_->detach();
				}
#ifdef IRODS_AUDIT_EXTRA_TRACE
				else {
					// clang-format off
					log_re::trace({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Proton worker thread joined"},
					});
					// clang-format on
				}
#endif
			}
			else {
				// clang-format off
				log_re::debug({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Proton worker thread not joinable"},
				});
				// clang-format on
			}
		}

		sender_.reset();
		session_.reset();
		connection_.reset();
		container_.reset();
		proton_thread_.reset();
	}

	irods::error amqp_sender::send_message(nlohmann::json& _message_body,
	                                       const std::uint64_t _timestamp_ms,
	                                       const pid_t _pid,
	                                       std::ofstream& _test_log_ofstream)
	{
		const std::scoped_lock<std::mutex> send_lock(amqp_send_mutex_);

		irods::error ret = SUCCESS();

		if (!(is_sender_open_ && sender_.has_value())) {
			return ERROR(RE_RUNTIME_ERROR, "AMQP sender closed before AMQP message could be sent.");
		}

#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif

		_message_body["@timestamp"] = _timestamp_ms;
		_message_body["hostname"] = irods::get_server_property<std::string>(irods::KW_CFG_HOST);
		_message_body["pid"] = _pid;

		std::uint64_t msg_id = message_id_generator_();
		const std::string msg_str = _message_body.dump();

		const auto msg = std::make_shared<proton::message>(msg_str);
		msg->id(msg_id);
		msg->group_id(message_group_);
		msg->group_sequence(last_message_group_sequence_++);
		msg->content_type("application/json");
		msg->creation_time(proton::timestamp(static_cast<proton::timestamp::numeric_type>(_timestamp_ms)));
		if (amqp_config_.durable_messages().has_value()) {
			msg->durable(*amqp_config_.durable_messages());
		}

		const auto send_cv = std::make_shared<std::condition_variable_any>();
		const auto send_cv_mtx = std::make_shared<std::mutex>();
		const std::weak_ptr<std::condition_variable_any> send_cv_wk = send_cv;
		const auto send_e = std::make_shared<std::exception_ptr>();
		const std::weak_ptr<std::exception_ptr> send_e_wk = send_e;
		bool send_returned = false;

		const auto cvs_itr = message_cvs_.insert(std::make_pair(container_->id(), // our only stable id currently
		                                                        std::make_pair(send_cv_mtx, send_cv)));
		proton::tracker send_tracker;
		const timeout_point start_tp = proton_event::clock_now();
		const bool is_sending =
			sender_->work_queue().add([this, &msg, &send_tracker, &send_returned, send_cv_wk, send_e_wk] {
				try {
					send_tracker = sender_->send(*msg);
					send_returned = true;
#ifdef IRODS_AUDIT_EXTRA_TRACE
					// clang-format off
					log_list log_kvs({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Returned from sender.send()."},
					});
					// clang-format on
					dump_proton_object(log_kvs, send_tracker);
					log_re::debug(log_kvs);
#endif
				}
				catch (const std::exception& e) {
					if (const auto send_e = send_e_wk.lock(); send_e) {
						*send_e = std::current_exception();
					}
					// clang-format off
					log_re::error({
						{"rule_engine_plugin", rule_engine_name},
						{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
						{"log_message", "Exception thrown while sending AMQP message."},
						{"exception", e.what()},
					});
					// clang-format on
				}
				if (const auto send_cv = send_cv_wk.lock(); send_cv) {
					send_cv->notify_all();
				}
			});
		if (is_sending) {
			bool did_timeout = false;
			bool cv_set_ret = false;
			{
				std::unique_lock lock{*send_cv_mtx};
				did_timeout = !wait_on_condition_variable(
					lock,
					*send_cv,
					start_tp,
					amqp_config_.session_open_timeout(),
					[this, &send_e, &send_tracker, &ret, &start_tp, &cv_set_ret] {
						if (*send_e || send_tracker.settled()) {
							return true;
						}

						const std::string container_id = container_->id();
						event_queue_foreach(start_tp, [&container_id, &ret, &cv_set_ret](const proton_event& _event) {
							if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER_EXCEPTION) &&
							    (_event.event_type() == proton_event::event::RUN) &&
							    (std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source()).second ==
							     container_id))
							{
								try {
									std::rethrow_exception(
										std::get<std::pair<std::exception_ptr, std::string>>(_event.event_source())
											.first);
								}
								catch (const std::exception& e) {
									ret = ERROR(RE_RUNTIME_ERROR,
									            fmt::format("Unhandled exception on Proton container thread while "
									                        "sending AMQP message: {}",
									                        e.what()));
									cv_set_ret = true;
								}
								return false; // we're done searching
							}

							if ((_event.event_source_type() == proton_event::source::PROTON_TRANSPORT) &&
							    (_event.event_type() == proton_event::event::CLOSE) &&
							    (std::get<proton::transport>(_event.event_source()).connection().container().id() ==
							     container_id))
							{
								ret = ERROR(RE_RUNTIME_ERROR, "Proton transport closed while sending AMQP message.");
								cv_set_ret = true;
								return false; // we're done searching
							}

							if ((_event.event_source_type() == proton_event::source::PROTON_SESSION) &&
							    (_event.event_type() == proton_event::event::CLOSE) &&
							    (std::get<proton::session>(_event.event_source()).container().id() == container_id))
							{
								ret = ERROR(RE_RUNTIME_ERROR, "AMQP session closed while sending AMQP message.");
								cv_set_ret = true;
								return false; // we're done searching
							}

							if ((_event.event_source_type() == proton_event::source::PROTON_SENDER) &&
							    (_event.event_type() == proton_event::event::CLOSE) &&
							    (std::get<proton::sender>(_event.event_source()).container().id() == container_id))
							{
								ret = ERROR(RE_RUNTIME_ERROR, "AMQP sender closed while sending AMQP message.");
								cv_set_ret = true;
								return false; // we're done searching
							}

							if ((_event.event_source_type() == proton_event::source::PROTON_CONTAINER) &&
							    (_event.event_type() == proton_event::event::STOP) &&
							    (std::get<std::string>(_event.event_source()) == container_id))
							{
								ret = ERROR(RE_RUNTIME_ERROR, "Proton container stopped while sending AMQP message.");
								cv_set_ret = true;
								return false; // we're done searching
							}
							return true;
						});

						if (!is_container_running_) {
							ret = ERROR(
								RE_RUNTIME_ERROR, "Proton container stopped while sending AMQP message [no event].");
							cv_set_ret = true;
							return true;
						}
						if (!is_session_open_) {
							ret = ERROR(RE_RUNTIME_ERROR, "AMQP session closed while sending AMQP message [no event].");
							cv_set_ret = true;
							return true;
						}
						if (!is_sender_open_) {
							ret = ERROR(RE_RUNTIME_ERROR, "AMQP sender closed while sending AMQP message [no event].");
							cv_set_ret = true;
							return true;
						}

						return false;
					});
			}
			if (*send_e) {
				try {
					std::rethrow_exception(*send_e);
				}
				catch (const std::exception& e) {
					ret = ERROR(
						RE_RUNTIME_ERROR, fmt::format("Unhandled exception while sending AMQP message: {}", e.what()));
				}
			}
			else if (did_timeout) {
				if (!is_connection_open_) {
					// we don't check for connection openness in the cv function, as it could be mid-reconnect
					ret = ERROR(RE_RUNTIME_ERROR, "AMQP connection closed while sending AMQP message.");
				}
				else if (send_tracker.state() == proton::transfer::state::RECEIVED) {
					ret = ERROR(RE_RUNTIME_ERROR,
					            "Reached timeout while waiting for remote AMQP receiver to settle message delivery.");
				}
				else {
					ret = ERROR(RE_RUNTIME_ERROR, "Reached timeout while sending AMQP message.");
				}
			}
			else if (!send_tracker.settled()) {
				ret = ERROR(RE_RUNTIME_ERROR, "AMQP message sent, but transfer not settled.");
			}
			else if (send_tracker.state() == proton::transfer::state::RECEIVED) {
				// settled() should be false if state() is RECEIVED
				ret = ERROR(RE_RUNTIME_ERROR, "AMQP message delivery status inconsistent.");
			}
			else if (send_tracker.state() == proton::transfer::state::REJECTED) {
				ret = ERROR(RE_RUNTIME_ERROR, "AMQP message delivery rejected.");
			}
			else if (send_tracker.state() == proton::transfer::state::RELEASED) {
				ret = ERROR(RE_RUNTIME_ERROR, "AMQP message delivery returned as released.");
			}
			else if (send_tracker.state() == proton::transfer::state::MODIFIED) {
				ret = ERROR(RE_RUNTIME_ERROR, "AMQP message delivery returned as modified.");
			}
			else if (send_tracker.state() != proton::transfer::state::ACCEPTED) {
				ret = ERROR(RE_RUNTIME_ERROR, "AMQP message delivery status unknown.");
			}
		}
		else {
			// clang-format off
			log_re::error({
				{"rule_engine_plugin", rule_engine_name},
				{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
				{"log_message", "Could not add message to work queue."},
			});
			// clang-format on
			ret = ERROR(RE_RUNTIME_ERROR, "Could not add message to work queue.");
		}
		message_cvs_.erase(cvs_itr);

		if (_test_log_ofstream.is_open()) {
#ifdef IRODS_AUDIT_EXTRA_TRACE
			// clang-format off
			log_re::trace({
				{"rule_engine_plugin", rule_engine_name},
				{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
				{"log_message", "Writing amqp message to test log."},
			});
			// clang-format on
#endif
			_test_log_ofstream << msg_str << '\n' << std::flush;
			if (!_test_log_ofstream.good()) {
				// clang-format off
				log_re::error({
					{"rule_engine_plugin", rule_engine_name},
					{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
					{"log_message", "Error while writing to test log."},
				});
				// clang-format on
			}
		}

		return ret;
	}

	void amqp_sender::on_container_start([[maybe_unused]] proton::container& _container)
	{
		const std::string container_id = _container.id();
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
			{"proton_container::id", container_id},
		});
		// clang-format on
#endif
		is_container_running_ = true;
		container_cv_.notify_all();
	}

	void amqp_sender::on_container_stop([[maybe_unused]] proton::container& _container)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::STOP, _container);
		}
		const std::string container_id = _container.id();
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
			{"proton_container::id", container_id},
		});
		// clang-format on
#endif
		is_container_running_ = false;
		container_cv_.notify_all();
		connection_cv_.notify_all();
		session_cv_.notify_all();
		sender_cv_.notify_all();
		notify_message_cvs(container_id);
	}

	void amqp_sender::on_transport_close([[maybe_unused]] proton::transport& _transport)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::CLOSE, _transport);
		}
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _transport);
		log_re::trace(log_kvs);
#endif
		is_connection_open_ = false;
		is_session_open_ = false;
		is_sender_open_ = false;
		connection_cv_.notify_all();
		session_cv_.notify_all();
		sender_cv_.notify_all();
		notify_message_cvs(_transport.connection());
	}

	void amqp_sender::on_transport_error(proton::transport& _transport)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::ERROR, _transport);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "Transport error in proton messaging handler"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _transport);
		log_re::error(log_kvs);
	}

	void amqp_sender::on_connection_open([[maybe_unused]] proton::connection& _connection)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _connection);
		log_re::trace(log_kvs);
#endif
		connection_ = _connection;
		is_connection_open_ = true;
		connection_cv_.notify_all();
	}

	void amqp_sender::on_connection_close([[maybe_unused]] proton::connection& _connection)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::CLOSE, _connection);
		}
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _connection);
		log_re::trace(log_kvs);
#endif
		is_connection_open_ = false;
		is_session_open_ = false;
		is_sender_open_ = false;
		connection_cv_.notify_all();
		session_cv_.notify_all();
		sender_cv_.notify_all();
		notify_message_cvs(_connection);
	}

	void amqp_sender::on_connection_error(proton::connection& _connection)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::ERROR, _connection);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "Connection error in proton messaging handler"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _connection);
		log_re::error(log_kvs);
	}

	void amqp_sender::on_session_open([[maybe_unused]] proton::session& _session)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _session);
		log_re::trace(log_kvs);
#endif
		session_ = _session;
		is_session_open_ = true;
		session_cv_.notify_all();
	}

	void amqp_sender::on_session_close([[maybe_unused]] proton::session& _session)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::CLOSE, _session);
		}
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _session);
		log_re::trace(log_kvs);
#endif

		is_session_open_ = false;
		is_sender_open_ = false;
		session_cv_.notify_all();
		sender_cv_.notify_all();
		notify_message_cvs(_session.connection());
	}

	void amqp_sender::on_session_error(proton::session& _session)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::ERROR, _session);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "Session error in proton messaging handler"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _session);
		log_re::error(log_kvs);
	}

	void amqp_sender::on_sender_open([[maybe_unused]] proton::sender& _sender)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _sender);
		log_re::trace(log_kvs);
#endif
		sender_ = _sender;
		is_sender_open_ = true;
		sender_cv_.notify_all();
	}

	void amqp_sender::on_sender_close([[maybe_unused]] proton::sender& _sender)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::CLOSE, _sender);
		}
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _sender);
		log_re::trace(log_kvs);
#endif
		is_sender_open_ = false;
		sender_cv_.notify_all();
		notify_message_cvs(_sender.connection());
	}

	void amqp_sender::on_sender_detach([[maybe_unused]] proton::sender& _sender)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::DETACH, _sender);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "AMQP sender detached by remote"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _sender);
		log_re::info(log_kvs);

		is_sender_open_ = false;
		sender_cv_.notify_all();
		notify_message_cvs(_sender.connection());
	}

	void amqp_sender::on_sender_error(proton::sender& _sender)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::ERROR, _sender);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "Sender error in proton messaging handler"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _sender);
		log_re::error(log_kvs);
	}

	void amqp_sender::on_tracker_accept([[maybe_unused]] proton::tracker& _tracker)
	{
#ifdef IRODS_AUDIT_EXTRA_TRACE
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
#endif
		notify_message_cvs(_tracker.connection());
	}

	void amqp_sender::on_tracker_release([[maybe_unused]] proton::tracker& _tracker)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::RELEASE, _tracker);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "AMQP server unexpectedly released message"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _tracker);
		log_re::error(log_kvs);

		notify_message_cvs(_tracker.connection());
	}

	void amqp_sender::on_tracker_reject([[maybe_unused]] proton::tracker& _tracker)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::REJECT, _tracker);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "AMQP server unexpectedly rejected message"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _tracker);
		log_re::error(log_kvs);

		notify_message_cvs(_tracker.connection());
	}

	void amqp_sender::on_error(const proton::error_condition& _err_cond)
	{
		{
			const std::scoped_lock<std::recursive_mutex> lock{event_queue_mutex_};
			event_queue_.emplace_back(proton_event::event::ERROR, _err_cond);
		}
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"log_message", "Unknown error in proton messaging handler"},
		});
		// clang-format on
		dump_proton_object(log_kvs, _err_cond);
		log_re::error(log_kvs);
	}

#ifdef IRODS_AUDIT_EXTRA_TRACE
	void amqp_sender::on_sendable([[maybe_unused]] proton::sender& _sender)
	{
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
	}

	void amqp_sender::on_transport_open([[maybe_unused]] proton::transport& _transport)
	{
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _transport);
		log_re::trace(log_kvs);
	}

	void amqp_sender::on_tracker_settle([[maybe_unused]] proton::tracker& _tracker)
	{
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
	}

	void amqp_sender::on_sender_drain_start([[maybe_unused]] proton::sender& _sender)
	{
		// clang-format off
		log_re::trace({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
	}

	void amqp_sender::on_connection_wake([[maybe_unused]] proton::connection& _connection)
	{
		// clang-format off
		log_list log_kvs({
			{"rule_engine_plugin", rule_engine_name},
			{irods::KW_CFG_INSTANCE_NAME, re_instance_name_},
			{"call", __PRETTY_FUNCTION__},
		});
		// clang-format on
		dump_proton_object(log_kvs, _connection);
		log_re::trace(log_kvs);
	}
#endif // IRODS_AUDIT_EXTRA_TRACE
} //namespace irods::plugin::rule_engine::audit_amqp
