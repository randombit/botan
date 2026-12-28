/*
* TLS ASIO Stream Unit Tests
* (C) 2018-2020 Jack Lloyd
*     2018-2020 Hannes Rantzsch, Tim Oesterreich, Rene Meusel
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "test_tls_asio_stream.h"
#include "tests.h"

#if defined(BOTAN_HAS_TLS) && defined(BOTAN_HAS_TLS_ASIO_STREAM)

   #include <botan/asio_compat.h>
   #if defined(BOTAN_FOUND_COMPATIBLE_BOOST_ASIO_VERSION)

      #include <botan/asio_stream.h>
      #include <botan/hex.h>
      #include <botan/tls_callbacks.h>
      #include <botan/tls_session_manager_noop.h>
      #include <botan/internal/concat_util.h>

      #include <algorithm>
      #include <array>
      #include <boost/beast/_experimental/test/stream.hpp>
      #include <boost/utility/string_view.hpp>
      #include <functional>
      #include <limits>
      #include <memory>
      #include <stdexcept>
      #include <string>
      #include <utility>

namespace Botan_Tests {

namespace {

namespace net = boost::asio;
using boost::system::error_code;

constexpr uint8_t TEST_DATA[] =
   "The story so far: In the beginning the Universe was created. "
   "This has made a lot of people very angry and been widely regarded as a bad move.";
constexpr std::size_t TEST_DATA_SIZE = 142;
static_assert(sizeof(TEST_DATA) == TEST_DATA_SIZE, "size of TEST_DATA must match TEST_DATA_SIZE");

/**
 * Mocked Botan::TLS::Channel. Pretends to perform TLS operations and triggers appropriate callbacks in StreamCore.
 */
class MockChannel {
   public:
      explicit MockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) :
            m_callbacks(std::move(core)),
            m_bytes_till_complete_record(TEST_DATA_SIZE),
            m_active(false),
            m_close_notify_received(false) {}

      virtual ~MockChannel() = default;

      MockChannel(const MockChannel&) = delete;
      MockChannel(MockChannel&&) = delete;
      MockChannel& operator=(const MockChannel&) = delete;
      MockChannel& operator=(MockChannel&&) = delete;

      virtual std::size_t received_data(std::span<const uint8_t> data) {
         if(m_bytes_till_complete_record <= data.size()) {
            m_callbacks->tls_record_received(0, TEST_DATA);
            m_active = true;  // claim to be active once a full record has been received (for handshake test)
            return 0;
         }
         m_bytes_till_complete_record -= data.size();
         return m_bytes_till_complete_record;
      }

      virtual void send(std::span<const uint8_t> buf) { m_callbacks->tls_emit_data(buf); }

      virtual bool is_active() const { return m_active; }

      bool is_handshake_complete() const { return m_active; }

      bool is_closed_for_reading() const { return m_close_notify_received; }

      bool is_closed_for_writing() const { return m_close_notify_received; }

      static std::vector<uint8_t> close_notify_record() { return Botan::hex_decode("15030300020100"); }

      void received_close_notify() {
         m_close_notify_received = true;
         m_callbacks->tls_alert(Botan::TLS::AlertType::CloseNotify);
         MockChannel::send(close_notify_record());
      }

      virtual void close() { MockChannel::send(close_notify_record()); }

   private:
      std::shared_ptr<Botan::TLS::Callbacks> m_callbacks;
      std::size_t m_bytes_till_complete_record;  // number of bytes still to read before tls record is completed
      bool m_active;
      bool m_close_notify_received;
};

class ThrowingMockChannel : public MockChannel {
   public:
      static boost::system::error_code expected_ec() { return Botan::TLS::Alert::UnexpectedMessage; }

      explicit ThrowingMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      std::size_t received_data(std::span<const uint8_t> /*data*/) override {
         throw Botan::TLS::Unexpected_Message("test_error");
      }

      void send(std::span<const uint8_t> /*data*/) override { throw Botan::TLS::Unexpected_Message("test_error"); }
};

class CancellingMockChannel : public MockChannel {
   public:
      explicit CancellingMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      std::size_t received_data(std::span<const uint8_t> /*data*/) override {
         received_close_notify();
         return 0;
      }
};

/**
 * Mocked channel that answers the first @p replies records it receives with a
 * record of its own (like the real TLS implementation does, for instance, with
 * a no_renegotiation alert) and delivers application data only afterwards.
 */
class EmittingMockChannel : public MockChannel {
   public:
      EmittingMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core,
                          std::vector<uint8_t> record,
                          size_t replies = 1) :
            MockChannel(std::move(core)), m_record(std::move(record)), m_replies(replies) {}

      std::size_t received_data(std::span<const uint8_t> data) override {
         ++m_records_received;

         if(m_replies > 0) {
            --m_replies;
            send(m_record);
            return 0;
         }

         return MockChannel::received_data(data);
      }

      size_t records_received() const { return m_records_received; }

   private:
      std::vector<uint8_t> m_record;
      size_t m_replies;
      size_t m_records_received = 0;
};

/**
 * Mocked channel that, like the real TLS implementation, sends a fatal alert
 * before reporting its failure to process the peer's data.
 */
class AlertingMockChannel : public MockChannel {
   public:
      // fatal unexpected_message
      static std::vector<uint8_t> alert_record() { return Botan::hex_decode("1503030002020A"); }

      static boost::system::error_code expected_ec() { return Botan::TLS::Alert::UnexpectedMessage; }

      explicit AlertingMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      std::size_t received_data(std::span<const uint8_t> /*data*/) override {
         send(alert_record());
         throw Botan::TLS::Unexpected_Message("test_error");
      }
};

/**
 * Mocked channel that receives the peer's close_notify with the first record
 * (replying with its own, like the real TLS implementation does) and, as a
 * closed TLS session would, rejects any further data for sending.
 */
class ClosingMockChannel : public MockChannel {
   public:
      explicit ClosingMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      std::size_t received_data(std::span<const uint8_t> /*data*/) override {
         received_close_notify();
         return 0;
      }

      void send(std::span<const uint8_t> data) override {
         if(is_closed_for_writing()) {
            throw Botan::Invalid_State("Data cannot be sent on inactive TLS connection");
         }
         MockChannel::send(data);
      }

      void close() override {
         if(!is_closed_for_writing()) {
            MockChannel::close();
         }
      }
};

/**
 * Mocked channel that receives application data and the peer's close_notify
 * in one go (replying with its own close_notify).
 */
class CoalescedMockChannel : public MockChannel {
   public:
      explicit CoalescedMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      std::size_t received_data(std::span<const uint8_t> /*data*/) override {
         MockChannel::received_data(TEST_DATA);
         received_close_notify();
         return 0;
      }
};

/**
 * Mocked channel whose send() emits one record and then fails, like the real
 * TLS implementation might for a large write (TLS 1.2 generates and emits one
 * record at a time).
 */
class PartialSendMockChannel : public MockChannel {
   public:
      explicit PartialSendMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      void send(std::span<const uint8_t> data) override {
         MockChannel::send(data.first(data.size() / 2));
         throw Botan::Internal_Error("test_error");
      }
};

/**
 * Mocked channel that refuses to send before the handshake is complete, like
 * the real TLS implementation does.
 */
class InactiveSendMockChannel : public MockChannel {
   public:
      explicit InactiveSendMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      void send(std::span<const uint8_t> data) override {
         if(!is_active()) {
            throw Botan::Invalid_State("Data cannot be sent on inactive TLS connection");
         }
         MockChannel::send(data);
      }
};

/**
 * Mocked channel that fails while sending (see PartialSendMockChannel) and,
 * once active, answers the next record it receives with a close_notify.
 */
class PartialSendClosingMockChannel : public PartialSendMockChannel {
   public:
      using PartialSendMockChannel::PartialSendMockChannel;

      std::size_t received_data(std::span<const uint8_t> data) override {
         if(!is_active()) {
            return MockChannel::received_data(data);
         }
         received_close_notify();
         return 0;
      }
};

/**
 * Mocked channel that, once active, answers a record with an alert that is too
 * large to be buffered and swallows that failure, like Channel::send_alert()
 * does. Its close() does the same with the close_notify and, like the real TLS
 * implementation, considers the channel closed afterwards all the same.
 */
class SwallowingMockChannel : public MockChannel {
   public:
      explicit SwallowingMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      std::size_t received_data(std::span<const uint8_t> data) override {
         if(!is_active()) {
            return MockChannel::received_data(data);
         }
         emit_oversized_record();
         return 0;
      }

      void close() override {
         emit_oversized_record();
         m_closed = true;
      }

      bool is_active() const override { return MockChannel::is_active() && !m_closed; }

   private:
      void emit_oversized_record() {
         try {
            // Never dereferenced: once a byte is queued, a record of PTRDIFF_MAX bytes no longer
            // fits and buffering fails before anything is copied. With any longer span, computing
            // its end pointer overflows (GCC's UBSan reports this in libstdc++'s debug mode).
            send(std::span<const uint8_t>(TEST_DATA, 1));
            send(std::span<const uint8_t>(TEST_DATA, std::numeric_limits<std::ptrdiff_t>::max()));
         } catch(...) { /* swallowed, like Channel::send_alert() does */
         }
      }

      bool m_closed = false;
};

/**
 * Mocked channel that, once active, throws on received data but stays active.
 */
class FailingReceiveMockChannel : public MockChannel {
   public:
      explicit FailingReceiveMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core) : MockChannel(std::move(core)) {}

      std::size_t received_data(std::span<const uint8_t> data) override {
         if(!is_active()) {
            return MockChannel::received_data(data);
         }
         throw Botan::TLS::Unexpected_Message("test_error");
      }
};

/**
 * Mocked channel for the randomized interleaving test. Every record it emits is
 * numbered, so that the bytes the transport receives can be compared with the
 * bytes emitted. Processing the peer's data randomly emits a reply (like a
 * KeyUpdate would provoke one), delivers application data, or does nothing (as
 * for an incomplete record).
 */
class NumberedMockChannel : public MockChannel {
   public:
      NumberedMockChannel(std::shared_ptr<Botan::TLS::Callbacks> core, Botan::RandomNumberGenerator& rng) :
            MockChannel(core), m_core(std::move(core)), m_rng(rng) {}

      std::size_t received_data(std::span<const uint8_t> /*data*/) override {
         switch(m_rng.next_byte() % 3) {
            case 0:
               emit_record();
               break;
            case 1:
               m_core->tls_record_received(0, TEST_DATA);
               break;
            default:
               break;
         }
         return 0;
      }

      // The plaintext is replaced by a numbered record
      void send(std::span<const uint8_t> /*plaintext*/) override {
         emit_record();
         m_last_send_end = m_emitted.size();
      }

      //! Everything emitted so far, in order
      const std::vector<uint8_t>& emitted() const { return m_emitted; }

      //! End of the records the last send() emitted, as a position in emitted()
      std::size_t last_send_end() const { return m_last_send_end; }

   private:
      void emit_record() {
         // 2 to 63 bytes, starting with the record number
         std::vector<uint8_t> record(2 + m_rng.next_byte() % 62, static_cast<uint8_t>(m_records));
         record[0] = static_cast<uint8_t>(m_records >> 8);
         record[1] = static_cast<uint8_t>(m_records);
         ++m_records;

         m_emitted.insert(m_emitted.end(), record.begin(), record.end());
         MockChannel::send(record);
      }

      std::shared_ptr<Botan::TLS::Callbacks> m_core;
      Botan::RandomNumberGenerator& m_rng;
      std::vector<uint8_t> m_emitted;
      std::size_t m_last_send_end = 0;
      uint16_t m_records = 0;
};

using FailCount = boost::beast::test::fail_count;

/**
 * A next layer that keeps only a view of the buffers it is asked to write
 * asynchronously and copies them out when the write completes, like a socket
 * does with a write that cannot be serviced immediately. Writes that lend out
 * storage which is modified while the write is pending are exposed this way.
 *
 * By default a write completes in a later turn of the event loop. After
 * hold_writes() it completes only when complete_write() is called, which
 * allows stalling the transport.
 */
// NOLINTNEXTLINE(*-exception-escape) moving a beast test stream allocates
class TestStream : public boost::beast::test::stream {
   public:
      // NOLINTNEXTLINE(modernize-type-traits)
      using boost::beast::test::stream::stream;

      // Unfortunately, boost::beast::test::stream keeps lowest_layer_type private and
      // only friends boost::asio::ssl::stream. We need to make our own.
      using lowest_layer_type = boost::beast::test::stream;

      void hold_writes() { m_hold_writes = true; }

      bool write_pending() const { return static_cast<bool>(m_pending_write); }

      //! Complete the pending write, with @p ec as its result, accepting at most @p max_bytes
      void complete_write(error_code ec = {}, std::size_t max_bytes = std::numeric_limits<std::size_t>::max()) {
         if(!m_pending_write) {
            throw std::logic_error("no write to the next layer is pending");
         }

         auto complete = std::move(m_pending_write);
         m_pending_write = nullptr;
         complete(ec, max_bytes);
      }

      template <class ConstBufferSequence, class WriteHandler>
      // NOLINTNEXTLINE(*-missing-std-forward)
      auto async_write_some(const ConstBufferSequence& buffers, WriteHandler&& handler) {
         return net::async_initiate<WriteHandler, void(error_code, std::size_t)>(
            [this](auto completion_handler, const ConstBufferSequence& bufs) {
               // handlers are move-only, but std::function needs a copyable callable
               auto h = std::make_shared<decltype(completion_handler)>(std::move(completion_handler));

               // A zero-byte write completes right away
               if(net::buffer_size(bufs) == 0) {
                  net::post(net::get_associated_executor(*h, get_executor()), [h] { (*h)(error_code{}, 0); });
                  return;
               }

               if(m_pending_write) {
                  throw std::logic_error("overlapping writes to the next layer");
               }

               m_pending_write = [this, h, bufs](error_code ec, std::size_t max_bytes) {
                  std::size_t n = 0;
                  if(!ec) {
                     // The caller's storage is dereferenced only now
                     std::vector<uint8_t> copy(std::min(net::buffer_size(bufs), max_bytes));
                     net::buffer_copy(net::buffer(copy), bufs);
                     n = write_some(net::buffer(copy), ec);
                  }
                  net::post(net::get_associated_executor(*h, get_executor()), [h, ec, n] { (*h)(ec, n); });
               };

               // A cancellation completes the pending write with operation_aborted and nothing transferred
               auto slot = net::get_associated_cancellation_slot(*h);
               if(slot.is_connected()) {
                  slot.assign([this](net::cancellation_type) {
                     if(m_pending_write) {
                        complete_write(net::error::operation_aborted);
                     }
                  });
               }

               if(!m_hold_writes) {
                  net::post(get_executor(), [this] { complete_write(); });
               }
            },
            handler,
            buffers);
      }

   private:
      std::function<void(error_code, std::size_t)> m_pending_write;
      bool m_hold_writes = false;
};

std::shared_ptr<Botan::TLS::Context> get_context() {
   return std::make_shared<Botan::TLS::Context>(std::make_shared<Botan::Credentials_Manager>(),
                                                std::make_shared<Botan::Null_RNG>(),
                                                std::make_shared<Botan::TLS::Session_Manager_Noop>(),
                                                std::make_shared<Botan::TLS::Default_Policy>());
}

/**
 * The stream under test, with a mocked channel as its native handle. All mock
 * channels are used through MockChannel, so that the stream and its operations
 * are instantiated only once and not once per kind of channel.
 */
// NOLINTNEXTLINE(*-exception-escape) see TestStream
class AsioStream : public Test_TLS_Stream<TestStream, MockChannel> {
   public:
      /**
       * Starts out with a plain MockChannel and with its next layer, which is
       * constructed from @p ioc and @p args, connected to @p remote.
       */
      template <typename... Args>
      AsioStream(net::io_context& ioc, TestStream& remote, Args&&... args) :
            Test_TLS_Stream<TestStream, MockChannel>(get_context(), ioc, std::forward<Args>(args)...) {
         use<MockChannel>();
         next_layer().connect(remote);
      }

      //! Replace the channel by a @p ChannelT constructed from @p args
      template <typename ChannelT, typename... Args>
      ChannelT& use(Args&&... args) {
         auto channel = std::make_unique<ChannelT>(m_core, std::forward<Args>(args)...);
         auto& ref = *channel;
         m_native_handle = std::move(channel);
         return ref;
      }

      //! Leave the stream without a native handle, like the real stream is before its handshake
      void remove_channel() { m_native_handle.reset(); }

      bool writing() const { return write_in_progress(); }
};

static_assert(std::is_move_constructible_v<Botan::TLS::Stream<TestStream>>);
static_assert(std::is_move_assignable_v<Botan::TLS::Stream<TestStream>>);

/**
 * Synchronous tests for Botan::Stream.
 *
 * This test validates the asynchronous behavior Botan::Stream, including its utility classes StreamCore and Async_*_Op.
 * The stream's channel, i.e. TLS_Client or TLS_Server, is mocked and pretends to perform TLS operations (noop) and
 * provides the test data to the stream.
 * The underlying network socket, claiming it read / wrote a number of bytes.
 */
class Asio_Stream_Tests final : public Test {
   private:
      // use memcmp to check if the data in a is a prefix of the data in b
      static bool contains(const void* a, const void* b, const std::size_t size) { return memcmp(a, b, size) == 0; }

      // everything that was written to the given stream
      static std::vector<uint8_t> received_by(TestStream& remote) {
         const auto s = remote.str();
         return std::vector<uint8_t>(s.begin(), s.end());
      }

      /**
       * Completes the mock handshake from the stream's input and hands out the
       * application data the mock channel delivers with it, leaving the stream
       * active and idle.
       */
      static void activate(AsioStream& ssl) {
         ssl.handshake(Botan::TLS::Connection_Side::Client);
         uint8_t buf[TEST_DATA_SIZE];
         ssl.read_some(net::buffer(buf));
      }

      //! A buffer sequence too large to flatten; never dereferenced, flattening fails before anything is copied
      static std::array<net::const_buffer, 2> too_large_to_flatten() {
         return {net::const_buffer(TEST_DATA, std::numeric_limits<std::size_t>::max() / 2),
                 net::const_buffer(TEST_DATA, std::numeric_limits<std::size_t>::max() / 2)};
      }

      static net::const_buffer test_buffer() { return net::const_buffer(TEST_DATA, TEST_DATA_SIZE); }

      static std::vector<uint8_t> test_bytes() { return std::vector<uint8_t>(TEST_DATA, TEST_DATA + TEST_DATA_SIZE); }

      //! Run the handlers that are ready, including those made ready by the handlers that ran
      static void poll(net::io_context& ioc) {
         ioc.restart();
         // A single call can return while handlers are still ready
         while(ioc.poll() > 0) {}
      }

      //! Let the writes stalled in the next layer complete one by one, running what each makes ready
      static void complete_writes(net::io_context& ioc, AsioStream& ssl) {
         while(ssl.next_layer().write_pending()) {
            ssl.next_layer().complete_write();
            poll(ioc);
         }
      }

      static boost::string_view test_data() {
         return boost::string_view(reinterpret_cast<const char*>(TEST_DATA), TEST_DATA_SIZE);
      }

      enum class Mode : uint8_t { Sync, Async };

      static std::string to_string(Mode mode) { return (mode == Mode::Sync) ? "sync" : "async"; }

      //! How an operation on the stream ended
      struct Outcome {
            error_code ec;
            std::size_t bytes_transferred = 0;
      };

      /**
       * Runs one operation either through the stream's synchronous interface,
       * which reports to an error_code, or through its asynchronous one, which
       * takes a completion handler, and the event loop.
       */
      template <typename SyncOp, typename AsyncOp>
      static Outcome perform(Test::Result& result, Mode mode, net::io_context& ioc, SyncOp sync_op, AsyncOp async_op) {
         Outcome outcome;
         if(mode == Mode::Sync) {
            outcome.bytes_transferred = sync_op(outcome.ec);
            return outcome;
         }

         bool completed = false;
         async_op([&](const error_code& ec, std::size_t bytes_transferred = 0) {
            outcome = {ec, bytes_transferred};
            completed = true;
         });

         // Stop as soon as the handler ran, so that what the caller checks next
         // is the state the handler was called in. Nothing here waits for anything
         // outside the event loop: if the handler did not run by now it never will.
         ioc.restart();
         while(!completed && ioc.poll_one() > 0) {}
         result.test_is_true("completion handler was called", completed);
         return outcome;
      }

      static Outcome handshake(Test::Result& result, Mode mode, net::io_context& ioc, AsioStream& ssl) {
         const auto side = Botan::TLS::Connection_Side::Client;
         return perform(
            result,
            mode,
            ioc,
            [&](error_code& ec) {
               ssl.handshake(side, ec);
               return std::size_t(0);
            },
            [&](auto handler) { ssl.async_handshake(side, std::move(handler)); });
      }

      //! net::read() or async_read(), which read until @p buffers are full
      template <typename Buffers>
      static Outcome read(
         Test::Result& result, Mode mode, net::io_context& ioc, AsioStream& ssl, const Buffers& buffers) {
         return perform(
            result,
            mode,
            ioc,
            [&](error_code& ec) { return net::read(ssl, buffers, ec); },
            [&](auto handler) { ssl.async_read(buffers, std::move(handler)); });
      }

      template <typename Buffers>
      static Outcome read_some(
         Test::Result& result, Mode mode, net::io_context& ioc, AsioStream& ssl, const Buffers& buffers) {
         return perform(
            result,
            mode,
            ioc,
            [&](error_code& ec) { return ssl.read_some(buffers, ec); },
            [&](auto handler) { ssl.async_read_some(buffers, std::move(handler)); });
      }

      //! net::write() or async_write(), which write all of @p buffers
      template <typename Buffers>
      static Outcome write(
         Test::Result& result, Mode mode, net::io_context& ioc, AsioStream& ssl, const Buffers& buffers) {
         return perform(
            result,
            mode,
            ioc,
            [&](error_code& ec) { return net::write(ssl, buffers, ec); },
            [&](auto handler) { ssl.async_write(buffers, std::move(handler)); });
      }

      template <typename Buffers>
      static Outcome write_some(
         Test::Result& result, Mode mode, net::io_context& ioc, AsioStream& ssl, const Buffers& buffers) {
         return perform(
            result,
            mode,
            ioc,
            [&](error_code& ec) { return ssl.write_some(buffers, ec); },
            [&](auto handler) { ssl.async_write_some(buffers, std::move(handler)); });
      }

      static Test::Result test_handshake(Mode mode) {
         Test::Result result(to_string(mode) + " TLS handshake");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());
         // mimic handshake initialization
         ssl.native_handle()->send(TEST_DATA);

         const auto ec = handshake(result, mode, ioc, ssl).ec;

         result.test_is_true("does not report an error", !ec);
         result.test_is_true("reads from socket", ssl.next_layer().nread() > 0);
         result.test_is_true("writes from socket", ssl.next_layer().nwrite() > 0);
         result.test_is_true("feeds data into channel until active", ssl.native_handle()->is_active());
         return result;
      }

      static Test::Result test_handshake_error(Mode mode) {
         Test::Result result(to_string(mode) + " TLS handshake error");
         net::io_context ioc;
         TestStream remote{ioc};
         // fail right away
         FailCount fc{0, net::error::no_recovery};
         AsioStream ssl(ioc, remote, fc);
         // mimic handshake initialization
         ssl.native_handle()->send(TEST_DATA);

         const auto ec = handshake(result, mode, ioc, ssl).ec;

         result.test_is_false("does not activate channel", ssl.native_handle()->is_active());
         result.test_is_true("propagates error code", ec == net::error::no_recovery);
         return result;
      }

      static Test::Result test_handshake_cancellation(Mode mode) {
         Test::Result result(to_string(mode) + " TLS handshake cancellation");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<CancellingMockChannel>();
         // mimic handshake initialization
         ssl.native_handle()->send(TEST_DATA);

         const auto ec = handshake(result, mode, ioc, ssl).ec;

         result.test_is_false("does not activate channel", ssl.native_handle()->is_active());
         result.test_is_false("does not finish handshake", ssl.native_handle()->is_handshake_complete());
         result.test_is_true("cancelled handshake means EOF", ec == net::error::eof);
         return result;
      }

      static Test::Result test_handshake_throw(Mode mode) {
         Test::Result result(to_string(mode) + " TLS handshake throw");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<ThrowingMockChannel>();

         const auto ec = handshake(result, mode, ioc, ssl).ec;

         result.test_is_false("does not activate channel", ssl.native_handle()->is_active());
         result.test_is_true("propagates error code", ec == ThrowingMockChannel::expected_ec());
         return result;
      }

      static Test::Result test_read_some_success(Mode mode) {
         Test::Result result(to_string(mode) + " read_some success");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());

         // smaller than the record the channel hands out
         uint8_t buf[128];
         const auto [ec, bytes_transferred] = read(result, mode, ioc, ssl, net::buffer(buf));

         result.test_is_true("reads the correct data", contains(buf, TEST_DATA, sizeof(buf)));
         result.test_sz_eq("reads the correct amount of data", bytes_transferred, sizeof(buf));
         result.test_is_true("does not report an error", !ec);
         return result;
      }

      static Test::Result test_read_some_buffer_sequence(Mode mode) {
         Test::Result result(to_string(mode) + " read_some buffer sequence");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());

         uint8_t buf1[TEST_DATA_SIZE / 2];
         uint8_t buf2[TEST_DATA_SIZE / 2];
         const std::vector<net::mutable_buffer> data{net::buffer(buf1), net::buffer(buf2)};
         const auto [ec, bytes_transferred] = read(result, mode, ioc, ssl, data);

         result.test_is_true("reads the correct data",
                             contains(buf1, TEST_DATA, TEST_DATA_SIZE / 2) &&
                                contains(buf2, TEST_DATA + TEST_DATA_SIZE / 2, TEST_DATA_SIZE / 2));
         result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("does not report an error", !ec);
         return result;
      }

      static Test::Result test_read_some_error(Mode mode) {
         Test::Result result(to_string(mode) + " read_some error");
         net::io_context ioc;
         TestStream remote{ioc};
         // fail right away
         FailCount fc{0, net::error::no_recovery};
         AsioStream ssl(ioc, remote, fc);

         uint8_t buf[128];
         const auto [ec, bytes_transferred] = read(result, mode, ioc, ssl, net::buffer(buf));

         result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("propagates error code", ec == net::error::no_recovery);
         return result;
      }

      static Test::Result test_read_some_throw(Mode mode) {
         Test::Result result(to_string(mode) + " read_some throw");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<ThrowingMockChannel>();

         uint8_t buf[128];
         const auto [ec, bytes_transferred] = read(result, mode, ioc, ssl, net::buffer(buf));

         result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("propagates error code", ec == ThrowingMockChannel::expected_ec());
         return result;
      }

      static Test::Result test_read_zero_buffer(Mode mode) {
         Test::Result result(to_string(mode) + " read_some into zero-size buffer");
         net::io_context ioc;
         TestStream remote{ioc};
         // any read from or write to the next layer would fail right away
         FailCount fc{0, net::error::no_recovery};
         AsioStream ssl(ioc, remote, fc);
         // data waiting to be sent is not flushed by a zero-byte read either
         ssl.native_handle()->send(TEST_DATA);

         uint8_t buf[128];
         const auto [ec, bytes_transferred] =
            read_some(result, mode, ioc, ssl, net::mutable_buffer(buf, std::size_t(0)));

         result.test_sz_eq("reads the correct amount of data", bytes_transferred, 0);
         result.test_is_true("does not report an error", !ec);
         result.test_sz_eq("does not read from the next layer", ssl.next_layer().nread(), 0);
         result.test_sz_eq("does not write to the next layer", ssl.next_layer().nwrite(), 0);
         return result;
      }

      static Test::Result test_read_some_sends_emitted_data(Mode mode) {
         Test::Result result(to_string(mode) + " read_some sends records emitted by the TLS layer");
         net::io_context ioc;
         TestStream remote{ioc};
         // warning no_renegotiation
         const auto record = Botan::hex_decode("15030300020164");
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<EmittingMockChannel>(record);
         ssl.next_layer().append(test_data());
         ssl.next_layer().read_size(TEST_DATA_SIZE);

         uint8_t buf[TEST_DATA_SIZE];
         const auto [ec, bytes_transferred] = read(result, mode, ioc, ssl, net::buffer(buf));

         result.test_is_true("does not report an error", !ec);
         result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("reads the correct data", contains(buf, TEST_DATA, TEST_DATA_SIZE));
         result.test_bin_eq("emitted record was sent", received_by(remote), record);
         return result;
      }

      static Test::Result test_read_some_sends_alert(Mode mode) {
         Test::Result result(to_string(mode) + " read_some sends the alert generated for a processing error");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<AlertingMockChannel>();

         uint8_t buf[128];
         const auto [ec, bytes_transferred] = read(result, mode, ioc, ssl, net::buffer(buf));

         result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("propagates error code", ec == AlertingMockChannel::expected_ec());
         result.test_bin_eq(
            "alert was sent before reporting the error", received_by(remote), AlertingMockChannel::alert_record());
         return result;
      }

      static Test::Result test_read_after_output_failure(Mode mode) {
         Test::Result result(to_string(mode) + " read_some discards the reply after an output failure");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<PartialSendClosingMockChannel>();
         activate(ssl);
         // the next record makes the channel answer with a close_notify
         ssl.next_layer().append(test_data());

         error_code write_ec;
         ssl.write_some(test_buffer(), write_ec);
         result.test_is_true("[precondition] write fails", write_ec == Botan::ErrorType::InternalError);

         uint8_t buf[TEST_DATA_SIZE];
         const auto [ec, bytes_transferred] = read_some(result, mode, ioc, ssl, net::buffer(buf));

         result.test_is_true("read reports the close_notify", ec == net::error::eof);
         result.test_sz_eq("read didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("nothing was written", remote.str().empty());
         return result;
      }

      static Test::Result test_write_some_success(Mode mode) {
         Test::Result result(to_string(mode) + " write_some success");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote);

         const auto [ec, bytes_transferred] = write(result, mode, ioc, ssl, test_buffer());

         result.test_is_true("writes the correct data", remote.str() == test_data());
         result.test_sz_eq("writes the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("does not report an error", !ec);
         return result;
      }

      static Test::Result test_write_some_buffer_sequence(Mode mode) {
         Test::Result result(to_string(mode) + " write_some buffer sequence");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote);

         // this should be Botan::TLS::MAX_PLAINTEXT_SIZE + 1024 + 1
         std::array<uint8_t, 17 * 1024 + 1> random_data{};
         random_data.fill('4');  // chosen by fair dice roll
         random_data.back() = '5';

         std::vector<net::const_buffer> data;
         data.emplace_back(net::const_buffer(random_data.data(), 1));
         for(std::size_t i = 1; i < random_data.size(); i += 1024) {
            data.emplace_back(net::const_buffer(random_data.data() + i, 1024));
         }

         result.test_is_true("[precondition] MAX_PLAINTEXT_SIZE is still smaller than random_data.size()",
                             Botan::TLS::MAX_PLAINTEXT_SIZE < random_data.size());

         const auto [ec, bytes_transferred] = write(result, mode, ioc, ssl, data);

         result.test_sz_eq("writes the correct amount of data", bytes_transferred, random_data.size());
         result.test_bin_eq("writes the correct data", received_by(remote), random_data);
         result.test_sz_eq("correct number of writes", ssl.next_layer().nwrite(), 2);
         result.test_is_true("does not report an error", !ec);
         return result;
      }

      static Test::Result test_write_some_error(Mode mode) {
         Test::Result result(to_string(mode) + " write_some error");
         net::io_context ioc;
         TestStream remote{ioc};
         // fail right away
         FailCount fc{0, net::error::no_recovery};
         AsioStream ssl(ioc, remote, fc);

         const auto [ec, bytes_transferred] = write(result, mode, ioc, ssl, test_buffer());

         result.test_sz_eq("committed the data to the core", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("propagates error code", ec == net::error::no_recovery);
         return result;
      }

      static Test::Result test_write_some_throw(Mode mode) {
         Test::Result result(to_string(mode) + " write_some throw");
         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote);
         ssl.use<ThrowingMockChannel>();

         const auto [ec, bytes_transferred] = write(result, mode, ioc, ssl, test_buffer());

         result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("propagates error code", ec == ThrowingMockChannel::expected_ec());
         return result;
      }

      static Test::Result test_write_zero_buffer(Mode mode) {
         Test::Result result(to_string(mode) + " write_some from zero-size buffer");
         net::io_context ioc;
         TestStream remote{ioc};
         // any write to the next layer would fail right away
         FailCount fc{0, net::error::no_recovery};
         AsioStream ssl(ioc, remote, fc);
         // data waiting to be sent is not flushed by a zero-byte write either
         ssl.native_handle()->send(TEST_DATA);

         const auto [ec, bytes_transferred] = write_some(result, mode, ioc, ssl, net::const_buffer());

         result.test_sz_eq("writes the correct amount of data", bytes_transferred, 0);
         result.test_is_true("does not report an error", !ec);
         result.test_sz_eq("does not write to the next layer", ssl.next_layer().nwrite(), 0);
         result.test_is_true("nothing was written", remote.str().empty());
         return result;
      }

      static Test::Result test_sync_stale_error_code() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());

         Test::Result result("sync operations reset a stale error code");

         error_code ec = net::error::no_recovery;
         ssl.handshake(Botan::TLS::Connection_Side::Client, ec);
         result.test_is_true("handshake does not report an error", !ec);
         result.test_is_true("handshake feeds data into channel until active", ssl.native_handle()->is_active());

         ec = net::error::no_recovery;
         const auto written = ssl.write_some(test_buffer(), ec);
         result.test_is_true("write_some does not report an error", !ec);
         result.test_sz_eq("write_some writes the correct amount of data", written, TEST_DATA_SIZE);
         result.test_is_true("write_some writes the correct data", remote.str() == test_data());

         ec = net::error::no_recovery;
         uint8_t buf[TEST_DATA_SIZE];
         const auto read = ssl.read_some(net::mutable_buffer(buf, sizeof(buf)), ec);
         result.test_is_true("read_some does not report an error", !ec);
         result.test_sz_eq("read_some reads the correct amount of data", read, TEST_DATA_SIZE);

         ec = net::error::no_recovery;
         ssl.shutdown(ec);
         result.test_is_true("shutdown does not report an error", !ec);
         result.test_sz_eq("shutdown wrote the close_notify", remote.str().size(), TEST_DATA_SIZE + 7);

         return result;
      }

      static Test::Result test_move_assignment() {
         net::io_context ioc;
         TestStream remote{ioc};
         TestStream unused{ioc};

         AsioStream from(ioc, remote, test_data());
         AsioStream ssl(ioc, unused);
         ssl = std::move(from);

         uint8_t buf[TEST_DATA_SIZE];
         error_code ec;

         const auto bytes_transferred = net::read(ssl, net::mutable_buffer(buf, sizeof(buf)), ec);

         Test::Result result("move assignment");
         result.test_is_true("does not report an error", !ec);
         result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("reads the correct data", contains(buf, TEST_DATA, TEST_DATA_SIZE));

         return result;
      }

      static Test::Result test_callbacks_reuse() {
         net::io_context ioc;
         const auto ctx = get_context();
         const auto callbacks = std::make_shared<Botan::TLS::StreamCallbacks>();

         Test::Result result("StreamCallbacks instance is bound to one Stream at a time");

         auto first = std::make_unique<Botan::TLS::Stream<TestStream>>(ctx, callbacks, ioc);
         result.test_throws<Botan::Invalid_Argument>("rejects an instance in use by another stream", [&] {
            const Botan::TLS::Stream<TestStream> second(ctx, callbacks, ioc);
         });

         // A moved stream keeps its binding
         auto moved = std::make_unique<Botan::TLS::Stream<TestStream>>(std::move(*first));
         first.reset();
         result.test_throws<Botan::Invalid_Argument>("rejects an instance in use by a moved stream", [&] {
            const Botan::TLS::Stream<TestStream> second(ctx, callbacks, ioc);
         });

         moved.reset();
         result.test_no_throw("accepts the instance once the previous stream is gone",
                              [&] { const Botan::TLS::Stream<TestStream> third(ctx, callbacks, ioc); });

         return result;
      }

      static Test::Result test_null_arguments() {
         net::io_context ioc;
         const auto creds = std::make_shared<Botan::Credentials_Manager>();
         const auto rng = std::make_shared<Botan::Null_RNG>();
         const auto session_mgr = std::make_shared<Botan::TLS::Session_Manager_Noop>();
         const auto policy = std::make_shared<Botan::TLS::Default_Policy>();

         Test::Result result("null arguments are rejected");

         result.test_throws<Botan::Invalid_Argument>("Context rejects null credentials manager", [&] {
            const Botan::TLS::Context context(nullptr, rng, session_mgr, policy);
         });
         result.test_throws<Botan::Invalid_Argument>("Context rejects null RNG", [&] {
            const Botan::TLS::Context context(creds, nullptr, session_mgr, policy);
         });
         result.test_throws<Botan::Invalid_Argument>("Context rejects null session manager", [&] {
            const Botan::TLS::Context context(creds, rng, nullptr, policy);
         });
         result.test_throws<Botan::Invalid_Argument>("Context rejects null policy", [&] {
            const Botan::TLS::Context context(creds, rng, session_mgr, nullptr);
         });

         result.test_throws<Botan::Invalid_Argument>("Stream rejects null context", [&] {
            const Botan::TLS::Stream<TestStream> ssl(
               std::shared_ptr<Botan::TLS::Context>(), std::make_shared<Botan::TLS::StreamCallbacks>(), ioc);
         });
         result.test_throws<Botan::Invalid_Argument>("Stream rejects null callbacks", [&] {
            const Botan::TLS::Stream<TestStream> ssl(
               get_context(), std::shared_ptr<Botan::TLS::StreamCallbacks>(), ioc);
         });

         return result;
      }

      static Test::Result test_async_read_write_overlap() {
         net::io_context ioc;
         TestStream remote{ioc};

         // Large enough that appending it to the send buffer reallocates the buffer's storage
         const std::vector<uint8_t> record(4 * TEST_DATA_SIZE, 0x15);
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<EmittingMockChannel>(record);
         ssl.next_layer().append(test_data());
         ssl.next_layer().read_size(TEST_DATA_SIZE);
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read and write outstanding at the same time");

         bool read_done = false;
         bool write_done = false;

         // The read is started first so that it processes the peer's data (and
         // the TLS layer appends to the send buffer) while the write's records
         // are still lent to the next layer.
         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
            result.test_is_true("reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));
         });

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("write does not report an error", !ec);
            result.test_sz_eq("writes the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         ioc.run();

         result.test_is_true("read completed", read_done);
         result.test_is_true("write completed", write_done);

         const auto expected = Botan::concat(test_bytes(), record);
         result.test_bin_eq("records were written intact and in order", received_by(remote), expected);

         return result;
      }

      static Test::Result test_async_write_waits_for_read_flush() {
         net::io_context ioc;
         TestStream remote{ioc};

         const auto record = Botan::hex_decode("15030300020164");
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<EmittingMockChannel>(record);
         ssl.next_layer().append(test_data());
         ssl.next_layer().read_size(TEST_DATA_SIZE);
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async write waits for a read operation's write to finish");

         bool read_done = false;
         bool write_done = false;

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
            result.test_is_true("reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));
         });

         // Runs once the read operation has started sending the emitted record
         net::post(ioc, [&] {
            result.test_is_true("[precondition] read operation is writing", ssl.writing());

            ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
               write_done = true;
               result.test_is_true("write does not report an error", !ec);
               result.test_sz_eq("writes the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
            });
         });

         ioc.run();

         result.test_is_true("read completed", read_done);
         result.test_is_true("write completed", write_done);

         auto expected = record;
         expected.insert(expected.end(), TEST_DATA, TEST_DATA + TEST_DATA_SIZE);
         result.test_bin_eq("records were written in order", received_by(remote), expected);

         return result;
      }

      static Test::Result test_async_write_cancellation() {
         net::io_context ioc;
         TestStream remote{ioc};

         const auto record = Botan::hex_decode("15030300020164");
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<EmittingMockChannel>(record);
         ssl.next_layer().append(test_data());
         ssl.next_layer().read_size(TEST_DATA_SIZE);
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async write cancelled while waiting for a read operation's write");

         bool read_done = false;
         bool write_done = false;
         net::cancellation_signal cancel;

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         // Runs once the read operation has started sending the emitted record
         net::post(ioc, [&] {
            result.test_is_true("[precondition] read operation is writing", ssl.writing());

            ssl.async_write(
               test_buffer(),
               net::bind_cancellation_slot(cancel.slot(), [&](const error_code& ec, std::size_t bytes_transferred) {
                  write_done = true;
                  result.test_is_true("write was cancelled", ec == net::error::operation_aborted);
                  result.test_sz_eq("nothing was written", bytes_transferred, 0);
               }));

            cancel.emit(net::cancellation_type::terminal);
         });

         ioc.run();

         result.test_is_true("read completed", read_done);
         result.test_is_true("write completed", write_done);
         result.test_bin_eq("application data was never encrypted", received_by(remote), record);

         return result;
      }

      static Test::Result test_async_read_waits_for_stalled_write() {
         net::io_context ioc;
         TestStream remote{ioc};

         // The peer sends five requests that each provoke a reply, then application data
         const auto reply = Botan::hex_decode("15030300020164");
         AsioStream ssl(ioc, remote, test_data());
         const auto& channel = ssl.use<EmittingMockChannel>(reply, 5);
         for(size_t i = 0; i < 5; ++i) {
            ssl.next_layer().append(test_data());
         }
         ssl.next_layer().read_size(TEST_DATA_SIZE);
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read waits for a stalled write before consuming more input");

         bool read_done = false;
         bool write_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("write does not report an error", !ec);
            result.test_sz_eq("writes the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
            result.test_is_true("reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));
         });

         // While the write is stalled, the read must not consume more input
         poll(ioc);
         result.test_is_true("[precondition] write is stalled", ssl.next_layer().write_pending());
         result.test_sz_eq("one request was processed", channel.records_received(), 1);
         result.test_is_false("read did not complete", read_done);

         // Releasing the writes one by one lets the read make progress
         complete_writes(ioc, ssl);

         result.test_is_true("read completed", read_done);
         result.test_is_true("write completed", write_done);
         result.test_sz_eq("all requests were processed", channel.records_received(), 6);

         auto expected = test_bytes();
         for(size_t i = 0; i < 5; ++i) {
            expected.insert(expected.end(), reply.begin(), reply.end());
         }
         result.test_bin_eq("records were written in order", received_by(remote), expected);

         return result;
      }

      static Test::Result test_async_read_error_waits_for_stalled_write() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<AlertingMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read reports a processing error only once its alert was sent");

         bool read_done = false;
         bool write_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("write does not report an error", !ec);
            result.test_sz_eq("writes the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         const auto alert = AlertingMockChannel::alert_record();
         const auto expected = Botan::concat(test_bytes(), alert);

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
            result.test_is_true("propagates error code", ec == AlertingMockChannel::expected_ec());
            result.test_bin_eq("alert was sent before reporting the error", received_by(remote), expected);
         });

         poll(ioc);
         result.test_is_true("[precondition] write is stalled", ssl.next_layer().write_pending());
         result.test_is_false("read did not complete while its alert is queued", read_done);

         complete_writes(ioc, ssl);

         result.test_is_true("read completed", read_done);
         result.test_is_true("write completed", write_done);

         return result;
      }

      static Test::Result test_async_shutdown_reports_write_error() {
         net::io_context ioc;
         TestStream remote{ioc};

         const auto reply = Botan::hex_decode("15030300020164");
         AsioStream ssl(ioc, remote, test_data());
         ssl.use<EmittingMockChannel>(reply);
         ssl.next_layer().append(test_data());
         ssl.next_layer().read_size(TEST_DATA_SIZE);
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async shutdown reports the failure to send close_notify");

         bool read_done = false;
         bool shutdown_done = false;

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         // The read operation is now sending the emitted record
         poll(ioc);
         result.require("[precondition] read operation is writing", ssl.writing());

         ssl.async_shutdown([&](const error_code& ec) {
            shutdown_done = true;
            result.test_is_true("shutdown reports the error", ec == net::error::connection_reset);
         });

         // The read's write completes; the shutdown then sends close_notify, which fails
         ssl.next_layer().complete_write();
         poll(ioc);
         result.require("[precondition] close_notify is being sent", ssl.next_layer().write_pending());

         ssl.next_layer().complete_write(net::error::connection_reset);
         poll(ioc);

         result.test_is_true("read completed", read_done);
         result.test_is_true("shutdown completed", shutdown_done);
         result.test_bin_eq("close_notify did not reach the peer", received_by(remote), reply);

         return result;
      }

      static Test::Result test_async_read_reply_survives_failed_write() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<ClosingMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read's close_notify reply survives a subsequent write that fails");

         bool read_done = false;
         bool second_write_done = false;

         // Once the first write completes, the session is closed and the second write fails to encrypt
         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t) {
            result.test_is_true("first write does not report an error", !ec);

            ssl.async_write(test_buffer(), [&](const error_code& ec2, std::size_t bytes_transferred) {
               second_write_done = true;
               result.test_is_true("second write reports an error", ec2.failed());
               result.test_sz_eq("second write wrote nothing", bytes_transferred, 0);
            });
         });

         const auto reply = MockChannel::close_notify_record();
         const auto expected = Botan::concat(test_bytes(), reply);

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read reports EOF", ec == net::error::eof);
            result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
            result.test_bin_eq("close_notify reply was sent before reporting EOF", received_by(remote), expected);
         });

         poll(ioc);
         result.test_is_true("[precondition] write is stalled", ssl.next_layer().write_pending());
         result.test_is_false("read did not complete while its reply is queued", read_done);

         complete_writes(ioc, ssl);

         result.test_is_true("read completed", read_done);
         result.test_is_true("second write completed", second_write_done);

         return result;
      }

      static Test::Result test_async_read_reply_sent_by_shutdown() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<ClosingMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read reports EOF only once its close_notify reply was written");

         bool read_done = false;
         bool shutdown_done = false;

         // Once the first write completes, the application shuts the (already closed) session down
         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t) {
            result.test_is_true("write does not report an error", !ec);

            ssl.async_shutdown([&](const error_code& ec2) {
               shutdown_done = true;
               result.test_is_true("shutdown does not report an error", !ec2);
            });
         });

         const auto reply = MockChannel::close_notify_record();
         const auto expected = Botan::concat(test_bytes(), reply);

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read reports EOF", ec == net::error::eof);
            result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
            result.test_bin_eq("close_notify reply was sent exactly once", received_by(remote), expected);
         });

         poll(ioc);
         result.test_is_true("[precondition] write is stalled", ssl.next_layer().write_pending());
         result.test_is_false("read did not complete while its reply is queued", read_done);

         complete_writes(ioc, ssl);

         result.test_is_true("read completed", read_done);
         result.test_is_true("shutdown completed", shutdown_done);

         return result;
      }

      static Test::Result test_async_read_hands_out_data_before_sending_reply() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<CoalescedMockChannel>();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read hands out application data before sending the reply generated alongside");

         bool read_done = false;

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
            result.test_is_true("reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));
            result.test_is_true("reply was not sent yet", remote.str().empty());
         });

         ioc.run();
         result.test_is_true("read completed", read_done);
         result.test_is_false("read did not write to the next layer", ssl.next_layer().write_pending());

         // The next read sends the reply, then reports the peer's close_notify
         bool next_read_done = false;
         ssl.async_read_some(net::buffer(data), [&](const error_code& ec, std::size_t) {
            next_read_done = true;
            result.test_is_true("next read reports EOF", ec == net::error::eof);
            result.test_bin_eq(
               "reply was sent before reporting EOF", received_by(remote), MockChannel::close_notify_record());
         });

         ioc.restart();
         ioc.run();
         result.test_is_true("next read completed", next_read_done);

         return result;
      }

      static Test::Result test_async_write_sends_reply_of_completed_read() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<CoalescedMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async write sends the reply a completed read generated alongside application data");

         bool read_done = false;
         bool write_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("write does not report an error", !ec);
            result.test_sz_eq("writes the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
            result.test_is_true("reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));
         });

         // The data is handed out right away; the stalled write will send the reply
         poll(ioc);
         result.test_is_true("[precondition] write is stalled", ssl.next_layer().write_pending());
         result.test_is_true("read completed without waiting for the write", read_done);

         complete_writes(ioc, ssl);

         result.test_is_true("write completed", write_done);

         const auto reply = MockChannel::close_notify_record();
         const auto expected = Botan::concat(test_bytes(), reply);
         result.test_bin_eq("reply was sent by the write", received_by(remote), expected);

         return result;
      }

      static Test::Result test_async_read_waits_for_reply_of_earlier_read() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<CoalescedMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read waits for the reply an earlier read left to a write before reporting EOF");

         bool write_done = false;
         bool first_read_done = false;
         bool second_read_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t) {
            write_done = true;
            result.test_is_true("write does not report an error", !ec);
         });

         // The first read hands out the data right away and leaves the reply to the stalled write
         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            first_read_done = true;
            result.test_is_true("first read does not report an error", !ec);
            result.test_sz_eq("first read reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         poll(ioc);
         result.test_is_true("first read completed", first_read_done);

         // The write completes and takes the reply into flight
         ssl.next_layer().complete_write();
         poll(ioc);
         result.require("[precondition] reply is in flight", ssl.next_layer().write_pending());

         const auto reply = MockChannel::close_notify_record();
         const auto expected = Botan::concat(test_bytes(), reply);

         ssl.async_read_some(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            second_read_done = true;
            result.test_is_true("second read reports EOF", ec == net::error::eof);
            result.test_sz_eq("second read didn't transfer anything", bytes_transferred, 0);
            result.test_bin_eq("reply was written before reporting EOF", received_by(remote), expected);
         });

         poll(ioc);
         result.test_is_false("second read did not complete while the reply is in flight", second_read_done);

         ssl.next_layer().complete_write();
         poll(ioc);

         result.test_is_true("write completed", write_done);
         result.test_is_true("second read completed", second_read_done);

         return result;
      }

      static Test::Result test_async_read_retries_reply_left_by_earlier_read() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<CoalescedMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("async read retries the reply an earlier read left behind until it is written");

         bool read_done = false;

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read does not report an error", !ec);
            result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
            result.test_is_true("reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));
         });

         poll(ioc);
         result.test_is_true("read completed", read_done);
         result.test_is_false("read did not write to the next layer", ssl.next_layer().write_pending());

         // The next read sends the reply; it fails, and the reply remains queued
         bool next_read_done = false;
         ssl.async_read_some(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            next_read_done = true;
            result.test_is_true("next read reports the failed write", ec == net::error::connection_reset);
            result.test_sz_eq("next read didn't transfer anything", bytes_transferred, 0);
         });

         poll(ioc);
         result.require("[precondition] reply is being sent", ssl.next_layer().write_pending());
         ssl.next_layer().complete_write(net::error::connection_reset);
         poll(ioc);
         result.test_is_true("next read completed", next_read_done);

         // Once the next layer accepts it, the reply goes out and the peer's close_notify is reported
         bool last_read_done = false;
         ssl.async_read_some(net::buffer(data), [&](const error_code& ec, std::size_t) {
            last_read_done = true;
            result.test_is_true("read after that reports EOF", ec == net::error::eof);
         });

         poll(ioc);
         result.require("[precondition] reply is being sent again", ssl.next_layer().write_pending());
         ssl.next_layer().complete_write();
         poll(ioc);
         result.test_is_true("last read completed", last_read_done);
         result.test_bin_eq("reply was written once", received_by(remote), MockChannel::close_notify_record());

         return result;
      }

      static Test::Result test_sync_read_hands_out_data_before_sending_reply() {
         net::io_context ioc;
         // the first operation (the read) succeeds, every operation after it fails
         FailCount fc{2, net::error::connection_reset};
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, fc, test_data());
         ssl.use<CoalescedMockChannel>();

         uint8_t buf[TEST_DATA_SIZE];
         error_code ec;

         const auto bytes_transferred = ssl.read_some(net::mutable_buffer(buf, sizeof(buf)), ec);

         Test::Result result("sync read_some hands out application data before sending the reply generated alongside");
         result.test_is_true("does not report an error", !ec);
         result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("reads the correct data", contains(buf, TEST_DATA, TEST_DATA_SIZE));
         result.test_sz_eq("reply was not sent yet", ssl.next_layer().nwrite(), 0);

         // The next read sends the reply, which fails
         const auto next = ssl.read_some(net::mutable_buffer(buf, sizeof(buf)), ec);
         result.test_is_true("next read reports the failed write", ec == net::error::connection_reset);
         result.test_sz_eq("next read didn't transfer anything", next, 0);

         return result;
      }

      static Test::Result test_async_write_retries_remainder_of_failed_write() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.next_layer().hold_writes();

         Test::Result result("async write retries the records a failed write did not get through");

         bool first_write_done = false;
         bool second_write_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            first_write_done = true;
            result.test_is_true("first write reports the error", ec == net::error::connection_reset);
            result.test_sz_eq("first write processed its data", bytes_transferred, TEST_DATA_SIZE);
         });

         // The next layer accepts part of the records, then fails
         result.require("[precondition] write is stalled", ssl.next_layer().write_pending());
         ssl.next_layer().complete_write({}, TEST_DATA_SIZE / 3);
         poll(ioc);
         result.require("[precondition] the rest is being written", ssl.next_layer().write_pending());
         ssl.next_layer().complete_write(net::error::connection_reset);
         poll(ioc);
         result.test_is_true("first write completed", first_write_done);
         result.test_sz_eq("part of the records was written", received_by(remote).size(), TEST_DATA_SIZE / 3);

         // The second write sends the rest first, then its own records
         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            second_write_done = true;
            result.test_is_true("second write does not report an error", !ec);
            result.test_sz_eq("second write processed its data", bytes_transferred, TEST_DATA_SIZE);
         });

         complete_writes(ioc, ssl);
         result.test_is_true("second write completed", second_write_done);

         const auto expected = Botan::concat(test_bytes(), test_bytes());
         result.test_bin_eq("records were written once and in order", received_by(remote), expected);

         return result;
      }

      static Test::Result test_sync_read_sends_remainder_of_failed_write() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("sync read_some sends the records a failed async write did not get through");

         bool write_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("write reports the error", ec == net::error::connection_reset);
            result.test_sz_eq("write processed its data", bytes_transferred, TEST_DATA_SIZE);
         });

         // The next layer accepts part of the records, then fails
         result.require("[precondition] write is stalled", ssl.next_layer().write_pending());
         ssl.next_layer().complete_write({}, TEST_DATA_SIZE / 3);
         poll(ioc);
         result.require("[precondition] the rest is being written", ssl.next_layer().write_pending());
         ssl.next_layer().complete_write(net::error::connection_reset);
         poll(ioc);
         result.test_is_true("write completed", write_done);

         // The read sends the rest before consuming input
         error_code ec;
         const auto bytes_transferred = ssl.read_some(net::buffer(data), ec);
         result.test_is_true("read does not report an error", !ec);
         result.test_sz_eq("reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));
         result.test_bin_eq("records were written once and in order", received_by(remote), test_bytes());

         return result;
      }

      /**
       * Drives concurrent read and write operations with random transport
       * events (stalled, partial, failed and cancelled writes, input in random
       * chunks) and checks the invariants of the output queue: the transport
       * receives the emitted records in order and without duplicates, a write
       * completes only once its records are written, and the write flag is
       * clear while no operation is outstanding.
       */
      static Test::Result test_random_interleaving(Botan::RandomNumberGenerator& rng) {
         Test::Result result("randomized interleaving of reads, writes and transport events");

         net::io_context ioc;
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote);
         ssl.next_layer().hold_writes();
         const auto& channel = ssl.use<NumberedMockChannel>(rng);

         uint8_t read_buffer[64];
         const std::vector<uint8_t> plaintext(32, 'x');
         net::cancellation_signal read_cancel;
         net::cancellation_signal write_cancel;
         bool read_outstanding = false;
         bool write_outstanding = false;
         size_t reads = 0;
         size_t writes = 0;

         const auto acceptable = [](const error_code& ec) {
            return !ec || ec == net::error::operation_aborted || ec == net::error::connection_reset;
         };

         const auto check_invariants = [&](const std::string& when) {
            const auto received = received_by(remote);
            const auto& emitted = channel.emitted();
            if(received.size() > emitted.size() || !std::equal(received.begin(), received.end(), emitted.begin())) {
               result.test_failure("transport did not receive a prefix of the emitted records " + when);
            }
            if(!read_outstanding && !write_outstanding) {
               if(ssl.writing()) {
                  result.test_failure("write flag is set while idle " + when);
               }
               if(ssl.next_layer().write_pending()) {
                  result.test_failure("a transport write is pending while idle " + when);
               }
            }
         };

         // Written by the peer (unlike append(), this wakes up a pending read)
         const auto feed_input = [&] {
            const std::string chunk(1 + rng.next_byte() % 100, 'i');
            error_code feed_ec;
            remote.write_some(net::buffer(chunk), feed_ec);
            if(feed_ec) {
               result.test_failure("feeding input failed: " + feed_ec.message());
            }
         };

         const size_t steps = 400;
         for(size_t step = 0; step < steps; ++step) {
            const std::string when = "after step " + std::to_string(step);

            switch(rng.next_byte() % 8) {
               case 0:
               case 1:
                  if(!read_outstanding) {
                     read_outstanding = true;
                     ++reads;
                     ssl.async_read_some(
                        net::buffer(read_buffer),
                        net::bind_cancellation_slot(read_cancel.slot(), [&, when](const error_code& ec, std::size_t n) {
                           read_outstanding = false;
                           if(!acceptable(ec)) {
                              result.test_failure("read reports an unexpected error " + when + ": " + ec.message());
                           }
                           if(!ec && n == 0) {
                              result.test_failure("read completes without data or error " + when);
                           }
                        }));
                  }
                  break;
               case 2:
               case 3:
                  if(!write_outstanding) {
                     write_outstanding = true;
                     ++writes;
                     ssl.async_write_some(
                        net::buffer(plaintext),
                        net::bind_cancellation_slot(
                           write_cancel.slot(), [&, when](const error_code& ec, std::size_t n) {
                              write_outstanding = false;
                              if(!acceptable(ec)) {
                                 result.test_failure("write reports an unexpected error " + when + ": " + ec.message());
                              }
                              if(!ec && n != plaintext.size()) {
                                 result.test_failure("write completes without processing its data " + when);
                              }
                              if(!ec && received_by(remote).size() < channel.last_send_end()) {
                                 result.test_failure("write completes before its records are written " + when);
                              }
                           }));
                  }
                  break;
               case 4:
                  feed_input();
                  break;
               case 5:
                  if(ssl.next_layer().write_pending()) {
                     switch(rng.next_byte() % 4) {
                        case 0:
                           ssl.next_layer().complete_write(net::error::connection_reset);
                           break;
                        case 1:
                           ssl.next_layer().complete_write({}, 1 + rng.next_byte() % 16);
                           break;
                        default:
                           ssl.next_layer().complete_write();
                           break;
                     }
                  }
                  break;
               case 6:
                  if(rng.next_byte() % 2 == 0) {
                     read_cancel.emit(net::cancellation_type::terminal);
                  } else {
                     write_cancel.emit(net::cancellation_type::terminal);
                  }
                  break;
               default:
                  break;
            }

            poll(ioc);
            check_invariants(when);
         }

         // Let the outstanding operations finish: the transport accepts everything, input keeps coming
         for(size_t i = 0; i < 100 && (read_outstanding || write_outstanding || ssl.next_layer().write_pending());
             ++i) {
            if(ssl.next_layer().write_pending()) {
               ssl.next_layer().complete_write();
            }
            if(read_outstanding) {
               feed_input();
            }
            poll(ioc);
            check_invariants("while finishing");
         }

         result.test_is_false("all reads completed", read_outstanding);
         result.test_is_false("all writes completed", write_outstanding);
         result.test_is_true("[precondition] reads and writes were started", reads > 10 && writes > 10);

         // Whatever a failed write left behind goes out with a final one
         error_code ec;
         ssl.write_some(net::buffer(plaintext), ec);
         result.test_is_true("final write does not report an error", !ec);
         result.test_is_false("write flag is clear at the end", ssl.writing());
         result.test_bin_eq("transport received exactly the emitted records", received_by(remote), channel.emitted());

         return result;
      }

      static Test::Result test_operations_before_handshake() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.remove_channel();
         uint8_t buf[TEST_DATA_SIZE];
         error_code ec;

         Test::Result result("operations before the handshake are refused without breaking the stream");

         const auto read = ssl.read_some(net::buffer(buf), ec);
         result.test_is_true("read_some is refused", ec == Botan::ErrorType::InvalidObjectState);
         result.test_sz_eq("read_some didn't transfer anything", read, 0);

         const auto written = ssl.write_some(test_buffer(), ec);
         result.test_is_true("write_some is refused", ec == Botan::ErrorType::InvalidObjectState);
         result.test_sz_eq("write_some didn't transfer anything", written, 0);

         ssl.shutdown(ec);
         result.test_is_true("shutdown is refused", ec == Botan::ErrorType::InvalidObjectState);

         result.test_sz_eq("nothing was read from the next layer", ssl.next_layer().nread(), 0);
         result.test_sz_eq("nothing was written to the next layer", ssl.next_layer().nwrite(), 0);

         bool read_done = false;
         ssl.async_read_some(net::buffer(buf), [&](const error_code& read_ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("async_read_some is refused", read_ec == Botan::ErrorType::InvalidObjectState);
            result.test_sz_eq("async_read_some didn't transfer anything", bytes_transferred, 0);
         });

         bool write_done = false;
         ssl.async_write_some(test_buffer(), [&](const error_code& write_ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("async_write_some is refused", write_ec == Botan::ErrorType::InvalidObjectState);
            result.test_sz_eq("async_write_some didn't transfer anything", bytes_transferred, 0);
         });

         bool shutdown_done = false;
         ssl.async_shutdown([&](const error_code& shutdown_ec) {
            shutdown_done = true;
            result.test_is_true("async_shutdown is refused", shutdown_ec == Botan::ErrorType::InvalidObjectState);
         });

         ioc.run();
         result.test_is_true("async_read_some completed", read_done);
         result.test_is_true("async_write_some completed", write_done);
         result.test_is_true("async_shutdown completed", shutdown_done);
         result.test_is_true("still nothing was written to the next layer", remote.str().empty());

         // None of that left anything behind: the handshake works and finds the input intact
         ssl.use<MockChannel>();
         ssl.handshake(Botan::TLS::Connection_Side::Client, ec);
         result.test_is_true("handshake does not report an error", !ec);
         result.test_is_true("handshake feeds data into channel until active", ssl.native_handle()->is_active());

         const auto bytes_transferred = ssl.read_some(net::buffer(buf), ec);
         result.test_is_true("read_some does not report an error afterwards", !ec);
         result.test_sz_eq("read_some reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         result.test_is_true("read_some reads the correct data", contains(buf, TEST_DATA, TEST_DATA_SIZE));

         return result;
      }

      static Test::Result test_sync_write_some_partial_failure() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<PartialSendMockChannel>();
         ssl.handshake(Botan::TLS::Connection_Side::Client);
         error_code ec;

         Test::Result result(
            "sync write_some discards the records of a partially failed send and refuses further output");
         result.test_is_true("[precondition] connection is active", ssl.native_handle()->is_active());

         const auto bytes_transferred = ssl.write_some(test_buffer(), ec);
         result.test_is_true("reports the error", ec == Botan::ErrorType::InternalError);
         result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("nothing was written", remote.str().empty());

         const auto again = ssl.write_some(test_buffer(), ec);
         result.test_is_true("another write reports the error again", ec == Botan::ErrorType::InternalError);
         result.test_sz_eq("another write didn't transfer anything", again, 0);

         const auto large = ssl.write_some(too_large_to_flatten(), ec);
         result.test_is_true("a write too large to flatten reports the error again",
                             ec == Botan::ErrorType::InternalError);
         result.test_sz_eq("a write too large to flatten didn't transfer anything", large, 0);

         ssl.shutdown(ec);
         result.test_is_true("shutdown reports the error again", ec == Botan::ErrorType::InternalError);
         result.test_is_true("still nothing was written", remote.str().empty());

         return result;
      }

      static Test::Result test_sync_write_some_before_handshake() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<InactiveSendMockChannel>();
         error_code ec;

         Test::Result result("sync write_some refused before the handshake does not break the stream");

         const auto refused = ssl.write_some(test_buffer(), ec);
         result.test_is_true("write before the handshake is refused", ec == Botan::ErrorType::InvalidObjectState);
         result.test_sz_eq("write before the handshake didn't transfer anything", refused, 0);

         ssl.handshake(Botan::TLS::Connection_Side::Client, ec);
         result.test_is_true("handshake does not report an error", !ec);

         const auto bytes_transferred = ssl.write_some(test_buffer(), ec);
         result.test_is_true("write after the handshake does not report an error", !ec);
         result.test_sz_eq("write after the handshake transfers the data", bytes_transferred, TEST_DATA_SIZE);
         result.test_bin_eq("the data was written", received_by(remote), test_bytes());

         return result;
      }

      static Test::Result test_async_write_partial_failure() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<PartialSendMockChannel>();
         ssl.handshake(Botan::TLS::Connection_Side::Client);

         Test::Result result("async write discards the records of a partially failed send and refuses further output");
         result.test_is_true("[precondition] connection is active", ssl.native_handle()->is_active());

         bool write_done = false;
         bool shutdown_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("reports the error", ec == Botan::ErrorType::InternalError);
            result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
            result.test_is_true("nothing was written", remote.str().empty());

            ssl.async_shutdown([&](const error_code& ec2) {
               shutdown_done = true;
               result.test_is_true("shutdown reports the error again", ec2 == Botan::ErrorType::InternalError);
               result.test_is_true("still nothing was written", remote.str().empty());
            });
         });

         ioc.run();
         result.test_is_true("write completed", write_done);
         result.test_is_true("shutdown completed", shutdown_done);

         return result;
      }

      static Test::Result test_cancellation_after_completion() {
         net::io_context ioc;
         net::cancellation_signal read_signal;
         net::cancellation_signal write_signal;
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("cancellation emitted after the operation completed and the stream is gone");

         bool read_done = false;
         bool write_done = false;

         {
            TestStream remote{ioc};
            const auto record = Botan::hex_decode("15030300020164");
            AsioStream ssl(ioc, remote, test_data());
            ssl.use<EmittingMockChannel>(record);
            ssl.next_layer().append(test_data());
            ssl.next_layer().read_size(TEST_DATA_SIZE);

            // A read whose last step is a read on the next layer
            ssl.async_read(net::buffer(data),
                           net::bind_cancellation_slot(read_signal.slot(), [&](const error_code& ec, std::size_t) {
                              read_done = true;
                              result.test_is_true("read does not report an error", !ec);
                           }));

            // A write that first waits on the timer for the read's write to finish
            net::post(ioc, [&] {
               ssl.async_write(test_buffer(),
                               net::bind_cancellation_slot(write_signal.slot(), [&](const error_code& ec, std::size_t) {
                                  write_done = true;
                                  result.test_is_true("write does not report an error", !ec);
                               }));
            });

            ioc.run();
            result.test_is_true("read completed", read_done);
            result.test_is_true("write completed", write_done);
         }

         // Both operations are done and the stream was destroyed; a late cancellation must not reach anything
         read_signal.emit(net::cancellation_type::terminal);
         write_signal.emit(net::cancellation_type::terminal);
         result.test_success("late cancellation is ignored");

         return result;
      }

      static Test::Result test_async_handlers_run_on_their_executor() {
         net::io_context ioc;
         net::io_context handler_ioc;
         const net::any_io_executor handler_executor = handler_ioc.get_executor();
         TestStream remote{ioc};
         AsioStream ssl(ioc, remote, test_data());
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("completion handlers run on their associated executor");

         bool read_done = false;
         bool write_done = false;

         ssl.async_read(net::buffer(data), net::bind_executor(handler_executor, [&](const error_code& ec, std::size_t) {
                           read_done = true;
                           result.test_is_true("read does not report an error", !ec);
                           result.test_is_true("read handler runs on its executor",
                                               handler_ioc.get_executor().running_in_this_thread());
                        }));

         ssl.async_write(test_buffer(), net::bind_executor(handler_executor, [&](const error_code& ec, std::size_t) {
                            write_done = true;
                            result.test_is_true("write does not report an error", !ec);
                            result.test_is_true("write handler runs on its executor",
                                                handler_ioc.get_executor().running_in_this_thread());
                         }));

         // The operations alternate between the two event loops
         for(size_t i = 0; i < 10 && !(read_done && write_done); ++i) {
            poll(ioc);
            poll(handler_ioc);
         }

         result.test_is_true("read completed", read_done);
         result.test_is_true("write completed", write_done);

         return result;
      }

      static Test::Result test_sync_read_sends_reply_left_by_async_read() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<CoalescedMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("sync read_some sends the reply an async read left behind");

         bool read_done = false;

         ssl.async_read(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("async read does not report an error", !ec);
            result.test_sz_eq("async read reads the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });

         poll(ioc);
         result.test_is_true("async read completed", read_done);
         result.test_is_false("async read did not write to the next layer", ssl.next_layer().write_pending());
         result.test_is_true("nothing was written yet", remote.str().empty());

         // The sync read sends the queued reply, then reports the peer's close_notify
         error_code ec;
         const auto next = ssl.read_some(net::buffer(data), ec);
         result.test_is_true("sync read reports EOF", ec == net::error::eof);
         result.test_sz_eq("sync read didn't transfer anything", next, 0);
         result.test_bin_eq("reply was written", received_by(remote), MockChannel::close_notify_record());

         return result;
      }

      static Test::Result test_async_read_cancelled_while_sending_reply() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<ClosingMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};
         net::cancellation_signal cancel;

         Test::Result result("async read cancelled while sending its close_notify reply");

         bool read_done = false;

         ssl.async_read_some(
            net::buffer(data),
            net::bind_cancellation_slot(cancel.slot(), [&](const error_code& ec, std::size_t bytes_transferred) {
               read_done = true;
               result.test_is_true("read was cancelled", ec == net::error::operation_aborted);
               result.test_sz_eq("didn't transfer anything", bytes_transferred, 0);
            }));

         poll(ioc);
         result.test_is_true("[precondition] reply is being sent", ssl.next_layer().write_pending());

         cancel.emit(net::cancellation_type::terminal);
         poll(ioc);
         result.test_is_true("read completed", read_done);

         // The reply stays queued: the next read sends it and then reports the peer's close_notify
         bool next_read_done = false;
         ssl.async_read_some(net::buffer(data), [&](const error_code& ec, std::size_t) {
            next_read_done = true;
            result.test_is_true("next read reports EOF", ec == net::error::eof);
         });

         poll(ioc);
         result.require("[precondition] reply is being sent again", ssl.next_layer().write_pending());
         ssl.next_layer().complete_write();
         poll(ioc);
         result.test_is_true("next read completed", next_read_done);
         result.test_bin_eq("reply was written once", received_by(remote), MockChannel::close_notify_record());

         return result;
      }

      static Test::Result test_async_write_cancelled_while_sending_read_reply() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<ClosingMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};
         net::cancellation_signal cancel;

         Test::Result result("async write cancelled while sending a read's close_notify reply");

         bool write_done = false;
         bool read_done = false;

         ssl.async_write(
            test_buffer(),
            net::bind_cancellation_slot(cancel.slot(), [&](const error_code& ec, std::size_t bytes_transferred) {
               write_done = true;
               result.test_is_true("write was cancelled", ec == net::error::operation_aborted);
               result.test_sz_eq("write processed its data", bytes_transferred, TEST_DATA_SIZE);
            }));

         ssl.async_read_some(net::buffer(data), [&](const error_code& ec, std::size_t bytes_transferred) {
            read_done = true;
            result.test_is_true("read reports EOF", ec == net::error::eof);
            result.test_sz_eq("read didn't transfer anything", bytes_transferred, 0);
         });

         poll(ioc);

         // The write's own data goes out, then the write sends the reply the read generated
         ssl.next_layer().complete_write();
         poll(ioc);
         result.test_is_true("[precondition] write is sending the reply", ssl.next_layer().write_pending());
         result.test_is_false("write did not complete yet", write_done);

         cancel.emit(net::cancellation_type::terminal);
         poll(ioc);
         result.test_is_true("write completed", write_done);

         // The read sends the reply itself before reporting EOF
         result.require("[precondition] read is sending the reply", ssl.next_layer().write_pending());
         result.test_is_false("read did not complete yet", read_done);
         ssl.next_layer().complete_write();
         poll(ioc);
         result.test_is_true("read completed", read_done);

         const auto reply = MockChannel::close_notify_record();
         const auto expected = Botan::concat(test_bytes(), reply);
         result.test_bin_eq("records were written once and in order", received_by(remote), expected);

         return result;
      }

      static Test::Result test_sync_operations_while_async_write_in_flight() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<CoalescedMockChannel>();
         ssl.next_layer().hold_writes();
         uint8_t data[TEST_DATA_SIZE]{};

         Test::Result result("sync operations while an async write is in flight");

         bool write_done = false;

         ssl.async_write(test_buffer(), [&](const error_code& ec, std::size_t bytes_transferred) {
            write_done = true;
            result.test_is_true("write does not report an error", !ec);
            result.test_sz_eq("writes the correct amount of data", bytes_transferred, TEST_DATA_SIZE);
         });
         result.test_is_true("[precondition] write is stalled", ssl.next_layer().write_pending());

         error_code ec;
         ssl.shutdown(ec);
         result.test_is_true("shutdown is refused", ec == net::error::already_started);

         const auto written = ssl.write_some(test_buffer(), ec);
         result.test_is_true("write_some is refused", ec == net::error::already_started);
         result.test_sz_eq("write_some didn't transfer anything", written, 0);

         const auto refused = ssl.read_some(net::buffer(data), ec);
         result.test_is_true("read_some is refused", ec == net::error::already_started);
         result.test_sz_eq("read_some didn't transfer anything", refused, 0);

         complete_writes(ioc, ssl);
         result.test_is_true("write completed", write_done);

         // With the write done, the sync read works again; its reply is left to the next read
         const auto read = ssl.read_some(net::buffer(data), ec);
         result.test_is_true("read_some does not report an error afterwards", !ec);
         result.test_sz_eq("read_some reads the correct amount of data", read, TEST_DATA_SIZE);
         result.test_is_true("read_some reads the correct data", contains(data, TEST_DATA, TEST_DATA_SIZE));

         const auto next = ssl.read_some(net::buffer(data), ec);
         result.test_is_true("next read_some reports EOF", ec == net::error::eof);
         result.test_sz_eq("next read_some didn't transfer anything", next, 0);

         const auto reply = MockChannel::close_notify_record();
         const auto expected = Botan::concat(test_bytes(), reply);
         result.test_bin_eq("the reply was sent after the write", received_by(remote), expected);

         return result;
      }

      static Test::Result test_write_after_failed_read_is_refused() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<FailingReceiveMockChannel>();
         activate(ssl);
         ssl.next_layer().append(test_data());
         uint8_t buf[TEST_DATA_SIZE];
         error_code ec;

         Test::Result result("output is refused after the TLS implementation failed on received data");

         const auto bytes_transferred = ssl.read_some(net::buffer(buf), ec);
         result.test_is_true("read reports the error", ec == Botan::TLS::Alert::UnexpectedMessage);
         result.test_sz_eq("read didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("[precondition] connection is still active", ssl.native_handle()->is_active());

         const auto written = ssl.write_some(test_buffer(), ec);
         result.test_is_true("write reports the error again", ec == Botan::TLS::Alert::UnexpectedMessage);
         result.test_sz_eq("write didn't transfer anything", written, 0);
         result.test_is_true("nothing was written", remote.str().empty());

         return result;
      }

      static Test::Result test_sync_write_some_flatten_failure() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.handshake(Botan::TLS::Connection_Side::Client);
         error_code ec;

         Test::Result result("sync write_some of a buffer sequence too large to flatten does not break the stream");
         result.test_is_true("[precondition] connection is active", ssl.native_handle()->is_active());

         const auto refused = ssl.write_some(too_large_to_flatten(), ec);
         result.test_is_true("write reports the allocation failure", ec.failed());
         result.test_sz_eq("write didn't transfer anything", refused, 0);
         result.test_is_true("nothing was written", remote.str().empty());

         const auto bytes_transferred = ssl.write_some(test_buffer(), ec);
         result.test_is_true("next write does not report an error", !ec);
         result.test_sz_eq("next write transfers the data", bytes_transferred, TEST_DATA_SIZE);
         result.test_bin_eq("the data was written", received_by(remote), test_bytes());

         return result;
      }

      static Test::Result test_swallowed_alert_emit_failure() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<SwallowingMockChannel>();
         activate(ssl);
         // the channel answers the next record with an alert it cannot buffer
         ssl.next_layer().append(test_data());
         uint8_t buf[TEST_DATA_SIZE];
         error_code ec;

         Test::Result result("output is refused after the TLS implementation swallowed a failure to emit an alert");

         const auto bytes_transferred = ssl.read_some(net::buffer(buf), ec);
         result.test_is_true("read reports the failure", ec.failed());
         result.test_sz_eq("read didn't transfer anything", bytes_transferred, 0);
         result.test_is_true("[precondition] connection is still active", ssl.native_handle()->is_active());
         const auto read_ec = ec;

         const auto written = ssl.write_some(test_buffer(), ec);
         result.test_is_true("write reports the failure again", ec == read_ec);
         result.test_sz_eq("write didn't transfer anything", written, 0);
         result.test_is_true("nothing was written", remote.str().empty());

         return result;
      }

      static Test::Result test_sync_shutdown_swallowed_emit_failure() {
         net::io_context ioc;
         TestStream remote{ioc};

         AsioStream ssl(ioc, remote, test_data());
         ssl.use<SwallowingMockChannel>();
         activate(ssl);
         error_code ec;

         Test::Result result("sync shutdown reports a swallowed failure to emit the close_notify");

         ssl.shutdown(ec);
         result.test_is_true("shutdown reports the failure", ec.failed());
         result.test_is_true("nothing was written", remote.str().empty());
         result.test_is_false("[precondition] connection is inactive after close", ssl.native_handle()->is_active());
         const auto first_ec = ec;

         ssl.shutdown(ec);
         result.test_is_true("another shutdown reports the failure again", ec == first_ec);
         result.test_is_true("still nothing was written", remote.str().empty());

         return result;
      }

      static Test::Result test_sync_no_handshake() {
         net::io_context ioc;
         TestStream remote{ioc};

         const auto ctx = get_context();
         Botan::TLS::Stream<TestStream> ssl(ctx, ioc);  // Note that we're not using MockChannel here
         ssl.next_layer().connect(remote);
         error_code ec;

         net::write(ssl, test_buffer(), ec);

         Test::Result result("sync write_some without handshake fails gracefully");
         result.test_is_true("reports an error", ec.failed());

         return result;
      }

   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         // TODO(Botan4) std::source_location
         auto run_test = [&](std::string_view fn_name, const std::function<Test::Result()>& fn) {
            try {
               results.push_back(fn());
            } catch(std::exception& e) {
               results.push_back(Test::Result::Failure(fn_name, e.what()));
            }
         };

         for(const auto mode : {Mode::Sync, Mode::Async}) {
            run_test("test_handshake", [mode]() { return test_handshake(mode); });
            run_test("test_handshake_error", [mode]() { return test_handshake_error(mode); });
            run_test("test_handshake_cancellation", [mode]() { return test_handshake_cancellation(mode); });
            run_test("test_handshake_throw", [mode]() { return test_handshake_throw(mode); });
            run_test("test_read_some_success", [mode]() { return test_read_some_success(mode); });
            run_test("test_read_some_buffer_sequence", [mode]() { return test_read_some_buffer_sequence(mode); });
            run_test("test_read_some_error", [mode]() { return test_read_some_error(mode); });
            run_test("test_read_some_throw", [mode]() { return test_read_some_throw(mode); });
            run_test("test_read_zero_buffer", [mode]() { return test_read_zero_buffer(mode); });
            run_test("test_read_some_sends_emitted_data", [mode]() { return test_read_some_sends_emitted_data(mode); });
            run_test("test_read_some_sends_alert", [mode]() { return test_read_some_sends_alert(mode); });
            run_test("test_read_after_output_failure", [mode]() { return test_read_after_output_failure(mode); });
            run_test("test_write_some_success", [mode]() { return test_write_some_success(mode); });
            run_test("test_write_some_buffer_sequence", [mode]() { return test_write_some_buffer_sequence(mode); });
            run_test("test_write_some_error", [mode]() { return test_write_some_error(mode); });
            run_test("test_write_some_throw", [mode]() { return test_write_some_throw(mode); });
            run_test("test_write_zero_buffer", [mode]() { return test_write_zero_buffer(mode); });
         }

         run_test("test_sync_no_handshake", test_sync_no_handshake);
         run_test("test_sync_stale_error_code", test_sync_stale_error_code);
         run_test("test_move_assignment", test_move_assignment);
         run_test("test_callbacks_reuse", test_callbacks_reuse);
         run_test("test_null_arguments", test_null_arguments);
         run_test("test_async_read_write_overlap", test_async_read_write_overlap);
         run_test("test_async_write_waits_for_read_flush", test_async_write_waits_for_read_flush);
         run_test("test_async_write_cancellation", test_async_write_cancellation);
         run_test("test_async_read_waits_for_stalled_write", test_async_read_waits_for_stalled_write);
         run_test("test_async_read_error_waits_for_stalled_write", test_async_read_error_waits_for_stalled_write);
         run_test("test_async_shutdown_reports_write_error", test_async_shutdown_reports_write_error);
         run_test("test_async_read_reply_survives_failed_write", test_async_read_reply_survives_failed_write);
         run_test("test_async_read_reply_sent_by_shutdown", test_async_read_reply_sent_by_shutdown);
         run_test("test_async_read_hands_out_data_before_sending_reply",
                  test_async_read_hands_out_data_before_sending_reply);
         run_test("test_async_write_sends_reply_of_completed_read", test_async_write_sends_reply_of_completed_read);
         run_test("test_async_read_waits_for_reply_of_earlier_read", test_async_read_waits_for_reply_of_earlier_read);
         run_test("test_async_read_retries_reply_left_by_earlier_read",
                  test_async_read_retries_reply_left_by_earlier_read);
         run_test("test_sync_read_hands_out_data_before_sending_reply",
                  test_sync_read_hands_out_data_before_sending_reply);
         run_test("test_async_write_retries_remainder_of_failed_write",
                  test_async_write_retries_remainder_of_failed_write);
         run_test("test_sync_read_sends_remainder_of_failed_write", test_sync_read_sends_remainder_of_failed_write);
         run_test("test_operations_before_handshake", test_operations_before_handshake);
         run_test("test_random_interleaving", [&]() { return test_random_interleaving(rng()); });
         run_test("test_sync_write_some_partial_failure", test_sync_write_some_partial_failure);
         run_test("test_sync_write_some_before_handshake", test_sync_write_some_before_handshake);
         run_test("test_async_write_partial_failure", test_async_write_partial_failure);
         run_test("test_cancellation_after_completion", test_cancellation_after_completion);
         run_test("test_async_handlers_run_on_their_executor", test_async_handlers_run_on_their_executor);
         run_test("test_sync_read_sends_reply_left_by_async_read", test_sync_read_sends_reply_left_by_async_read);
         run_test("test_async_read_cancelled_while_sending_reply", test_async_read_cancelled_while_sending_reply);
         run_test("test_async_write_cancelled_while_sending_read_reply",
                  test_async_write_cancelled_while_sending_read_reply);
         run_test("test_sync_operations_while_async_write_in_flight", test_sync_operations_while_async_write_in_flight);
         run_test("test_write_after_failed_read_is_refused", test_write_after_failed_read_is_refused);
         run_test("test_sync_write_some_flatten_failure", test_sync_write_some_flatten_failure);
         run_test("test_swallowed_alert_emit_failure", test_swallowed_alert_emit_failure);
         run_test("test_sync_shutdown_swallowed_emit_failure", test_sync_shutdown_swallowed_emit_failure);

         return results;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_asio_stream", Asio_Stream_Tests);

}  // namespace

}  // namespace Botan_Tests

   #endif
#endif  // BOTAN_HAS_TLS && BOTAN_HAS_TLS_ASIO_STREAM
